import { connect as tlsConnect, type PeerCertificate, type TLSSocket } from "node:tls";
import { X509Certificate } from "node:crypto";
import { certificateFinding } from "./certificate-scanner.js";
import { connect as netConnect } from "node:net";
import type { EndpointSpec, Finding } from "../types.js";

/** Scan multiple endpoints in parallel */
export async function scanEndpoints(
  endpoints: EndpointSpec[],
  timeout: number,
): Promise<Finding[]> {
  const results = await Promise.all(
    endpoints.map((ep) =>
      ep.protocol === "ssh"
        ? scanSSHEndpoint(ep.host, ep.port, timeout)
        : scanTLSEndpoint(ep.host, ep.port, timeout),
    ),
  );
  return results.flat();
}

/**
 * Groups offered in the TLS handshake. X25519MLKEM768 needs OpenSSL ≥ 3.5
 * (Node ≥ 24 builds); older builds reject it and we fall back to defaults.
 */
const PQ_GROUPS = "X25519MLKEM768:X25519:prime256v1:secp384r1";

/** Probe a TLS endpoint and inspect cipher suite, protocol, key exchange and certificate */
async function scanTLSEndpoint(
  host: string,
  port: number,
  timeout: number,
): Promise<Finding[]> {
  return new Promise((resolve) => {
    const endpoint = `tls://${host}:${port}`;
    const findings: Finding[] = [];
    const servername = /^[\d.]+$|:/.test(host) ? undefined : host;

    const onConnect = (socket: TLSSocket, pqOffered: boolean) => () => {
      // Protocol version
      const protocol = socket.getProtocol() ?? "unknown";
      findings.push(makeProtocolFinding(endpoint, protocol, socket.getCipher()?.name));

      // Cipher suite (TLS ≤ 1.2 encodes the key exchange in the suite name)
      const cipher = socket.getCipher();
      if (cipher && protocol !== "TLSv1.3") {
        findings.push(...makeCipherFindings(endpoint, cipher.name, protocol));
      }

      // Negotiated key exchange group (TLS 1.3)
      if (protocol === "TLSv1.3") {
        const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
        findings.push(classifyKeyExchange(endpoint, info?.name, pqOffered));
      }

      // Certificate
      const cert = socket.getPeerCertificate();
      if (cert && cert.subject) {
        findings.push(...makeCertFindings(endpoint, cert, protocol));
      }

      socket.end();
      resolve(findings);
    };

    let socket: TLSSocket;
    let pqOffered = true;
    try {
      socket = tlsConnect({ host, port, servername, rejectUnauthorized: false, timeout, ecdhCurve: PQ_GROUPS });
    } catch {
      // Local OpenSSL does not know the hybrid group
      pqOffered = false;
      socket = tlsConnect({ host, port, servername, rejectUnauthorized: false, timeout });
    }
    socket.once("secureConnect", onConnect(socket, pqOffered));

    socket.on("error", () => resolve([]));
    socket.on("timeout", () => {
      socket.destroy();
      resolve([]);
    });

    // Safety timeout
    setTimeout(() => {
      socket.destroy();
      resolve(findings.length > 0 ? findings : []);
    }, timeout + 1000);
  });
}

/**
 * Classify the TLS 1.3 key-exchange group. TLS 1.3 alone is not
 * post-quantum: a session keyed with plain X25519 can be recorded today and
 * decrypted once a large quantum computer exists ("harvest now, decrypt later").
 */
export function classifyKeyExchange(
  endpoint: string,
  groupName: string | undefined,
  pqOffered: boolean,
): Finding {
  const base = {
    ruleId: "NET_TLS_KEX",
    category: "kem" as const,
    effort: "moderate" as const,
    detectionMethod: "network" as const,
    location: { file: endpoint, snippet: `TLSv1.3 group ${groupName ?? "unknown"}` },
  };

  if (groupName && /MLKEM|KYBER/i.test(groupName)) {
    const preStandard = /KYBER/i.test(groupName);
    return {
      ...base,
      description: preStandard
        ? `Pre-standard hybrid group ${groupName} negotiated — not interoperable with ML-KEM clients`
        : `Hybrid post-quantum key exchange ${groupName} negotiated`,
      severity: preStandard ? "low" : "safe",
      algorithm: preStandard ? "Kyber (pre-standard)" : "Hybrid PQ KEM",
      replacement: preStandard ? "X25519MLKEM768" : null,
      confidence: 1.0,
    };
  }

  // Node < 24 reports an empty object for groups it cannot describe — which
  // includes the hybrid ML-KEM groups its bundled OpenSSL 3.5 negotiates.
  // Classical groups (X25519, P-256) are always named, so an unnamed group
  // after offering PQ is most likely hybrid; never claim "no PQ support".
  if (!groupName) {
    return {
      ...base,
      description: pqOffered
        ? "TLS 1.3 key-exchange group not reported by this Node.js version (most likely the offered hybrid X25519MLKEM768 — classical groups are always named); run with Node ≥ 24 to confirm"
        : "TLS 1.3 key-exchange group could not be determined",
      severity: "low",
      algorithm: "Unknown TLS group",
      replacement: null,
      confidence: 0.5,
    };
  }

  const group = groupName;
  return {
    ...base,
    description: pqOffered
      ? `Classical key exchange (${group}) negotiated although X25519MLKEM768 was offered — the server does not support post-quantum key exchange; sessions are exposed to harvest-now-decrypt-later`
      : `Classical key exchange (${group}) negotiated — this probe could not offer X25519MLKEM768 (local OpenSSL < 3.5; run with Node ≥ 24), so server PQ support is unknown`,
    severity: pqOffered ? "critical" : "high",
    algorithm: "ECDH",
    replacement: "Enable the X25519MLKEM768 hybrid group (OpenSSL ≥ 3.5, BoringSSL, Go ≥ 1.24, rustls)",
    confidence: pqOffered ? 1.0 : 0.7,
  };
}

/** Probe an SSH endpoint and read the banner */
async function scanSSHEndpoint(
  host: string,
  port: number,
  timeout: number,
): Promise<Finding[]> {
  return new Promise((resolve) => {
    const endpoint = `ssh://${host}:${port}`;
    let data = "";

    const socket = netConnect({ host, port, timeout }, () => {
      // SSH server sends banner first
    });

    socket.setEncoding("utf-8");
    socket.on("data", (chunk: string) => {
      data += chunk;
      // SSH banner is the first line
      if (data.includes("\n")) {
        const banner = data.split("\n")[0].trim();
        socket.destroy();
        resolve(makeBannerFindings(endpoint, banner));
      }
    });

    socket.on("error", () => resolve([]));
    socket.on("timeout", () => {
      socket.destroy();
      resolve([]);
    });

    setTimeout(() => {
      socket.destroy();
      resolve([]);
    }, timeout + 1000);
  });
}

/** Create a finding for the negotiated TLS protocol version */
function makeProtocolFinding(
  endpoint: string,
  protocol: string,
  cipherName?: string,
): Finding {
  const snippet = cipherName ? `${protocol} ${cipherName}` : protocol;
  const isVulnerable = protocol !== "TLSv1.3";

  return {
    ruleId: "NET_TLS_PROTOCOL",
    description: isVulnerable
      ? `${protocol} negotiated — key exchange is quantum-vulnerable`
      : `${protocol} negotiated — prerequisite for post-quantum hybrid key exchange (see key exchange finding)`,
    severity: protocol === "TLSv1.3" ? "safe" : protocol === "TLSv1.2" ? "critical" : "critical",
    category: "protocol",
    algorithm: protocol,
    replacement: isVulnerable
      ? "TLS 1.3 with post-quantum hybrid key exchange (X25519MLKEM768)"
      : null,
    effort: "moderate",
    location: { file: endpoint, snippet },
    detectionMethod: "network",
    confidence: 1.0,
  };
}

/** Create findings for the negotiated cipher suite */
function makeCipherFindings(
  endpoint: string,
  cipherName: string,
  protocol: string,
): Finding[] {
  const findings: Finding[] = [];
  const snippet = `${protocol} ${cipherName}`;

  // Check key exchange method
  if (cipherName.startsWith("TLS_RSA_") || /^AES\d+-SHA/.test(cipherName)) {
    findings.push({
      ruleId: "NET_TLS_KEX",
      description: "TLS RSA static key exchange — no forward secrecy, quantum-vulnerable",
      severity: "critical",
      category: "kem",
      algorithm: "RSA",
      replacement: "TLS 1.3 (ephemeral key exchange only)",
      effort: "moderate",
      location: { file: endpoint, snippet },
      detectionMethod: "network",
      confidence: 1.0,
    });
  } else if (/ECDHE|X25519/.test(cipherName) || /^TLS_.*_WITH_/.test(cipherName)) {
    findings.push({
      ruleId: "NET_TLS_KEX",
      description: "ECDHE/X25519 key exchange — quantum-vulnerable ephemeral keys",
      severity: "critical",
      category: "kem",
      algorithm: "ECDH",
      replacement: "Post-quantum hybrid key exchange (X25519MLKEM768)",
      effort: "moderate",
      location: { file: endpoint, snippet },
      detectionMethod: "network",
      confidence: 1.0,
    });
  }

  return findings;
}

/** Create findings for the certificate key and signature algorithms */
function makeCertFindings(
  endpoint: string,
  cert: PeerCertificate,
  protocol: string,
): Finding[] {
  // Preferred: decode the DER certificate for exact key type, size and expiry
  if (cert.raw) {
    try {
      const f = certificateFinding(new X509Certificate(cert.raw), endpoint);
      if (f) {
        f.ruleId = "NET_TLS_CERT_KEY";
        f.detectionMethod = "network";
        f.confidence = 1.0;
        f.effort = "complex";
        f.location.snippet = `${f.location.snippet}, ${protocol}`;
        return [f];
      }
    } catch {
      // fall through to the heuristic
    }
  }

  const keyInfo = detectCertKeyAlgorithm(cert);
  if (!keyInfo) return [];

  // RSA, ECDSA, Ed25519 and Ed448 are all broken by Shor's algorithm
  return [
    {
      ruleId: "NET_TLS_CERT_KEY",
      description: `Certificate uses ${keyInfo.algorithm} ${keyInfo.bits ? keyInfo.bits + "-bit " : ""}key — vulnerable to Shor's algorithm`,
      severity: "critical",
      category: "signature",
      algorithm: keyInfo.algorithm,
      replacement: "Post-quantum (ML-DSA) or composite certificates as your CA supports them",
      effort: "complex",
      location: {
        file: endpoint,
        snippet: `${keyInfo.algorithm}${keyInfo.bits ? ` ${keyInfo.bits}-bit` : ""} key, ${protocol}`,
      },
      detectionMethod: "network",
      confidence: 0.8,
    },
  ];
}

/** Detect the certificate's public key algorithm and size */
function detectCertKeyAlgorithm(
  cert: PeerCertificate,
): { algorithm: string; bits?: number } | null {
  // Node's getPeerCertificate doesn't directly expose the key algorithm,
  // but we can infer from the public key buffer size and cert fields
  const pubkey = cert.pubkey;
  if (!pubkey) return null;

  // Check asn1Curve for EC keys
  const asn1Curve = (cert as unknown as Record<string, unknown>).asn1Curve as string | undefined;
  if (asn1Curve) {
    if (asn1Curve === "prime256v1" || asn1Curve === "P-256") return { algorithm: "ECDSA", bits: 256 };
    if (asn1Curve === "secp384r1" || asn1Curve === "P-384") return { algorithm: "ECDSA", bits: 384 };
    if (asn1Curve === "secp521r1" || asn1Curve === "P-521") return { algorithm: "ECDSA", bits: 521 };
    return { algorithm: "ECDSA" };
  }

  // Infer RSA from key size (RSA keys are typically 256+ bytes)
  if (pubkey.length >= 256) return { algorithm: "RSA", bits: pubkey.length * 8 };
  if (pubkey.length >= 128) return { algorithm: "RSA", bits: pubkey.length * 8 };

  // Small keys likely EC
  if (pubkey.length <= 65) return { algorithm: "ECDSA" };

  return { algorithm: "RSA", bits: pubkey.length * 8 };
}

/** Create findings for an SSH banner */
function makeBannerFindings(endpoint: string, banner: string): Finding[] {
  if (!banner.startsWith("SSH-")) return [];

  return [
    {
      ruleId: "NET_SSH_SERVER",
      description: "SSH server detected — uses DH/ECDH key exchange (quantum-vulnerable)",
      severity: "high",
      category: "protocol",
      algorithm: "SSH",
      replacement: "Enable post-quantum key exchange: mlkem768x25519-sha256 (OpenSSH ≥ 9.9, default since 10.0)",
      effort: "moderate",
      location: { file: endpoint, snippet: banner },
      detectionMethod: "network",
      confidence: 0.85,
    },
  ];
}
