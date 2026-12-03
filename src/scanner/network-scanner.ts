import { connect as tlsConnect, type PeerCertificate, type TLSSocket } from "node:tls";
import { X509Certificate } from "node:crypto";
import { certificateFinding } from "./certificate-scanner.js";
import { VERSION } from "../version.js";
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

/** SSH_MSG_KEXINIT message number (RFC 4253 §7.1) */
const SSH_MSG_KEXINIT = 20;
/** Largest packet an SSH implementation must accept (RFC 4253 §6.1) */
const SSH_MAX_PACKET = 35000;

/** Algorithm name-lists from a server's SSH_MSG_KEXINIT */
export interface SshKexInit {
  kex: string[];
  hostKey: string[];
  ciphers: string[];
  macs: string[];
}

/**
 * Parse an SSH binary packet carrying SSH_MSG_KEXINIT. The server sends it
 * in the clear right after the version exchange, so its algorithm offer can
 * be read without authenticating. Returns null if the bytes are not a
 * complete, well-formed KEXINIT packet.
 */
export function parseKexInit(packet: Buffer): SshKexInit | null {
  if (packet.length < 5) return null;
  const packetLength = packet.readUInt32BE(0);
  if (packetLength > SSH_MAX_PACKET || packet.length < 4 + packetLength) return null;
  const paddingLength = packet[4];
  const payload = packet.subarray(5, 4 + packetLength - paddingLength);
  if (payload[0] !== SSH_MSG_KEXINIT) return null;

  // byte msg, byte[16] cookie, then 10 name-lists (RFC 4253 §7.1)
  let offset = 17;
  const lists: string[][] = [];
  for (let i = 0; i < 10; i++) {
    if (offset + 4 > payload.length) return null;
    const len = payload.readUInt32BE(offset);
    offset += 4;
    if (offset + len > payload.length) return null;
    const text = payload.subarray(offset, offset + len).toString("ascii");
    lists.push(text ? text.split(",") : []);
    offset += len;
  }
  // Ciphers and MACs: union of client→server and server→client lists
  const union = (a: string[], b: string[]) => [...new Set([...a, ...b])];
  return {
    kex: lists[0],
    hostKey: lists[1],
    ciphers: union(lists[2], lists[3]),
    macs: union(lists[4], lists[5]),
  };
}

/**
 * Probe an SSH endpoint: exchange version strings, then read the server's
 * KEXINIT to see which key-exchange and host-key algorithms it offers. We
 * never send our own KEXINIT, so no key exchange or authentication happens.
 */
async function scanSSHEndpoint(
  host: string,
  port: number,
  timeout: number,
): Promise<Finding[]> {
  return new Promise((resolve) => {
    const endpoint = `ssh://${host}:${port}`;
    let buf = Buffer.alloc(0);
    let banner: string | null = null;
    let bodyStart = 0;
    let done = false;

    const finish = (findings: Finding[]) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(findings);
    };
    // No KEXINIT in time: report what the banner alone tells us
    const giveUp = () => finish(banner ? makeBannerFindings(endpoint, banner) : []);

    const socket = netConnect({ host, port, timeout }, () => {
      socket.write(`SSH-2.0-pqaudit_${VERSION}\r\n`);
    });

    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);

      // RFC 4253 §4.2: servers may send other lines before the version line
      while (banner === null) {
        const nl = buf.indexOf(0x0a, bodyStart);
        if (nl === -1) {
          if (buf.length > 8192) finish([]);
          return;
        }
        const line = buf.subarray(bodyStart, nl).toString("utf-8").replace(/\r$/, "");
        bodyStart = nl + 1;
        if (line.startsWith("SSH-")) banner = line;
      }

      if (!banner.startsWith("SSH-2.0-") && !banner.startsWith("SSH-1.99-")) {
        finish(makeBannerFindings(endpoint, banner));
        return;
      }

      const body = buf.subarray(bodyStart);
      if (body.length < 4) return;
      const packetLength = body.readUInt32BE(0);
      if (packetLength > SSH_MAX_PACKET) {
        giveUp();
        return;
      }
      if (body.length < 4 + packetLength) return; // wait for the rest

      const kexinit = parseKexInit(body);
      finish(kexinit ? classifySshKexInit(endpoint, banner, kexinit) : makeBannerFindings(endpoint, banner));
    });

    socket.on("error", () => finish([]));
    socket.on("timeout", giveUp);
    const timer = setTimeout(giveUp, timeout + 1000);
  });
}

/** Hybrid post-quantum SSH key exchange methods */
const SSH_PQ_KEX = /^(?:mlkem\d+(?:x25519|nistp\d+)-sha\d+|sntrup761x25519-sha512)(?:@openssh\.com)?$/;
/** Pseudo-algorithms that signal protocol extensions, not real algorithms */
const SSH_PSEUDO = /^(?:kex-strict-[cs]-v\d+@openssh\.com|ext-info-[cs]|kex-strict-[cs])$/;
/** Post-quantum host-key algorithm names (drafts use ML-DSA / SLH-DSA) */
const SSH_PQ_HOSTKEY = /ml-?dsa|slh-?dsa/i;
/** Classically weak algorithms (broken or deprecated regardless of quantum) */
const SSH_WEAK = [
  /^diffie-hellman-group1-sha1$/,
  /^diffie-hellman-group(?:14|-exchange)-sha1$/,
  /^ssh-dss$/,
  /^ssh-rsa$/, // RSA with SHA-1 signatures
  /^(?:3des|blowfish|cast128|arcfour)/,
  /^hmac-md5/,
  /^hmac-sha1-96/,
];

function sshKexAlgorithm(name: string): string {
  return /^diffie-hellman/.test(name) ? "DH" : "ECDH";
}

function sshHostKeyAlgorithm(name: string): string {
  if (/ed25519/.test(name)) return "Ed25519";
  if (/ed448/.test(name)) return "Ed448";
  if (/ecdsa/.test(name)) return "ECDSA";
  if (/dss/.test(name)) return "DSA";
  return "RSA";
}

/** Turn a server's KEXINIT offer into findings */
export function classifySshKexInit(
  endpoint: string,
  banner: string,
  init: SshKexInit,
): Finding[] {
  const findings: Finding[] = [];
  const base = { detectionMethod: "network" as const, effort: "moderate" as const };
  const kex = init.kex.filter((k) => !SSH_PSEUDO.test(k));
  const pqKex = kex.filter((k) => SSH_PQ_KEX.test(k));
  const classicalKex = kex.filter((k) => !SSH_PQ_KEX.test(k));
  const snippet = (list: string[]) => `${banner} | ${list.join(",")}`.slice(0, 200);

  // Key exchange: in SSH the CLIENT's preference order decides, so what
  // matters is whether the server supports PQ at all.
  if (pqKex.length > 0) {
    findings.push({
      ...base,
      ruleId: "NET_SSH_KEX",
      description: `SSH server offers post-quantum hybrid key exchange (${pqKex.join(", ")}); clients with OpenSSH ≥ 9.9 negotiate it`,
      severity: "safe",
      category: "kem",
      algorithm: "Hybrid PQ KEM",
      replacement: null,
      location: { file: endpoint, snippet: snippet(kex) },
      confidence: 1.0,
    });
    if (classicalKex.length > 0) {
      findings.push({
        ...base,
        ruleId: "NET_SSH_KEX_FALLBACK",
        description: `SSH server also offers classical key exchange for older clients (${classicalKex.join(", ")}); sessions from clients without PQ support are exposed to harvest-now-decrypt-later`,
        severity: "low",
        category: "kem",
        algorithm: sshKexAlgorithm(classicalKex[0]),
        replacement: "Remove classical KexAlgorithms once all clients support mlkem768x25519-sha256",
        location: { file: endpoint, snippet: snippet(classicalKex) },
        confidence: 1.0,
      });
    }
  } else if (classicalKex.length > 0) {
    findings.push({
      ...base,
      ruleId: "NET_SSH_KEX",
      description: `SSH server offers only classical key exchange (${classicalKex.join(", ")}); sessions are exposed to harvest-now-decrypt-later`,
      severity: "critical",
      category: "kem",
      algorithm: sshKexAlgorithm(classicalKex[0]),
      replacement: "Enable mlkem768x25519-sha256 (OpenSSH ≥ 9.9, default since 10.0)",
      location: { file: endpoint, snippet: snippet(kex) },
      confidence: 1.0,
    });
  }

  // Host keys authenticate the server: forgery needs a quantum computer at
  // connection time (no harvest-now risk), but they still must migrate.
  const classicalHostKeys = init.hostKey.filter((h) => !SSH_PQ_HOSTKEY.test(h));
  const pqHostKeys = init.hostKey.filter((h) => SSH_PQ_HOSTKEY.test(h));
  if (pqHostKeys.length > 0) {
    findings.push({
      ...base,
      ruleId: "NET_SSH_HOSTKEY_PQC",
      description: `SSH server offers post-quantum host keys (${pqHostKeys.join(", ")})`,
      severity: "safe",
      category: "signature",
      algorithm: "ML-DSA",
      replacement: null,
      location: { file: endpoint, snippet: snippet(pqHostKeys) },
      confidence: 1.0,
    });
  }
  if (classicalHostKeys.length > 0) {
    findings.push({
      ...base,
      ruleId: "NET_SSH_HOSTKEY",
      description: `SSH host keys are quantum-vulnerable (${classicalHostKeys.join(", ")}) — vulnerable to Shor's algorithm`,
      severity: "critical",
      category: "signature",
      algorithm: sshHostKeyAlgorithm(classicalHostKeys[0]),
      replacement: "Plan host-key rotation to ML-DSA once OpenSSH ships post-quantum host keys",
      effort: "complex",
      location: { file: endpoint, snippet: snippet(classicalHostKeys) },
      confidence: 1.0,
    });
  }

  // Classically weak algorithms still offered
  const weak = [...kex, ...init.hostKey, ...init.ciphers, ...init.macs].filter((a) =>
    SSH_WEAK.some((re) => re.test(a)),
  );
  if (weak.length > 0) {
    findings.push({
      ...base,
      ruleId: "NET_SSH_WEAK_ALGORITHMS",
      description: `SSH server still offers classically weak algorithms (${weak.join(", ")})`,
      severity: "medium",
      category: "protocol",
      algorithm: "SSH",
      replacement: "Remove SHA-1, DSA, 3DES/CBC-era and MD5 algorithms from the server configuration",
      effort: "trivial",
      location: { file: endpoint, snippet: snippet(weak) },
      confidence: 1.0,
    });
  }

  return findings;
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

/** Fallback when the server's KEXINIT could not be read: banner only */
function makeBannerFindings(endpoint: string, banner: string): Finding[] {
  if (!banner.startsWith("SSH-")) return [];

  return [
    {
      ruleId: "NET_SSH_SERVER",
      description: "SSH server detected, but its key-exchange offer could not be read — assuming classical (DH/ECDH) key exchange",
      severity: "high",
      category: "protocol",
      algorithm: "SSH",
      replacement: "Enable post-quantum key exchange: mlkem768x25519-sha256 (OpenSSH ≥ 9.9, default since 10.0)",
      effort: "moderate",
      location: { file: endpoint, snippet: banner },
      detectionMethod: "network",
      confidence: 0.6,
    },
  ];
}
