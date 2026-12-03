import {
  X509Certificate,
  createPublicKey,
  type KeyObject,
} from "node:crypto";
import type { Finding, Severity } from "../types.js";

/**
 * Decodes X.509 certificates and generic PEM keys (PKCS#8 "PRIVATE KEY",
 * SPKI "PUBLIC KEY") and reports the real key algorithm, size and expiry.
 *
 * Typed PEM headers ("BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY", ...)
 * are left to the regex rules (PEM_*_KEY), so nothing is reported twice.
 * Private keys are only used to derive the public half in memory; no key
 * material is ever placed in a finding.
 */

/** NIST IR 8547 (final, Oct 2026): quantum-vulnerable public-key algorithms
 * are deprecated after 2030 and disallowed after 2035. */
export const NIST_DEPRECATION = new Date("2031-01-01T00:00:00Z");
export const NIST_DISALLOWED = new Date("2036-01-01T00:00:00Z");

export interface KeyAnalysis {
  /** Display algorithm, aligned with rule algorithms (RSA, ECDSA, Ed25519, ...) */
  algorithm: string;
  /** e.g. "RSA-2048", "ECDSA P-256", "ML-DSA-65" */
  detail: string;
  quantumVulnerable: boolean;
  category: Finding["category"];
  /** ML-KEM-512 / ML-DSA-44: quantum-resistant, but the lowest security level */
  smallestParameterSet?: boolean;
}

const CURVE_NAMES: Record<string, string> = {
  prime256v1: "P-256",
  secp256r1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521",
  secp256k1: "secp256k1",
};

/** Classify a Node KeyObject by its asymmetric key type */
export function analyzeKey(key: KeyObject): KeyAnalysis | null {
  // Widened to string: newer Node builds report types (dh, ml-dsa-65, ...)
  // that older @types/node versions do not list.
  const type: string | undefined = key.asymmetricKeyType;
  if (!type) return null;
  const details = (key.asymmetricKeyDetails ?? {}) as {
    modulusLength?: number;
    namedCurve?: string;
  };

  switch (type) {
    case "rsa":
    case "rsa-pss":
      return {
        algorithm: "RSA",
        detail: `RSA${type === "rsa-pss" ? "-PSS" : ""}-${details.modulusLength ?? "?"}`,
        quantumVulnerable: true,
        category: "signature",
      };
    case "ec": {
      const curve = details.namedCurve
        ? (CURVE_NAMES[details.namedCurve] ?? details.namedCurve)
        : "unknown curve";
      return { algorithm: "ECDSA", detail: `ECDSA ${curve}`, quantumVulnerable: true, category: "signature" };
    }
    case "ed25519":
      return { algorithm: "Ed25519", detail: "Ed25519", quantumVulnerable: true, category: "signature" };
    case "ed448":
      return { algorithm: "Ed448", detail: "Ed448", quantumVulnerable: true, category: "signature" };
    case "x25519":
    case "x448":
      return { algorithm: "ECDH", detail: type.toUpperCase(), quantumVulnerable: true, category: "kem" };
    case "dsa":
      return {
        algorithm: "DSA",
        detail: `DSA-${details.modulusLength ?? "?"}`,
        quantumVulnerable: true,
        category: "signature",
      };
    case "dh":
      return { algorithm: "DH", detail: "DH", quantumVulnerable: true, category: "kem" };
  }

  // Node ≥ 24.7 with OpenSSL ≥ 3.5 reports "ml-dsa-65", "ml-kem-768", "slh-dsa-sha2-128s", ...
  const t = type;
  if (t.startsWith("ml-dsa")) {
    return {
      algorithm: "ML-DSA",
      detail: t.toUpperCase(),
      quantumVulnerable: false,
      category: "signature",
      smallestParameterSet: t === "ml-dsa-44",
    };
  }
  if (t.startsWith("ml-kem")) {
    return {
      algorithm: "ML-KEM",
      detail: t.toUpperCase(),
      quantumVulnerable: false,
      category: "kem",
      smallestParameterSet: t === "ml-kem-512",
    };
  }
  if (t.startsWith("slh-dsa")) {
    return { algorithm: "SLH-DSA", detail: t.toUpperCase(), quantumVulnerable: false, category: "signature" };
  }
  return null;
}

/**
 * NIST post-quantum OIDs (2.16.840.1.101.3.4.{3|4}.n). Node builds linked
 * against OpenSSL < 3.5 cannot decode these keys, so we recognise them from
 * the raw DER instead of silently dropping them.
 */
const NIST_OID_PREFIX = Buffer.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04]);
const PQ_OIDS: Record<string, KeyAnalysis> = {
  "3.17": { algorithm: "ML-DSA", detail: "ML-DSA-44", quantumVulnerable: false, category: "signature", smallestParameterSet: true },
  "3.18": { algorithm: "ML-DSA", detail: "ML-DSA-65", quantumVulnerable: false, category: "signature" },
  "3.19": { algorithm: "ML-DSA", detail: "ML-DSA-87", quantumVulnerable: false, category: "signature" },
  "4.1": { algorithm: "ML-KEM", detail: "ML-KEM-512", quantumVulnerable: false, category: "kem", smallestParameterSet: true },
  "4.2": { algorithm: "ML-KEM", detail: "ML-KEM-768", quantumVulnerable: false, category: "kem" },
  "4.3": { algorithm: "ML-KEM", detail: "ML-KEM-1024", quantumVulnerable: false, category: "kem" },
};
for (let n = 20; n <= 31; n++) {
  PQ_OIDS[`3.${n}`] = { algorithm: "SLH-DSA", detail: "SLH-DSA", quantumVulnerable: false, category: "signature" };
}

/** Find a NIST post-quantum algorithm OID in DER bytes (SPKI, PKCS#8 or certificate) */
export function analyzeDerOid(der: Buffer): KeyAnalysis | null {
  let from = 0;
  let idx: number;
  while ((idx = der.indexOf(NIST_OID_PREFIX, from)) !== -1) {
    const key = `${der[idx + 9]}.${der[idx + 10]}`;
    if (PQ_OIDS[key]) return PQ_OIDS[key];
    from = idx + 1;
  }
  return null;
}

/** Human-readable note on how a validity end date relates to NIST IR 8547 */
export function expiryNote(validTo: Date): string {
  const date = validTo.toISOString().slice(0, 10);
  if (validTo >= NIST_DISALLOWED) {
    return `valid until ${date} — past NIST's 2035 disallowance of quantum-vulnerable public-key algorithms`;
  }
  if (validTo >= NIST_DEPRECATION) {
    return `valid until ${date} — past NIST's 2030 deprecation of quantum-vulnerable public-key algorithms`;
  }
  return `valid until ${date}`;
}

function cnOf(subject: string): string {
  const m = /(?:^|\n|,\s*)CN=([^\n,]+)/.exec(subject);
  return m ? m[1].trim() : subject.split("\n")[0] || "(no subject)";
}

function ruleIdFor(prefix: "CERT" | "KEY", a: KeyAnalysis): string {
  if (!a.quantumVulnerable) return `${prefix}_PQC`;
  return `${prefix}_${a.algorithm.toUpperCase().replace(/[^A-Z0-9]/g, "")}`;
}

function finding(
  ruleId: string,
  description: string,
  a: KeyAnalysis,
  file: string,
  line: number | undefined,
  snippet: string,
): Finding {
  const severity: Severity = a.quantumVulnerable
    ? "critical"
    : a.smallestParameterSet
      ? "low"
      : "safe";
  return {
    ruleId,
    description: a.smallestParameterSet
      ? `${description} — smallest parameter set; the Nov 2026 CIRG review recommends the highest security level the application supports`
      : description,
    severity,
    category: a.category,
    algorithm: a.smallestParameterSet ? a.detail : a.algorithm,
    replacement: a.quantumVulnerable
      ? "Re-issue with ML-DSA (FIPS 204) or a composite ML-DSA certificate as your PKI/CA supports it"
      : a.smallestParameterSet
        ? `A larger ${a.algorithm} parameter set (${a.algorithm === "ML-KEM" ? "ML-KEM-768/1024" : "ML-DSA-65/87"})`
        : null,
    effort: "moderate",
    location: { file, line, snippet },
    detectionMethod: "certificate",
    confidence: 0.99,
  };
}

/** Findings for one decoded X.509 certificate */
export function certificateFinding(
  cert: X509Certificate,
  file: string,
  line?: number,
): Finding | null {
  let a: KeyAnalysis | null;
  try {
    // Node 22 + OpenSSL 3.5 decodes ML-DSA keys but leaves asymmetricKeyType
    // undefined, so an unnamed key falls through to the OID lookup as well
    a = analyzeKey(cert.publicKey) ?? analyzeDerOid(cert.raw);
  } catch {
    // Key type unknown to this OpenSSL build (e.g. ML-DSA before OpenSSL 3.5)
    a = analyzeDerOid(cert.raw);
  }
  if (!a) return null;
  const validTo = new Date(cert.validTo);
  const cn = cnOf(cert.subject);
  const desc =
    `X.509 certificate "${cn}" — ${a.detail} key` +
    (a.quantumVulnerable ? ", vulnerable to Shor's algorithm" : ", quantum-resistant") +
    `; ${expiryNote(validTo)}`;
  return finding(
    ruleIdFor("CERT", a),
    desc,
    a,
    file,
    line,
    `CN=${cn} (${a.detail}, expires ${validTo.toISOString().slice(0, 10)})`,
  );
}

const PEM_BLOCK =
  /-----BEGIN (CERTIFICATE|TRUSTED CERTIFICATE|PUBLIC KEY|PRIVATE KEY)-----([\s\S]*?)-----END \1-----/g;

/** Scan text content for generic PEM certificates and keys */
export function scanCertificates(content: string, relativePath: string): Finding[] {
  if (!content.includes("-----BEGIN ")) return [];
  const findings: Finding[] = [];

  PEM_BLOCK.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PEM_BLOCK.exec(content)) !== null) {
    const [, label, rawBody] = m;
    const line = content.slice(0, m.index).split("\n").length;
    // Tolerate indentation (PEM embedded in YAML literal blocks)
    const body = rawBody
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .join("\n");
    const pem = `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;

    try {
      if (label === "CERTIFICATE" || label === "TRUSTED CERTIFICATE") {
        const der = Buffer.from(body.replace(/\s+/g, ""), "base64");
        const f = certificateFinding(new X509Certificate(der), relativePath, line);
        if (f) findings.push(f);
      } else {
        // PUBLIC KEY (SPKI) or unencrypted PRIVATE KEY (PKCS#8): derive the
        // public key so private material never leaves this scope.
        const der = Buffer.from(body.replace(/\s+/g, ""), "base64");
        let a: KeyAnalysis | null;
        try {
          a = analyzeKey(createPublicKey(pem)) ?? analyzeDerOid(der);
        } catch {
          a = analyzeDerOid(der);
        }
        if (!a) continue;
        const kind = label === "PRIVATE KEY" ? "private key" : "public key";
        findings.push(
          finding(
            ruleIdFor("KEY", a),
            `PEM ${kind} — ${a.detail}` +
              (a.quantumVulnerable ? ", vulnerable to Shor's algorithm" : ", quantum-resistant"),
            a,
            relativePath,
            line,
            `-----BEGIN ${label}----- (${a.detail})`,
          ),
        );
      }
    } catch {
      // Unparseable or algorithm unknown to this Node/OpenSSL build — skip
    }
  }

  return findings;
}

/** Scan a binary DER certificate (.der / .cer / .crt without PEM armour) */
export function scanDerCertificate(buf: Buffer, relativePath: string): Finding[] {
  try {
    const f = certificateFinding(new X509Certificate(buf), relativePath, 1);
    return f ? [f] : [];
  } catch {
    return [];
  }
}
