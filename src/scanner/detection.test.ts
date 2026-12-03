import { describe, it, expect } from "vitest";
import { resolve } from "node:path";
import { scanFile } from "./file-scanner.js";
import { scanFileAST } from "./ast-scanner.js";
import { loadRules } from "./rules.js";
import { scan } from "./engine.js";
import { isSuppressed } from "./suppress.js";
import { analyzeDerOid } from "./certificate-scanner.js";
import { classifyKeyExchange } from "./network-scanner.js";
import type { Finding } from "../types.js";

const rules = loadRules();
const FIXTURES = resolve(import.meta.dirname, "../__fixtures__");

/** Regex + AST findings for an in-memory source snippet */
async function detect(content: string, fileName = "sample.js"): Promise<Finding[]> {
  const regex = scanFile(fileName, fileName, rules, content);
  const lang = /\.tsx?$/.test(fileName) ? "typescript" : /\.[mc]?jsx?$/.test(fileName) ? "javascript" : null;
  const ast = lang ? await scanFileAST(fileName, fileName, content, lang, rules) : [];
  return [...regex, ...ast];
}

const ids = (findings: Finding[]) => [...new Set(findings.map((f) => f.ruleId))].sort();

describe("issue #12 — 3DES false positives", () => {
  it.each([
    ['"description": "Basic QA review web app for factory shipments",', "package.json"],
    ["req.session.destroy(() => res.redirect('/login'));", "server.js"],
    ["const d = describe('desktop design', deserialize(DESC));", "a.js"],
    ["// Liste des utilisateurs et des données", "a.js"],
    ["SELECT * FROM t ORDER BY created DESC", "q.py"],
  ])("does not flag %s", async (line, file) => {
    expect(ids(await detect(line, file))).not.toContain("DES_3DES");
  });

  it.each([
    "Cipher.getInstance(\"DESede/CBC/PKCS5Padding\")",
    "Cipher.getInstance(\"DES/ECB/NoPadding\")",
    "crypto.createCipheriv('des-ede3-cbc', key, iv)",
    "from Crypto.Cipher import DES3",
    "block, _ := des.NewTripleDESCipher(key)",
    "algorithms.TripleDES(key)",
    "EVP_des_ede3_cbc()",
    "new TripleDESCryptoServiceProvider()",
  ])("still detects real DES: %s", async (line) => {
    expect(ids(await detect(line))).toContain("DES_3DES");
  });
});

describe("issue #13 — RSA-SHA256 detected as safe SHA-256", () => {
  const sample = [
    "const sign = crypto.createSign('RSA-SHA256');",
    "sign.update(payload);",
    "return sign.sign(signer.privateKey, 'base64');",
  ].join("\n");

  it("reports an RSA signature, not a safe SHA-256", async () => {
    const found = ids(await detect(sample));
    expect(found).toContain("RSA_SIGN");
    expect(found).not.toContain("SHA256_SAFE");
  });

  it("makes the project NOT PQC ready", async () => {
    const regex = scanFile("s.js", "s.js", rules, sample);
    expect(regex.some((f) => f.severity === "critical")).toBe(true);
  });

  it.each([
    ["crypto.createVerify('sha256WithRSAEncryption')", "RSA_SIGN"],
    ["crypto.createSign('RSA-SHA1')", "RSA_SIGN"],
    ["Signature.getInstance(\"SHA256withRSA\")", "RSA_SIGN"],
    ["crypto.createSign('ecdsa-with-SHA256')", "ECDSA_USAGE"],
    ["Signature.getInstance(\"SHA384withECDSA\")", "ECDSA_USAGE"],
  ])("%s → %s without a spurious safe hash", async (line, ruleId) => {
    const found = ids(await detect(line));
    expect(found).toContain(ruleId);
    expect(found).not.toContain("SHA256_SAFE");
    expect(found).not.toContain("GENERIC_SIGNATURE");
  });

  it("flags digest-only createSign — the key decides, and it is RSA/DSA/ECDSA", async () => {
    const found = await detect("const s = crypto.createSign('SHA256');");
    const generic = found.filter((f) => f.ruleId === "GENERIC_SIGNATURE");
    expect(generic.length).toBeGreaterThan(0);
    expect(generic[0].severity).toBe("critical");
  });
});

describe("AST classification fixes", () => {
  it("generateKeyPairSync('ec') is ECDSA, not Ed25519", async () => {
    const found = await scanFileAST("a.js", "a.js", "crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })", "javascript", rules);
    expect(ids(found)).toEqual(["ECDSA_USAGE"]);
  });

  it("createHash('sha384') is SHA-384, not SHA-3", async () => {
    const found = await scanFileAST("a.js", "a.js", "crypto.createHash('sha384')", "javascript", rules);
    expect(ids(found)).toEqual(["SHA384_SHA512_SAFE"]);
  });

  it("recognises Node 24.7+ post-quantum key types", async () => {
    const found = await scanFileAST("a.js", "a.js", "crypto.generateKeyPairSync('ml-dsa-65')", "javascript", rules);
    expect(found.map((f) => [f.ruleId, f.severity])).toEqual([["ML_DSA", "safe"]]);
  });
});

describe("hybrid and pre-standard post-quantum", () => {
  it.each([
    "X25519MLKEM768",
    "SecP384r1MLKEM1024",
    "KexAlgorithms mlkem768x25519-sha256",
    "KexAlgorithms sntrup761x25519-sha512@openssh.com",
  ])("%s is a safe hybrid, not a vulnerable X25519/ECDH", async (line) => {
    const found = scanFile("c.conf", "c.conf", rules, line);
    expect(found.find((f) => f.ruleId === "HYBRID_PQ_KEM")?.severity).toBe("safe");
    expect(found.filter((f) => f.severity === "critical")).toEqual([]);
  });

  it("a classical group after a hybrid one is a low-severity fallback", () => {
    const found = scanFile("nginx.conf", "nginx.conf", rules, "ssl_ecdh_curve X25519MLKEM768:X25519;");
    const ecdh = found.find((f) => f.ruleId === "ECDH_KEY_EXCHANGE");
    expect(ecdh?.severity).toBe("low");
    expect(ecdh?.description).toMatch(/fallback/);
  });

  it("a classical group preferred over the hybrid stays critical", () => {
    const found = scanFile("nginx.conf", "nginx.conf", rules, "ssl_ecdh_curve X25519:X25519MLKEM768;");
    expect(found.find((f) => f.ruleId === "ECDH_KEY_EXCHANGE")?.severity).toBe("critical");
  });

  it("dedupe never hides a critical finding behind a low fallback of the same rule", async () => {
    const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const dir = mkdtempSync(resolve(tmpdir(), "pqaudit-"));
    try {
      writeFileSync(
        resolve(dir, "nginx.conf"),
        "ssl_ecdh_curve X25519MLKEM768:X25519;\nssl_ecdh_curve X25519;\n",
      );
      const result = await scan({ target: dir, format: "json", minSeverity: "safe", scanDependencies: false, dedupe: true });
      const ecdh = result.findings.filter((f) => f.ruleId === "ECDH_KEY_EXCHANGE").map((f) => f.severity);
      expect(ecdh.sort()).toEqual(["critical", "low"]);
      expect(result.summary.pqcReady).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("composite ML-DSA wins over its classical component", () => {
    const found = scanFile("a.ts", "a.ts", rules, 'const alg = "ML-DSA-65-Ed25519-SHA512";');
    expect(ids(found)).toEqual(["HYBRID_PQ_SIGNATURE"]);
  });

  it.each([
    ["X25519Kyber768Draft00", "PRE_STANDARD_KYBER"],
    ["import { kyber768 } from 'crystals-kyber'", "PRE_STANDARD_KYBER"],
    ["const d = dilithium3.sign(msg)", "PRE_STANDARD_DILITHIUM"],
    ["sphincs_shake_256s", "PRE_STANDARD_SPHINCS"],
  ])("%s is flagged as pre-standard (low)", (line, ruleId) => {
    const found = scanFile("a.ts", "a.ts", rules, line);
    const f = found.find((x) => x.ruleId === ruleId);
    expect(f?.severity).toBe("low");
    expect(found.filter((x) => x.severity === "critical")).toEqual([]);
  });
});

describe("multi-language and infrastructure coverage", () => {
  it.each([
    ['import "crypto/rsa"', "main.go", "RSA_KEY_GEN"],
    ["key = rsa.generate_private_key(public_exponent=65537, key_size=2048)", "a.py", "RSA_KEY_GEN"],
    ['KeyPairGenerator.getInstance("EC")', "A.java", "ECDSA_USAGE"],
    ["var rsa = RSA.Create(2048);", "A.cs", "RSA_KEY_GEN"],
    ["openssl req -x509 -newkey rsa:2048 -keyout k.pem", "gen.sh", "RSA_KEY_GEN"],
    ["ssh-keygen -t ed25519 -f id", "gen.sh", "ED25519_USAGE"],
    ['resource "tls_private_key" "k" { algorithm = "RSA" }', "main.tf", "RSA_KEY_GEN"],
    ['customer_master_key_spec = "ECC_NIST_P256"', "main.tf", "ECDSA_USAGE"],
    ['customer_master_key_spec = "ML_DSA_65"', "main.tf", "ML_DSA"],
    ['import "crypto/mlkem"', "main.go", "ML_KEM"],
    ["-----BEGIN RSA PRIVATE KEY-----", "id_rsa.pem", "PEM_RSA_KEY"],
    ["-----BEGIN EC PRIVATE KEY-----", "k.key", "PEM_EC_KEY"],
  ])("%s (%s) → %s", (line, file, ruleId) => {
    expect(ids(scanFile(file, file, rules, line))).toContain(ruleId);
  });

  it("does not regex-scan PEM base64 bodies", () => {
    // A body line that happens to contain "md5" / "des-cbc" by chance
    const pem = [
      "-----BEGIN CERTIFICATE-----",
      "MIIBszCCAVmgAwIBAgIUmd5xYzdes-cbc/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "-----END CERTIFICATE-----",
    ].join("\n");
    expect(scanFile("ca.pem", "ca.pem", rules, pem)).toEqual([]);
  });
});

describe("inline suppressions", () => {
  const lines = [
    "const a = crypto.createHash('md5'); // pqaudit-ignore",
    "const b = crypto.createHash('md5'); // pqaudit-ignore SHA1_USAGE",
    "// pqaudit-ignore-next-line MD5_USAGE -- cache key, not security relevant",
    "const c = crypto.createHash('md5');",
    "const d = crypto.createHash('md5');",
  ];

  it("parses same-line, rule-scoped and next-line directives", () => {
    expect(isSuppressed(lines, 0, "MD5_USAGE")).toBe(true);
    expect(isSuppressed(lines, 1, "MD5_USAGE")).toBe(false);
    expect(isSuppressed(lines, 1, "SHA1_USAGE")).toBe(true);
    expect(isSuppressed(lines, 3, "MD5_USAGE")).toBe(true);
    expect(isSuppressed(lines, 4, "MD5_USAGE")).toBe(false);
  });

  it("applies to both regex and AST findings", async () => {
    const found = await detect(lines.join("\n"));
    const md5Lines = new Set(found.filter((f) => f.ruleId === "MD5_USAGE").map((f) => f.location.line));
    expect([...md5Lines].sort()).toEqual([2, 5]);
  });
});

describe("certificate scanner", () => {
  async function certFindings() {
    const result = await scan({
      target: resolve(FIXTURES, "certs"),
      format: "json",
      minSeverity: "safe",
      scanDependencies: false,
      dedupe: false,
    });
    return result.findings.filter((f) => f.detectionMethod === "certificate");
  }

  it("decodes RSA certificates with key size and NIST deadline note", async () => {
    const rsa = (await certFindings()).find((f) => f.ruleId === "CERT_RSA");
    expect(rsa?.severity).toBe("critical");
    expect(rsa?.description).toMatch(/RSA-2048/);
    expect(rsa?.description).toMatch(/2035 disallowance/);
  });

  it("decodes binary DER certificates", async () => {
    const ec = (await certFindings()).find((f) => f.location.file.endsWith("ec-p384.der"));
    expect(ec?.ruleId).toBe("CERT_ECDSA");
    expect(ec?.description).toMatch(/P-384/);
  });

  it("recognises ML-DSA certificates even on OpenSSL < 3.5", async () => {
    const pq = (await certFindings()).find((f) => f.location.file.endsWith("ml-dsa-65.pem"));
    expect(pq?.ruleId).toBe("CERT_PQC");
    expect(pq?.severity).toBe("safe");
    expect(pq?.description).toMatch(/ML-DSA-65/);
  });

  it("decodes SPKI public keys", async () => {
    const ed = (await certFindings()).find((f) => f.location.file.endsWith("ed25519-public.pem"));
    expect(ed?.ruleId).toBe("KEY_ED25519");
    expect(ed?.severity).toBe("critical");
  });

  it("maps NIST PQ OIDs from DER", () => {
    // 2.16.840.1.101.3.4.4.3 = ML-KEM-1024
    const der = Buffer.from([0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03]);
    expect(analyzeDerOid(der)?.detail).toBe("ML-KEM-1024");
    expect(analyzeDerOid(Buffer.from([0x30, 0x00]))).toBeNull();
  });
});

describe("TLS 1.3 key exchange classification", () => {
  it("hybrid ML-KEM group is safe", () => {
    expect(classifyKeyExchange("tls://x:443", "X25519MLKEM768", true).severity).toBe("safe");
  });

  it("classical group when PQ was offered is critical (server lacks PQ)", () => {
    const f = classifyKeyExchange("tls://x:443", "X25519", true);
    expect(f.severity).toBe("critical");
    expect(f.description).toMatch(/does not support post-quantum/);
  });

  it("classical group when PQ could not be offered is high with lower confidence", () => {
    const f = classifyKeyExchange("tls://x:443", "X25519", false);
    expect(f.severity).toBe("high");
    expect(f.confidence).toBeLessThan(1);
  });

  it("draft Kyber group is pre-standard", () => {
    expect(classifyKeyExchange("tls://x:443", "X25519Kyber768Draft00", true).severity).toBe("low");
  });
});

describe("Nov 2026 lattice review and 2026 cryptanalysis updates", () => {
  it.each([
    ['import { ml_kem512 } from "@noble/post-quantum/ml-kem"', "ML_KEM_512"],
    ['const kp = await subtle.generateKey("ML-KEM-512", true, ["encapsulateBits"])', "ML_KEM_512"],
    ['customer_master_key_spec = "ML_DSA_44"', "ML_DSA_44"],
    ["MLDSA44 signer = new MLDSA44()", "ML_DSA_44"],
  ])("%s → %s (low), not a generic safe finding", (line, ruleId) => {
    const found = scanFile("a.ts", "a.ts", rules, line);
    expect(found.find((f) => f.ruleId === ruleId)?.severity).toBe("low");
    expect(found.filter((f) => f.ruleId === "ML_KEM" || f.ruleId === "ML_DSA")
      .every((f) => f.location.column !== found.find((x) => x.ruleId === ruleId)?.location.column)).toBe(true);
  });

  it.each(["ml_kem768.keygen()", "ML-KEM-1024", "ML_DSA_65", "ml-dsa-87"])("%s stays safe", (line) => {
    const found = scanFile("a.ts", "a.ts", rules, line);
    expect(found.length).toBeGreaterThan(0);
    expect(found.every((f) => f.severity === "safe")).toBe(true);
  });

  it("AST classifies Node's ml-kem-512 / ml-dsa-44 key types", async () => {
    const kem = await scanFileAST("a.js", "a.js", "crypto.generateKeyPairSync('ml-kem-512')", "javascript", rules);
    const dsa = await scanFileAST("a.js", "a.js", "crypto.generateKeyPairSync('ml-dsa-44')", "javascript", rules);
    expect(ids(kem)).toEqual(["ML_KEM_512"]);
    expect(ids(dsa)).toEqual(["ML_DSA_44"]);
  });

  it("Classic McEliece is low (BSI advises against new deployments), FrodoKEM stays safe", () => {
    const mce = scanFile("a.c", "a.c", rules, "OQS_KEM_new(OQS_KEM_alg_classic_mceliece_348864)");
    expect(mce.find((f) => f.ruleId === "CLASSIC_MCELIECE")?.severity).toBe("low");
    expect(mce.some((f) => f.ruleId === "PQ_KEM_ALTERNATIVE")).toBe(false);
    const frodo = scanFile("a.c", "a.c", rules, "OQS_KEM_new(OQS_KEM_alg_frodokem_976_aes)");
    expect(frodo.find((f) => f.ruleId === "PQ_KEM_ALTERNATIVE")?.severity).toBe("safe");
  });

  it("ML-DSA-44 / ML-KEM-512 keys in DER are flagged as smallest parameter sets", () => {
    const oid = (last: number, arc: number) =>
      Buffer.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc, last]);
    expect(analyzeDerOid(oid(0x11, 3))).toMatchObject({ detail: "ML-DSA-44", smallestParameterSet: true });
    expect(analyzeDerOid(oid(0x01, 4))).toMatchObject({ detail: "ML-KEM-512", smallestParameterSet: true });
    expect(analyzeDerOid(oid(0x12, 3))?.smallestParameterSet).toBeFalsy();
  });
});
