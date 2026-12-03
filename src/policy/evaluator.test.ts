import { describe, it, expect } from "vitest";
import { evaluatePolicies, algorithmMatches } from "./evaluator.js";
import { loadPolicies, listPresets } from "./loader.js";
import type { Finding, Policy } from "../types.js";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    ruleId: "TEST",
    description: "Test finding",
    severity: "critical",
    category: "kem",
    algorithm: "RSA",
    replacement: "ML-KEM-768",
    effort: "complex",
    location: { file: "test.ts", line: 1, snippet: "test" },
    detectionMethod: "regex",
    confidence: 0.9,
    ...overrides,
  };
}

describe("policy evaluator", () => {
  it("matches findings by algorithm", () => {
    const policies: Policy[] = [
      { id: "no-rsa", algorithm: "RSA", action: "block" },
    ];
    const findings = [
      makeFinding({ algorithm: "RSA" }),
      makeFinding({ algorithm: "AES-256", severity: "safe" }),
      makeFinding({ algorithm: "ECDSA" }),
    ];

    const violations = evaluatePolicies(policies, findings);
    expect(violations.length).toBe(1);
    expect(violations[0].policyId).toBe("no-rsa");
    expect(violations[0].finding.algorithm).toBe("RSA");
  });

  it("matches findings by algorithm array", () => {
    const policies: Policy[] = [
      { id: "no-weak-hashes", algorithm: ["MD5", "SHA-1"], action: "block" },
    ];
    const findings = [
      makeFinding({ algorithm: "MD5", severity: "medium", category: "hash" }),
      makeFinding({ algorithm: "SHA-1", severity: "medium", category: "hash" }),
      makeFinding({ algorithm: "RSA" }),
    ];

    const violations = evaluatePolicies(policies, findings);
    expect(violations.length).toBe(2);
  });

  it("respects deadline — skips future deadlines", () => {
    const policies: Policy[] = [
      { id: "future", algorithm: "RSA", action: "block", deadline: "2099-01-01" },
    ];
    const findings = [makeFinding({ algorithm: "RSA" })];

    const violations = evaluatePolicies(policies, findings);
    expect(violations.length).toBe(0);
  });

  it("enforces past deadlines", () => {
    const policies: Policy[] = [
      { id: "past", algorithm: "RSA", action: "block", deadline: "2020-01-01" },
    ];
    const findings = [makeFinding({ algorithm: "RSA" })];

    const violations = evaluatePolicies(policies, findings);
    expect(violations.length).toBe(1);
  });

  it("skips safe findings", () => {
    const policies: Policy[] = [
      { id: "all", action: "warn" },
    ];
    const findings = [
      makeFinding({ severity: "safe", algorithm: "ML-KEM" }),
    ];

    const violations = evaluatePolicies(policies, findings);
    expect(violations.length).toBe(0);
  });

  it("filters by category", () => {
    const policies: Policy[] = [
      { id: "sig-only", category: "signature", action: "warn" },
    ];
    const findings = [
      makeFinding({ category: "signature", algorithm: "ECDSA" }),
      makeFinding({ category: "kem", algorithm: "RSA" }),
    ];

    const violations = evaluatePolicies(policies, findings);
    expect(violations.length).toBe(1);
    expect(violations[0].finding.algorithm).toBe("ECDSA");
  });

  it("respects min_confidence threshold", () => {
    const policies: Policy[] = [
      { id: "high-conf", algorithm: "RSA", min_confidence: 0.95, action: "block" },
    ];
    const findings = [
      makeFinding({ algorithm: "RSA", confidence: 0.7 }),
      makeFinding({ algorithm: "RSA", confidence: 0.98 }),
    ];

    const violations = evaluatePolicies(policies, findings);
    expect(violations.length).toBe(1);
    expect(violations[0].finding.confidence).toBe(0.98);
  });

  it("preserves action type in violations", () => {
    const policies: Policy[] = [
      { id: "warn-rsa", algorithm: "RSA", action: "warn", message: "RSA is deprecated" },
      { id: "block-md5", algorithm: "MD5", action: "block" },
    ];
    const findings = [
      makeFinding({ algorithm: "RSA" }),
      makeFinding({ algorithm: "MD5", severity: "medium", category: "hash" }),
    ];

    const violations = evaluatePolicies(policies, findings);
    const warn = violations.find((v) => v.policyId === "warn-rsa");
    const block = violations.find((v) => v.policyId === "block-md5");
    expect(warn?.action).toBe("warn");
    expect(warn?.message).toBe("RSA is deprecated");
    expect(block?.action).toBe("block");
  });
});

describe("policy evaluator — escalation, safe findings, token matching", () => {
  it("escalates a warn policy to block after block_after", () => {
    const past: Policy[] = [{ id: "p", algorithm: "RSA", action: "warn", block_after: "2000-01-01" }];
    const future: Policy[] = [{ id: "p", algorithm: "RSA", action: "warn", block_after: "2999-01-01" }];
    expect(evaluatePolicies(past, [makeFinding()])[0].action).toBe("block");
    expect(evaluatePolicies(future, [makeFinding()])[0].action).toBe("warn");
  });

  it("evaluates safe findings only when include_safe is set", () => {
    const sha256 = makeFinding({ algorithm: "SHA-256", severity: "safe", category: "hash" });
    const base: Policy = { id: "cnsa-hash", algorithm: "SHA-256", action: "warn" };
    expect(evaluatePolicies([base], [sha256])).toHaveLength(0);
    expect(evaluatePolicies([{ ...base, include_safe: true }], [sha256])).toHaveLength(1);
  });

  it("matches algorithms on token boundaries", () => {
    expect(algorithmMatches("RSA/ECDSA/DSA", "RSA")).toBe(true);
    expect(algorithmMatches("secp256k1 (ECDSA)", "ECDSA")).toBe(true);
    expect(algorithmMatches("SPHINCS+ (pre-standard)", "SPHINCS+")).toBe(true);
    expect(algorithmMatches("SHA-384/512", "SHA-3")).toBe(false);
    expect(algorithmMatches("ECDSA", "DSA")).toBe(false);
  });
});

describe("policy presets", () => {
  it.each(["cnsa-2.0", "nist-ir-8547", "eu-pqc-roadmap"])("loads %s", (name) => {
    const policies = loadPolicies(name);
    expect(policies.length).toBeGreaterThan(0);
    for (const p of policies) {
      expect(["warn", "block"]).toContain(p.action);
    }
  });

  it("lists presets and rejects unknown names", () => {
    expect(listPresets()).toEqual(expect.arrayContaining(["cnsa-2.0", "nist-ir-8547", "eu-pqc-roadmap"]));
    expect(() => loadPolicies("no-such-preset")).toThrow(/available: /);
  });

  it("CNSA 2.0 flags SHA-256 and RSA, NIST IR 8547 does not flag AES-128", () => {
    const findings = [
      makeFinding({ algorithm: "RSA" }),
      makeFinding({ algorithm: "SHA-256", severity: "safe", category: "hash" }),
      makeFinding({ algorithm: "AES-128", severity: "high", category: "symmetric" }),
    ];
    const cnsa = evaluatePolicies(loadPolicies("cnsa-2.0"), findings).map((v) => v.finding.algorithm);
    expect(cnsa).toEqual(expect.arrayContaining(["RSA", "SHA-256", "AES-128"]));
    const nist = evaluatePolicies(loadPolicies("nist-ir-8547"), findings).map((v) => v.finding.algorithm);
    expect(nist).toContain("RSA");
    expect(nist).not.toContain("AES-128");
    expect(nist).not.toContain("SHA-256");
  });
});

describe("policy presets — 2026 updates", () => {
  const f = (algorithm: string, severity: Finding["severity"] = "low") =>
    makeFinding({ algorithm, severity, category: "kem" });

  it("CNSA 2.0 blocks ML-KEM-512 / ML-DSA-44 and flags Classic McEliece", () => {
    const v = evaluatePolicies(loadPolicies("cnsa-2.0"), [f("ML-KEM-512"), f("ML-DSA-44"), f("Classic McEliece")]);
    expect(v.filter((x) => x.action === "block").map((x) => x.finding.algorithm)).toEqual(
      expect.arrayContaining(["ML-KEM-512", "ML-DSA-44"]),
    );
    expect(v.some((x) => x.finding.algorithm === "Classic McEliece")).toBe(true);
  });

  it.each(["nist-ir-8547", "eu-pqc-roadmap"])("%s warns on Classic McEliece and smallest parameter sets", (preset) => {
    const v = evaluatePolicies(loadPolicies(preset), [f("ML-KEM-512"), f("Classic McEliece"), f("ML-KEM-768", "safe")]);
    expect(v.map((x) => x.finding.algorithm).sort()).toEqual(["Classic McEliece", "ML-KEM-512"]);
    expect(v.every((x) => x.action === "warn")).toBe(true);
  });
});
