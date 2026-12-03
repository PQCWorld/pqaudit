import type { Finding, Policy, PolicyViolation } from "../types.js";

/** Check all findings against all policies, returning violations */
export function evaluatePolicies(
  policies: Policy[],
  findings: Finding[],
): PolicyViolation[] {
  const violations: PolicyViolation[] = [];
  const now = new Date();

  for (const finding of findings) {
    for (const policy of policies) {
      // Safe findings only count for policies that opt in (e.g. CNSA 2.0
      // rejects SHA-256 even though it is quantum-resistant)
      if (finding.severity === "safe" && !policy.include_safe) continue;

      if (matches(policy, finding, now)) {
        violations.push({
          policyId: policy.id,
          description: policy.description ?? policy.id,
          action: effectiveAction(policy, now),
          finding,
          message: policy.message ?? `Violates policy "${policy.id}"`,
          deadline: policy.deadline,
        });
      }
    }
  }

  return violations;
}

/**
 * Case-insensitive token match: "RSA" matches "RSA/ECDSA/DSA" and
 * "secp256k1 (ECDSA)" matches "ECDSA", but "SHA-3" does not match "SHA-384".
 */
export function algorithmMatches(findingAlgorithm: string, policyAlgorithm: string): boolean {
  const escaped = policyAlgorithm.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(?:^|[^a-z0-9])${escaped}(?:$|[^a-z0-9])`).test(
    findingAlgorithm.toLowerCase(),
  );
}

/** A "warn" policy with block_after escalates to "block" from that date */
export function effectiveAction(policy: Policy, now: Date): "warn" | "block" {
  if (policy.block_after && now >= new Date(policy.block_after)) return "block";
  return policy.action;
}

function matches(policy: Policy, finding: Finding, now: Date): boolean {
  // Deadline check — if deadline is in the future, skip (not yet enforced)
  if (policy.deadline) {
    const deadline = new Date(policy.deadline);
    if (now < deadline) return false;
  }

  // Confidence threshold — skip findings below the policy minimum
  if (policy.min_confidence !== undefined && finding.confidence < policy.min_confidence) {
    return false;
  }

  // Algorithm filter
  if (policy.algorithm) {
    const algos = Array.isArray(policy.algorithm) ? policy.algorithm : [policy.algorithm];
    if (!algos.some((a) => algorithmMatches(finding.algorithm, a))) {
      return false;
    }
  }

  // Category filter
  if (policy.category) {
    const cats = Array.isArray(policy.category) ? policy.category : [policy.category];
    if (!cats.includes(finding.category)) return false;
  }

  // Severity filter
  if (policy.severity) {
    const sevs = Array.isArray(policy.severity) ? policy.severity : [policy.severity];
    if (!sevs.includes(finding.severity)) return false;
  }

  // If no algorithm/category/severity filter was specified, match all non-safe findings
  if (!policy.algorithm && !policy.category && !policy.severity) {
    return true;
  }

  return true;
}
