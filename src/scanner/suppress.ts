/**
 * Inline suppression comments.
 *
 *   doThing(); // pqaudit-ignore                     — every rule on this line
 *   doThing(); // pqaudit-ignore RSA_SIGN, MD5_USAGE — only the listed rules
 *   // pqaudit-ignore-next-line DES_3DES -- legacy interop, tracked in JIRA-42
 *
 * Rule IDs are UPPER_SNAKE_CASE; anything after "--" is a free-text reason.
 */
const DIRECTIVE =
  /pqaudit-ignore(-next-line)?\b(?:[ \t:]+([A-Z][A-Z0-9_]*(?:[ \t]*,[ \t]*[A-Z][A-Z0-9_]*)*))?/;

interface Directive {
  nextLine: boolean;
  /** null = all rules */
  ruleIds: Set<string> | null;
}

function parseDirective(line: string | undefined): Directive | null {
  if (!line || !line.includes("pqaudit-ignore")) return null;
  const m = DIRECTIVE.exec(line);
  if (!m) return null;
  const ids = m[2]
    ?.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return {
    nextLine: m[1] !== undefined,
    ruleIds: ids && ids.length > 0 ? new Set(ids) : null,
  };
}

/** True if a finding for `ruleId` on 0-indexed `lineIdx` is suppressed inline */
export function isSuppressed(
  lines: string[],
  lineIdx: number,
  ruleId: string,
): boolean {
  const same = parseDirective(lines[lineIdx]);
  if (same && !same.nextLine && (!same.ruleIds || same.ruleIds.has(ruleId))) {
    return true;
  }
  const prev = parseDirective(lines[lineIdx - 1]);
  if (prev && prev.nextLine && (!prev.ruleIds || prev.ruleIds.has(ruleId))) {
    return true;
  }
  return false;
}
