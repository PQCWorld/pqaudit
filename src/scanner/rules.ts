import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parse as parseYaml } from "yaml";
import type { DetectionRule } from "../types.js";

const DEFAULT_RULES_PATH = resolve(
  import.meta.dirname,
  "../../rules/crypto-patterns.yaml",
);

export function loadRules(rulesPath?: string): DetectionRule[] {
  const path = rulesPath ?? DEFAULT_RULES_PATH;
  const raw = readFileSync(path, "utf-8");
  const parsed = parseYaml(raw) as DetectionRule[];

  // Validate and compile patterns
  for (const rule of parsed) {
    if (!rule.id || !rule.patterns?.length) {
      throw new Error(`Invalid rule: missing id or patterns in ${path}`);
    }
    rule.languages ??= [];
    for (const p of rule.patterns) {
      try {
        new RegExp(stripInlineFlag(p));
      } catch (err) {
        throw new Error(
          `Invalid regex in rule ${rule.id} (${path}): ${p} — ${(err as Error).message}`,
        );
      }
    }
  }

  return parsed;
}

const INLINE_I = "(?i)";

function stripInlineFlag(pattern: string): string {
  return pattern.startsWith(INLINE_I) ? pattern.slice(INLINE_I.length) : pattern;
}

const compiledCache = new WeakMap<DetectionRule[], Map<DetectionRule, RegExp[]>>();

/**
 * Compile rule patterns to global regexes. Results are cached per rules array,
 * so scanning many files with the same rule set compiles each pattern once.
 */
export function compilePatterns(
  rules: DetectionRule[],
): Map<DetectionRule, RegExp[]> {
  const cached = compiledCache.get(rules);
  if (cached) return cached;

  const compiled = new Map<DetectionRule, RegExp[]>();
  for (const rule of rules) {
    const flags = rule.caseSensitive ? "g" : "gi";
    compiled.set(
      rule,
      rule.patterns.map((p) =>
        // "(?i)" prefix: case-insensitive pattern inside a caseSensitive rule
        p.startsWith(INLINE_I) ? new RegExp(stripInlineFlag(p), "gi") : new RegExp(p, flags),
      ),
    );
  }

  compiledCache.set(rules, compiled);
  return compiled;
}
