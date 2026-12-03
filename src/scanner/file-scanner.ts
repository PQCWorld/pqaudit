import { readFileSync } from "node:fs";
import type {
  DetectionRule,
  Finding,
  FindingLocation,
  Severity,
} from "../types.js";
import { compilePatterns } from "./rules.js";
import { isSuppressed } from "./suppress.js";

/** File extensions to language mapping */
const LANG_MAP: Record<string, string> = {
  ".js": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".jsx": "javascript",
  ".ts": "typescript",
  ".tsx": "typescript",
  ".mts": "typescript",
  ".cts": "typescript",
  ".py": "python",
  ".go": "go",
  ".rs": "rust",
  ".java": "java",
  ".kt": "kotlin",
  ".kts": "kotlin",
  ".cs": "csharp",
  ".c": "c",
  ".h": "c",
  ".cpp": "cpp",
  ".cc": "cpp",
  ".hpp": "cpp",
  ".swift": "swift",
  ".rb": "ruby",
  ".php": "php",
  ".scala": "scala",
  ".dart": "dart",
  ".m": "objc",
  ".mm": "objc",
  ".ex": "elixir",
  ".exs": "elixir",
  ".sh": "shell",
  ".bash": "shell",
  ".zsh": "shell",
  ".ps1": "shell",
  ".tf": "config",
  ".hcl": "config",
  ".properties": "config",
  ".pub": "config",
  ".toml": "config",
  ".yaml": "config",
  ".yml": "config",
  ".json": "config",
  ".xml": "config",
  ".conf": "config",
  ".cfg": "config",
  ".ini": "config",
  ".env": "config",
  ".pem": "certificate",
  ".crt": "certificate",
  ".cer": "certificate",
  ".key": "certificate",
  ".der": "certificate",
};

const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".ico",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".zip",
  ".gz",
  ".tar",
  ".jar",
  ".class",
  ".so",
  ".dylib",
  ".dll",
  ".exe",
  ".o",
  ".a",
  ".wasm",
  ".mp3",
  ".mp4",
  ".pdf",
]);

/** Filename patterns that map to a language (for extensionless config files) */
const FILENAME_MAP: Record<string, string> = {
  "dockerfile": "config",
  "sshd_config": "config",
  "ssh_config": "config",
  "config": "config",
};

export function getLanguage(filePath: string): string | null {
  const ext = filePath.slice(filePath.lastIndexOf(".")).toLowerCase();
  if (LANG_MAP[ext]) return LANG_MAP[ext];

  // Check filename for extensionless config files
  const basename = filePath.slice(filePath.lastIndexOf("/") + 1).toLowerCase();
  // Handle "Dockerfile.prod" → "dockerfile"
  const rootName = basename.split(".")[0];
  return FILENAME_MAP[basename] ?? FILENAME_MAP[rootName] ?? null;
}

export function isBinary(filePath: string): boolean {
  const ext = filePath.slice(filePath.lastIndexOf(".")).toLowerCase();
  return BINARY_EXTENSIONS.has(ext);
}

interface Span {
  rule: DetectionRule;
  start: number;
  end: number;
  text: string;
}

/**
 * A span may only "swallow" matches nested inside it when it is a single
 * token (e.g. "RSA-SHA256", "X25519MLKEM768", "SHA256withRSA"). Context
 * patterns such as "KexAlgorithms.*diffie-hellman" span whole lines and
 * must not hide unrelated algorithms on the same line.
 */
const SINGLE_TOKEN = /^[^\s,;'"`()[\]{}<>]+$/;

/**
 * Resolve overlapping matches from different rules on one line: when a match
 * lies strictly inside a longer single-token match of another rule, the more
 * specific (longer) one wins. This is what makes "RSA-SHA256" an RSA
 * signature rather than a "safe" SHA-256 hash, and "X25519MLKEM768" a hybrid
 * PQ key exchange rather than a vulnerable X25519 one.
 */
export function resolveOverlaps(spans: Span[]): Span[] {
  const containers = spans.filter((s) => SINGLE_TOKEN.test(s.text));
  return spans.filter(
    (s) =>
      !containers.some(
        (c) =>
          c.rule.id !== s.rule.id &&
          c.start <= s.start &&
          c.end >= s.end &&
          c.end - c.start > s.end - s.start,
      ),
  );
}

const HYBRID_KEM_RULE = "HYBRID_PQ_KEM";
/** Classical key-exchange rules that can appear as a fallback group */
const FALLBACK_KEX_RULES = new Set([
  "ECDH_KEY_EXCHANGE",
  "DH_KEY_EXCHANGE",
  "SSH_VULNERABLE_KEX",
]);

const PEM_BEGIN = /-----BEGIN [A-Z0-9 ]+-----/;
const PEM_END = /-----END [A-Z0-9 ]+-----/;

export function scanFile(
  filePath: string,
  relativePath: string,
  rules: DetectionRule[],
  preloadedContent?: string,
): Finding[] {
  if (isBinary(filePath)) return [];

  const language = getLanguage(filePath);
  const compiledRules = compilePatterns(rules);
  const findings: Finding[] = [];

  let content: string;
  if (preloadedContent !== undefined) {
    content = preloadedContent;
  } else {
    try {
      content = readFileSync(filePath, "utf-8");
    } catch {
      return [];
    }
  }

  // Skip very large files (likely generated/vendor)
  if (content.length > 1_000_000) return [];

  const lines = content.split("\n");

  // Rules applicable to this file's language
  const applicable = [...compiledRules].filter(
    ([rule]) =>
      rule.languages.length === 0 ||
      !language ||
      rule.languages.includes(language),
  );

  let inPemBody = false;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];

    // Base64 bodies of PEM blocks are random text: case-insensitive patterns
    // like "md5" or "des-cbc" match by chance in large CA bundles. The
    // BEGIN/END lines themselves are still scanned; certificate-scanner
    // decodes the body properly.
    if (inPemBody) {
      if (PEM_END.test(line)) inPemBody = false;
      else continue;
    } else if (PEM_BEGIN.test(line) && !PEM_END.test(line)) {
      inPemBody = true;
    }

    // A suppression directive names rule IDs (e.g. "MD5_USAGE") that would
    // otherwise match themselves; blank it out (keeping column positions)
    const scanLine = line.includes("pqaudit-ignore")
      ? line.replace(/pqaudit-ignore.*$/, (m) => " ".repeat(m.length))
      : line;

    // Collect every match of every applicable rule on this line
    const spans: Span[] = [];
    for (const [rule, regexes] of applicable) {
      for (const regex of regexes) {
        regex.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = regex.exec(scanLine)) !== null) {
          if (match[0].length === 0) {
            regex.lastIndex++;
            continue;
          }
          spans.push({
            rule,
            start: match.index,
            end: match.index + match[0].length,
            text: match[0],
          });
        }
      }
    }
    if (spans.length === 0) continue;

    const resolved = resolveOverlaps(spans);

    // "X25519MLKEM768:X25519" / "mlkem768x25519-sha256,curve25519-sha256":
    // a classical group listed AFTER a hybrid PQ one is an interoperability
    // fallback — the recommended migration posture, not a critical finding.
    const firstHybrid = Math.min(
      ...resolved.filter((s) => s.rule.id === HYBRID_KEM_RULE).map((s) => s.start),
    );

    // One finding per rule per line: the earliest surviving match
    const firstByRule = new Map<DetectionRule, Span>();
    const lastStartByRule = new Map<DetectionRule, number>();
    for (const span of resolved) {
      const prev = firstByRule.get(span.rule);
      if (!prev || span.start < prev.start) firstByRule.set(span.rule, span);
      lastStartByRule.set(
        span.rule,
        Math.max(lastStartByRule.get(span.rule) ?? -1, span.start),
      );
    }

    for (const [rule, span] of firstByRule) {
      if (isSuppressed(lines, lineIdx, rule.id)) continue;

      const location: FindingLocation = {
        file: relativePath,
        line: lineIdx + 1,
        column: span.start + 1,
        snippet: line.trim().slice(0, 120),
      };

      const isFallback =
        FALLBACK_KEX_RULES.has(rule.id) &&
        (lastStartByRule.get(rule) ?? -1) > firstHybrid;

      findings.push({
        ruleId: rule.id,
        description: isFallback
          ? `${rule.description} — listed as a fallback after a hybrid post-quantum group (PQ preferred); remove once all peers support PQ`
          : rule.description,
        severity: isFallback ? "low" : rule.severity,
        category: rule.category,
        algorithm: rule.algorithm,
        replacement: rule.replacement,
        effort: rule.effort,
        location,
        detectionMethod: "regex",
        confidence: computeConfidence(rule, line, language),
      });
    }
  }

  // Keep rule order stable (matches previous behaviour: grouped by rule)
  const ruleOrder = new Map(rules.map((r, i) => [r.id, i]));
  findings.sort(
    (a, b) =>
      (ruleOrder.get(a.ruleId) ?? 0) - (ruleOrder.get(b.ruleId) ?? 0) ||
      (a.location.line ?? 0) - (b.location.line ?? 0),
  );

  return findings;
}

/** Compute confidence based on context clues */
function computeConfidence(
  rule: DetectionRule,
  line: string,
  language: string | null,
): number {
  let confidence = 0.7; // Base confidence for regex match

  // Higher confidence if it looks like a code import
  if (/(?:import|require|from|include|use)\b/.test(line)) {
    confidence = 0.9;
  }

  // Higher confidence if it's a function call with the algorithm
  if (/\(.*['"].*['"]\)/.test(line)) {
    confidence = 0.85;
  }

  // Lower confidence in comments
  if (/^\s*(?:\/\/|#|\/\*|\*|--|;)/.test(line)) {
    confidence = 0.3;
  }

  // Lower confidence in strings that might be documentation
  if (language === null) {
    confidence *= 0.8;
  }

  // Safe findings get high confidence (we want to track them)
  if (rule.severity === "safe") {
    confidence = Math.max(confidence, 0.8);
  }

  return Math.round(confidence * 100) / 100;
}
