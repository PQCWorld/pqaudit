import { resolve, relative } from "node:path";
import { readFileSync } from "node:fs";
import { glob } from "glob";
import type {
  CryptoCategory,
  Finding,
  ScanConfig,
  ScanResult,
  ScanSummary,
  Severity,
  SEVERITY_ORDER,
} from "../types.js";
import { loadRules } from "./rules.js";
import { scanFile, getLanguage, isBinary } from "./file-scanner.js";
import { scanFileAST } from "./ast-scanner.js";
import { scanCertificates, scanDerCertificate } from "./certificate-scanner.js";
import {
  scanNpmDependencies,
  scanCargoDependencies,
  scanGoDependencies,
  scanPipDependencies,
  scanGradleDependencies,
} from "./dependency-scanner.js";

const DEFAULT_EXCLUDE = [
  "**/node_modules/**",
  "**/dist/**",
  "**/build/**",
  "**/.git/**",
  "**/vendor/**",
  "**/target/**",
  "**/__pycache__/**",
  "**/.venv/**",
  "**/coverage/**",
  "**/*.min.js",
  "**/*.map",
  "**/package-lock.json",
  "**/yarn.lock",
  "**/pnpm-lock.yaml",
  "**/Cargo.lock",
];

const SOURCE_EXTENSIONS =
  "**/*.{js,mjs,cjs,jsx,ts,tsx,mts,cts,py,go,rs,java,kt,kts,cs,c,h,cpp,cc,hpp,swift,rb,php,scala,dart,m,mm,ex,exs,sh,bash,zsh,ps1,tf,hcl,properties,pub,toml,yaml,yml,json,xml,conf,cfg,ini,env,pem,crt,cer,der,key}";

/** Extensionless config files relevant to crypto/protocol detection */
const CONFIG_FILE_NAMES = [
  "**/Dockerfile",
  "**/Dockerfile.*",
  "**/sshd_config",
  "**/ssh_config",
  "**/nginx.conf",
  "**/haproxy.cfg",
  "**/.ssh/config",
];

export async function scan(config: ScanConfig): Promise<ScanResult> {
  const target = resolve(config.target);
  const rules = loadRules(config.rulesDir);

  // Discover files
  const excludePatterns = [...DEFAULT_EXCLUDE, ...(config.exclude ?? [])];
  const includePatterns = config.include ?? [SOURCE_EXTENSIONS, ...CONFIG_FILE_NAMES];

  const files: string[] = [];
  for (const pattern of includePatterns) {
    const matched = await glob(pattern, {
      cwd: target,
      absolute: true,
      ignore: excludePatterns,
      nodir: true,
    });
    files.push(...matched);
  }

  // Deduplicate
  const uniqueFiles = [...new Set(files)];

  // Scan files
  const allFindings: Finding[] = [];
  const astPromises: Promise<Finding[]>[] = [];

  for (const file of uniqueFiles) {
    if (isBinary(file)) continue;

    const rel = relative(target, file);
    let raw: Buffer;
    try {
      raw = readFileSync(file);
    } catch {
      continue;
    }

    // Binary DER certificates: decode directly, nothing to regex-scan
    if (/\.(?:der|cer|crt)$/i.test(file) && raw[0] === 0x30) {
      allFindings.push(...scanDerCertificate(raw, rel));
      continue;
    }

    const content = raw.toString("utf-8");

    // X.509 certificates and generic PEM keys (any text file may embed them)
    allFindings.push(...scanCertificates(content, rel));

    // Regex scan
    const fileFindings = scanFile(file, rel, rules, content);
    allFindings.push(...fileFindings);

    // AST scan for JS/TS files
    const language = getLanguage(file);
    if (language === "javascript" || language === "typescript") {
      astPromises.push(scanFileAST(file, rel, content, language, rules));
    }
  }

  // Await all AST scans
  const astResults = await Promise.all(astPromises);
  for (const findings of astResults) {
    allFindings.push(...findings);
  }

  // Scan dependencies
  if (config.scanDependencies) {
    const depFindings = scanNpmDependencies(target);
    allFindings.push(...depFindings);
    allFindings.push(...scanCargoDependencies(target));
    allFindings.push(...scanGoDependencies(target));
    allFindings.push(...scanPipDependencies(target));
    allFindings.push(...scanGradleDependencies(target));
  }

  // Scan network endpoints
  if (config.endpoints?.length) {
    const { scanEndpoints } = await import("./network-scanner.js");
    const networkFindings = await scanEndpoints(
      config.endpoints,
      config.networkTimeout ?? 5000,
    );
    allFindings.push(...networkFindings);
  }

  // Filter by minimum confidence
  const minConfidence = config.minConfidence ?? 50;
  const confidenceFiltered = allFindings.filter(
    (f) => f.confidence * 100 >= minConfidence,
  );

  // Filter by minimum severity
  const severityOrder: Record<Severity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    safe: 4,
  };

  const minLevel = severityOrder[config.minSeverity];
  const filtered = confidenceFiltered.filter(
    (f) => severityOrder[f.severity] <= minLevel,
  );

  // Sort: critical first, then by file
  filtered.sort((a, b) => {
    const sevDiff = severityOrder[a.severity] - severityOrder[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.location.file.localeCompare(b.location.file);
  });

  // Deduplicate findings with same ruleId + file
  const deduped = config.dedupe !== false ? deduplicateFindings(filtered) : filtered;

  // Build summary
  const summary = buildSummary(deduped, uniqueFiles.length);

  const result: ScanResult = {
    timestamp: new Date().toISOString(),
    target: config.target,
    findings: deduped,
    summary,
  };

  // Evaluate policies
  if (config.policyFile) {
    const { loadPolicies } = await import("../policy/loader.js");
    const { evaluatePolicies } = await import("../policy/evaluator.js");
    const policies = loadPolicies(config.policyFile);
    result.policyViolations = evaluatePolicies(policies, deduped);
  }

  // Enrich SBOM
  if (config.sbomInput) {
    const { parseSbom } = await import("../sbom/parser.js");
    const { enrichSbom } = await import("../sbom/enricher.js");
    const sbom = parseSbom(config.sbomInput, config.sbomFormat);
    result.enrichedSbom = enrichSbom(sbom, deduped);
  }

  return result;
}

function deduplicateFindings(findings: Finding[]): Finding[] {
  const groups = new Map<string, Finding[]>();

  for (const f of findings) {
    // Severity is part of the key: one rule can yield a "low" fallback and a
    // "critical" finding in the same file, and the critical must not be hidden
    const key = `${f.ruleId}\0${f.location.file}\0${f.severity}`;
    const group = groups.get(key);
    if (group) {
      group.push(f);
    } else {
      groups.set(key, [f]);
    }
  }

  const result: Finding[] = [];
  for (const group of groups.values()) {
    // Prefer the highest-confidence finding (AST > regex)
    group.sort((a, b) => b.confidence - a.confidence);
    const best = { ...group[0] };
    // Count distinct locations: AST and regex hits on one line are one occurrence
    const distinct = new Set(group.map((f) => f.location.line ?? -1)).size;
    if (distinct > 1) {
      best.occurrences = distinct;
    }
    result.push(best);
  }

  return result;
}

function buildSummary(findings: Finding[], filesScanned: number): ScanSummary {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    safe: 0,
  };

  const byCategory: Record<CryptoCategory, number> = {
    kem: 0,
    signature: 0,
    hash: 0,
    symmetric: 0,
    protocol: 0,
    kdf: 0,
  };

  for (const f of findings) {
    bySeverity[f.severity]++;
    byCategory[f.category]++;
  }

  const pqcReady =
    bySeverity.critical === 0 && bySeverity.high === 0;

  return {
    filesScanned,
    findingsTotal: findings.length,
    bySeverity,
    byCategory,
    pqcReady,
  };
}
