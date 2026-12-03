import { existsSync, readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { parse as parseYaml } from "yaml";
import type { Policy } from "../types.js";

interface PolicyFile {
  policies: Policy[];
}

/** Built-in compliance presets shipped in <package>/policies/*.yaml */
export const PRESETS_DIR = resolve(import.meta.dirname, "../../policies");

/** Names of the built-in policy presets (e.g. "cnsa-2.0", "nist-ir-8547") */
export function listPresets(): string[] {
  if (!existsSync(PRESETS_DIR)) return [];
  return readdirSync(PRESETS_DIR)
    .filter((f) => f.endsWith(".yaml"))
    .map((f) => f.replace(/\.yaml$/, ""))
    .sort();
}

/** Resolve a --policy argument: an existing file path, or a preset name */
export function resolvePolicyPath(nameOrPath: string): string {
  if (existsSync(nameOrPath)) return nameOrPath;
  const preset = resolve(PRESETS_DIR, `${nameOrPath.replace(/\.yaml$/, "")}.yaml`);
  if (/^[\w.-]+$/.test(nameOrPath) && existsSync(preset)) return preset;
  const presets = listPresets();
  throw new Error(
    `Policy "${nameOrPath}" is neither a file nor a built-in preset` +
      (presets.length ? ` (available: ${presets.join(", ")})` : ""),
  );
}

function validDate(value: string | undefined, field: string, id: string, file: string): void {
  if (value !== undefined && Number.isNaN(new Date(value).getTime())) {
    throw new Error(`Policy "${id}" has invalid ${field} "${value}" in ${file}`);
  }
}

/** Load and validate policy definitions from a YAML file or preset name */
export function loadPolicies(nameOrPath: string): Policy[] {
  const filePath = resolvePolicyPath(nameOrPath);
  const raw = readFileSync(filePath, "utf-8");
  const parsed = parseYaml(raw) as PolicyFile;

  if (!parsed?.policies || !Array.isArray(parsed.policies)) {
    throw new Error(`Invalid policy file: expected "policies" array in ${filePath}`);
  }

  for (const policy of parsed.policies) {
    if (!policy.id) throw new Error(`Policy missing "id" in ${filePath}`);
    if (!policy.action || !["warn", "block"].includes(policy.action)) {
      throw new Error(`Policy "${policy.id}" has invalid action (must be "warn" or "block")`);
    }
    // YAML parses unquoted dates as Date objects; normalise to ISO strings
    for (const key of ["deadline", "block_after"] as const) {
      const v = policy[key] as unknown;
      if (v instanceof Date) policy[key] = v.toISOString().slice(0, 10);
      validDate(policy[key], key, policy.id, filePath);
    }
  }

  return parsed.policies;
}
