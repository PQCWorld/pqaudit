import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/** Package version, read from package.json (works from both src/ and dist/) */
export const VERSION: string = (() => {
  try {
    const pkg = JSON.parse(
      readFileSync(resolve(import.meta.dirname, "../package.json"), "utf-8"),
    ) as { version?: string };
    return pkg.version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
})();
