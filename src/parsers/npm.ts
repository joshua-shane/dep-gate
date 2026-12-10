import { emptyResult, lineOf, type ParseResult } from "./common.js";

interface NpmPkgEntry {
  version?: string;
  resolved?: string;
  integrity?: string;
  dev?: boolean;
  link?: boolean;
  dependencies?: Record<string, string>;
}

interface NpmLock {
  lockfileVersion?: number;
  packages?: Record<string, NpmPkgEntry>;
  dependencies?: Record<string, { version?: string; resolved?: string; integrity?: string; requires?: Record<string, string> }>;
}

interface NpmManifest {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

/**
 * npm package-lock.json (lockfileVersion 1, 2, 3) and npm-shrinkwrap.json.
 * v2/v3 use the `packages` map; v1 falls back to the legacy `dependencies` map.
 */
export function parseNpmLock(content: string, relFile: string, manifest?: NpmManifest): ParseResult {
  const result = emptyResult(relFile);
  let lock: NpmLock;
  try {
    lock = JSON.parse(content) as NpmLock;
  } catch {
    result.skipped.push({ name: "(whole file)", version: "-", ecosystem: "npm", reason: "parse-skipped" });
    return result;
  }
  const declared = new Map<string, string>();
  if (manifest) {
    for (const bucket of [manifest.dependencies, manifest.devDependencies, manifest.optionalDependencies]) {
      for (const [n, r] of Object.entries(bucket ?? {})) declared.set(n, r);
    }
  }

  if (lock.packages && typeof lock.packages === "object") {
    const rootEntry = lock.packages[""];
    if (rootEntry) {
      for (const [n, r] of Object.entries(rootEntry.dependencies ?? {})) declared.set(n, r);
    }
    for (const [pkgPath, entry] of Object.entries(lock.packages)) {
      if (pkgPath === "" || entry.version === undefined) continue;
      if (entry.link) {
        result.skipped.push({ name: pkgPath, version: "-", ecosystem: "npm", reason: "parse-skipped" });
        continue;
      }
      // name = last segment after the final node_modules/ (handles nested + scoped)
      const segments = pkgPath.split("node_modules/");
      const name = segments[segments.length - 1];
      // Depth-1 packages that the manifest declares are direct; anything
      // deeper is transitive. With no manifest, depth-1 is the best signal.
      const isDirect = declared.size === 0 ? segments.length === 2 : declared.has(name) && segments.length === 2;
      const line = lineOf(content, `"${pkgPath}"`);
      result.components.push({
        name,
        version: entry.version,
        ecosystem: "npm",
        hashes: entry.integrity ? [entry.integrity] : undefined,
        direct: isDirect,
        resolveUrl: entry.resolved,
        file: relFile,
        line,
        declaredRange: declared.get(name),
      });
    }
    return result;
  }

  if (lock.dependencies && typeof lock.dependencies === "object") {
    for (const [name, entry] of Object.entries(lock.dependencies)) {
      if (!entry || entry.version === undefined) {
        result.skipped.push({ name, version: "-", ecosystem: "npm", reason: "parse-skipped" });
        continue;
      }
      const line = lineOf(content, `"${name}": {`);
      result.components.push({
        name,
        version: entry.version,
        ecosystem: "npm",
        hashes: entry.integrity ? [entry.integrity] : undefined,
        direct: declared.size > 0 ? declared.has(name) : undefined,
        resolveUrl: entry.resolved,
        file: relFile,
        line,
        declaredRange: declared.get(name),
      });
    }
    return result;
  }

  result.skipped.push({ name: "(whole file)", version: "-", ecosystem: "npm", reason: "parse-skipped" });
  return result;
}

export function parseNpmManifest(content: string): NpmManifest | undefined {
  try {
    return JSON.parse(content) as NpmManifest;
  } catch {
    return undefined;
  }
}
