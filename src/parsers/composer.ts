import { emptyResult, lineOf, type ParseResult } from "./common.js";

interface ComposerPackage {
  name?: string;
  version?: string;
  license?: string | string[];
  dist?: { shasum?: string; url?: string };
  source?: { reference?: string; type?: string; url?: string };
}
interface ComposerLock {
  packages?: ComposerPackage[];
  "packages-dev"?: ComposerPackage[];
}

/** composer.lock JSON — always fully locked, so every entry is queryable. */
export function parseComposerLock(content: string, relFile: string, declared?: Set<string>): ParseResult {
  const result = emptyResult(relFile);
  let lock: ComposerLock;
  try {
    lock = JSON.parse(content) as ComposerLock;
  } catch {
    result.skipped.push({ name: "(whole file)", version: "-", ecosystem: "Packagist", reason: "parse-skipped" });
    return result;
  }
  for (const section of ["packages", "packages-dev"] as const) {
    for (const pkg of lock[section] ?? []) {
      const name = pkg.name;
      const version = pkg.version;
      if (!name || !version) {
        result.skipped.push({ name: name ?? "(unnamed)", version: version ?? "-", ecosystem: "Packagist", reason: "parse-skipped" });
        continue;
      }
      if (!/^v?\d/.test(version)) {
        result.skipped.push({ name, version, ecosystem: "Packagist", reason: "dynamic-version" });
        continue;
      }
      const hashes = [pkg.dist?.shasum, pkg.source?.reference].filter((h): h is string => typeof h === "string" && h !== "");
      const license = Array.isArray(pkg.license) ? pkg.license.join(" AND ") : pkg.license;
      result.components.push({
        name,
        version,
        ecosystem: "Packagist",
        hashes: hashes.length ? hashes : undefined,
        direct: declared ? declared.has(name) : undefined,
        resolveUrl: pkg.dist?.url ?? pkg.source?.url,
        file: relFile,
        line: lineOf(content, `"name": "${name}"`),
        license,
      });
    }
  }
  return result;
}

/** Direct package names from adjacent composer.json require + require-dev. */
export function composerDeclaredNames(json: string): Set<string> | undefined {
  try {
    const doc = JSON.parse(json) as { require?: Record<string, string>; "require-dev"?: Record<string, string> };
    const out = new Set<string>();
    for (const n of Object.keys(doc.require ?? {})) if (!["php", "ext-", "composer"].some((x) => n.toLowerCase().startsWith(x))) out.add(n);
    for (const n of Object.keys(doc["require-dev"] ?? {})) out.add(n);
    return out.size ? out : undefined;
  } catch {
    return undefined;
  }
}
