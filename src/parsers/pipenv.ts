import { emptyResult, lineOf, type ParseResult } from "./common.js";

interface PipfileEntry {
  version?: string;
  _hash?: string;
  markers?: string;
}

/**
 * Pipfile.lock JSON: `default` + `develop` sections, each entry pinned as
 * ` "==1.2.3"`. Non-`==` pins (vcs/url) are counted as unresolved, never dropped.
 */
export function parsePipfileLock(content: string, relFile: string): ParseResult {
  const result = emptyResult(relFile);
  let doc: { default?: Record<string, PipfileEntry>; develop?: Record<string, PipfileEntry> };
  try {
    doc = JSON.parse(content);
  } catch {
    result.skipped.push({ name: "(whole file)", version: "-", ecosystem: "PyPI", reason: "parse-skipped" });
    return result;
  }
  for (const section of ["default", "develop"] as const) {
    for (const [name, entry] of Object.entries(doc[section] ?? {})) {
      const version = typeof entry?.version === "string" ? entry.version.trim() : "";
      const m = /^==\s*([^;\s]+)(?:;\s*(.*))?$/.exec(version);
      if (!m) {
        result.skipped.push({
          name,
          version: version || "-",
          ecosystem: "PyPI",
          reason: "unresolved-version",
        });
        continue;
      }
      result.components.push({
        name,
        version: m[1],
        ecosystem: "PyPI",
        hashes: entry._hash ? [entry._hash] : undefined,
        direct: true,
        file: relFile,
        line: lineOf(content, `"${name}"`),
        declaredRange: version,
      });
    }
  }
  return result;
}
