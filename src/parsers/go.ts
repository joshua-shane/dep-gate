import { emptyResult, type ParseResult } from "./common.js";

/**
 * go.mod requires (+incompatible and pseudo-versions pass through verbatim —
 * that is what OSV indexes) and go.sum hashes for cross-checking.
 * go.sum is authoritative for "installed"; entries missing from it are counted
 * as unresolved (the build would refuse them anyway).
 */
export function parseGo(content: string, relFile: string, goSum?: string): ParseResult {
  const result = emptyResult(relFile);
  const sumLines = goSum ? new Set(goSum.split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== "")) : undefined;
  const hashes = new Map<string, string[]>();

  const lines = content.split(/\r?\n/);
  let inRequire = false;
  if (goSum) {
    for (const line of goSum.split(/\r?\n/)) {
      const m = /^(\S+)\s+(\S+?)(?:\/go\.mod)?\s+(\S+)$/.exec(line.trim());
      if (m) {
        const key = `${m[1]} ${m[2]}`;
        const list = hashes.get(key);
        if (list) list.push(m[3]);
        else hashes.set(key, [m[3]]);
      }
    }
  }
  const push = (spec: string, lineNo: number) => {
    const m = /^(\S+)\s+(\S+)(\s+\/\/\s*indirect)?\s*$/.exec(spec.trim());
    if (!m) return false;
    const [, modPath, version] = m;
    const indirect = Boolean(m[3]);
    if (sumLines && !version.startsWith("v")) {
      result.skipped.push({ name: modPath, version, ecosystem: "Go", reason: "parse-skipped" });
      return true;
    }
    if (sumLines) {
      const has = [...sumLines].some((l) => l.startsWith(`${modPath} ${version} `) || l.startsWith(`${modPath} ${version}\t`));
      if (!has) {
        result.skipped.push({ name: modPath, version, ecosystem: "Go", reason: "unresolved-version" });
        return true;
      }
    }
    result.components.push({
      name: modPath,
      version: version.replace(/\+incompatible$/, ""),
      ecosystem: "Go",
      hashes: hashes.get(`${modPath} ${version}`)?.filter((h) => h.startsWith("h1:")),
      direct: !indirect,
      file: relFile,
      line: lineNo,
      declaredRange: version,
    });
    return true;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line === "" || line.startsWith("//") || line.startsWith("module") || line.startsWith("go ") || line.startsWith("toolchain")) continue;
    if (/^require\s*\($/.test(line)) {
      inRequire = true;
      continue;
    }
    if (inRequire && line === ")") {
      inRequire = false;
      continue;
    }
    if (inRequire) {
      push(line, i + 1);
      continue;
    }
    if (line.startsWith("require ")) {
      const rest = line.slice("require ".length);
      if (!rest.startsWith("(")) push(rest, i + 1);
    }
  }
  return result;
}
