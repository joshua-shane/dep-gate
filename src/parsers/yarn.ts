import { emptyResult, lineOf, type ParseResult } from "./common.js";
import { parseYamlSubset, type YamlMap } from "../mini.js";

/** Split a yarn descriptor key like `minimist@^1.2.0` or `@scope/p@npm:1.0`. */
export function splitDescriptor(desc: string): { name: string; range: string } | null {
  let s = desc.trim().replace(/^["']|["']$/g, "");
  const atIdx = s.lastIndexOf("@");
  if (atIdx <= 0) return null;
  let name = s.slice(0, atIdx);
  let range = s.slice(atIdx + 1);
  // a leading '@' is only valid as part of a scoped name '@scope/pkg'
  if (name.startsWith("@") && !name.includes("/")) return null;
  if (range.startsWith("npm:")) range = range.slice(4);
  return { name, range };
}

/**
 * yarn classic (v1) lockfile: header lines are comma-separated descriptors
 * ending in ':'; indented fields carry version/resolved/integrity.
 */
function parseClassic(content: string, relFile: string, declared: Map<string, string>): ParseResult {
  const result = emptyResult(relFile);
  const lines = content.split(/\r?\n/);
  let current: { name: string; ranges: string[] } | null = null;
  let version = "";
  let resolved: string | undefined;
  let integrity: string | undefined;

  const flush = (lineNo: number) => {
    if (!current) return;
    if (version) {
      result.components.push({
        name: current.name,
        version,
        ecosystem: "npm",
        hashes: integrity ? [integrity] : undefined,
        direct: declared.size > 0 ? declared.has(current.name) : undefined,
        resolveUrl: resolved,
        file: relFile,
        line: lineOf(content, `"${current.name}@`) ?? lineOf(content, `${current.name}@`) ?? lineNo,
        declaredRange: declared.get(current.name) ?? current.ranges[0],
      });
    }
    current = null;
    version = "";
    resolved = undefined;
    integrity = undefined;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === "" || line.startsWith("#")) continue;
    if (!/^[ \t]/.test(line)) {
      flush(i + 1);
      const header = line.trim().replace(/:$/, "");
      const descs = header
        .split(/,(?=(?:(?:[^"]*"){2})*[^"]*$)/)
        .map((d) => d.trim())
        .filter((d) => d !== "");
      const first = splitDescriptor(descs[0] ?? "");
      if (!first) {
        result.skipped.push({ name: header || "(unparsed)", version: "-", ecosystem: "npm", reason: "parse-skipped" });
        continue;
      }
      current = { name: first.name, ranges: descs.map((d) => splitDescriptor(d)?.range ?? first.range) };
    } else {
      const m = /^\s+(version|resolved|integrity)\s+"?([^"]*)"?\s*$/.exec(line);
      if (!m) continue;
      if (m[1] === "version") version = m[2];
      else if (m[1] === "resolved") resolved = m[2];
      else if (m[1] === "integrity") integrity = m[2];
    }
  }
  flush(lines.length);
  return result;
}

/** yarn berry (v2+): YAML body with version/resolution/checksum fields. */
function parseBerry(content: string, relFile: string, declared: Map<string, string>): ParseResult {
  const result = emptyResult(relFile);
  let doc: YamlMap;
  try {
    doc = parseYamlSubset(content);
  } catch {
    result.skipped.push({ name: "(whole file)", version: "-", ecosystem: "npm", reason: "parse-skipped" });
    return result;
  }
  for (const [key, entry] of Object.entries(doc)) {
    if (key === "__metadata" || entry === null || typeof entry !== "object" || Array.isArray(entry)) continue;
    const map = entry as YamlMap;
    const descriptors = key.split(",").map((k) => splitDescriptor(k.trim())).filter((d): d is NonNullable<typeof d> => d !== null);
    if (descriptors.length === 0) continue;
    const name = descriptors[0].name;
    const version = typeof map.version === "string" ? map.version : undefined;
    if (!version) {
      result.skipped.push({ name, version: "-", ecosystem: "npm", reason: "parse-skipped" });
      continue;
    }
    const resolution = typeof map.resolution === "string" ? map.resolution : undefined;
    result.components.push({
      name,
      version,
      ecosystem: "npm",
      hashes: typeof map.checksum === "string" ? [map.checksum as string] : undefined,
      direct: declared.size > 0 ? declared.has(name) : undefined,
      resolveUrl: resolution,
      file: relFile,
      line: lineOf(content, `"${key}"`),
      declaredRange: declared.get(name) ?? descriptors[0].range,
    });
  }
  return result;
}

export function parseYarnLock(content: string, relFile: string, declaredRanges?: Record<string, string>): ParseResult {
  const declared = new Map(Object.entries(declaredRanges ?? {}));
  if (/^__metadata:/m.test(content) || /resolution: "?npm:/m.test(content)) {
    return parseBerry(content, relFile, declared);
  }
  return parseClassic(content, relFile, declared);
}
