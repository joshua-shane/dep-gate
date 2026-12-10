import { emptyResult, lineOf, type ParseResult } from "./common.js";
import { parseTomlSubset, type TomlMap } from "../mini.js";

/**
 * poetry.lock: array-of-tables `[[package]]` entries. Direct vs transitive is
 * taken from the adjacent pyproject.toml when the engine supplies it;
 * otherwise `direct` is left unknown.
 */
export function parsePoetryLock(content: string, relFile: string, declared?: Set<string>): ParseResult {
  const result = emptyResult(relFile);
  let doc: TomlMap;
  try {
    doc = parseTomlSubset(content);
  } catch {
    result.skipped.push({ name: "(whole file)", version: "-", ecosystem: "PyPI", reason: "parse-skipped" });
    return result;
  }
  const packages = doc.package;
  if (!Array.isArray(packages)) {
    result.skipped.push({ name: "(package array)", version: "-", ecosystem: "PyPI", reason: "parse-skipped" });
    return result;
  }
  for (const pkg of packages) {
    if (typeof pkg !== "object" || pkg === null || Array.isArray(pkg)) continue;
    const p = pkg as TomlMap;
    const name = typeof p.name === "string" ? p.name : undefined;
    const version = typeof p.version === "string" ? p.version : undefined;
    if (!name || !version) {
      result.skipped.push({ name: name ?? "(unnamed)", version: version ?? "-", ecosystem: "PyPI", reason: "parse-skipped" });
      continue;
    }
    const hashes = Array.isArray(p.files)
      ? (p.files as unknown[])
          .map((f) => (typeof f === "object" && f !== null && typeof (f as TomlMap).hash === "string" ? (f as TomlMap).hash as string : undefined))
          .filter((h): h is string => h !== undefined)
      : undefined;
    result.components.push({
      name,
      version,
      ecosystem: "PyPI",
      hashes: hashes && hashes.length ? hashes : undefined,
      direct: declared ? declared.has(name.toLowerCase().replace(/[-_.]+/g, "-")) : undefined,
      file: relFile,
      line: lineOf(content, `name = "${name}"`),
    });
  }
  return result;
}

/** Extract declared dependency names from a pyproject.toml [tool.poetry.dependencies]. */
export function poetryDeclaredNames(pyprojectContent: string): Set<string> | undefined {
  try {
    const doc = parseTomlSubset(pyprojectContent);
    const tool = doc.tool as TomlMap | undefined;
    const poetry = tool && typeof tool === "object" ? (tool.poetry as TomlMap | undefined) : undefined;
    if (!poetry || typeof poetry !== "object") return undefined;
    const out = new Set<string>();
    for (const bucket of ["dependencies", "group"] as const) {
      const deps = poetry[bucket];
      if (deps && typeof deps === "object" && !Array.isArray(deps)) {
        if (bucket === "group") {
          for (const g of Object.values(deps as TomlMap)) {
            const gd = g && typeof g === "object" ? (g as TomlMap).dependencies : undefined;
            if (gd && typeof gd === "object") for (const n of Object.keys(gd as TomlMap)) out.add(n);
          }
        } else for (const n of Object.keys(deps as TomlMap)) out.add(n);
      }
    }
    return out.size ? out : undefined;
  } catch {
    return undefined;
  }
}
