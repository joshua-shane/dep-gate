import { emptyResult, lineOf, type ParseResult } from "./common.js";
import { parseTomlSubset, type TomlMap } from "../mini.js";

/** Cargo.lock: [[package]] entries; git/path sources are counted, not guessed. */
export function parseCargoLock(content: string, relFile: string, declared?: Set<string>): ParseResult {
  const result = emptyResult(relFile);
  let doc: TomlMap;
  try {
    doc = parseTomlSubset(content);
  } catch {
    result.skipped.push({ name: "(whole file)", version: "-", ecosystem: "crates.io", reason: "parse-skipped" });
    return result;
  }
  const packages = doc.package;
  if (!Array.isArray(packages)) {
    result.skipped.push({ name: "(package array)", version: "-", ecosystem: "crates.io", reason: "parse-skipped" });
    return result;
  }
  for (const pkg of packages) {
    if (typeof pkg !== "object" || pkg === null || Array.isArray(pkg)) continue;
    const p = pkg as TomlMap;
    const name = typeof p.name === "string" ? p.name : undefined;
    const version = typeof p.version === "string" ? p.version : undefined;
    if (!name || !version) {
      result.skipped.push({ name: name ?? "(unnamed)", version: version ?? "-", ecosystem: "crates.io", reason: "parse-skipped" });
      continue;
    }
    const source = typeof p.source === "string" ? p.source : undefined;
    if (source && source.startsWith("git+")) {
      result.skipped.push({ name, version, ecosystem: "crates.io", reason: "dynamic-version" });
      continue;
    }
    if (!source) {
      // workspace/path member — not a registry crate we can query; counted.
      result.skipped.push({ name, version, ecosystem: "crates.io", reason: "parse-skipped" });
      continue;
    }
    result.components.push({
      name,
      version,
      ecosystem: "crates.io",
      hashes: typeof p.checksum === "string" ? [p.checksum] : undefined,
      direct: declared ? declared.has(name) : undefined,
      resolveUrl: source,
      file: relFile,
      line: lineOf(content, `name = "${name}"`),
    });
  }
  return result;
}

/** Direct crate names from the adjacent Cargo.toml [dependencies] (+ target/dev). */
export function cargoDeclaredNames(tomlContent: string): Set<string> | undefined {
  try {
    const doc = parseTomlSubset(tomlContent);
    const out = new Set<string>();
    const addDeps = (v: unknown) => {
      if (v && typeof v === "object" && !Array.isArray(v)) for (const n of Object.keys(v as TomlMap)) out.add(n);
    };
    addDeps(doc.dependencies);
    addDeps(doc.dev_dependencies ?? doc["dev-dependencies"]);
    const targets = doc.target;
    if (targets && typeof targets === "object") {
      for (const t of Object.values(targets as TomlMap)) {
        if (t && typeof t === "object") addDeps((t as TomlMap).dependencies);
      }
    }
    return out.size ? out : undefined;
  } catch {
    return undefined;
  }
}
