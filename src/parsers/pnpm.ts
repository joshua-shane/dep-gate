import { emptyResult, lineOf, type ParseResult } from "./common.js";
import { parseYamlSubset, type YamlMap } from "../mini.js";

/** pnpm key formats: v5 `/name/1.2.3(peer@1)` / `/@scope/name/1.2.3`, v6 `/name@1.2.3(peer@1)`. */
export function splitPnpmKey(key: string, style: "v5" | "v6"): { name: string; version: string } | null {
  let k = key.startsWith("/") ? key.slice(1) : key;
  const paren = k.indexOf("(");
  if (paren !== -1) k = k.slice(0, paren);
  if (style === "v6") {
    const at = k.lastIndexOf("@");
    if (at <= 0) return null;
    return { name: k.slice(0, at), version: k.slice(at + 1) };
  }
  const slash = k.lastIndexOf("/");
  if (slash <= 0) return null;
  return { name: k.slice(0, slash), version: k.slice(slash + 1) };
}

function integrityOf(entry: YamlMap): string[] | undefined {
  const res = entry.resolution;
  if (res && typeof res === "object" && !Array.isArray(res)) {
    const i = (res as YamlMap).integrity;
    if (typeof i === "string") return [i];
  }
  return undefined;
}

/**
 * pnpm-lock.yaml for lockfileVersion 5.4 (packages map, `/name/ver` keys) and
 * 6.0 (packages + snapshots, `/name@ver` keys). Other versions are reported
 * as parse-skipped rather than guessed.
 */
export function parsePnpmLock(content: string, relFile: string): ParseResult {
  const result = emptyResult(relFile);
  let doc: YamlMap;
  try {
    doc = parseYamlSubset(content);
  } catch {
    result.skipped.push({ name: "(whole file)", version: "-", ecosystem: "npm", reason: "parse-skipped" });
    return result;
  }
  const lv = String(doc.lockfileVersion ?? "");
  const style: "v5" | "v6" | null = lv.startsWith("5") ? "v5" : lv.startsWith("6") ? "v6" : null;
  if (!style) {
    result.skipped.push({
      name: `(lockfileVersion ${lv || "unknown"})`,
      version: "-",
      ecosystem: "npm",
      reason: "parse-skipped",
    });
    return result;
  }

  // Direct dependency names + their specifier ranges.
  const declared = new Map<string, string>();
  if (style === "v6") {
    const importers = doc.importers;
    if (importers && typeof importers === "object" && !Array.isArray(importers)) {
      const root = (importers as YamlMap)["."];
      if (root && typeof root === "object" && !Array.isArray(root)) {
        for (const bucket of ["dependencies", "devDependencies", "optionalDependencies"]) {
          const b = (root as YamlMap)[bucket];
          if (b && typeof b === "object" && !Array.isArray(b)) {
            for (const [n, v] of Object.entries(b as YamlMap)) {
              const spec = v && typeof v === "object" ? (v as YamlMap).specifier : undefined;
              declared.set(n, typeof spec === "string" ? spec : "");
            }
          }
        }
      }
    }
  } else {
    const specifiers = doc.specifiers;
    if (specifiers && typeof specifiers === "object" && !Array.isArray(specifiers)) {
      for (const [n, v] of Object.entries(specifiers as YamlMap)) declared.set(n, String(v ?? ""));
    }
  }

  const packages = doc.packages;
  if (!packages || typeof packages !== "object" || Array.isArray(packages)) {
    result.skipped.push({ name: "(packages section)", version: "-", ecosystem: "npm", reason: "parse-skipped" });
    return result;
  }
  // v6 records live under snapshots; v5 under packages. Read the map that
  // actually carries per-entry `resolution` data for the target version.
  const source: YamlMap = packages as YamlMap;
  const snapshots = style === "v6" && doc.snapshots && typeof doc.snapshots === "object" ? (doc.snapshots as YamlMap) : undefined;
  const seen = new Set<string>();
  for (const key of Object.keys(source)) {
    const parts = splitPnpmKey(key, style);
    if (!parts) {
      result.skipped.push({ name: key, version: "-", ecosystem: "npm", reason: "parse-skipped" });
      continue;
    }
    const dedupe = `${parts.name}@${parts.version}`;
    if (seen.has(dedupe)) continue;
    seen.add(dedupe);
    const entry = source[key];
    const snapEntry = snapshots?.[key];
    const map = (snapEntry && typeof snapEntry === "object" && !Array.isArray(snapEntry) ? snapEntry : entry) as YamlMap;
    const hashes = integrityOf(map) ?? (entry && typeof entry === "object" && !Array.isArray(entry) ? integrityOf(entry as YamlMap) : undefined);
    result.components.push({
      name: parts.name,
      version: parts.version,
      ecosystem: "npm",
      hashes,
      direct: declared.size > 0 ? declared.has(parts.name) : undefined,
      file: relFile,
      line: lineOf(content, `${key}:`),
      declaredRange: declared.get(parts.name) || undefined,
    });
  }
  return result;
}
