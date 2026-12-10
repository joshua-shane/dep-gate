import { emptyResult, type ParseResult } from "./common.js";

/**
 * Maven pom.xml static extraction. We intentionally do NOT implement full
 * Maven resolution (profiles, BOM imports, inheritance from remote parents).
 * What we do: properties + parent + project.version interpolation, then
 * dependencyManagement-backed version lookup for <dependency> entries.
 * Anything still unresolved is counted, never dropped.
 */

function stripComments(xml: string): string {
  return xml.replace(/<!--[\s\S]*?-->/g, "");
}

function lineAt(xml: string, idx: number): number | undefined {
  if (idx < 0) return undefined;
  let line = 1;
  for (let i = 0; i < idx; i++) if (xml[i] === "\n") line++;
  return line;
}

function findChild(block: string, tag: string): string | undefined {
  const re = new RegExp(`<${tag}\\s*>\\s*([^<]*?)\\s*</${tag}\\s*>`, "m");
  const m = re.exec(block);
  return m ? m[1].trim() : undefined;
}

interface DepRaw {
  groupId?: string;
  artifactId?: string;
  version?: string;
  scope?: string;
  index: number;
}

/** Collect every <dependency> block in `xml` with its source offset. */
function allDependencies(xml: string): DepRaw[] {
  const out: DepRaw[] = [];
  const depRe = /<dependency\b[^>]*>([\s\S]*?)<\/dependency\s*>/g;
  let d: RegExpExecArray | null;
  while ((d = depRe.exec(xml)) !== null) {
    const block = d[1];
    out.push({
      groupId: findChild(block, "groupId"),
      artifactId: findChild(block, "artifactId"),
      version: findChild(block, "version"),
      scope: findChild(block, "scope"),
      index: d.index,
    });
  }
  return out;
}

function rangesOf(xml: string, open: string, close: string): [number, number][] {
  const ranges: [number, number][] = [];
  const re = new RegExp(`<${open}\\s*>`, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) {
    const end = xml.indexOf(`<${close}`, m.index);
    ranges.push([m.index, end === -1 ? xml.length : end]);
  }
  return ranges;
}

export function parsePom(content: string, relFile: string): ParseResult {
  const result = emptyResult(relFile);
  const xml = stripComments(content);
  if (!/<project[\s>]/.test(xml)) {
    result.skipped.push({ name: "(not a pom.xml)", version: "-", ecosystem: "Java", reason: "parse-skipped" });
    return result;
  }

  // --- properties table ---
  const props = new Map<string, string>();
  const propsBlock = /<properties\s*>([\s\S]*?)<\/properties\s*>/.exec(xml);
  if (propsBlock) {
    const tagRe = /<([\w.-]+)\s*>\s*([^<]*?)\s*<\/\1\s*>/g;
    let m: RegExpExecArray | null;
    while ((m = tagRe.exec(propsBlock[1])) !== null) props.set(m[1], m[2]);
  }
  const parentBlock = /<parent\s*>([\s\S]*?)<\/parent\s*>/.exec(xml);
  const head = xml.slice(0, 4000);
  const projVersion = findChild(head, "version");
  const projGroupId = findChild(head, "groupId");
  const projArtifactId = findChild(head, "artifactId");
  const parentVersion = parentBlock ? findChild(parentBlock[1], "version") : undefined;
  props.set("project.version", projVersion ?? parentVersion ?? "");
  props.set("project.groupId", projGroupId ?? (parentBlock ? findChild(parentBlock[1], "groupId") ?? "" : ""));
  props.set("project.artifactId", projArtifactId ?? "");

  const interpolate = (raw: string | undefined): string | undefined => {
    if (raw === undefined) return undefined;
    let cur = raw;
    for (let i = 0; i < 6; i++) {
      const m = /\$\{([^}]+)\}/.exec(cur);
      if (!m) return cur;
      const repl = props.get(m[1]);
      if (repl === undefined) return cur;
      if (cur.includes(repl) && repl.includes("${")) return cur; // loop guard
      cur = cur.split(m[0]).join(repl);
    }
    return cur;
  };

  const mgmtRanges = rangesOf(xml, "dependencyManagement", "/dependencyManagement");
  const inMgmt = (idx: number): boolean => mgmtRanges.some(([a, b]) => idx >= a && idx < b);

  // --- dependencyManagement versions (skip BOM imports) ---
  const managed = new Map<string, string>();
  for (const d of allDependencies(xml)) {
    if (!inMgmt(d.index)) continue;
    const g = interpolate(d.groupId);
    const a = interpolate(d.artifactId);
    const v = d.version ? interpolate(d.version) : undefined;
    if (g && a && v && !v.includes("${") && (d.scope ?? "") !== "import") managed.set(`${g}:${a}`, v);
  }

  for (const d of allDependencies(xml)) {
    if (inMgmt(d.index)) continue;
    const groupId = interpolate(d.groupId);
    const artifactId = interpolate(d.artifactId);
    if (!groupId || !artifactId || groupId.includes("${") || artifactId.includes("${")) {
      result.skipped.push({
        name: `${groupId ?? "?"}:${artifactId ?? "?"}`,
        version: "-",
        ecosystem: "Java",
        reason: "parse-skipped",
      });
      continue;
    }
    const coord = `${groupId}:${artifactId}`;
    let version = d.version ? interpolate(d.version) : managed.get(coord);
    if (version === undefined) version = "";
    if (version.includes("${")) {
      result.skipped.push({ name: coord, version, ecosystem: "Java", reason: "unresolved-version" });
      continue;
    }
    if (/^[[({]/.test(version) || version === "LATEST" || version === "RELEASE" || version.includes(",")) {
      result.skipped.push({ name: coord, version: version || "-", ecosystem: "Java", reason: "dynamic-version" });
      continue;
    }
    if (version === "") {
      result.skipped.push({ name: coord, version: "(managed elsewhere)", ecosystem: "Java", reason: "unresolved-version" });
      continue;
    }
    result.components.push({
      name: coord,
      version,
      ecosystem: "Java",
      direct: true, // declared directly in this pom
      file: relFile,
      line: lineAt(xml, d.index),
      declaredRange: version,
    });
  }

  if (parentBlock && !parentVersion) {
    result.skipped.push({ name: "(parent pom)", version: "unknown", ecosystem: "Java", reason: "unresolved-version" });
  }
  return result;
}
