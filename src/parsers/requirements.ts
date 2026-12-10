import { emptyResult, type ParseResult } from "./common.js";

const OPTION_FLAGS = new Set([
  "-i", "--index-url", "--extra-index-url", "--find-links", "-f",
  "--no-binary", "--only-binary", "--prefer-binary", "--pre",
  "--implementation", "--abi", "--platform", "--python-version",
  "--no-deps", "--global-option", "--install-option", "--config-settings",
]);
const FILE_FLAGS = new Set(["-r", "--requirement", "-c", "--constraint"]);

export interface ReqPin {
  name: string;
  version: string;
  extras?: string;
  marker?: string;
  hashes?: string[];
  line: number;
}

/**
 * Parse `name[extras]==1.2.3 ; marker \` continuation lines from a
 * requirements file. Returns pins plus per-line skip notes for anything that
 * cannot be statically resolved (unpinned, ranges, -e, VCS, file: URLs).
 */
export function parseRequirementsText(content: string): { pins: ReqPin[]; skipped: { name: string; reason: string; line: number }[] } {
  const raw = content.split(/\r?\n/);
  const pins: ReqPin[] = [];
  const skipped: { name: string; reason: string; line: number }[] = [];

  // Join backslash continuations first, remembering the starting line.
  const logical: { text: string; line: number }[] = [];
  let buf = "";
  let start = 0;
  for (let i = 0; i < raw.length; i++) {
    let line = raw[i].trim();
    if (buf === "") {
      if (line === "" || line.startsWith("#")) continue;
      start = i + 1;
    } else {
      line = line.replace(/#.*$/, "").trim();
    }
    if (line.endsWith("\\")) {
      buf += " " + line.slice(0, -1).trim();
      continue;
    }
    buf = buf === "" ? line : buf + " " + line;
    if (buf.trim() !== "") logical.push({ text: buf.trim(), line: start });
    buf = "";
  }
  if (buf.trim() !== "") logical.push({ text: buf.trim(), line: start });

  let pendingInclude: string | null = null;
  for (const { text, line } of logical) {
    const tokens = text.split(/\s+/);
    let idx = 0;
    let editable = false;
    let hashes: string[] | undefined;
    while (idx < tokens.length) {
      const t = tokens[idx];
      if (t === "-e" || t === "--editable") {
        editable = true;
        idx++;
        continue;
      }
      if (t === "--hash") {
        // bare --hash (value separated) is unusual in pins; skip the flag token.
        idx++;
        continue;
      }
      if (t.startsWith("--hash=")) {
        (hashes ??= []).push(t.slice("--hash=".length));
        idx++;
        continue;
      }
      if (FILE_FLAGS.has(t)) {
        pendingInclude = tokens[idx + 1] ?? null;
        idx += 2;
        continue;
      }
      if (OPTION_FLAGS.has(t)) {
        idx += 2;
        continue;
      }
      if (t.startsWith("-")) {
        idx++;
        continue;
      }
      break;
    }
    const specRaw = tokens.slice(idx).join(" ");
    // --hash= tokens may trail the pin on continuation lines; extract then remove.
    const hashRe = /--hash=([^\s]+)/g;
    let hm: RegExpExecArray | null;
    while ((hm = hashRe.exec(specRaw)) !== null) (hashes ??= []).push(hm[1]);
    const spec = specRaw.replace(/--hash=\S+/g, "").trim();
    if (spec === "") {
      if (pendingInclude) {
        skipped.push({ name: `-r ${pendingInclude}`, reason: "included requirements file parsed separately", line });
        pendingInclude = null;
      }
      continue;
    }
    if (editable || /^(git|hg|svn|bzr)\+|^(file|https?):\/\//.test(spec) || spec.includes("@ URL")) {
      const egg = /[#&]egg=([\w.-]+)/.exec(spec);
      const nm = egg
        ? egg[1]
        : (spec.split(/[\\/@#]+/).filter(Boolean).pop() ?? spec).replace(/\.git$/, "");
      skipped.push({ name: nm, reason: editable ? "editable install" : "VCS/URL dependency", line });
      continue;
    }
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*==\s*([^\s;]+)\s*(?:;\s*(.*))?$/.exec(spec);
    if (m) {
      pins.push({
        name: m[1],
        extras: m[2],
        version: m[3],
        marker: m[4]?.trim(),
        hashes,
        line,
      });
      continue;
    }
    const nameOnly = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(spec);
    skipped.push({
      name: nameOnly ? nameOnly[1] : spec,
      reason: spec.includes("==") ? "malformed pin" : "unpinned or range specifier",
      line,
    });
  }
  return { pins, skipped };
}

/** Full ParseResult wrapper used by the engine. */
export function parseRequirements(content: string, relFile: string): ParseResult {
  const result = emptyResult(relFile);
  const { pins, skipped } = parseRequirementsText(content);
  for (const p of pins) {
    result.components.push({
      name: p.name,
      version: p.version,
      ecosystem: "PyPI",
      hashes: p.hashes,
      direct: true, // requirements pins are project-declared
      file: relFile,
      line: p.line,
      declaredRange: `==${p.version}${p.marker ? ` ; ${p.marker}` : ""}`,
    });
  }
  for (const s of skipped) {
    result.skipped.push({
      name: s.name,
      version: "-",
      ecosystem: "PyPI",
      reason: s.reason === "malformed pin" ? "parse-skipped" : "unresolved-version",
    });
  }
  return result;
}
