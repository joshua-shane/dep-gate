import * as fs from "node:fs";
import type { Finding, ScanResult } from "./types.js";

export interface DiffResult {
  added: Finding[];
  removed: Finding[];
  unchanged: number;
  from: string;
  to: string;
}

function key(f: Finding): string {
  return `${f.id}|${f.package ?? ""}|${f.ecosystem ?? ""}|${f.installedVersion ?? ""}`;
}

export function loadScanResult(file: string): ScanResult {
  const raw = JSON.parse(fs.readFileSync(file, "utf8")) as ScanResult;
  if (!Array.isArray(raw.findings) || typeof raw.stats !== "object" || raw.stats === null) {
    throw new Error(`${file} is not a dep-gate JSON scan result (expected the output of --format json)`);
  }
  return raw;
}

export function diffScans(from: ScanResult, fromFile: string, to: ScanResult, toFile: string): DiffResult {
  const fromKeys = new Map(from.findings.map((f) => [key(f), f]));
  const toKeys = new Map(to.findings.map((f) => [key(f), f]));
  const added: Finding[] = [];
  const removed: Finding[] = [];
  let unchanged = 0;
  for (const [k, f] of toKeys) {
    if (fromKeys.has(k)) unchanged++;
    else added.push(f);
  }
  for (const [k, f] of fromKeys) {
    if (!toKeys.has(k)) removed.push(f);
  }
  return { added, removed, unchanged, from: fromFile, to: toFile };
}

export function formatDiff(d: DiffResult): string {
  const lines: string[] = [];
  lines.push(`dep-gate diff: ${d.from} → ${d.to}`);
  lines.push("");
  if (d.added.length === 0) lines.push("No newly introduced findings.");
  else {
    lines.push(`NEW (${d.added.length}):`);
    for (const f of d.added) {
      lines.push(`  + [${f.severity}] ${f.id} ${f.package ?? ""}${f.installedVersion ? `@${f.installedVersion}` : ""} — ${f.title}`);
    }
  }
  lines.push("");
  if (d.removed.length === 0) lines.push("No findings resolved or removed.");
  else {
    lines.push(`RESOLVED / GONE (${d.removed.length}):`);
    for (const f of d.removed) {
      lines.push(`  - [${f.severity}] ${f.id} ${f.package ?? ""}${f.installedVersion ? `@${f.installedVersion}` : ""}`);
    }
  }
  lines.push("");
  lines.push(`${d.unchanged} finding(s) unchanged.`);
  return lines.join("\n");
}
