import type { Component, Ecosystem } from "../types.js";

export interface SkippedEntry {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  reason: "unresolved-version" | "dynamic-version" | "parse-skipped";
}

export interface ParseResult {
  file: string;
  components: Component[];
  skipped: SkippedEntry[];
}

export function emptyResult(file: string): ParseResult {
  return { file, components: [], skipped: [] };
}

/** Find the 1-based line containing an exact substring, searching from `from`. */
export function lineOf(content: string, needle: string, from = 0): number | undefined {
  const idx = content.indexOf(needle, from);
  if (idx === -1) return undefined;
  let line = 1;
  for (let i = 0; i < idx; i++) if (content[i] === "\n") line++;
  return line;
}
