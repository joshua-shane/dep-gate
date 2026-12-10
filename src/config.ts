import * as fs from "node:fs";
import * as path from "node:path";
import { DEFAULT_CONFIG, type GateConfig, type Severity, SEVERITY_ORDER } from "./types.js";

export interface ConfigLoadResult {
  config: GateConfig;
  problems: string[];
}

function isSeverity(v: unknown): v is Severity {
  return typeof v === "string" && (SEVERITY_ORDER as string[]).includes(v);
}

/**
 * Load .dep-gate.json (or --config file). Unknown keys are reported, not
 * silently accepted; malformed values fall back to defaults with a problem note.
 */
export function loadConfig(rootDir: string, explicitPath?: string): ConfigLoadResult {
  const problems: string[] = [];
  const file = explicitPath ?? path.join(rootDir, ".dep-gate.json");
  if (!fs.existsSync(file)) {
    if (explicitPath) problems.push(`config file not found: ${explicitPath}`);
    return { config: { ...DEFAULT_CONFIG, ignore: [...DEFAULT_CONFIG.ignore] }, problems };
  }
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8")) as Record<string, unknown>;
  } catch (err) {
    problems.push(`config ${file} is not valid JSON: ${(err as Error).message}`);
    return { config: { ...DEFAULT_CONFIG, ignore: [...DEFAULT_CONFIG.ignore] }, problems };
  }
  const config: GateConfig = { ...DEFAULT_CONFIG, ignore: [...DEFAULT_CONFIG.ignore] };
  const known = new Set(["failOn", "maxCvss", "ignore", "offline", "cacheTtlHours", "allowFile", "concurrency", "licenses"]);
  for (const key of Object.keys(parsed)) {
    if (!known.has(key)) problems.push(`config: unknown key '${key}' ignored`);
  }
  if (parsed.failOn !== undefined) {
    if (isSeverity(parsed.failOn)) config.failOn = parsed.failOn;
    else problems.push(`config: failOn '${String(parsed.failOn)}' is not a severity — using ${config.failOn}`);
  }
  if (parsed.maxCvss !== undefined) {
    if (typeof parsed.maxCvss === "number" && parsed.maxCvss >= 0 && parsed.maxCvss <= 10) config.maxCvss = parsed.maxCvss;
    else problems.push("config: maxCvss must be a number 0..10 — not applied");
  }
  if (parsed.ignore !== undefined) {
    if (Array.isArray(parsed.ignore) && parsed.ignore.every((x) => typeof x === "string")) {
      config.ignore = [...DEFAULT_CONFIG.ignore, ...(parsed.ignore as string[])];
    } else problems.push("config: ignore must be an array of strings — defaults kept");
  }
  if (typeof parsed.offline === "boolean") config.offline = parsed.offline;
  if (typeof parsed.licenses === "boolean") config.licenses = parsed.licenses;
  if (parsed.cacheTtlHours !== undefined) {
    if (typeof parsed.cacheTtlHours === "number" && parsed.cacheTtlHours > 0) config.cacheTtlHours = parsed.cacheTtlHours;
    else problems.push("config: cacheTtlHours must be > 0 — using default");
  }
  if (typeof parsed.allowFile === "string" && parsed.allowFile !== "") config.allowFile = parsed.allowFile;
  if (parsed.concurrency !== undefined) {
    if (typeof parsed.concurrency === "number" && parsed.concurrency >= 1 && parsed.concurrency <= 32) {
      config.concurrency = Math.floor(parsed.concurrency);
    } else problems.push("config: concurrency must be 1..32 — using default");
  }
  return { config, problems };
}
