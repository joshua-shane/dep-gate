/**
 * CVSS v3.1 base-score computation from a vector string, per the FIRST
 * "CVSS v3.1 Specification" section 5 (roundup = smallest value at
 * 1-decimal resolution that is >= input).
 *
 * Accepts vectors with the "CVSS:3.1/" prefix. Returns undefined for
 * malformed or other-version vectors instead of guessing a score.
 */

const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 } as const;
const AC = { L: 0.77, H: 0.44 } as const;
const PR_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 } as const;
const PR_CHANGED = { N: 0.85, L: 0.68, H: 0.5 } as const;
const UI = { N: 0.85, R: 0.62 } as const;
const CIA = { H: 0.56, L: 0.22, N: 0 } as const;

const REQUIRED = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"] as const;

export interface CvssVector {
  score: number;
  vector: string; // normalized, no prefix
  severityBand: "none" | "low" | "medium" | "high" | "critical";
}

/** CVSS "roundup": to 1 decimal, always rounding *up*. */
export function roundup(x: number): number {
  return Math.ceil(x * 10 - 1e-9) / 10;
}

export function parseCvssVector(vector: string): CvssVector | undefined {
  const v = vector.trim();
  if (!v.startsWith("CVSS:3.1/")) return undefined;
  const body = v.slice("CVSS:3.1/".length);
  const parts: Record<string, string> = {};
  for (const seg of body.split("/")) {
    const idx = seg.indexOf(":");
    if (idx <= 0) return undefined;
    const key = seg.slice(0, idx);
    const val = seg.slice(idx + 1);
    if (parts[key] !== undefined) return undefined; // duplicate metric
    parts[key] = val;
  }
  for (const key of REQUIRED) if (parts[key] === undefined) return undefined;
  if (parts.S !== "U" && parts.S !== "C") return undefined;

  const nums: Record<string, number> = {};
  for (const key of REQUIRED) {
    if (key === "S") continue;
    let table: Readonly<Record<string, number>> | undefined;
    if (key === "AV") table = AV;
    else if (key === "AC") table = AC;
    else if (key === "PR") table = parts.S === "C" ? PR_CHANGED : PR_UNCHANGED;
    else if (key === "UI") table = UI;
    else table = CIA; // C, I, A
    const n = (table as Record<string, number>)[parts[key]];
    if (n === undefined) return undefined;
    nums[key] = n;
  }
  const scopeChanged = parts.S === "C";

  const exploitability = roundup(8.22 * nums.AV * nums.AC * nums.PR * nums.UI);
  const iss = 1 - (1 - nums.C) * (1 - nums.I) * (1 - nums.A);
  const impact = scopeChanged
    ? roundup(7.52 * (iss - 0.029) - 3.25 * Math.pow(iss * 0.02 - 1, 15))
    : roundup(6.42 * iss);

  let base: number;
  if (impact <= 0) {
    base = 0;
  } else if (scopeChanged) {
    base = roundup(roundup(impact + exploitability) * 0.97);
  } else {
    base = roundup(roundup(impact + exploitability));
  }
  base = Math.min(10, base);

  return {
    score: Math.round(base * 10) / 10,
    vector: body,
    severityBand: band(base),
  };
}

export function band(score: number): "none" | "low" | "medium" | "high" | "critical" {
  if (score === 0) return "none";
  if (score < 4) return "low";
  if (score < 7) return "medium";
  if (score < 9) return "high";
  return "critical";
}
