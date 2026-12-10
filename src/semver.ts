/**
 * Minimal semver helpers — just enough to answer "does a fix stay inside the
 * installed major, and inside the declared range?". Not a full node-semver.
 */

export interface Semver {
  major: number;
  minor: number;
  patch: number;
  pre: string; // without leading '-', '' when absent
}

/** Lenient parse: tolerates leading 'v', and fewer than 3 numeric parts. */
export function parseSemver(input: string): Semver | null {
  let s = input.trim().replace(/^v/i, "");
  // strip build metadata for comparison purposes
  s = s.split("+")[0];
  const m = /^(\d+)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?(?:-([0-9A-Za-z.-]+))?$/.exec(s);
  if (!m) return null;
  const major = Number(m[1]);
  const minor = m[2] === undefined || m[2] === "x" || m[2] === "X" || m[2] === "*" ? 0 : Number(m[2]);
  const patch = m[3] === undefined || m[3] === "x" || m[3] === "X" || m[3] === "*" ? 0 : Number(m[3]);
  return { major, minor, patch, pre: m[4] ?? "" };
}

export function compareSemver(a: Semver, b: Semver): number {
  for (const key of ["major", "minor", "patch"] as const) {
    if (a[key] !== b[key]) return a[key] - b[key];
  }
  // prerelease: absent > present
  if (a.pre === b.pre) return 0;
  if (a.pre === "") return 1;
  if (b.pre === "") return -1;
  return a.pre < b.pre ? -1 : 1;
}

export function semverLt(a: string, b: string): boolean {
  const sa = parseSemver(a);
  const sb = parseSemver(b);
  if (!sa || !sb) return false;
  return compareSemver(sa, sb) < 0;
}

/**
 * True when `fixed` stays within the same major as `installed` (non-breaking
 * upgrade). Falls back to "unknown→true" only when either side is unparsable
 * so we never claim a fix is breaking without evidence.
 */
export function fixWithinMajor(installed: string, fixed: string): boolean {
  const a = parseSemver(installed);
  const b = parseSemver(fixed);
  if (!a || !b) return true;
  return a.major === b.major;
}

/**
 * Very small range satisfier for caret/tilde/exact/greater ranges used in
 * manifests. Returns undefined when the range form is not understood —
 * callers must treat undefined as "unknown", never as satisfied.
 */
export function rangeSatisfied(version: string, range: string | undefined): boolean | undefined {
  if (!range) return undefined;
  const r = range.trim();
  if (r === "" || r === "*" || r === "latest") return true;
  const v = parseSemver(version);
  if (!v) return undefined;
  // Comma/space-separated conjunction of simple comparators.
  const parts = r.split(/\s*\|\|\s*/);
  let sawUnderstood = false;
  for (const alt of parts) {
    const comps = alt.split(/(?=[<>~^=])/).map((p) => p.trim()).filter((p) => p !== "");
    let all = true;
    let understood = false;
    for (const c of comps) {
      const res = singleSatisfied(v, c);
      if (res === undefined) continue;
      understood = true;
      if (!res) all = false;
    }
    if (understood) sawUnderstood = true;
    if (understood && all) return true;
  }
  return sawUnderstood ? false : undefined;
}

function singleSatisfied(v: Semver, comp: string): boolean | undefined {
  if (comp.startsWith("^")) {
    const b = parseSemver(comp.slice(1));
    if (!b) return undefined;
    if (b.major > 0) return v.major === b.major && compareSemver(v, b) >= 0;
    if (b.minor > 0)
      return v.major === 0 && v.minor === b.minor && v.patch >= b.patch;
    return v.major === 0 && v.minor === 0 && v.patch === b.patch;
  }
  if (comp.startsWith("~")) {
    const b = parseSemver(comp.slice(1));
    if (!b) return undefined;
    return v.major === b.major && v.minor === b.minor && v.patch >= b.patch;
  }
  if (comp.startsWith(">=")) {
    const b = parseSemver(comp.slice(2));
    return b ? compareSemver(v, b) >= 0 : undefined;
  }
  if (comp.startsWith("<=")) {
    const b = parseSemver(comp.slice(2));
    return b ? compareSemver(v, b) <= 0 : undefined;
  }
  if (comp.startsWith(">")) {
    const b = parseSemver(comp.slice(1));
    return b ? compareSemver(v, b) > 0 : undefined;
  }
  if (comp.startsWith("<")) {
    const b = parseSemver(comp.slice(1));
    return b ? compareSemver(v, b) < 0 : undefined;
  }
  if (comp.startsWith("=")) {
    const b = parseSemver(comp.slice(1));
    return b ? compareSemver(v, b) === 0 : undefined;
  }
  // bare version = exact
  const b = parseSemver(comp);
  return b ? compareSemver(v, b) === 0 : undefined;
}
