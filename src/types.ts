/**
 * Shared types for dep-gate: normalized lockfile components, the finding
 * schema (consistent across all sibling security CLIs), config and results.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

/** Numeric rank; lower is more severe. critical=0 .. info=4 */
export function severityRank(s: Severity): number {
  return SEVERITY_ORDER.indexOf(s);
}

export function severityAtOrAbove(finding: Severity, threshold: Severity): boolean {
  return severityRank(finding) <= severityRank(threshold);
}

/** Map a CVSS v3.1 base score to a severity label. */
export function scoreToSeverity(score: number | undefined): Severity {
  if (score === undefined || Number.isNaN(score)) return "info";
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score > 0) return "low";
  return "info";
}

export type Ecosystem =
  | "npm"
  | "PyPI"
  | "Java"
  | "Go"
  | "crates.io"
  | "Packagist"
  | "RubyGems";

/** A package pinned by a lockfile, normalized across ecosystems. */
export interface Component {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  /** Integrity/content hash recorded by the lockfile, when present. */
  hashes?: string[];
  /** true = declared by the project manifest, false = transitive, undefined = unknown. */
  direct?: boolean;
  /** Registry resolve URL recorded by the lockfile, when present. */
  resolveUrl?: string;
  /** Repo-relative lockfile this component came from. */
  file: string;
  /** 1-based line of the version/entry in the lockfile, when known. */
  line?: number;
  /** Declared semver range in the manifest (used for breaking-upgrade analysis). */
  declaredRange?: string;
  /** License string carried by the lockfile itself (composer.lock). */
  license?: string;
}

/** How confident we are in a finding. */
export type Confidence = "confirmed" | "likely" | "unknown";

/** One remediation hint from an advisory's fixed events. */
export interface FixedVersion {
  range: string;
  version: string;
}

/**
 * The shared finding schema used by every formatter and by sibling repos.
 * Vulnerability findings fill the package/CVSS fields; license and allowlist
 * policy findings leave them undefined but always fill id/title/severity/file.
 */
export interface Finding {
  /** Stable rule-ish id, e.g. "GHSA-xxxx" or "license-unknown". */
  id: string;
  title: string;
  severity: Severity;
  /** Repo-relative path of the file the finding points at. */
  file: string;
  line?: number;
  // --- dependency context ---
  package?: string;
  ecosystem?: Ecosystem;
  installedVersion?: string;
  fixedVersions?: FixedVersion[];
  aliases?: string[]; // CVE / GHSA ids
  cvss?: { score: number; vector: string };
  exploitAvailable?: boolean;
  direct?: boolean;
  /** Does a fix stay within the installed major version? */
  breakingFix?: boolean;
  confidence: Confidence;
  description?: string;
  remediation?: string;
  referenceUrl?: string;
}

export interface ScanStats {
  lockfiles: number;
  components: number;
  queries: number;
  cached: number;
  /** Components never matched against an advisory source (offline misses, parse skips). */
  unscanned: UnscannedEntry[];
  /** Components whose license metadata could not be resolved (counted, never dropped). */
  licensesUnresolved: number;
  durationMs: number;
}

export interface UnscannedEntry {
  file: string;
  name: string;
  version: string;
  ecosystem: Ecosystem;
  reason: "offline-cache-miss" | "unresolved-version" | "dynamic-version" | "parse-skipped" | "query-failed";
}

export interface ScanResult {
  findings: Finding[];
  stats: ScanStats;
  startedAt: string;
  depGateVersion: string;
}

export interface AllowlistEntry {
  /** Advisory id (GHSA-* / CVE-*) or rule id (license-*). */
  id: string;
  package?: string;
  ecosystem?: Ecosystem;
  reason: string;
  /** ISO date (YYYY-MM-DD). Required by design: no silent permanent waivers. */
  expires: string;
  added?: string;
  comment?: string;
}

export interface ExpiredAllowEntry {
  entry: AllowlistEntry;
  expiredOn: string;
}

export interface GateConfig {
  failOn: Severity;
  maxCvss?: number;
  ignore: string[];
  offline: boolean;
  cacheTtlHours: number;
  allowFile: string;
  concurrency: number;
  /** Scan license risk at all. */
  licenses: boolean;
}

export const DEFAULT_CONFIG: GateConfig = {
  failOn: "high",
  maxCvss: undefined,
  ignore: ["node_modules/**", "dist/**", "coverage/**", ".cache/**"],
  offline: false,
  cacheTtlHours: 24,
  allowFile: ".dep-gate.allow.json",
  concurrency: 6,
  licenses: true,
};

export interface LockfileCandidate {
  /** Absolute path. */
  absPath: string;
  /** Repo-relative path. */
  relPath: string;
  kind:
    | "package-lock.json"
    | "npm-shrinkwrap.json"
    | "yarn.lock"
    | "pnpm-lock.yaml"
    | "requirements.txt"
    | "poetry.lock"
    | "Pipfile.lock"
    | "pom.xml"
    | "build.gradle"
    | "go.mod"
    | "Cargo.lock"
    | "composer.lock"
    | "Gemfile.lock";
}
