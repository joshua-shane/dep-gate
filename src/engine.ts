import * as path from "node:path";
import type {
  Component,
  Finding,
  LockfileCandidate,
  ScanResult,
  ScanStats,
  UnscannedEntry,
} from "./types.js";
import { scoreToSeverity, type GateConfig } from "./types.js";
import { parseNpmLock, parseNpmManifest } from "./parsers/npm.js";
import { parseYarnLock } from "./parsers/yarn.js";
import { parsePnpmLock } from "./parsers/pnpm.js";
import { parseRequirements } from "./parsers/requirements.js";
import { parsePoetryLock, poetryDeclaredNames } from "./parsers/poetry.js";
import { parsePipfileLock } from "./parsers/pipenv.js";
import { parsePom } from "./parsers/maven.js";
import { parseGradle } from "./parsers/gradle.js";
import { parseGo } from "./parsers/go.js";
import { parseCargoLock, cargoDeclaredNames } from "./parsers/cargo.js";
import { parseComposerLock, composerDeclaredNames } from "./parsers/composer.js";
import { parseGemfileLock } from "./parsers/gem.js";
import type { ParseResult } from "./parsers/common.js";
import { siblingFile } from "./parsers/detect.js";
import { queryOsv, fetchClient, type HttpClient, type OsvVuln, type QueryOutcome } from "./osv.js";
import { parseCvssVector } from "./cvss.js";
import { parseLicenseExpression, type LicenseClass } from "./licenses.js";
import { createLicenseLookup } from "./licenseLookup.js";
import { applyAllowlist, loadAllowlist } from "./allow.js";
import { version as depGateVersion } from "./version.js";
import * as fs from "node:fs";

export interface EngineOptions {
  rootDir: string;
  candidates: LockfileCandidate[];
  config: GateConfig;
  /** injectable for offline tests */
  client?: HttpClient;
  /** injectable clock for allowlist expiry tests */
  now?: Date;
}

export async function parseAll(candidates: LockfileCandidate[]): Promise<ParseResult[]> {
  const results: ParseResult[] = [];
  for (const cand of candidates) {
    let content = "";
    try {
      content = fs.readFileSync(cand.absPath, "utf8");
    } catch {
      results.push({ file: cand.relPath, components: [], skipped: [{ name: "(unreadable file)", version: "-", ecosystem: "npm", reason: "parse-skipped" }] });
      continue;
    }
    results.push(await parseOne(cand, content));
  }
  return results;
}

async function parseOne(cand: LockfileCandidate, content: string): Promise<ParseResult> {
  const dir = path.dirname(cand.absPath);
  const rel = cand.relPath;
  switch (cand.kind) {
    case "package-lock.json":
    case "npm-shrinkwrap.json": {
      const manifestText = await siblingFile(cand.absPath, "package.json");
      return parseNpmLock(content, rel, manifestText ? parseNpmManifest(manifestText) : undefined);
    }
    case "yarn.lock": {
      const manifestText = await siblingFile(cand.absPath, "package.json");
      const manifest = manifestText ? parseNpmManifest(manifestText) : undefined;
      return parseYarnLock(content, rel, { ...(manifest?.dependencies ?? {}), ...(manifest?.devDependencies ?? {}) });
    }
    case "pnpm-lock.yaml":
      return parsePnpmLock(content, rel);
    case "requirements.txt":
      return parseRequirements(content, rel);
    case "poetry.lock": {
      const pyproject = await siblingFile(cand.absPath, "pyproject.toml");
      const declared = pyproject ? poetryDeclaredNames(pyproject) : undefined;
      return parsePoetryLock(content, rel, declared);
    }
    case "Pipfile.lock":
      return parsePipfileLock(content, rel);
    case "pom.xml":
      return parsePom(content, rel);
    case "build.gradle":
      return parseGradle(content, rel);
    case "go.mod": {
      const goSum = await siblingFile(dir, "go.sum");
      return parseGo(content, rel, goSum);
    }
    case "Cargo.lock": {
      const toml = await siblingFile(cand.absPath, "Cargo.toml");
      const declared = toml ? cargoDeclaredNames(toml) : undefined;
      return parseCargoLock(content, rel, declared);
    }
    case "composer.lock": {
      const composerJson = await siblingFile(cand.absPath, "composer.json");
      const declared = composerJson ? composerDeclaredNames(composerJson) : undefined;
      return parseComposerLock(content, rel, declared);
    }
    case "Gemfile.lock":
      return parseGemfileLock(content, rel);
    default: {
      const _exhaustive: never = cand.kind;
      return _exhaustive;
    }
  }
}

/** Prefer CVSS from severity[] (CVSS_V3/V4 vectors) over summary severity. */
function vulnCvss(vuln: OsvVuln): { score: number; vector: string } | undefined {
  const entries = vuln.severity ?? [];
  for (const s of entries) {
    if (typeof s.score === "string" && s.score.startsWith("CVSS:3.1/")) {
      const parsed = parseCvssVector(s.score);
      if (parsed) return { score: parsed.score, vector: s.score };
    }
  }
  // some OSV records only carry CVSS in database_specific
  const db = vuln.database_specific as { cvss?: string } | undefined;
  if (db && typeof db.cvss === "string" && db.cvss.startsWith("CVSS:3.1/")) {
    const parsed = parseCvssVector(db.cvss);
    if (parsed) return { score: parsed.score, vector: db.cvss };
  }
  const ghsa = vuln.ecosystem_specific?.ghsa;
  const vector = (ghsa && (ghsa.cvss3_vector_string || ghsa.CVSS3)) || undefined;
  if (vector && vector.startsWith("CVSS:3.1/")) {
    const parsed = parseCvssVector(vector);
    if (parsed) return { score: parsed.score, vector };
  }
  return undefined;
}

function severityLabelFallback(vuln: OsvVuln): Finding["severity"] | undefined {
  const db = vuln.database_specific as { severity?: string; ghsa?: { severity?: string } } | undefined;
  const label = (db?.severity ?? db?.ghsa?.severity ?? "").toUpperCase();
  if (label === "CRITICAL") return "critical";
  if (label === "HIGH" || label === "MODERATE") return label === "HIGH" ? "high" : "medium";
  if (label === "MEDIUM") return "medium";
  if (label === "LOW") return "low";
  return undefined;
}

function collectFixed(vuln: OsvVuln, component: Component): { versions: string[]; ranges: string[] } {
  const versions: string[] = [];
  const ranges: string[] = [];
  for (const aff of vuln.affected ?? []) {
    const pkg = aff.package;
    if (pkg && pkg.name && pkg.name !== component.name) continue;
    for (const range of aff.ranges ?? []) {
      // GIT ranges carry commit SHAs, not versions — not actionable as "fix version".
      if (range.type && range.type !== "SEMVER" && range.type !== "ECOSYSTEM") continue;
      for (const ev of range.events ?? []) {
        if (ev.fixed && /^(v?\d[\w.+-]*)$/.test(ev.fixed)) {
          versions.push(ev.fixed);
          ranges.push(`>=${ev.fixed}`);
        }
      }
    }
  }
  return { versions: [...new Set(versions)], ranges: [...new Set(ranges)] };
}

function isVersionAffected(vuln: OsvVuln, component: Component): "confirmed" | "likely" {
  for (const aff of vuln.affected ?? []) {
    const pkg = aff.package;
    if (pkg && pkg.name && pkg.name !== component.name) continue;
    if (aff.versions?.includes(component.version)) return "confirmed";
    for (const range of aff.ranges ?? []) {
      let introduced = false;
      let resolved = false;
      for (const ev of range.events ?? []) {
        if (ev.introduced && ev.introduced === component.version) {
          introduced = true;
        }
        if (ev.introduced && ev.introduced !== "0") {
          // optimistic: OSV gives exact strings; equality checks are weak for
          // semver-less ecosystems, so range coverage = "likely"
          introduced = true;
        }
        if (ev.fixed || ev.last_affected) {
          resolved = true;
        }
      }
      if (introduced) return "likely";
      void resolved;
    }
  }
  return "likely";
}

export function buildVulnFinding(vuln: OsvVuln, component: Component): Finding {
  const cvss = vulnCvss(vuln);
  const severity = cvss ? scoreToSeverity(cvss.score) : severityLabelFallback(vuln) ?? "info";
  const fixed = collectFixed(vuln, component);
  const bestFixed = fixed.versions[0];
  const aliases = (vuln.aliases ?? []).filter((a) => /^(CVE-\d{4}-\d+|GHSA-)/i.test(a));
  const hasEvidence = (vuln.references ?? []).some((r) => r.type === "EVIDENCE");
  const cve = (vuln.aliases ?? []).find((a) => a.startsWith("CVE-"));
  const ghsa = (vuln.aliases ?? []).find((a) => a.startsWith("GHSA-")) ?? (vuln.id.startsWith("GHSA-") ? vuln.id : undefined);
  return {
    id: ghsa ?? vuln.id,
    title: vuln.summary || `${vuln.id} in ${component.name} ${component.version}`,
    severity,
    file: component.file,
    line: component.line,
    package: component.name,
    ecosystem: component.ecosystem,
    installedVersion: component.version,
    fixedVersions: fixed.ranges.map((r) => ({ range: r, version: r.slice(2) })),
    aliases: aliases.length ? [...new Set(aliases)] : undefined,
    cvss,
    exploitAvailable: hasEvidence || undefined,
    direct: component.direct,
    breakingFix: bestFixed ? !(component.version.split(".")[0] === bestFixed.split(".")[0]) : undefined,
    confidence: isVersionAffected(vuln, component),
    description: vuln.details?.slice(0, 600),
    remediation:
      bestFixed !== undefined
        ? `Upgrade ${component.name} to ${bestFixed} (${fixBreakageNote(component, bestFixed)}).`
        : `No fixed version published for ${component.name}@${component.version}; consider removing or replacing the dependency.`,
    referenceUrl: ghsa ? `https://github.com/advisories/${ghsa}` : `https://osv.dev/vulnerability/${vuln.id}`,
  };
}

function fixBreakageNote(component: Component, fixed: string): string {
  const installedMajor = component.version.replace(/^[^\d]*/, "").split(".")[0];
  const fixedMajor = fixed.replace(/^[^\d]*/, "").split(".")[0];
  return installedMajor === fixedMajor ? "non-breaking" : "breaking — major bump";
}

const CLASS_RULE: Partial<Record<LicenseClass, { id: string; severity: Finding["severity"]; title: string }>> = {
  copyleft: { id: "license-copyleft", severity: "medium", title: "Copyleft license detected" },
  "network-copyleft": { id: "license-network-copyleft", severity: "high", title: "Network-copyleft (AGPL-style) license detected" },
  "weak-copyleft": { id: "license-weak-copyleft", severity: "low", title: "Weak-copyleft license detected" },
  other: { id: "license-other", severity: "info", title: "Unclassified-but-known license (review)" },
  unknown: { id: "license-unknown", severity: "medium", title: "License could not be classified (review item)" },
  none: { id: "license-missing", severity: "low", title: "No license declared (review item)" },
};

export async function runScan(opts: EngineOptions): Promise<ScanResult> {
  const started = Date.now();
  const client = opts.client ?? fetchClient;
  const cacheDir = path.join(opts.rootDir, ".cache", "dep-gate");
  const cache = { cacheDir, ttlMs: opts.config.cacheTtlHours * 3600 * 1000 };

  const parses = await parseAll(opts.candidates);
  const components: Component[] = [];
  const unscanned: UnscannedEntry[] = [];
  for (const pr of parses) {
    components.push(...pr.components);
    for (const s of pr.skipped) {
      unscanned.push({ file: pr.file, name: s.name, version: s.version, ecosystem: s.ecosystem, reason: s.reason });
    }
  }

  const uniquePairs = new Set(components.map((c) => `${c.ecosystem}|${c.name}|${c.version}`));

  const outcomes = await queryOsv(components, {
    client,
    cache,
    offline: opts.config.offline,
    concurrency: opts.config.concurrency,
  });

  const findings: Finding[] = [];
  let cached = 0;
  for (const outcome of outcomes) {
    if (outcome.fromCache) cached++;
    if (outcome.failure) {
      unscanned.push({
        file: outcome.component.file,
        name: outcome.component.name,
        version: outcome.component.version,
        ecosystem: outcome.component.ecosystem,
        reason:
          outcome.failure === "offline-cache-miss"
            ? "offline-cache-miss"
            : outcome.failure === "network-error" || outcome.failure === "http-error"
              ? "query-failed"
              : "parse-skipped",
      });
      continue;
    }
    for (const vuln of outcome.vulns ?? []) {
      findings.push(buildVulnFinding(vuln, outcome.component));
    }
  }

  // ---- license risk ----
  let licensesUnresolved = 0;
  if (opts.config.licenses) {
    const lookup = createLicenseLookup({
      client,
      cacheDir,
      ttlMs: cache.ttlMs,
      offline: opts.config.offline,
    });
    for (const comp of components) {
      const raw = await lookup.lookup(comp);
      if (raw === undefined) {
        licensesUnresolved++;
        continue;
      }
      const expr = parseLicenseExpression(raw);
      const rule = CLASS_RULE[expr.classification];
      if (!rule) continue; // permissive is not a finding
      findings.push({
        id: rule.id,
        title: `${rule.title}: ${expr.expression}`,
        severity: rule.severity,
        file: comp.file,
        line: comp.line,
        package: comp.name,
        ecosystem: comp.ecosystem,
        installedVersion: comp.version,
        confidence: expr.ok ? "confirmed" : "unknown",
        description:
          `License metadata for ${comp.name}@${comp.version} is '${raw}' (SPDX list ${SPDX_VERSION_NOTE}). ` +
          (expr.ok ? "" : `The expression could not be parsed (${expr.error}); treat as unknown. `) +
          "This is a triage aid, not legal advice.",
        remediation: "Have a maintainer review this license against your distribution model.",
        referenceUrl: `https://spdx.org/licenses/`,
      });
    }
  }

  // ---- allowlist ----
  const allowPath = path.join(opts.rootDir, opts.config.allowFile);
  const { file: allowFile, problems: allowProblems } = loadAllowlist(allowPath);
  for (const problem of allowProblems) {
    findings.push({
      id: "allowlist-invalid",
      title: problem,
      severity: "medium",
      file: opts.config.allowFile,
      confidence: "confirmed",
      description: "The entry is not applied until fixed.",
      remediation: "Each allowlist entry needs id, a non-empty reason, and a YYYY-MM-DD expires date.",
    });
  }
  const applied = applyAllowlist(findings, allowFile.entries, opts.now ?? new Date());
  const all = [...applied.kept, ...applied.expiredFindings];
  // OSV returns the same advisory via multiple records/aliases — dedupe.
  const seen = new Set<string>();
  const finalFindings = all.filter((f) => {
    const k = `${f.id}|${f.package ?? ""}|${f.installedVersion ?? ""}|${f.file}|${f.title}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });

  finalFindings.sort((a, b) => SEVERITY_CMP[a.severity] - SEVERITY_CMP[b.severity] || (a.package ?? "").localeCompare(b.package ?? "") || a.id.localeCompare(b.id));

  const stats: ScanStats = {
    lockfiles: opts.candidates.length,
    components: components.length,
    queries: uniquePairs.size,
    cached,
    unscanned,
    licensesUnresolved,
    durationMs: Date.now() - started,
  };
  return { findings: finalFindings, stats, startedAt: new Date(started).toISOString(), depGateVersion };
}

const SEVERITY_CMP = { critical: 0, high: 1, medium: 2, low: 3, info: 4 } as const;
const SPDX_VERSION_NOTE = "3.24, 2024-11-05";
