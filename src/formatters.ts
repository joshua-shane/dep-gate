import type { ScanResult, Severity } from "./types.js";

const RESET = "\x1b[0m";
const COLOR: Record<Severity, string> = {
  critical: "\x1b[41;97m",
  high: "\x1b[91m",
  medium: "\x1b[93m",
  low: "\x1b[94m",
  info: "\x1b[90m",
};

function pad(s: string, n: number): string {
  return s.length >= n ? s.slice(0, n) : s + " ".repeat(n - s.length);
}

export function formatTable(result: ScanResult, useColor: boolean, quiet: boolean): string {
  const rows: string[] = [];
  const header = `${pad("SEVERITY", 10)}${pad("ID", 22)}${pad("PACKAGE", 34)}${pad("INSTALLED", 14)}${pad("FIX", 12)}${pad("SCOPE", 11)}${pad("CVSS", 5)}LOCATION`;
  rows.push(header);
  rows.push("-".repeat(Math.max(header.length, 96)));
  for (const f of result.findings) {
    const scope = f.direct === true ? (f.package ? "direct" : "policy") : f.direct === false ? "transitive" : "unknown";
    const fix = f.fixedVersions?.[0]?.version ?? (f.id.startsWith("license-") || f.id.startsWith("allowlist-") ? "policy" : "none");
    const loc = f.line ? `${f.file}:${f.line}` : f.file;
    const color = useColor ? COLOR[f.severity] : "";
    const reset = useColor ? RESET : "";
    rows.push(
      `${color}${pad(f.severity.toUpperCase(), 10)}${reset}${pad(f.id, 22)}${pad(`${f.package ?? "-"}`, 34)}${pad(f.installedVersion ?? "-", 14)}${pad(fix, 12)}${pad(scope, 11)}${pad(f.cvss ? f.cvss.score.toFixed(1) : "-", 5)}${loc}`,
    );
  }
  if (!quiet) rows.push(...summaryLines(result));
  return rows.join("\n");
}

export function summaryLines(result: ScanResult): string[] {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of result.findings) counts[f.severity]++;
  const out = [
    "",
    `${result.findings.length} finding(s): ${counts.critical} critical · ${counts.high} high · ${counts.medium} medium · ${counts.low} low · ${counts.info} info`,
    `scanned ${result.stats.components} component(s) from ${result.stats.lockfiles} lockfile(s); ${result.stats.cached} advisory response(s) from cache; ${result.stats.durationMs} ms`,
  ];
  if (result.stats.unscanned.length > 0) {
    out.push(`UNSCANNED: ${result.stats.unscanned.length} component(s) were not matched against advisories (offline cache misses, dynamic/unresolved versions). A clean result with UNSCANNED entries is NOT a pass.`);
  }
  if (result.stats.licensesUnresolved > 0) {
    out.push(`license metadata unresolved for ${result.stats.licensesUnresolved} component(s) — review items, not passes.`);
  }
  return out;
}

export function formatJson(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}

// ------------------------------------------------------------------- SARIF

interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations?: { physicalLocation: { artifactLocation: { uri: string }; region?: { startLine: number } } }[];
  properties: Record<string, unknown>;
}

export function toSarif(result: ScanResult): string {
  const rules = new Map<string, { id: string; shortDescription: { text: string }; helpUri?: string; properties: Record<string, unknown> }>();
  const results: SarifResult[] = [];
  for (const f of result.findings) {
    const ruleId = f.id.startsWith("GHSA-") || f.id.startsWith("CVE-") ? f.id : f.id;
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        shortDescription: { text: f.title.slice(0, 200) },
        helpUri: f.referenceUrl,
        properties: {
          "security-severity": f.cvss ? f.cvss.score.toFixed(1) : severityToCweLikeScore(f.severity),
          tags: ["dep-gate", f.ecosystem ?? "policy"],
        },
      });
    }
    results.push({
      ruleId,
      level: f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note",
      message: { text: `${f.title}${f.description ? ` — ${f.description.slice(0, 300)}` : ""}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file.split("\\").join("/") },
            ...(f.line ? { region: { startLine: f.line } } : {}),
          },
        },
      ],
      properties: {
        severity: f.severity,
        package: f.package,
        ecosystem: f.ecosystem,
        installedVersion: f.installedVersion,
        fixedVersions: f.fixedVersions,
        cvss: f.cvss,
        direct: f.direct,
        confidence: f.confidence,
      },
    });
  }
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0" as const,
    runs: [
      {
        tool: {
          driver: {
            name: "dep-gate",
            informationUri: "https://github.com/joshua-shane/dep-gate",
            version: result.depGateVersion,
            rules: [...rules.values()],
          },
        },
        results,
        columnKind: "utf16CodeUnits" as const,
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

function severityToCweLikeScore(sev: Severity): string {
  // GitHub code scanning sorts rules by security-severity (0-10). Policy
  // findings without a CVSS get a fixed stand-in so they rank predictably.
  return { critical: "9.5", high: "8.0", medium: "6.0", low: "3.0", info: "1.0" }[sev];
}

// ---------------------------------------------------------------- Markdown

export function formatMarkdown(result: ScanResult, title = "dep-gate dependency report"): string {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of result.findings) counts[f.severity]++;
  const lines: string[] = [];
  lines.push(`## ${title}`);
  lines.push("");
  lines.push(
    `**${result.findings.length} finding(s)** — ` +
      `🔴 ${counts.critical} critical · 🟠 ${counts.high} high · 🟡 ${counts.medium} medium · 🔵 ${counts.low} low · ⚪ ${counts.info} info`,
  );
  lines.push("");
  lines.push(
    `Scanned ${result.stats.components} component(s) across ${result.stats.lockfiles} lockfile(s) in ${(result.stats.durationMs / 1000).toFixed(1)}s.`,
  );
  if (result.stats.unscanned.length) {
    lines.push("");
    lines.push(`> ⚠️ **${result.stats.unscanned.length} component(s) were NOT scanned** (offline cache misses or statically unresolvable versions). This report is not a clean bill of health.`);
  }
  if (result.findings.length > 0) {
    lines.push("");
    lines.push("| Severity | Advisory | Package | Installed | Fix | Direct? | CVSS | File |");
    lines.push("|---|---|---|---|---|---|---|---|");
    for (const f of result.findings) {
      const fix = f.fixedVersions?.[0]?.version ?? "—";
      const badge = { critical: "🔴 critical", high: "🟠 high", medium: "🟡 medium", low: "🔵 low", info: "⚪ info" }[f.severity];
      const direct = f.direct === true ? "yes" : f.direct === false ? "no" : "?";
      lines.push(
        `| ${badge} | \`${f.id}\` | \`${f.package ?? "-"}\` | ${f.installedVersion ?? "-"} | ${fix}${f.breakingFix === true ? " ⚡" : ""} | ${direct} | ${f.cvss ? f.cvss.score.toFixed(1) : "-"} | ${f.line ? `\`${f.file}\`:${f.line}` : `\`${f.file}\``} |`,
      );
    }
    lines.push("");
    lines.push("<sub>⚡ = fix requires a major-version bump. Static lockfile analysis cannot prove a vulnerable code path is reachable; review the top items and see `dep-gate explain <id>`.</sub>");
  } else if (result.stats.unscanned.length === 0) {
    lines.push("");
    lines.push("No findings at or above the configured thresholds. Note: no scanner proves absence — see dep-gate non-goals.");
  }
  return lines.join("\n");
}
