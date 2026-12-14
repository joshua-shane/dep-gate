#!/usr/bin/env node
/**
 * dep-gate CLI.
 * Exit codes: 0 = clean, 1 = findings at/above threshold (or unscanned in
 * offline mode — never a false "clean"), 2 = usage/internal error.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { detectLockfiles } from "./parsers/detect.js";
import { loadConfig } from "./config.js";
import { runScan } from "./engine.js";
import { formatTable, formatJson, formatMarkdown, toSarif } from "./formatters.js";
import { addAllowEntry, loadAllowlist } from "./allow.js";
import { diffScans, formatDiff, loadScanResult } from "./diff.js";
import { explainVuln, fetchClient } from "./osv.js";
import { version } from "./version.js";
import type { Ecosystem, GateConfig, LockfileCandidate, ScanResult, Severity } from "./types.js";
import { SEVERITY_ORDER, severityAtOrAbove } from "./types.js";

const USAGE = `dep-gate ${version} — dependency vulnerability gate for CI

Usage:
  dep-gate scan [path...]              Auto-detect lockfiles (default: .) or scan given lockfiles
  dep-gate report [path...]            Scan and print a pasteable markdown PR comment
  dep-gate init                        Write .dep-gate.json + .dep-gate.allow.json and a CI snippet
  dep-gate explain <GHSA-id|CVE-id>    Show what an advisory is and which components it hits
  dep-gate allow <advisory-id> [dir]     Add an allowlist entry (requires --reason and --expires)
  dep-gate diff <before.json> <after.json>
                                       Show findings newly introduced between two JSON scans

Common flags:
  --help, -h              This text
  --version               Print version
  --json                  Shorthand for --format json
  --format <f>            table | json | sarif | md   (default table)
  --fail-on <severity>    critical|high|medium|low|info  (default: high)
  --max-cvss <n>          Fail if any finding's CVSS v3.1 score exceeds n (0..10)
  --config <file>         Config JSON (default: <root>/.dep-gate.json)
  --ignore <glob>         Extra ignore glob (repeatable)
  --offline               Use only the .cache/ responses; anything uncached is
                          reported as UNSCANNED and scan never exits 0 clean
  --output <file>         Write formatted output to a file instead of stdout
  --quiet, -q             No summary lines
  --no-color              Disable ANSI colors
  --concurrency <n>       Parallel OSV queries 1..32 (default 6)
  --no-licenses           Skip the license-risk layer

Allow flags (scan/report/diff):
  --reason "<text>" and --expires YYYY-MM-DD are enforced on every entry.

Exit codes: 0 clean · 1 findings at/above threshold (or unscanned in --offline) · 2 usage/internal error
`;

interface Args {
  command: string;
  rest: string[];
  format: "table" | "json" | "sarif" | "md";
  failOn: Severity | undefined;
  maxCvss: number | undefined;
  configPath: string | undefined;
  ignore: string[];
  offline: boolean;
  output: string | undefined;
  quiet: boolean;
  color: boolean;
  concurrency: number | undefined;
  licenses: boolean | undefined;
  values: Map<string, string>;
}

function parseArgs(argv: string[]): Args {
  const args: Args = {
    command: "",
    rest: [],
    format: "table",
    failOn: undefined,
    maxCvss: undefined,
    configPath: undefined,
    ignore: [],
    offline: false,
    output: undefined,
    quiet: false,
    color: process.stdout.isTTY === true && process.env.NO_COLOR === undefined,
    concurrency: undefined,
    licenses: undefined,
    values: new Map(),
  };
  let i = 0;
  const need = (flag: string): string => {
    const v = argv[++i];
    if (v === undefined) throw new UsageError(`flag ${flag} requires a value`);
    return v;
  };
  if (argv.length === 0) throw new UsageError("no command given");
  const first = argv[0];
  if (first === "--version" || first === "-v") {
    process.stdout.write(version + "\n");
    process.exit(0);
  }
  if (first === "--help" || first === "-h") {
    process.stdout.write(USAGE);
    process.exit(0);
  }
  if (first.startsWith("-")) throw new UsageError(`unknown flag '${first}' before the command`);
  args.command = first;
  i = 1;
  for (; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case "--help":
      case "-h":
        process.stdout.write(USAGE);
        process.exit(0);
        break;
      case "--version":
        process.stdout.write(version + "\n");
        process.exit(0);
        break;
      case "--json":
        args.format = "json";
        break;
      case "--format":
        args.format = need("--format") as Args["format"];
        if (!["table", "json", "sarif", "md"].includes(args.format)) {
          throw new UsageError(`unknown --format '${args.format}' (table|json|sarif|md)`);
        }
        break;
      case "--fail-on": {
        const v = need("--fail-on");
        if (!(SEVERITY_ORDER as string[]).includes(v)) throw new UsageError(`unknown severity '${v}'`);
        args.failOn = v as Severity;
        break;
      }
      case "--max-cvss": {
        const v = Number(need("--max-cvss"));
        if (!Number.isFinite(v) || v < 0 || v > 10) throw new UsageError("--max-cvss must be 0..10");
        args.maxCvss = v;
        break;
      }
      case "--config":
        args.configPath = need("--config");
        break;
      case "--ignore":
        args.ignore.push(need("--ignore"));
        break;
      case "--offline":
        args.offline = true;
        break;
      case "--output":
        args.output = need("--output");
        break;
      case "--quiet":
      case "-q":
        args.quiet = true;
        break;
      case "--no-color":
        args.color = false;
        break;
      case "--concurrency": {
        const v = Number(need("--concurrency"));
        if (!Number.isInteger(v) || v < 1 || v > 32) throw new UsageError("--concurrency must be an integer 1..32");
        args.concurrency = v;
        break;
      }
      case "--no-licenses":
        args.licenses = false;
        break;
      case "--reason":
        args.values.set("reason", need("--reason"));
        break;
      case "--expires":
        args.values.set("expires", need("--expires"));
        break;
      case "--package":
        args.values.set("package", need("--package"));
        break;
      case "--ecosystem":
        args.values.set("ecosystem", need("--ecosystem"));
        break;
      default:
        if (a.startsWith("--")) throw new UsageError(`unknown flag '${a}'`);
        args.rest.push(a);
    }
  }
  return args;
}

class UsageError extends Error {}

function resolveConfig(args: Args, rootDir: string): { config: GateConfig; problems: string[] } {
  const { config, problems } = loadConfig(rootDir, args.configPath ? path.resolve(args.configPath) : undefined);
  if (args.failOn) config.failOn = args.failOn;
  if (args.maxCvss !== undefined) config.maxCvss = args.maxCvss;
  if (args.offline) config.offline = true;
  if (args.concurrency !== undefined) config.concurrency = args.concurrency;
  if (args.licenses !== undefined) config.licenses = args.licenses;
  if (args.ignore.length) config.ignore = [...config.ignore, ...args.ignore];
  return { config, problems };
}

function emit(text: string, args: Args): void {
  if (args.output) {
    fs.mkdirSync(path.dirname(path.resolve(args.output)), { recursive: true });
    fs.writeFileSync(path.resolve(args.output), text + "\n", "utf8");
    process.stderr.write(`dep-gate: wrote ${args.output}\n`);
  } else {
    process.stdout.write(text + "\n");
  }
}

function render(result: ScanResult, args: Args): string {
  switch (args.format) {
    case "json":
      return formatJson(result);
    case "sarif":
      return toSarif(result);
    case "md":
      return formatMarkdown(result);
    default:
      return formatTable(result, args.color, args.quiet);
  }
}

function decideExit(result: ScanResult, config: GateConfig, format: string): 0 | 1 {
  const bySeverity = result.findings.some((f) => severityAtOrAbove(f.severity, config.failOn));
  const byCvss =
    config.maxCvss !== undefined && result.findings.some((f) => f.cvss !== undefined && f.cvss.score > (config.maxCvss as number));
  if (bySeverity || byCvss) return 1;
  // In offline mode an incomplete scan must never masquerade as a pass.
  if (config.offline && result.stats.unscanned.length > 0) {
    if (format !== "json" && format !== "sarif") {
      process.stderr.write(`dep-gate: offline mode — ${result.stats.unscanned.length} component(s) UNSCANNED; refusing to report clean\n`);
    }
    return 1;
  }
  return 0;
}

async function resolveCandidates(args: Args): Promise<{ rootDir: string; candidates: LockfileCandidate[] }> {
  if (args.rest.length > 0) {
    const first = path.resolve(args.rest[0]);
    const rootDir = fs.statSync(first).isDirectory() ? first : path.dirname(first);
    // Read the config for the directory being scanned, exactly as the no-path
    // branch does. Previously this branch used only `--ignore`, so a
    // .dep-gate.json ignore list applied to `dep-gate scan` but silently stopped
    // applying the moment a path was named.
    const { config } = resolveConfig(args, rootDir);
    const candidates: LockfileCandidate[] = [];
    for (const p of args.rest) {
      const abs = path.resolve(p);
      if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
        const rel = path.relative(rootDir, abs).split(path.sep).join("/");
        candidates.push({ absPath: abs, relPath: rel, kind: kindOf(abs) });
      } else if (fs.existsSync(abs) && fs.statSync(abs).isDirectory()) {
        candidates.push(...(await detectLockfiles(abs, config.ignore)));
      } else {
        throw new UsageError(`no such file or directory: ${p}`);
      }
    }
    return { rootDir, candidates };
  }
  const rootDir = process.cwd();
  const { config } = resolveConfig(args, rootDir);
  const candidates = await detectLockfiles(rootDir, config.ignore);
  return { rootDir, candidates };
}

function kindOf(abs: string): "package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml" | "requirements.txt" | "poetry.lock" | "Pipfile.lock" | "pom.xml" | "build.gradle" | "go.mod" | "Cargo.lock" | "composer.lock" | "Gemfile.lock" {
  const base = path.basename(abs);
  if (/^requirements[\w.-]*\.txt$/.test(base)) return "requirements.txt";
  if (base === "build.gradle.kts") return "build.gradle";
  const known = [
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Pipfile.lock", "pom.xml", "build.gradle", "go.mod",
    "Cargo.lock", "composer.lock", "Gemfile.lock",
  ] as const;
  const hit = known.find((k) => k === base);
  if (!hit) throw new UsageError(`unrecognized lockfile: ${base} (supported: ${known.join(", ")}, requirements*.txt)`);
  return hit;
}

async function commandScan(args: Args, markdown: boolean): Promise<number> {
  const { rootDir, candidates } = await resolveCandidates(args);
  const { config, problems } = resolveConfig(args, rootDir);
  if (!args.quiet && problems.length) {
    for (const p of problems) process.stderr.write(`dep-gate: config warning: ${p}\n`);
  }
  if (candidates.length === 0) {
    process.stderr.write("dep-gate: no supported lockfiles found — nothing was scanned (this is not a pass)\n");
    return 2;
  }
  if (!args.quiet) {
    process.stderr.write(`dep-gate: ${candidates.length} lockfile(s), ${config.offline ? "offline (cache only)" : "querying OSV"}…\n`);
  }
  const result = await runScan({ rootDir, candidates, config });
  emit(render(result, args) + (markdown && args.format === "table" ? "\n" + formatMarkdown(result) : ""), args);
  return decideExit(result, config, args.format);
}

function commandInit(args: Args): number {
  const rootDir = path.resolve(args.rest[0] ?? ".");
  const configPath = path.join(rootDir, ".dep-gate.json");
  const allowPath = path.join(rootDir, ".dep-gate.allow.json");
  if (fs.existsSync(configPath)) {
    process.stderr.write(`dep-gate: ${configPath} already exists — not overwriting\n`);
  } else {
    fs.writeFileSync(
      configPath,
      JSON.stringify(
        { failOn: "high", ignore: ["**/fixtures/**"], cacheTtlHours: 24, concurrency: 6, licenses: true },
        null,
        2,
      ) + "\n",
      "utf8",
    );
    process.stdout.write(`wrote ${configPath}\n`);
  }
  if (!fs.existsSync(allowPath)) {
    const { file } = loadAllowlist(allowPath);
    if (file.entries.length === 0) {
      fs.writeFileSync(allowPath, JSON.stringify({ version: 1, entries: [] }, null, 2) + "\n", "utf8");
      process.stdout.write(`wrote ${allowPath}\n`);
    }
  }
  const snippet = `
CI snippet (GitHub Actions — uploads SARIF for code scanning):

  - name: dep-gate
    run: |
      npx dep-gate scan --format sarif --output dep-gate-report.sarif
      # gate separately so the SARIF uploads even on findings:
      npx dep-gate scan --fail-on high
    # optional: upload github/codeql-action/upload-sarif@v3 with
    #   sarif_file: dep-gate-report.sarif
`.trimEnd();
  process.stdout.write(snippet + "\n");
  void args;
  return 0;
}

async function commandAllow(args: Args): Promise<number> {
  const id = args.rest[0];
  if (!id) throw new UsageError("usage: dep-gate allow <GHSA-*|CVE-*> --reason \"...\" --expires YYYY-MM-DD");
  const reason = args.values.get("reason");
  const expires = args.values.get("expires");
  if (!reason || reason.trim() === "") throw new UsageError("allow requires --reason \"why this is acceptable\"");
  if (!expires || !/^\d{4}-\d{2}-\d{2}$/.test(expires)) throw new UsageError("allow requires --expires YYYY-MM-DD");
  if (expires <= new Date().toISOString().slice(0, 10)) {
    throw new UsageError("--expires must be in the future — expired waivers are reported as findings");
  }
  const ecosystem = args.values.get("ecosystem") as Ecosystem | undefined;
  if (ecosystem && !["npm", "PyPI", "Java", "Go", "crates.io", "Packagist", "RubyGems"].includes(ecosystem)) {
    throw new UsageError(`unknown ecosystem '${ecosystem}'`);
  }
  const rootDir = path.resolve(args.rest[1] ?? ".");
  const { config } = resolveConfig(args, rootDir);
  const allowPath = path.join(rootDir, config.allowFile);
  addAllowEntry(allowPath, {
    id,
    reason: reason.trim(),
    expires,
    package: args.values.get("package"),
    ecosystem,
    added: new Date().toISOString().slice(0, 10),
  });
  process.stdout.write(`dep-gate: allowlisted ${id} until ${expires} in ${path.relative(process.cwd(), allowPath) || allowPath}\n`);
  return 0;
}

async function commandExplain(args: Args): Promise<number> {
  const id = args.rest[0];
  if (!id) throw new UsageError("usage: dep-gate explain <GHSA-id | CVE-id | ALAS/other OSV id>");
  const vuln = await explainVuln(id, fetchClient);
  if (!vuln) {
    process.stderr.write(`dep-gate: advisory '${id}' not found on OSV.dev (check the id, or run online)\n`);
    return 2;
  }
  if (args.format === "json") {
    emit(JSON.stringify(vuln, null, 2), args);
    return 0;
  }
  const sev = (vuln.severity ?? []).map((s) => `${s.type}: ${s.score}`).join("\n  ");
  const fixed = new Set<string>();
  for (const aff of vuln.affected ?? []) {
    for (const r of aff.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) fixed.add(e.fixed);
  }
  const lines = [
    `${vuln.id}${vuln.aliases?.length ? ` (${vuln.aliases.join(", ")})` : ""}`,
    vuln.summary ?? "",
    sev ? `\nSeverity:\n  ${sev}` : "",
    fixed.size ? `\nFixed versions:\n  ${[...fixed].join(", ")}` : "\nNo fixed version published.",
    `\nReferences:\n${(vuln.references ?? []).map((r) => `  ${r.type}: ${r.url}`).join("\n") || "  (none)"}`,
    "\nNote: dep-gate reads OSV metadata only; it cannot tell whether the vulnerable code path is reachable in your app.",
  ];
  emit(lines.join("\n"), args);
  return 0;
}

function commandDiff(args: Args): number {
  const [beforeFile, afterFile] = args.rest;
  if (!beforeFile || !afterFile) throw new UsageError("usage: dep-gate diff <before.json> <after.json>");
  const before = loadScanResult(path.resolve(beforeFile));
  const after = loadScanResult(path.resolve(afterFile));
  const d = diffScans(before, beforeFile, after, afterFile);
  if (args.format === "json") {
    emit(JSON.stringify(d, null, 2), args);
  } else {
    emit(formatDiff(d), args);
  }
  const { config } = resolveConfig(args, process.cwd());
  const bad = d.added.some((f) => severityAtOrAbove(f.severity, config.failOn));
  return bad ? 1 : 0;
}

async function main(argv: string[]): Promise<number> {
  let args: Args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`dep-gate: ${(err as Error).message}\n\n${USAGE}`);
      return 2;
    }
    throw err;
  }
  try {
    switch (args.command) {
      case "scan":
        return await commandScan(args, false);
      case "report":
        return await commandScan(args, true);
      case "init":
        return commandInit(args);
      case "allow":
        return await commandAllow(args);
      case "explain":
        return await commandExplain(args);
      case "diff":
        return commandDiff(args);
      default:
        process.stderr.write(`dep-gate: unknown command '${args.command}'\n\n${USAGE}`);
        return 2;
    }
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`dep-gate: ${(err as Error).message}\n`);
      return 2;
    }
    process.stderr.write(`dep-gate: internal error: ${(err as Error).message ?? String(err)}\n`);
    return 2;
  }
}

process.exitCode = await main(process.argv.slice(2));
