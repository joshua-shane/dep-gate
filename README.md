<img src="assets/header.svg" width="100%" alt="dep-gate by Joshua Shane — Cybersecurity x Fintech"/>

# dep-gate

**Dependency vulnerability gate for CI.** dep-gate parses your lockfiles,
queries [OSV.dev](https://osv.dev) advisories, scores them with a built-in
CVSS v3.1 calculator, classifies license risk, and fails the build on
thresholds you control — with zero runtime dependencies and output formats
GitHub understands (SARIF).

- 13 lockfile formats across 7 ecosystems, parsed natively in TypeScript
- Bounded-concurrency OSV queries, retries with exponential backoff + jitter,
  TTL disk cache under `.cache/dep-gate/`, and an honest `--offline` mode
- Severity from the advisory's own CVSS vector (published `severity[]` scores
  preferred over summary labels), fixed versions, breaking vs non-breaking
  upgrade flag, direct vs transitive
- SPDX license classification (table versioned against SPDX License List
  **3.24, 2024-11-05**) — unknown licenses are review items, never "no problem"
- Allowlist waivers that **require a reason and an expiry**; expired waivers
  are themselves reported as findings
- Nothing is silently dropped: every skipped, unresolved, or unscanned
  component is counted and shown
- Zero runtime dependencies (Node ≥ 20 built-ins only; `fetch` for OSV).
  This is deliberate: a security gate that pulls 40 transitive packages is
  itself a supply-chain surface.

## Quick start

```sh
npx dep-gate scan                 # detect lockfiles in the tree, fail on high+
npx dep-gate init                 # write .dep-gate.json + .dep-gate.allow.json + CI snippet
npx dep-gate scan examples        # try it on the bundled vulnerable fixtures
```

## Verified sample output

A real run against `examples/` (genuinely old pinned versions; trimmed to fit):

```
$ node dist/cli.js scan examples --fail-on critical --no-color
dep-gate: 6 lockfile(s), querying OSV…
SEVERITY  ID                    PACKAGE                       INSTALLED     FIX         SCOPE      CVSS LOCATION
----------------------------------------------------------------------------------------------------------------
CRITICAL  GHSA-pjwm-pj3p-43mv   axios                         0.21.1        1.16.0      direct     10.0 npm/package-lock.json:17
CRITICAL  GHSA-pmwg-cvhr-8vh7   axios                         0.21.1        1.15.1      direct     9.4  npm/package-lock.json:17
CRITICAL  GHSA-2gwj-7jmv-h26r   django                        2.2.24        2.2.28      direct     9.8  python/requirements.txt:3
CRITICAL  GHSA-xvch-5gv4-984h   minimist                      1.2.5         1.2.6       direct     9.8  npm/package-lock.json:47
CRITICAL  GHSA-599f-7c49-w659   org.apache.commons:commons-text 1.9         1.10.0      direct     9.8  java/pom.xml:31
CRITICAL  GHSA-7rjr-3q55-vv33   org.apache.logging.log4j:log4j-cor2.14.1    2.16.0      direct     10.0 java/pom.xml:25
CRITICAL  GHSA-jfh8-c2jp-5v3q   org.apache.logging.log4j:log4j-cor2.14.1    2.15.0      direct     10.0 java/pom.xml:25
CRITICAL  GHSA-6w46-j5rx-g56g   pytest                        4.6.5         9.0.3       direct     9.0  python/poetry.lock:23
CRITICAL  GHSA-8q59-q68h-6hv4   pyyaml                        5.3.1         5.4         direct     9.8  python/requirements.txt:5
HIGH      GHSA-35jh-r3h4-6jhm   lodash                        4.17.20       4.17.21     transitive 7.2  npm/package-lock.json:41
HIGH      GHSA-69ch-w2m2-3vjp   golang.org/x/text             v0.3.3        0.3.8       direct     7.5  go/go.mod:6
... (167 rows total, trimmed)
MEDIUM    allowlist-expired     minimist                      -             policy      unknown    -    .dep-gate.allow.json

167 finding(s): 13 critical · 44 high · 56 medium · 6 low · 48 info
scanned 17 component(s) from 6 lockfile(s); 17 advisory response(s) from cache; 449 ms
UNSCANNED: 4 component(s) were not matched against advisories (offline cache misses, dynamic/unresolved versions). A clean result with UNSCANNED entries is NOT a pass.
$ echo $?
1
```

Note the two honesty features in action: `lodash` is flagged **transitive**,
the expired allowlist entry for minimist is reported as its own finding
(instead of silently waiving), and the Gradle/pom dynamic entries are counted
under UNSCANNED.

Offline mode with an empty cache refuses to claim success:

```
$ node dist/cli.js scan examples/npm --offline --no-color
SEVERITY  ID                    PACKAGE                       INSTALLED     FIX         SCOPE      CVSS LOCATION
----------------------------------------------------------------------------------------------------------------

0 finding(s): 0 critical · 0 high · 0 medium · 0 low · 0 info
scanned 5 component(s) from 1 lockfile(s); 0 advisory response(s) from cache; 4 ms
UNSCANNED: 5 component(s) were not matched against advisories (offline cache misses, dynamic/unresolved versions). A clean result with UNSCANNED entries is NOT a pass.
license metadata unresolved for 5 component(s) — review items, not passes.
dep-gate: offline mode — 5 component(s) UNSCANNED; refusing to report clean
$ echo $?
1
```

## Supported lockfiles

| Ecosystem | Files | Notes |
|---|---|---|
| npm | `package-lock.json` v1/v2/v3, `npm-shrinkwrap.json`, `yarn.lock` (classic + berry), `pnpm-lock.yaml` (5.4, 6.0) | direct vs transitive from sibling `package.json` / pnpm importers |
| Python | `requirements*.txt`, `poetry.lock`, `Pipfile.lock` | pins, extras, markers, `--hash`, editable/VCS counted as unresolvable |
| Java | `pom.xml`, `build.gradle(.kts)` | `${property}`, parent and dependencyManagement interpolation; Gradle dynamic/catalog versions counted as unscanned (see Non-goals) |
| Go | `go.mod` + `go.sum` | pseudo-versions and `+incompatible` pass through; `// indirect` = transitive; go.sum cross-check |
| Rust | `Cargo.lock` | git-sourced crates counted as unscanned; checksum carried |
| PHP | `composer.lock` | license carried straight from the lockfile |
| Ruby | `Gemfile.lock` | GEM specs scanned; GIT/PATH gems counted as unscanned |

## Rules / checks

| Check | Rule id | Severity | What it means |
|---|---|---|---|
| Known advisory | `GHSA-*` / `CVE-*` / other OSV id | from CVSS vector: ≥9 critical · ≥7 high · ≥4 medium · >0 low · else info | the installed version matches an OSV affected range |
| Network-copyleft license | `license-network-copyleft` | high | AGPL-style: distribution/network-use obligations |
| Copyleft license | `license-copyleft` | medium | GPL-style obligations |
| Weak copyleft | `license-weak-copyleft` | low | MPL/LGPL/EPL-style file/module obligations |
| Unknown license | `license-unknown` | medium | not classifiable → review item, never "clean" |
| Missing license | `license-missing` | low | no license declared → review item |
| Other license | `license-other` | info | known id outside the main buckets |
| Expired waiver | `allowlist-expired` | medium | allowlist entry past its expiry; the waived finding also returns |
| Invalid waiver | `allowlist-invalid` | medium | allowlist entry missing reason or expiry — not applied |

Severity ordering: dep-gate prefers a **CVSS v3.1 vector from the advisory's
`severity[]` array** (recomputed with the built-in calculator), then
`database_specific` CVSS, and only then falls back to a textual severity
label — because summary labels are coarse and inconsistently spelled across
databases. Score→band mapping: critical ≥ 9.0 · high ≥ 7.0 · medium ≥ 4.0 ·
low > 0 · info otherwise.

## CLI

```
dep-gate scan [path...]                 auto-detect lockfiles, or scan given files
dep-gate report [path...]               markdown PR comment (same scan, --format md)
dep-gate init [dir]                     starter config + CI snippet
dep-gate explain <GHSA|CVE|OSV id>      what an advisory is, fixed versions, links
dep-gate allow <id> --reason "..." --expires YYYY-MM-DD [--package p --ecosystem e]
dep-gate diff <before.json> <after.json> newly introduced findings between scans
```

Flags: `--help` `--version` `--json` `--format table|json|sarif|md`
`--fail-on <severity>` (default `high`) `--max-cvss <n>` (fail if any finding
scores above n) `--config <file>` `--ignore <glob>` (repeatable) `--offline`
`--output <file>` `--quiet` `--no-color` `--concurrency <1..32>`
`--no-licenses`.

### Exit-code contract

| Code | Meaning |
|---|---|
| 0 | clean at/above threshold **and** nothing left unscanned that would matter (in `--offline`, exit 0 requires zero UNSCANNED) |
| 1 | findings at/above `--fail-on` (or exceeding `--max-cvss`); also returned by `--offline` scans with UNSCANNED components so a cold-cache run can never masquerade as a pass |
| 2 | usage error, internal error, or nothing was scanned at all |

## Configuration (`.dep-gate.json`)

| Key | Default | Meaning |
|---|---|---|
| `failOn` | `"high"` | minimum severity that fails the build |
| `maxCvss` | — | fail if any CVSS v3.1 score exceeds this number (0–10) |
| `ignore` | `node_modules/**`, `dist/**`, `coverage/**`, `.cache/**` | extra glob patterns for detection |
| `offline` | `false` | answer only from disk cache; misses become UNSCANNED |
| `cacheTtlHours` | `24` | age after which a cached OSV response is refetched |
| `allowFile` | `.dep-gate.allow.json` | allowlist location |
| `concurrency` | `6` | parallel OSV queries (1–32) |
| `licenses` | `true` | enable the license-risk layer |

Cache: responses are stored as `.cache/dep-gate/<sha256(ecosystem|name|version)>.json`
with a `fetchedAt` timestamp; the TTL above governs refetch. Add `.cache/` to
your `.gitignore` (dep-gate's own repo does).

## CI snippet

```yaml
  - name: dep-gate
    run: |
      npx dep-gate scan --format sarif --output dep-gate-report.sarif
      npx dep-gate scan --fail-on high
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: dep-gate-report.sarif
```

The SARIF output maps severities to GitHub's `security-severity` 0–10 scale
and points at lockfile line numbers, so findings annotate the diff.

## False positives & the allowlist workflow

1. A finding is policy noise, not a bug? Open the advisory first:
   `dep-gate explain GHSA-xvch-5gv4-984h`.
2. Waive it **with a deadline**:
   `dep-gate allow GHSA-xvch-5gv4-984h --package minimist --reason "args come from trusted wrapper only" --expires 2026-06-30`
   Entries without a reason or expiry are refused at load time (and reported
   as `allowlist-invalid`), and expired entries are reported as
   `allowlist-expired` findings while the original vulnerability comes back.
   You cannot accidentally "allow forever".
3. `examples/.dep-gate.allow.json` demonstrates an expired entry: scanning
   `examples/` shows both the minimist advisory *and* the
   `allowlist-expired` policy finding.

## Non-goals (what dep-gate will not tell you)

- **Reachability.** dep-gate performs *static lockfile analysis*: it knows a
  vulnerable version is *installed*, not whether your code ever executes the
  vulnerable path. That gap — the core limitation of every lockfile scanner —
  is why "0 findings" must never be read as "exploitable: no".
- **No auto-patching.** It reports and gates; upgrading (and reviewing the
  API breakage flagged by `⚡`/`breakingFix`) is yours.
- **Incomplete transitive resolution for Gradle and multi-module/BOM Maven.**
  Dynamic versions, version catalogs, remote parents and imported BOMs cannot
  be fully resolved statically; those entries are counted as UNSCANNED rather
  than guessed.
- **OSV coverage varies by ecosystem.** npm/PyPI/Go are dense; some Java, PHP
  and Ruby advisories appear late or only in one database. A missing advisory
  is not a proven absence.
- **A clean scan does not mean the app is secure.** Runtime config, memory
  corruption in compiled deps, malicious-but-not-yet-advised releases, typos
  and the gap between publish and disclosure are all out of scope.
- **No legal conclusions.** The license layer is a triage aid keyed to the
  SPDX License List; classification is not legal advice.

## Comparison (deliberately unfunny: we are not better at everything)

| Tool | What it does | Where dep-gate differs |
|---|---|---|
| Dependabot / Renovate | Continuous PR-driven updates and alerts from the platform's own advisory DB | They optimize for *fix delivery*; dep-gate is a *build gate* that runs anywhere (non-GitHub too), reads the lockfiles in-tree, and adds license/policy checks. Dependabot's alerts only cover what GitHub indexes, and Renovate won't comment on unreachable advisories. None of the three can prove reachability. |
| `npm audit` / `pnpm audit` | Registry-native, instant, npm-only (or pnpm-only), JSON of advisories | Broader OS access and fix-tree analysis; but npm-only, no SARIF/lockfile-tree support beyond its own manager, and severity comes from registry labels rather than recomputed CVSS. dep-gate covers 13 lockfiles in one pass; `npm audit` does its one format better-integrated. |
| osv-scanner | Google's OSV scanner: many ecosystems, binary/SBOM/deps.dev modes, call-graph reachability experiments | The closest sibling. dep-gate's differentiators are the CI *gate semantics* (exit codes, thresholds, expiring allowlist, SARIF, markdown PR comments) and the license layer; osv-scanner has stronger resolution (deps.dev) where dep-gate stays static and self-contained. Run both if that helps — they agree on the underlying OSV data. |

## Development

```sh
npm install   # typescript + @types/node, nothing else
npm test      # build + 62 offline tests (node --test, recorded OSV fixtures)
```

See `CONTRIBUTING.md` for adding parsers/rules. `node dist/cli.js scan examples`
is the demo. MIT licensed.

## Roadmap (cut from 0.1.0 on purpose)

CycloneDX/SPDX SBOM input, OSV `querybatch` endpoint, `deps.dev`-style Gradle
transitive resolution, Go workspace/vendor mode, Maven remote-parent fetching,
reachability analysis, git-tag pinned gems/crates matching, license audit
report command.
