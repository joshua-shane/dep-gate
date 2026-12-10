# Changelog

All notable changes to dep-gate are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## 0.1.0 — 2026-12-10

Initial release.

### Added

- Lockfile parsers: npm `package-lock.json` (v1/v2/v3) + `npm-shrinkwrap.json`,
  yarn classic and berry `yarn.lock`, `pnpm-lock.yaml` (5.4/6.0), Python
  `requirements*.txt` / `poetry.lock` / `Pipfile.lock`, Java `pom.xml`
  (property + parent interpolation, dependencyManagement) and
  `build.gradle(.kts)` (literal coordinates only), Go `go.mod`/`go.sum`,
  Rust `Cargo.lock`, PHP `composer.lock`, Ruby `Gemfile.lock`.
- OSV.dev advisory queries with bounded concurrency, retry + exponential
  backoff with jitter, and a TTL disk cache under `.cache/dep-gate/`.
- `--offline` mode that reports every uncached package as UNSCANNED and never
  exits 0 as though clean.
- CVSS v3.1 base-score calculator from vector strings (unit-tested against
  published scores); OSV `severity[]` CVSS preferred over summary labels.
- Fixed-version extraction, breaking-vs-non-breaking upgrade analysis, and
  direct/transitive classification.
- License-risk layer: versioned SPDX classification table, expression parser
  (`(MIT OR Apache-2.0)`, `GPL-2.0-only WITH ...`), unknown/missing licenses
  reported as review items.
- Commands: `scan`, `report`, `init`, `explain`, `allow` (reason + expiry
  enforced; expired waivers are themselves findings), `diff`.
- Outputs: table, JSON, SARIF 2.1.0 (GitHub code scanning compatible),
  markdown PR comment.
- `examples/` fixture tree with genuinely vulnerable historical versions and
  an expired allowlist entry.
