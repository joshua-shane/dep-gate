# Contributing to dep-gate

## Development

```sh
npm install          # dev deps only (typescript, @types/node)
npm run typecheck    # tsc --noEmit
npm run build        # src → dist (ESM, NodeNext)
npm test             # build + node --test tests/*.test.js (fully offline)
node dist/cli.js scan examples   # real scan (needs network)
```

Tests use `node:test` against the compiled `dist/` output. They **must run
fully offline**: all HTTP goes through the injectable `HttpClient` interface
(`src/osv.ts`), and tests replay recorded responses from
`tests/fixtures/*.json`. Never make a test hit the network.

## Layout

- `src/parsers/` — one module per lockfile format. Every parser returns
  `{ components, skipped }`; anything unresolvable lands in `skipped` and is
  reported as UNSCANNED. Silent drops are a bug.
- `src/cvss.ts` — CVSS v3.1 base score from vector. When fixing score bugs,
  add the published vector/score pair to `tests/cvss.test.js`.
- `src/licenses.ts` — SPDX classification table. It is versioned
  (`SPDX_LIST_VERSION`); when you update the table, cite the SPDX license
  list version and date.
- `src/cli.ts` — argument parsing and exit-code contract (0 clean · 1 findings
  at/above threshold, or unscanned in offline mode · 2 usage/internal).

## Adding a lockfile parser

1. Add `src/parsers/<format>.ts` exporting a function that returns
   `ParseResult` (see `src/parsers/common.ts`).
2. Register the filename in `src/parsers/detect.ts` and wire it in
   `src/engine.ts::parseOne`.
3. Add an offline unit test in `tests/parsers.test.js` and, when practical, a
   fixture under `examples/`.
4. Document what the parser cannot resolve statically (dynamic versions,
   BOMs, workspaces) in the parser header comment and the README.

## Rules for PRs

- Do not add runtime dependencies without a paragraph of justification in the
  PR body. dep-gate ships with zero.
- Never introduce a credential-shaped literal (tokens, keys) into any tracked
  file — GitHub Push Protection rejects the push and CI blocks it anyway.
  Fixtures use public package metadata only.
- Keep finding output honest: partial coverage must surface in
  `stats.unscanned` / `stats.licensesUnresolved`, never be trimmed away.
