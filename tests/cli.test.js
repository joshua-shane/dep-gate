import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { cacheKey } from "../dist/index.js";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");

function run(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8", timeout: 60000 });
}

function tmp(files = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "depgate-cli-"));
  for (const [name, content] of Object.entries(files)) {
    const abs = path.join(dir, name);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return dir;
}

test("--help and --version behave per contract", () => {
  const h = run(["--help"], process.cwd());
  assert.equal(h.status, 0);
  assert.match(h.stdout, /Usage:/);
  const v = run(["--version"], process.cwd());
  assert.equal(v.status, 0);
  assert.match(v.stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test("unknown command exits 2 with usage on stderr", () => {
  const r = run(["frobnicate"], process.cwd());
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown command/);
});

test("scan with no lockfiles exits 2 and says nothing was scanned", () => {
  const dir = tmp({ "readme.md": "# no deps here" });
  const r = run(["scan", "."], dir);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /no supported lockfiles/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("offline scan with empty cache never exits 0 clean (fully offline)", () => {
  const dir = tmp({
    "package-lock.json": JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "app" },
        "node_modules/minimist": { version: "1.2.5" },
      },
    }),
  });
  const r = run(["scan", ".", "--offline", "--no-color"], dir);
  assert.equal(r.status, 1, "must refuse to claim clean");
  assert.match(r.stdout, /UNSCANNED: 1 component\(s\)/);
  assert.match(r.stderr, /refusing to report clean/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("offline scan with a warm disk cache renders cached findings and exits 1", () => {
  const dir = tmp({
    "package-lock.json": JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "app" },
        "node_modules/minimist": { version: "1.2.5" },
      },
    }),
  });
  const key = cacheKey("npm", "minimist", "1.2.5");
  const fixture = fs.readFileSync(new URL("fixtures/osv-query-minimist-1.2.5.json", import.meta.url), "utf8");
  fs.mkdirSync(path.join(dir, ".cache", "dep-gate"), { recursive: true });
  fs.writeFileSync(path.join(dir, ".cache", "dep-gate", `${key}.json`), JSON.stringify({ fetchedAt: Date.now(), status: "ok", data: JSON.parse(fixture).vulns }));
  const r = run(["scan", ".", "--offline", "--no-color"], dir);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /GHSA-xvch-5gv4-984h/);
  assert.match(r.stdout, /CRITICAL/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("diff exits 1 when new critical findings were introduced", () => {
  const dir = tmp({});
  const mk = (findings, file) =>
    fs.writeFileSync(
      path.join(dir, file),
      JSON.stringify({ findings, stats: { lockfiles: 1, components: 1, queries: 1, cached: 0, unscanned: [], durationMs: 1 }, startedAt: "x", depGateVersion: "0.1.0" }),
    );
  mk([], "before.json");
  mk([{ id: "GHSA-new-new-new1", title: "boom", severity: "critical", file: "x", confidence: "confirmed" }], "after.json");
  const r = run(["diff", "before.json", "after.json"], dir);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /NEW \(1\)/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("allow requires reason and future expiry (usage errors exit 2)", () => {
  const dir = tmp({});
  const noReason = run(["allow", "GHSA-a-b-c"], dir);
  assert.equal(noReason.status, 2);
  assert.match(noReason.stderr, /--reason/);
  const past = run(["allow", "GHSA-a-b-c", "--reason", "x", "--expires", "2000-01-01"], dir);
  assert.equal(past.status, 2);
  assert.match(past.stderr, /future/);
  const ok = run(["allow", "GHSA-a-b-c", "--reason", "waived for demo", "--expires", "2030-01-01"], dir);
  assert.equal(ok.status, 0);
  const file = JSON.parse(fs.readFileSync(path.join(dir, ".dep-gate.allow.json"), "utf8"));
  assert.equal(file.entries[0].expires, "2030-01-01");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("init writes config files without overwriting", () => {
  const dir = tmp({});
  const r = run(["init", "."], dir);
  assert.equal(r.status, 0);
  assert.ok(fs.existsSync(path.join(dir, ".dep-gate.json")));
  assert.match(r.stdout, /CI snippet/);
  const r2 = run(["init", "."], dir);
  assert.match(r2.stderr, /already exists/);
  fs.rmSync(dir, { recursive: true, force: true });
});
