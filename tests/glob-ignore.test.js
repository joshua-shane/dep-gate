/**
 * Ignore-glob semantics.
 *
 * Regression: a `**` branch emitted the separator that the following segment also
 * emitted, so a double-star prefix compiled to a regex requiring two slashes and
 * matched nothing at any depth. Every pattern of that shape — including the
 * double-star fixtures entry that `dep-gate init` writes into .dep-gate.json —
 * silently excluded nothing.
 *
 * Note for future edits: never write a double-star followed by a slash inside this
 * block comment, because it terminates the comment.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawnSync } from "node:child_process";
import { globToMatcher, detectLockfiles } from "../dist/index.js";

const ROOT = path.resolve();
const CLI = path.join(ROOT, "dist", "cli.js");

const tmps = [];
function tmp() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "dep-gate-glob-"));
  tmps.push(d);
  return d;
}
process.on("exit", () =>
  tmps.forEach((d) => fs.rmSync(d, { recursive: true, force: true, maxRetries: 3 }))
);

test("** matches zero directories as well as many", () => {
  assert.equal(globToMatcher("**/package-lock.json")("package-lock.json"), true, "top level");
  assert.equal(globToMatcher("**/package-lock.json")("pkg/package-lock.json"), true, "depth 1");
  assert.equal(globToMatcher("**/package-lock.json")("a/b/c/package-lock.json"), true, "depth 3");
  assert.equal(globToMatcher("**/fixtures/**")("fixtures/x.js"), true, "leading dir");
  assert.equal(globToMatcher("**/fixtures/**")("a/fixtures/x.js"), true, "nested dir");
});

test("** in the middle spans separators", () => {
  assert.equal(globToMatcher("a/**/b")("a/b"), true, "zero intervening dirs");
  assert.equal(globToMatcher("a/**/b")("a/x/y/b"), true, "several intervening dirs");
  assert.equal(globToMatcher("a/**/b")("a/x/other/b"), true, "** spans any dir names");
  assert.equal(globToMatcher("a/**/b")("a/x/other"), false, "final segment must match");
  assert.equal(globToMatcher("a/**/b")("z/x/b"), false, "leading segment must match");
});

test("trailing /** covers the directory itself and its contents", () => {
  assert.equal(globToMatcher("vendor/**")("vendor"), true);
  assert.equal(globToMatcher("vendor/**")("vendor/a/b/pnpm-lock.yaml"), true);
});

test("single * never crosses a path separator", () => {
  assert.equal(globToMatcher("*.lock")("yarn.lock"), true);
  assert.equal(globToMatcher("*.lock")("sub/yarn.lock"), false);
  assert.equal(globToMatcher("src/*.ts")("src/sub/a.ts"), false);
});

test("matchers stay anchored and do not over-match names", () => {
  // Over-matching is the dangerous direction: it hides a lockfile from the gate.
  assert.equal(globToMatcher("vendor/**")("vendorish/a"), false);
  assert.equal(globToMatcher("package.json")("other/package.json"), false);
  assert.equal(globToMatcher("**/build/**")("mybuild/x"), false);
  assert.equal(globToMatcher("Cargo.lock")("Cargo.lock.bak"), false);
});

test("a bare ** ignores everything", () => {
  assert.equal(globToMatcher("**")("anything/at/all"), true);
});

test("detectLockfiles honours an ignore glob at any depth", async () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, "app"), { recursive: true });
  fs.mkdirSync(path.join(dir, "vendor", "lib"), { recursive: true });
  fs.writeFileSync(path.join(dir, "app", "package-lock.json"), "{}", "utf8");
  fs.writeFileSync(path.join(dir, "vendor", "lib", "yarn.lock"), "", "utf8");

  const all = await detectLockfiles(dir, []);
  assert.deepEqual(all.map((c) => c.relPath).sort(), ["app/package-lock.json", "vendor/lib/yarn.lock"]);

  const kept = await detectLockfiles(dir, ["**/yarn.lock"]);
  assert.deepEqual(kept.map((c) => c.relPath), ["app/package-lock.json"]);
});

test("CLI: --ignore removes the lockfile it names", () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "package-lock.json"), '{"lockfileVersion":3}', "utf8");

  const without = spawnSync(process.execPath, [CLI, "scan", dir, "--offline"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.match(without.stdout + without.stderr, /1 lockfile\(s\)/, "fixture precondition");

  const withIt = spawnSync(
    process.execPath,
    [CLI, "scan", dir, "--offline", "--ignore", "**/package-lock.json"],
    { cwd: ROOT, encoding: "utf8" }
  );
  assert.match(withIt.stdout + withIt.stderr, /no supported lockfiles found/, "--ignore must take effect");
});

test("CLI: config ignore applies whether or not a path is named", () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, "vendor"), { recursive: true });
  fs.writeFileSync(path.join(dir, "vendor", "yarn.lock"), "", "utf8");

  const unconfigured = spawnSync(process.execPath, [CLI, "scan", dir, "--offline"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.match(unconfigured.stdout + unconfigured.stderr, /1 lockfile\(s\)/, "precondition");

  fs.writeFileSync(path.join(dir, ".dep-gate.json"), JSON.stringify({ ignore: ["vendor/**"] }), "utf8");

  // The scanned directory's config used to be read only when no path was given,
  // so `scan <dir>` and a bare `scan` in the same repo disagreed.
  const byPath = spawnSync(process.execPath, [CLI, "scan", dir, "--offline"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.match(byPath.stdout + byPath.stderr, /no supported lockfiles found/, "explicit path must honour config ignore");

  const byCwd = spawnSync(process.execPath, [CLI, "scan", "--offline"], { cwd: dir, encoding: "utf8" });
  assert.equal(
    /no supported lockfiles found/.test(byCwd.stdout + byCwd.stderr),
    /no supported lockfiles found/.test(byPath.stdout + byPath.stderr),
    "both invocations must reach the same conclusion"
  );
});
