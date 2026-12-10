import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";

// Self-defense: dep-gate must never commit credential-shaped literals, and the
// regex lessons learned in sibling repos must be enforced by tests.

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (["node_modules", "dist", ".cache", ".git"].includes(e.name)) continue;
      walk(abs, out);
    } else out.push(abs);
  }
  return out;
}

const ROOT = path.resolve(new URL("..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));

test("no credential-shaped literals anywhere in tracked sources or fixtures", () => {
  const patterns = [/ghp_[A-Za-z0-9]{20,}/, /AKIA[0-9A-Z]{16}/, /sk_live_[A-Za-z0-9]{20,}/, /-----BEGIN [A-Z ]*PRIVATE KEY-----/, /xox[bpars]-[A-Za-z0-9-]{20,}/];
  const files = [
    ...walk(path.join(ROOT, "src")),
    ...walk(path.join(ROOT, "tests")),
    ...walk(path.join(ROOT, "examples")),
  ];
  const readme = path.join(ROOT, "README.md");
  if (fs.existsSync(readme)) files.push(readme);
  for (const file of files) {
    const content = fs.readFileSync(file, "utf8");
    for (const re of patterns) {
      re.lastIndex = 0;
      assert.equal(re.test(content), false, `${path.relative(ROOT, file)} matches ${re}`);
    }
  }
});

test("code never assumes RegExpExecArray.groups without declaring named groups", () => {
  const srcFiles = walk(path.join(ROOT, "src")).filter((f) => f.endsWith(".ts"));
  for (const file of srcFiles) {
    const content = fs.readFileSync(file, "utf8");
    if (content.includes(".groups")) {
      assert.ok(content.includes("(?<"), `${file} uses exec.groups but declares no named groups`);
    }
  }
  assert.ok(srcFiles.length >= 10);
});

test("package.json bin points at the built CLI with a shebang", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.bin["dep-gate"], "dist/cli.js");
  const cli = fs.readFileSync(path.join(ROOT, "src", "cli.ts"), "utf8");
  assert.ok(cli.startsWith("#!/usr/bin/env node"));
});
