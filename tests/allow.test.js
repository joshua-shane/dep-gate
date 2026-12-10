import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { applyAllowlist, addAllowEntry, loadAllowlist } from "../dist/index.js";

const NOW = new Date("2026-06-15T12:00:00Z");

function finding(overrides = {}) {
  return {
    id: "GHSA-test-0000-0001",
    title: "Test advisory",
    severity: "critical",
    file: "package-lock.json",
    confidence: "confirmed",
    package: "minimist",
    ecosystem: "npm",
    installedVersion: "1.2.5",
    aliases: ["CVE-2099-0001"],
    ...overrides,
  };
}

test("active waiver suppresses the finding", () => {
  const r = applyAllowlist([finding()], [{ id: "GHSA-test-0000-0001", reason: "not reachable", expires: "2026-12-31" }], NOW);
  assert.equal(r.kept.length, 0);
  assert.equal(r.expired.length, 0);
});

test("expired entry does NOT waive and is itself reported", () => {
  const r = applyAllowlist([finding()], [{ id: "GHSA-test-0000-0001", reason: "waived", expires: "2026-01-01" }], NOW);
  assert.equal(r.kept.length, 1, "expired waiver must not suppress");
  assert.equal(r.expired.length, 1);
  assert.equal(r.expiredFindings.length, 1);
  assert.equal(r.expiredFindings[0].id, "allowlist-expired");
  assert.equal(r.expiredFindings[0].severity, "medium");
  assert.match(r.expiredFindings[0].title, /expired on 2026-01-01/);
});

test("expired entries are reported even when nothing currently matches", () => {
  const r = applyAllowlist([], [{ id: "GHSA-gone-gone-gone", reason: "old", expires: "2020-01-01" }], NOW);
  assert.equal(r.expiredFindings.length, 1);
});

test("CVE alias matches the finding; package narrows the waiver", () => {
  const byAlias = applyAllowlist([finding()], [{ id: "cve-2099-0001", reason: "x", expires: "2027-01-01" }], NOW);
  assert.equal(byAlias.kept.length, 0);
  const wrongPkg = applyAllowlist([finding()], [{ id: "GHSA-test-0000-0001", package: "lodash", reason: "x", expires: "2027-01-01" }], NOW);
  assert.equal(wrongPkg.kept.length, 1, "package mismatch must not waive");
});

test("entries without reason or expiry are refused at load time", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "depgate-allow-"));
  const file = path.join(dir, ".dep-gate.allow.json");
  fs.writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      entries: [
        { id: "GHSA-a", expires: "2027-01-01" }, // no reason
        { id: "GHSA-b", reason: "fine" }, // no expiry
        { id: "GHSA-c", reason: "ok", expires: "2027-01-01" },
      ],
    }),
  );
  const { file: loaded, problems } = loadAllowlist(file);
  assert.equal(loaded.entries.length, 1);
  assert.equal(loaded.entries[0].id, "GHSA-c");
  assert.equal(problems.length, 2);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("addAllowEntry replaces an entry for the same id+package", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "depgate-allow2-"));
  const file = path.join(dir, ".dep-gate.allow.json");
  addAllowEntry(file, { id: "GHSA-x", reason: "first", expires: "2027-01-01" });
  addAllowEntry(file, { id: "GHSA-x", reason: "second", expires: "2028-01-01" });
  const { file: loaded } = loadAllowlist(file);
  assert.equal(loaded.entries.length, 1);
  assert.equal(loaded.entries[0].reason, "second");
  fs.rmSync(dir, { recursive: true, force: true });
});
