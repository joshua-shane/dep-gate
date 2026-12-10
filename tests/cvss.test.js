import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseCvssVector, roundup } from "../dist/cvss.js";

// Reference vectors with hand-verified spec arithmetic; 9.8 and 10.0 also
// match NVD published scores for CVE-2021-44906 and CVE-2021-44228.
const CASES = [
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"],
  ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"],
  ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"],
  ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "high"],
  ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L", 6.3, "medium"],
  ["CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.9, "low"],
];

test("CVSS v3.1 base scores match reference values", () => {
  for (const [vector, expected, band] of CASES) {
    const got = parseCvssVector(vector);
    assert.ok(got, `parsed ${vector}`);
    assert.equal(got.score, expected, `${vector} → expected ${expected}, got ${got.score}`);
    assert.equal(got.severityBand, band);
  }
});

test("roundup is smallest 1-decimal value >= input", () => {
  assert.equal(roundup(4.0), 4.0);
  assert.equal(roundup(4.02), 4.1);
  assert.equal(roundup(2.399999), 2.4);
});

test("invalid or out-of-scope vectors return undefined", () => {
  assert.equal(parseCvssVector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), undefined);
  assert.equal(parseCvssVector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), undefined);
  assert.equal(parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H"), undefined);
  assert.equal(parseCvssVector("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), undefined);
  assert.equal(parseCvssVector("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), undefined);
});

test("recorded OSV fixture (GHSA-xvch-5gv4-984h) recomputes to published 9.8", () => {
  const fixture = JSON.parse(readFileSync(new URL("fixtures/osv-query-minimist-1.2.5.json", import.meta.url), "utf8"));
  const vuln = fixture.vulns.find((v) => v.id === "GHSA-xvch-5gv4-984h");
  const vector = vuln.severity.find((s) => s.type === "CVSS_V3").score;
  assert.equal(vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
  assert.equal(parseCvssVector(vector).score, 9.8);
});
