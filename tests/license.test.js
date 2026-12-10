import test from "node:test";
import assert from "node:assert/strict";
import { parseLicenseExpression, SPDX_LIST_VERSION, SPDX_LIST_DATE } from "../dist/index.js";

test("simple permissive ids classify", () => {
  assert.equal(parseLicenseExpression("MIT").classification, "permissive");
  assert.equal(parseLicenseExpression("Apache-2.0").classification, "permissive");
  assert.equal(parseLicenseExpression("BSD-3-Clause").classification, "permissive");
});

test("OR takes the least restrictive branch, AND the most restrictive", () => {
  assert.equal(parseLicenseExpression("(MIT OR Apache-2.0)").classification, "permissive");
  assert.equal(parseLicenseExpression("GPL-2.0-only OR MIT").classification, "permissive");
  assert.equal(parseLicenseExpression("MIT AND Apache-2.0").classification, "permissive");
  assert.equal(parseLicenseExpression("MIT AND GPL-2.0-only").classification, "copyleft");
});

test("WITH exceptions keep the base license class and are recorded", () => {
  const r = parseLicenseExpression("Apache-2.0 WITH LLVM-exception");
  assert.equal(r.ok, true);
  assert.equal(r.classification, "permissive");
  assert.deepEqual(r.exceptions, ["LLVM-exception"]);
  assert.deepEqual(r.terms.map((t) => t.id), ["Apache-2.0"]);
});

test("copyleft classes", () => {
  assert.equal(parseLicenseExpression("GPL-3.0-or-later").classification, "copyleft");
  assert.equal(parseLicenseExpression("AGPL-3.0-only").classification, "network-copyleft");
  assert.equal(parseLicenseExpression("MPL-2.0").classification, "weak-copyleft");
  assert.equal(parseLicenseExpression("LGPL-2.1-only").classification, "weak-copyleft");
});

test("unknown ids are review items, never clean", () => {
  const r = parseLicenseExpression("Some-Weird-License");
  assert.equal(r.classification, "unknown");
  const or = parseLicenseExpression("MIT OR Weird-Custom-1.0");
  // an OR alternative we cannot classify must not report permissive
  assert.equal(or.classification, "unknown");
  assert.equal(parseLicenseExpression("LicenseRef-Proprietary").classification, "unknown");
});

test("empty expression means no license declared", () => {
  const r = parseLicenseExpression("");
  assert.equal(r.ok, true);
  assert.equal(r.classification, "none");
});

test("malformed expressions fail closed as unknown", () => {
  const r = parseLicenseExpression("MIT OR");
  assert.equal(r.ok, false);
  assert.equal(r.classification, "unknown");
  const u = parseLicenseExpression("(MIT AND");
  assert.equal(u.ok, false);
});

test("legacy lowercase metadata (npm style) still classifies", () => {
  assert.equal(parseLicenseExpression("mit").classification, "permissive");
  assert.equal(parseLicenseExpression("Apache 2.0").classification, "unknown"); // malformed token → review, not pass
});

test("SPDX table is versioned and cited", () => {
  assert.match(SPDX_LIST_VERSION, /^\d+\.\d+$/);
  assert.match(SPDX_LIST_DATE, /^\d{4}-\d{2}-\d{2}$/);
});
