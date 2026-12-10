import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { queryOsv, cacheKey, toOsvEcosystem } from "../dist/index.js";

const minimistFixture = JSON.parse(readFileSync(new URL("fixtures/osv-query-minimist-1.2.5.json", import.meta.url), "utf8"));

function component(overrides = {}) {
  return { name: "minimist", version: "1.2.5", ecosystem: "npm", file: "package-lock.json", ...overrides };
}

function tmpDir(label) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `depgate-${label}-`));
  return dir;
}

test("queryOsv returns recorded fixture results through the injectable client", async () => {
  const calls = [];
  const client = {
    async postJson(url, body) {
      calls.push({ url, body });
      return { status: 200, json: minimistFixture };
    },
    async getJson() {
      return { status: 404, json: null };
    },
  };
  const outcomes = await queryOsv([component()], { client, offline: false, concurrency: 2 });
  assert.equal(outcomes.length, 1);
  assert.ok(outcomes[0].vulns.some((v) => v.id === "GHSA-xvch-5gv4-984h"));
  assert.equal(calls[0].url, "https://api.osv.dev/v1/query");
  assert.deepEqual(calls[0].body, { package: { name: "minimist", ecosystem: "npm" }, version: "1.2.5" });
});

test("disk cache: second call is served without HTTP; TTL expiry refetches", async () => {
  const cacheDir = tmpDir("cache");
  const opts = { cacheDir, ttlMs: 1000 };
  let hits = 0;
  const client = {
    async postJson() {
      hits++;
      return { status: 200, json: minimistFixture };
    },
    async getJson() {
      return { status: 404, json: null };
    },
  };
  const first = await queryOsv([component()], { client, offline: false, concurrency: 1, cache: opts });
  assert.equal(hits, 1);
  assert.equal(first[0].fromCache, false);
  const second = await queryOsv([component()], { client, offline: false, concurrency: 1, cache: opts });
  assert.equal(hits, 1, "cache hit must not issue HTTP");
  assert.equal(second[0].fromCache, true);
  assert.ok(second[0].vulns.length === first[0].vulns.length);
  // key is ecosystem/name/version scoped
  const other = await queryOsv([component({ name: "lodash" })], { client, offline: false, concurrency: 1, cache: opts });
  assert.equal(hits, 2, "different package => different cache key");
  assert.equal(other[0].fromCache, false);
  // TTL expiry
  opts.ttlMs = -1;
  await queryOsv([component()], { client, offline: false, concurrency: 1, cache: opts });
  assert.equal(hits, 3, "expired TTL => refetch");
  fs.rmSync(cacheDir, { recursive: true, force: true });
});

test("offline mode: cache miss reports failure instead of pretending clean", async () => {
  const client = {
    async postJson() {
      throw new Error("offline mode must never call HTTP");
    },
    async getJson() {
      throw new Error("offline mode must never call HTTP");
    },
  };
  const outcomes = await queryOsv([component()], { client, offline: true, concurrency: 1 });
  assert.equal(outcomes[0].failure, "offline-cache-miss");
  assert.equal(outcomes[0].vulns, undefined);
});

test("retries: 503 then 200 succeeds with backoff sleeps", async () => {
  const sleeps = [];
  let attempt = 0;
  const client = {
    async postJson() {
      attempt++;
      if (attempt < 3) return { status: 503, json: null };
      return { status: 200, json: minimistFixture };
    },
    async getJson() {
      return { status: 404, json: null };
    },
  };
  const outcomes = await queryOsv([component()], {
    client,
    offline: false,
    concurrency: 1,
    retries: 3,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    random: () => 0.5,
  });
  assert.equal(attempt, 3);
  assert.equal(sleeps.length, 2);
  assert.ok(sleeps[1] > sleeps[0], "exponential growth");
  assert.ok(outcomes[0].vulns.length >= 1);
});

test("retries exhausted => network failure outcome, not a throw", async () => {
  const client = {
    async postJson() {
      throw new Error("ECONNRESET");
    },
    async getJson() {
      return { status: 404, json: null };
    },
  };
  const outcomes = await queryOsv([component()], {
    client,
    offline: false,
    concurrency: 1,
    retries: 2,
    sleep: async () => {},
    random: () => 0,
  });
  assert.equal(outcomes[0].failure, "network-error");
});

test("non-retryable HTTP errors are surfaced as http-error", async () => {
  let calls = 0;
  const client = {
    async postJson() {
      calls++;
      return { status: 400, json: null };
    },
    async getJson() {
      return { status: 400, json: null };
    },
  };
  const outcomes = await queryOsv([component()], { client, offline: false, concurrency: 1, sleep: async () => {} });
  assert.equal(calls, 1, "400 must not be retried");
  assert.equal(outcomes[0].failure, "http-error");
});

test("bounded concurrency: at most N in-flight queries", async () => {
  let inFlight = 0;
  let maxInFlight = 0;
  const comps = Array.from({ length: 12 }, (_, i) => component({ name: `pkg${i}` }));
  const client = {
    async postJson() {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight--;
      return { status: 200, json: { vulns: [] } };
    },
    async getJson() {
      return { status: 404, json: null };
    },
  };
  await queryOsv(comps, { client, offline: false, concurrency: 3 });
  assert.ok(maxInFlight <= 3, `in-flight ${maxInFlight} must be <= 3`);
  assert.ok(maxInFlight >= 2, "should still run queries in parallel");
});

test("cacheKey differs across ecosystem/name/version", () => {
  const a = cacheKey("npm", "minimist", "1.2.5");
  assert.equal(a, cacheKey("npm", "minimist", "1.2.5"));
  assert.notEqual(a, cacheKey("PyPI", "minimist", "1.2.5"));
  assert.notEqual(a, cacheKey("npm", "minimist", "1.2.6"));
});

test("OSV wire names: Java is queried as Maven, others pass through", () => {
  assert.equal(toOsvEcosystem("Java"), "Maven");
  assert.equal(toOsvEcosystem("npm"), "npm");
  assert.equal(toOsvEcosystem("crates.io"), "crates.io");
  assert.equal(toOsvEcosystem("Go"), "Go");
});
