import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { runScan } from "../dist/index.js";

const minimistFixture = JSON.parse(readFix("osv-query-minimist-1.2.5.json"));
const requestsFixture = JSON.parse(readFix("osv-query-requests-2.19.1.json"));
const npmMeta = JSON.parse(readFix("npm-registry-minimist-1.2.5.json"));

function readFix(name) {
  return fs.readFileSync(new URL("fixtures/" + name, import.meta.url), "utf8");
}

function offlineClient() {
  return {
    async postJson(url, body) {
      const p = body.package ?? {};
      if (p.name === "minimist") return { status: 200, json: minimistFixture };
      if (p.name === "requests") return { status: 200, json: requestsFixture };
      return { status: 200, json: { vulns: [] } };
    },
    async getJson(url) {
      if (url.includes("registry.npmjs.org/minimist/1.2.5")) return { status: 200, json: npmMeta };
      return { status: 404, json: null };
    },
  };
}

function baseConfig(overrides = {}) {
  return {
    failOn: "high",
    maxCvss: undefined,
    ignore: ["node_modules/**"],
    offline: false,
    cacheTtlHours: 24,
    allowFile: ".dep-gate.allow.json",
    concurrency: 4,
    licenses: false,
    ...overrides,
  };
}

function tmpProject(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "depgate-engine-"));
  for (const [name, content] of Object.entries(files)) {
    const abs = path.join(dir, name);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return dir;
}

const NPM_LOCK = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    "": { name: "app", dependencies: { minimist: "1.2.5" } },
    "node_modules/minimist": {
      version: "1.2.5",
      resolved: "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz",
      integrity: "sha512-MINI=",
    },
  },
});

test("end-to-end scan produces genuine critical findings from recorded advisories", async () => {
  const dir = tmpProject({ "package-lock.json": NPM_LOCK });
  const result = await runScan({
    rootDir: dir,
    candidates: [{ absPath: path.join(dir, "package-lock.json"), relPath: "package-lock.json", kind: "package-lock.json" }],
    config: baseConfig(),
    client: offlineClient(),
    now: new Date("2026-06-15T12:00:00Z"),
  });
  const crit = result.findings.filter((f) => f.severity === "critical");
  assert.ok(crit.length >= 1, "expected at least one critical minimist finding");
  const f = crit[0];
  assert.equal(f.package, "minimist");
  assert.equal(f.ecosystem, "npm");
  assert.equal(f.installedVersion, "1.2.5");
  assert.ok(f.aliases.includes("CVE-2021-44906"));
  assert.equal(f.cvss.score, 9.8);
  assert.ok(f.cvss.vector.startsWith("CVSS:3.1/"));
  assert.equal(f.direct, true);
  assert.equal(f.breakingFix, false, "1.2.5 -> 1.2.6 stays in major 1");
  assert.ok(f.fixedVersions.some((x) => x.version === "1.2.6"));
  assert.equal(f.file, "package-lock.json");
  assert.ok(f.referenceUrl.length > 10);
  assert.ok(/Upgrade minimist to 1\.2\.6/.test(f.remediation));
  assert.equal(result.stats.unscanned.length, 0);
  assert.equal(result.stats.components, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("unpinned requirements entries land in stats.unscanned, not silently dropped", async () => {
  const dir = tmpProject({ "requirements.txt": "requests==2.19.1\nflask>=2.0\n-e git+https://github.com/o/x.git#egg=x\n" });
  const result = await runScan({
    rootDir: dir,
    candidates: [{ absPath: path.join(dir, "requirements.txt"), relPath: "requirements.txt", kind: "requirements.txt" }],
    config: baseConfig(),
    client: offlineClient(),
  });
  const names = result.stats.unscanned.map((u) => u.name).sort();
  assert.deepEqual(names, ["flask", "x"]);
  assert.ok(result.findings.some((f) => f.package === "requests"));
  fs.rmSync(dir, { recursive: true, force: true });
});

test("offline mode with empty cache: zero findings but every component UNSCANNED", async () => {
  const dir = tmpProject({ "package-lock.json": NPM_LOCK });
  const result = await runScan({
    rootDir: dir,
    candidates: [{ absPath: path.join(dir, "package-lock.json"), relPath: "package-lock.json", kind: "package-lock.json" }],
    config: baseConfig({ offline: true, cacheTtlHours: 24 }),
    client: {
      async postJson() {
        throw new Error("no network in offline mode");
      },
      async getJson() {
        throw new Error("no network in offline mode");
      },
    },
  });
  assert.equal(result.findings.length, 0);
  assert.equal(result.stats.unscanned.length, 1);
  assert.equal(result.stats.unscanned[0].reason, "offline-cache-miss");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("scan honors the project allowlist file and reports expired entries", async () => {
  const dir = tmpProject({
    "package-lock.json": NPM_LOCK,
    ".dep-gate.allow.json": JSON.stringify({
      version: 1,
      entries: [{ id: "GHSA-xvch-5gv4-984h", package: "minimist", reason: "demo", expires: "2024-01-01" }],
    }),
  });
  const result = await runScan({
    rootDir: dir,
    candidates: [{ absPath: path.join(dir, "package-lock.json"), relPath: "package-lock.json", kind: "package-lock.json" }],
    config: baseConfig(),
    client: offlineClient(),
    now: new Date("2026-06-15T12:00:00Z"),
  });
  assert.ok(result.findings.some((f) => f.id === "GHSA-xvch-5gv4-984h"), "expired waiver must not hide the advisory");
  assert.ok(result.findings.some((f) => f.id === "allowlist-expired"));
  fs.rmSync(dir, { recursive: true, force: true });
});

test("composer lockfile-carried AGPL license becomes a network-copyleft finding", async () => {
  const dir = tmpProject({
    "composer.lock": JSON.stringify({
      packages: [{ name: "copy/agpl-pkg", version: "1.0.0", license: "AGPL-3.0-only" }],
    }),
  });
  const result = await runScan({
    rootDir: dir,
    candidates: [{ absPath: path.join(dir, "composer.lock"), relPath: "composer.lock", kind: "composer.lock" }],
    config: baseConfig({ licenses: true }),
    client: {
      async postJson() {
        return { status: 200, json: { vulns: [] } };
      },
      async getJson() {
        return { status: 404, json: null };
      },
    },
  });
  const lic = result.findings.find((f) => f.id === "license-network-copyleft");
  assert.ok(lic, "expected a license-network-copyleft finding");
  assert.match(lic.title, /AGPL-3.0-only/);
  assert.equal(lic.severity, "high");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("sarif and markdown rendering of a recorded scan", async () => {
  const { toSarif, formatMarkdown } = await import("../dist/index.js");
  const dir = tmpProject({ "package-lock.json": NPM_LOCK });
  const result = await runScan({
    rootDir: dir,
    candidates: [{ absPath: path.join(dir, "package-lock.json"), relPath: "package-lock.json", kind: "package-lock.json" }],
    config: baseConfig(),
    client: offlineClient(),
  });
  const sarif = JSON.parse(toSarif(result));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "dep-gate");
  const critResult = sarif.runs[0].results.find((r) => r.level === "error");
  assert.ok(critResult);
  assert.ok(critResult.locations[0].physicalLocation.artifactLocation.uri.includes("package-lock.json"));
  assert.ok(critResult.locations[0].physicalLocation.region.startLine >= 1);
  const rule = sarif.runs[0].tool.driver.rules.find((r) => r.id === critResult.ruleId);
  assert.ok(Number(rule.properties["security-severity"]) >= 9, "critical rule must carry high security-severity for GitHub");
  const md = formatMarkdown(result);
  assert.ok(md.includes("| Severity | Advisory |"));
  assert.ok(md.includes("GHSA-xvch-5gv4-984h"));
  fs.rmSync(dir, { recursive: true, force: true });
});
