import test from "node:test";
import assert from "node:assert/strict";
import {
  parseNpmLock,
  parseYarnLock,
  parsePnpmLock,
  parseRequirements,
  parsePoetryLock,
  parsePipfileLock,
  parsePom,
  parseGradle,
  parseGo,
  parseCargoLock,
  parseComposerLock,
  parseGemfileLock,
} from "../dist/index.js";

function find(components, name, version) {
  return components.find((c) => c.name === name && c.version === version);
}

test("npm package-lock v3: packages map, direct vs transitive, line numbers", () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { name: "app", dependencies: { a: "^1.0.0", b: "2.0.0" } },
      "node_modules/a": { version: "1.2.3", resolved: "https://registry.npmjs.org/a/-/a-1.2.3.tgz", integrity: "sha512-AAA=", dependencies: { c: "3.0.0" } },
      "node_modules/a/node_modules/c": { version: "3.0.0", integrity: "sha512-CCC=" },
      "node_modules/b": { version: "2.0.0" },
      "node_modules/devonly": { version: "9.9.9", dev: true },
    },
  });
  const r = parseNpmLock(lock, "package-lock.json", { dependencies: { a: "^1.0.0", b: "2.0.0" } });
  assert.equal(r.components.length, 4);
  const a = find(r.components, "a", "1.2.3");
  assert.equal(a.direct, true);
  assert.equal(a.hashes[0], "sha512-AAA=");
  assert.equal(a.resolveUrl, "https://registry.npmjs.org/a/-/a-1.2.3.tgz");
  assert.ok(a.line > 0);
  assert.equal(find(r.components, "c", "3.0.0").direct, false);
  assert.equal(find(r.components, "devonly", "9.9.9").direct, false);
});

test("npm package-lock v1: legacy dependencies map still parsed", () => {
  const lock = JSON.stringify({
    lockfileVersion: 1,
    dependencies: {
      leftpad: { version: "1.3.0", resolved: "https://registry.npmjs.org/leftpad/-/leftpad-1.3.0.tgz", integrity: "sha1-XYZ=" },
    },
  });
  const r = parseNpmLock(lock, "npm-shrinkwrap.json", { dependencies: { leftpad: "1.3.0" } });
  assert.equal(r.components[0].name, "leftpad");
  assert.equal(r.components[0].direct, true);
  assert.equal(r.components[0].ecosystem, "npm");
});

test("npm lock: malformed JSON is counted, never dropped", () => {
  const r = parseNpmLock("{not json", "package-lock.json");
  assert.equal(r.components.length, 0);
  assert.equal(r.skipped[0].reason, "parse-skipped");
});

test("yarn classic: descriptors, version/resolved/integrity", () => {
  const lock = `# yarn lockfile v1

"@scope/util@^1.0.0", util@^1.0.0:
  version "1.9.0"
  resolved "https://registry.yarnpkg.com/util/-/util-1.9.0.tgz#abc"
  integrity sha512-UTIL=

minimist@1.2.5:
  version "1.2.5"
  resolved "https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz"
  integrity sha512-MINI=
`;
  const r = parseYarnLock(lock, "yarn.lock", { minimist: "1.2.5" });
  const mini = find(r.components, "minimist", "1.2.5");
  assert.ok(mini, "minimist parsed");
  assert.equal(mini.direct, true);
  assert.equal(mini.hashes[0], "sha512-MINI=");
  const scoped = find(r.components, "@scope/util", "1.9.0");
  assert.ok(scoped, "scoped descriptor parsed");
  assert.equal(scoped.direct, false);
});

test("yarn berry: YAML body with resolution/checksum", () => {
  const lock = `__metadata:
  version: 6
  cacheKey: 8

"minimist@npm:1.2.5":
  version: 1.2.5
  resolution: "minimist@npm:1.2.5"
  checksum: 10c0/deadbeef
  languageName: node

"lodash@npm:^4.17.20":
  version: 4.17.20
  resolution: "lodash@npm:4.17.20"
  checksum: 10c0/cafe
`;
  const r = parseYarnLock(lock, "yarn.lock", { lodash: "^4.17.20" });
  assert.equal(r.components.length, 2);
  const l = find(r.components, "lodash", "4.17.20");
  assert.equal(l.direct, true);
  assert.equal(l.resolveUrl, "lodash@npm:4.17.20");
});

test("pnpm lock v6: importers, packages+snapshots", () => {
  const lock = `lockfileVersion: '6.0'

importers:
  .:
    dependencies:
      minimist:
        specifier: 1.2.5
        version: 1.2.5

packages:
  /minimist@1.2.5:
    resolution: {integrity: sha512-MINI=}
    dev: false
  /lodash@4.17.20:
    resolution: {integrity: sha512-LO=}

snapshots:
  /minimist@1.2.5: {}
  /lodash@4.17.20: {}
`;
  const r = parsePnpmLock(lock, "pnpm-lock.yaml");
  assert.equal(r.components.length, 2);
  const m = find(r.components, "minimist", "1.2.5");
  assert.equal(m.direct, true);
  assert.equal(m.hashes[0], "sha512-MINI=");
  assert.equal(find(r.components, "lodash", "4.17.20").direct, false);
});

test("pnpm lock v5.4: slash-style keys and specifiers", () => {
  const lock = `lockfileVersion: 5.4

specifiers:
  nanoid: ^3.1.20

packages:
  /nanoid/3.1.20:
    resolution: {integrity: sha512-NANO=}
    dev: false
`;
  const r = parsePnpmLock(lock, "pnpm-lock.yaml");
  assert.equal(r.components[0].name, "nanoid");
  assert.equal(r.components[0].version, "3.1.20");
  assert.equal(r.components[0].direct, true);
});

test("pnpm lock unknown version is counted as skipped", () => {
  const r = parsePnpmLock("lockfileVersion: '9.0'\nimporters: {}\n", "pnpm-lock.yaml");
  assert.equal(r.skipped.length, 1);
  assert.match(r.skipped[0].name, /lockfileVersion 9/);
});

test("requirements.txt: pins, extras, markers, hashes, ranges and editables counted", () => {
  const req = `# comment
django==2.2.24
jinja2==2.11.2 ; python_version >= "3.6"
celery[redis]>=4.4,<5.0
requests==2.19.1 \\
    --hash=sha256:63b52e3c86649d05f1838b4261d1fa6b6e44dc6a8420cbb437c891b7ea8ad707
-e git+https://github.com/org/svc.git#egg=svc
flask
`;
  const r = parseRequirements(req, "requirements.txt");
  const names = r.components.map((c) => c.name).sort();
  assert.deepEqual(names, ["django", "jinja2", "requests"]);
  const req1 = find(r.components, "requests", "2.19.1");
  assert.equal(req1.line, 5); // continuation lines attribute to the pin's first line
  assert.deepEqual(req1.hashes, ["sha256:63b52e3c86649d05f1838b4261d1fa6b6e44dc6a8420cbb437c891b7ea8ad707"]);
  assert.equal(find(r.components, "jinja2", "2.11.2").declaredRange.includes("python_version"), true);
  const skippedNames = r.skipped.map((s) => s.name);
  assert.deepEqual(skippedNames.sort(), ["celery", "flask", "svc"]);
});

test("poetry.lock: package array + pyproject direct classification", () => {
  const lock = `[[package]]
category = "main"
name = "requests"
version = "2.19.1"

[package.dependencies]
urllib3 = ">=1.21.1,<1.24"

[[package]]
category = "main"
name = "urllib3"
version = "1.24.1"
`;
  const r = parsePoetryLock(lock, "poetry.lock", new Set(["requests"]));
  assert.equal(find(r.components, "requests", "2.19.1").direct, true);
  assert.equal(find(r.components, "urllib3", "1.24.1").direct, false);
});

test("Pipfile.lock: == pins parsed, vcs entries counted", () => {
  const lock = JSON.stringify({
    _meta: {},
    default: {
      requests: { version: "==2.19.1", _hash: "sha256:aaa" },
      mypkg: { version: "", _editable: true },
    },
    develop: { pytest: { version: "==4.6.5" } },
  });
  const r = parsePipfileLock(lock, "Pipfile.lock");
  assert.equal(r.components.length, 2);
  assert.equal(r.components[0].hashes[0], "sha256:aaa");
  assert.equal(r.skipped[0].reason, "unresolved-version");
});

test("pom.xml: property interpolation, dependencyManagement, ranges counted", () => {
  const xml = `<?xml version="1.0"?>
<project>
  <properties>
    <log4j2.version>2.14.1</log4j2.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-text</artifactId>
        <version>1.9</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>\${log4j2.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>[4.0,5.0)</version>
    </dependency>
  </dependencies>
</project>`;
  const r = parsePom(xml, "pom.xml");
  const names = r.components.map((c) => c.name).sort();
  assert.deepEqual(names, ["org.apache.commons:commons-text", "org.apache.logging.log4j:log4j-core"]);
  assert.ok(find(r.components, "org.apache.logging.log4j:log4j-core", "2.14.1"), "property-interpolated version");
  assert.ok(find(r.components, "org.apache.commons:commons-text", "1.9"), "managed version inherited");
  assert.equal(r.skipped[0].reason, "dynamic-version");
});

test("build.gradle: literal coordinates parsed, dynamic and property refs counted", () => {
  const gradle = `plugins { id 'java' }
dependencies {
    implementation "org.apache.logging.log4j:log4j-core:2.14.1"
    api('com.fasterxml.jackson.core:jackson-databind:2.9.10')
    implementation "commons-collections:commons-collections:3.2.+"
    implementation "org.example:prop-ref:\${libs.versions.foo.get()}"
    // implementation "commented.out:dep:1.0"
}
`;
  const r = parseGradle(gradle, "build.gradle");
  assert.deepEqual(r.components.map((c) => c.name).sort(), [
    "com.fasterxml.jackson.core:jackson-databind",
    "org.apache.logging.log4j:log4j-core",
  ]);
  const reasons = r.skipped.map((s) => s.reason).sort();
  assert.deepEqual(reasons, ["dynamic-version", "unresolved-version"]);
});

test("go.mod + go.sum: indirect marker, pseudo-version passthrough, sum cross-check", () => {
  const mod = `module example.com/x

go 1.20

require (
	golang.org/x/text v0.3.3
	golang.org/x/net v0.0.0-20200226121028-0de0cce0169b
	github.com/miekg/dns v1.1.25 // indirect
	github.com/missing/fromsum v1.0.0
)
`;
  const sum = `golang.org/x/text v0.3.3 h1:cokOdA+Jmi5PJGXLlLllQSgYigAEfHXJAERHVMaCc2k=
golang.org/x/text v0.3.3/go.mod h1:5Zoc/QRtKVWzQhOtBMvqHzDpF6irO9z98xDceosuGiQ=
golang.org/x/net v0.0.0-20200226121028-0de0cce0169b h1:toMV0FkPnmnRlp6mZ9BikR+5xB5df3MnrTNR6x3SAbI=
github.com/miekg/dns v1.1.25 h1:2DQOCeTK2UKmmSD6vTCwZcHXuzkdUHqBdNm7kFtB7EY=
`;
  const r = parseGo(mod, "go.mod", sum);
  assert.equal(r.components.length, 3);
  const net = find(r.components, "golang.org/x/net", "v0.0.0-20200226121028-0de0cce0169b");
  assert.equal(net.direct, true);
  assert.equal(find(r.components, "github.com/miekg/dns", "v1.1.25").direct, false);
  assert.ok(find(r.components, "golang.org/x/text", "v0.3.3").hashes.some((h) => h.startsWith("h1:")));
  assert.equal(r.skipped[0].name, "github.com/missing/fromsum");
  assert.equal(r.skipped[0].reason, "unresolved-version");
});

test("Cargo.lock: registry pins, git sources counted, path members counted", () => {
  const lock = `version = 3

[[package]]
name = "chrono"
version = "0.4.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1e8b1e4e0e2b0dc2d277503fc2e9de79e3b13e53c1e713b5ab6a122dfc9e2b39"

[[package]]
name = "local-helper"
version = "0.1.0"

[[package]]
name = "forked-thing"
version = "0.2.0"
source = "git+https://github.com/example/forked#abcdef"
`;
  const r = parseCargoLock(lock, "Cargo.lock", new Set(["chrono"]));
  assert.equal(r.components.length, 1);
  assert.equal(r.components[0].direct, true);
  assert.equal(r.components[0].hashes[0].length, 64);
  assert.deepEqual(r.skipped.map((s) => s.reason).sort(), ["dynamic-version", "parse-skipped"]);
});

test("composer.lock: license carried onto components, odd versions counted", () => {
  const lock = JSON.stringify({
    packages: [
      { name: "monolog/monolog", version: "1.25.1", license: "MIT", dist: { shasum: "abc123", url: "https://api.github.com/repos/Seldaek/monolog/zipball/v1.25.1" } },
      { name: "special/pkg", version: "dev-main", license: ["MIT", "GPL-2.0-or-later"] },
    ],
    "packages-dev": [{ name: "phpunit/phpunit", version: "8.5.0" }],
  });
  const r = parseComposerLock(lock, "composer.lock", new Set(["monolog/monolog"]));
  assert.equal(r.components.length, 2);
  const m = find(r.components, "monolog/monolog", "1.25.1");
  assert.equal(m.license, "MIT");
  assert.equal(m.direct, true);
  assert.equal(r.skipped[0].reason, "dynamic-version");
});

test("Gemfile.lock: GEM specs parsed, GIT gems counted, DEPENDENCIES direct", () => {
  const lock = `GEM
  remote: https://rubygems.org/
  specs:
    rack (1.6.0)
    mustermann (1.0.0)

GIT
  remote: https://github.com/sinatra/sinatra.git
  revision: abc
  specs:
    sinatra (2.0.0)

PLATFORMS
  ruby

DEPENDENCIES
  rack (~> 1.6)
  sinatra!
`;
  const r = parseGemfileLock(lock, "Gemfile.lock");
  assert.equal(r.components.length, 2);
  assert.equal(find(r.components, "rack", "1.6.0").direct, true);
  assert.equal(find(r.components, "mustermann", "1.0.0").direct, false);
  assert.equal(r.skipped[0].name, "sinatra");
  assert.equal(r.skipped[0].reason, "dynamic-version");
});
