/**
 * Library entry: the CLI, config, engine and formatters are importable so
 * downstream tools (and the sibling CLIs) can reuse the finding schema.
 * dep-gate has zero runtime dependencies by design.
 */
export * from "./types.js";
export { runScan, buildVulnFinding } from "./engine.js";
export { loadConfig } from "./config.js";
export { formatTable, formatJson, formatMarkdown, toSarif } from "./formatters.js";
export { parseCvssVector, roundup } from "./cvss.js";
export { parseLicenseExpression, SPDX_CLASSES, SPDX_LIST_VERSION, SPDX_LIST_DATE } from "./licenses.js";
export { queryOsv, explainVuln, cacheKey, toOsvEcosystem, type HttpClient, type QueryOutcome } from "./osv.js";
export { detectLockfiles, globToMatcher } from "./parsers/detect.js";
export { parseNpmLock, parseNpmManifest } from "./parsers/npm.js";
export { parseYarnLock, splitDescriptor } from "./parsers/yarn.js";
export { parsePnpmLock, splitPnpmKey } from "./parsers/pnpm.js";
export { parseRequirements } from "./parsers/requirements.js";
export { parsePoetryLock, poetryDeclaredNames } from "./parsers/poetry.js";
export { parsePipfileLock } from "./parsers/pipenv.js";
export { parsePom } from "./parsers/maven.js";
export { parseGradle } from "./parsers/gradle.js";
export { parseGo } from "./parsers/go.js";
export { parseCargoLock, cargoDeclaredNames } from "./parsers/cargo.js";
export { parseComposerLock, composerDeclaredNames } from "./parsers/composer.js";
export { parseGemfileLock } from "./parsers/gem.js";
export { parseYamlSubset, parseTomlSubset } from "./mini.js";
export { parseSemver, semverLt, fixWithinMajor, rangeSatisfied } from "./semver.js";
export { applyAllowlist, addAllowEntry, loadAllowlist } from "./allow.js";
export { diffScans, loadScanResult } from "./diff.js";
export { version } from "./version.js";
