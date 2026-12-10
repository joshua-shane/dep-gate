import { emptyResult, type ParseResult } from "./common.js";

/**
 * build.gradle / build.gradle.kotlin static extraction.
 *
 * LIMITATION (documented, not hidden): Gradle dependencies resolve at build
 * time — version catalogs, `+` ranges, dynamic versions and transitive
 * resolution are invisible to a static scan. We only take literal
 * "group:artifact:version" coordinates; everything else is counted as
 * unresolved. A real dep-gate run on Gradle therefore under-reports transitives.
 */
const CONFIGURATION_RE =
  /\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|androidTestImplementation|kapt|annotationProcessor|classpath)\s*\(?\s*["']([^"']+)["']/g;

export function parseGradle(content: string, relFile: string): ParseResult {
  const result = emptyResult(relFile);
  const stripped = content.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/[^\n]*/g, "$1");
  let sawAny = false;
  let m: RegExpExecArray | null;
  CONFIGURATION_RE.lastIndex = 0;
  while ((m = CONFIGURATION_RE.exec(stripped)) !== null) {
    sawAny = true;
    const coord = m[1];
    if (/\$\{|\bget\(Version/.test(coord) || coord.includes("$")) {
      result.skipped.push({ name: coord, version: "-", ecosystem: "Java", reason: "unresolved-version" });
      continue;
    }
    const parts = coord.split(":");
    if (parts.length < 3) {
      result.skipped.push({ name: coord, version: "-", ecosystem: "Java", reason: "parse-skipped" });
      continue;
    }
    const [groupId, artifactId, version] = parts;
    if (version.includes("+") || version === "latest.integration" || version === "LATEST") {
      result.skipped.push({ name: `${groupId}:${artifactId}`, version, ecosystem: "Java", reason: "dynamic-version" });
      continue;
    }
    result.components.push({
      name: `${groupId}:${artifactId}`,
      version,
      ecosystem: "Java",
      direct: true,
      file: relFile,
      line: (() => {
        let line = 1;
        for (let i = 0; i < m!.index; i++) if (stripped[i] === "\n") line++;
        return line;
      })(),
      declaredRange: version,
    });
  }
  if (!sawAny && !/^\s*(dependencies|plugins)\s*\{/m.test(stripped)) {
    result.skipped.push({ name: "(no literal coordinates found)", version: "-", ecosystem: "Java", reason: "parse-skipped" });
  }
  return result;
}
