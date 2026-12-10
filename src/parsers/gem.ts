import { emptyResult, type ParseResult } from "./common.js";

/**
 * Bundler Gemfile.lock: specs under GEM/GIT/PATH sections (`    name (1.2.3)`),
 * DEPENDENCIES lists direct gems (trailing `!` = non-rubygems source).
 * GIT/PATH specs are counted as dynamic — commit pins are out of scope for
 * advisory lookup in 0.1.0.
 */
export function parseGemfileLock(content: string, relFile: string): ParseResult {
  const result = emptyResult(relFile);
  const lines = content.split(/\r?\n/);
  let section = "";
  let inSpecs = false;
  const dependencyNames = new Set<string>();

  // First pass: DEPENDENCIES = direct set.
  for (const line of lines) {
    if (/^\S/.test(line)) {
      section = line.trim();
      continue;
    }
    if (section === "DEPENDENCIES" && line.trim() !== "") {
      const m = /^\s{2,}([A-Za-z0-9._-]+)/.exec(line);
      if (m) dependencyNames.add(m[1]);
    }
  }

  let currentSource: "rubygems" | "git" | "path" = "rubygems";
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\S/.test(line)) {
      section = line.trim();
      inSpecs = false;
      currentSource = section.startsWith("GIT") ? "git" : section.startsWith("PATH") ? "path" : "rubygems";
      continue;
    }
    if (!["GEM", "GIT", "PATH"].includes(section)) continue;
    if (/^\s+specs:\s*$/.test(line)) {
      inSpecs = true;
      continue;
    }
    if (!inSpecs) continue;
    const m = /^ {4}([A-Za-z0-9._-]+) \(([^)]+)\)(!)?$/.exec(line);
    if (!m) {
      if (line.trim() !== "" && !/^\s{6,}/.test(line)) inSpecs = false;
      continue;
    }
    const [, name, version] = m;
    if (currentSource !== "rubygems") {
      result.skipped.push({ name, version, ecosystem: "RubyGems", reason: "dynamic-version" });
      continue;
    }
    result.components.push({
      name,
      version,
      ecosystem: "RubyGems",
      direct: dependencyNames.size ? dependencyNames.has(name) : undefined,
      file: relFile,
      line: i + 1,
    });
  }
  return result;
}
