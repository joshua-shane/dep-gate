import * as fs from "node:fs";
import * as path from "node:path";
import type { LockfileCandidate } from "../types.js";

const LOCKFILE_KINDS: Record<string, LockfileCandidate["kind"]> = {
  "package-lock.json": "package-lock.json",
  "npm-shrinkwrap.json": "npm-shrinkwrap.json",
  "yarn.lock": "yarn.lock",
  "pnpm-lock.yaml": "pnpm-lock.yaml",
  "poetry.lock": "poetry.lock",
  "Pipfile.lock": "Pipfile.lock",
  "pom.xml": "pom.xml",
  "build.gradle": "build.gradle",
  "build.gradle.kts": "build.gradle",
  "go.mod": "go.mod",
  "Cargo.lock": "Cargo.lock",
  "composer.lock": "composer.lock",
  "Gemfile.lock": "Gemfile.lock",
};

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".cache", "__pycache__", ".venv", "venv", "target", "build", ".next"]);
const MAX_DEPTH = 12;
const REQUIRE_RE = /^requirements[\w.-]*\.txt$/;

/**
 * Convert a coarse ignore glob ('a/**', '*.md') to a matcher over repo-relative
 * posix paths.
 *
 * A leading double-star must match zero directories as well as many. The previous
 * build emitted the slash that the double-star already consumed, so a pattern like
 * `**` + `package-lock.json` compiled to a regex demanding two separators and
 * matched nothing at any depth — making `--ignore` and the ignore list written by
 * `dep-gate init` silent no-ops. Separators are therefore tracked explicitly: a
 * branch that ends in one suppresses the next.
 */
export function globToMatcher(pattern: string): (relPosix: string) => boolean {
  const p = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
  const parts = p.split("/").filter((s) => s !== "");
  if (parts.length === 1 && parts[0] === "**") return () => true;

  let body = "";
  let needSep = false;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (part === "**") {
      if (i === parts.length - 1) {
        // trailing /** matches the directory itself and everything under it
        body += "(?:/.*)?";
        needSep = false;
        continue;
      }
      if (needSep) body += "/";
      // This group carries its own trailing separator.
      body += "(?:[^/]+/)*";
      needSep = false;
      continue;
    }
    if (needSep) body += "/";
    body += part
      .split("*")
      .map((s) => s.replace(/[.+^${}()|[\]\\]/g, "\\$&"))
      .join("[^/]*");
    needSep = true;
  }
  const re = new RegExp("^" + body + "$");
  return (rel: string) => re.test(rel);
}

export async function detectLockfiles(
  root: string,
  ignorePatterns: string[],
  opts: { includeRequirements?: boolean } = {},
): Promise<LockfileCandidate[]> {
  const matchers = ignorePatterns.map(globToMatcher);
  const ignored = (rel: string) => matchers.some((m) => m(rel));
  const out: LockfileCandidate[] = [];

  const walk = async (dir: string, rel: string, depth: number): Promise<void> => {
    if (depth > MAX_DEPTH) return;
    let entries: fs.Dirent[];
    try {
      entries = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      const relPath = rel === "" ? entry.name : `${rel}/${entry.name}`;
      if (ignored(relPath)) continue;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        await walk(abs, relPath, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      const kind = LOCKFILE_KINDS[entry.name] ?? (REQUIRE_RE.test(entry.name) ? "requirements.txt" : undefined);
      if (kind) out.push({ absPath: abs, relPath, kind });
    }
  };

  await walk(root, "", 0);
  out.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return out;
}

/** Read a sibling manifest next to a lockfile (package.json, pyproject.toml, ...). */
export async function siblingFile(lockAbs: string, name: string): Promise<string | undefined> {
  try {
    return await fs.promises.readFile(path.join(path.dirname(lockAbs), name), "utf8");
  } catch {
    return undefined;
  }
}
