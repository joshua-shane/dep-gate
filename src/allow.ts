import * as fs from "node:fs";
import * as path from "node:path";
import type { AllowlistEntry, ExpiredAllowEntry, Finding } from "./types.js";

export interface AllowlistFile {
  version: 1;
  entries: AllowlistEntry[];
}

export function emptyAllowlist(): AllowlistFile {
  return { version: 1, entries: [] };
}

export function loadAllowlist(absFile: string): { file: AllowlistFile; problems: string[] } {
  const problems: string[] = [];
  let raw: string;
  try {
    raw = fs.readFileSync(absFile, "utf8");
  } catch {
    return { file: emptyAllowlist(), problems };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    problems.push(`allowlist ${path.basename(absFile)} is not valid JSON: ${(err as Error).message}`);
    return { file: emptyAllowlist(), problems };
  }
  const file = parsed as Partial<AllowlistFile>;
  if (!Array.isArray(file.entries)) {
    problems.push(`allowlist ${path.basename(absFile)} has no entries array`);
    return { file: emptyAllowlist(), problems };
  }
  const entries: AllowlistEntry[] = [];
  for (const e of file.entries) {
    if (typeof e?.id !== "string" || e.id === "") {
      problems.push("allowlist entry without an id — ignored");
      continue;
    }
    // Reason AND expiry are mandatory by design; a waiver without them is a
    // finding, not a silent pass.
    if (typeof e.reason !== "string" || e.reason.trim() === "") {
      problems.push(`allowlist entry ${e.id} is missing a reason — not applied`);
      continue;
    }
    if (typeof e.expires !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(e.expires)) {
      problems.push(`allowlist entry ${e.id} is missing a valid YYYY-MM-DD expiry — not applied`);
      continue;
    }
    entries.push({ id: e.id, package: e.package, ecosystem: e.ecosystem, reason: e.reason, expires: e.expires, added: e.added, comment: e.comment });
  }
  return { file: { version: 1, entries }, problems };
}

function matches(entry: AllowlistEntry, finding: Finding): boolean {
  const ids = [finding.id, ...(finding.aliases ?? [])];
  if (!ids.some((i) => i.toUpperCase() === entry.id.toUpperCase())) return false;
  if (entry.package && entry.package !== finding.package) return false;
  if (entry.ecosystem && entry.ecosystem !== finding.ecosystem) return false;
  return true;
}

/**
 * Apply the allowlist. Returns surviving findings plus the expired-entry
 * findings (which are themselves reported). Matching is case-insensitive on
 * advisory ids; package/ecosystem narrow the waiver when provided.
 */
export function applyAllowlist(
  findings: Finding[],
  entries: AllowlistEntry[],
  now: Date = new Date(),
): { kept: Finding[]; expired: ExpiredAllowEntry[]; expiredFindings: Finding[] } {
  const today = now.toISOString().slice(0, 10);
  const kept: Finding[] = [];
  // Every past-expiry entry is a finding in its own right — matched or not.
  const expired: ExpiredAllowEntry[] = entries
    .filter((entry) => entry.expires < today)
    .map((entry) => ({ entry, expiredOn: entry.expires }));
  const active = entries.filter((entry) => entry.expires >= today);

  for (const f of findings) {
    const waived = active.some((entry) => matches(entry, f));
    if (!waived) kept.push(f);
  }
  const expiredFindings: Finding[] = expired.map(({ entry, expiredOn }) => ({
    id: "allowlist-expired",
    title: `Allowlist entry for ${entry.id}${entry.package ? ` (${entry.package})` : ""} expired on ${expiredOn}`,
    severity: "medium" as const,
    file: ".dep-gate.allow.json",
    package: entry.package,
    ecosystem: entry.ecosystem,
    confidence: "confirmed" as const,
    description:
      `This waiver was granted with reason "${entry.reason}" and expired ${expiredOn}. ` +
      "Re-grant with a new expiry or fix the dependency.",
    remediation: `dep-gate allow ${entry.id}${entry.package ? ` --package ${entry.package}` : ""} --reason "..." --expires YYYY-MM-DD`,
  }));
  // Entries never matched to a finding are not errors — they are future-proof
  // waivers; they surface only via `report --format md` counts.
  return { kept, expired, expiredFindings };
}

export function addAllowEntry(absFile: string, entry: AllowlistEntry): AllowlistFile {
  const { file } = loadAllowlist(absFile);
  const existing = file.entries.findIndex(
    (e) => e.id.toUpperCase() === entry.id.toUpperCase() && e.package === entry.package && e.ecosystem === entry.ecosystem,
  );
  if (existing >= 0) file.entries[existing] = entry;
  else file.entries.push(entry);
  fs.mkdirSync(path.dirname(absFile), { recursive: true });
  fs.writeFileSync(absFile, JSON.stringify(file, null, 2) + "\n", "utf8");
  return file;
}
