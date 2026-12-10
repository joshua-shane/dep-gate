import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import type { Component, Ecosystem, UnscannedEntry } from "./types.js";

export const OSV_API_BASE = "https://api.osv.dev";

/** Response shape we consume from OSV (extra fields ignored on purpose). */
export interface OsvSeverityEntry {
  type?: string;
  score?: string;
}
export interface OsvAffected {
  package?: { name?: string; ecosystem?: string };
  ranges?: { type?: string; events?: { introduced?: string; fixed?: string; last_affected?: string }[] }[];
  side?: string[];
  versions?: string[];
}
export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: OsvSeverityEntry[];
  affected?: OsvAffected[];
  references?: { type?: string; url?: string }[];
  database_specific?: { cvss?: string; severity?: string; cwe?: string; ghsa?: unknown };
  ecosystem_specific?: { severity?: string; ghsa?: { cvss3_vector_string?: string; CVSS3?: string; severity?: string } };
}

export interface QueryOutcome {
  component: Component;
  vulns?: OsvVuln[];
  /** set when the query could not be completed (offline miss, network failure) */
  failure?: "offline-cache-miss" | "network-error" | "http-error";
  fromCache: boolean;
}

/**
 * Injectable HTTP boundary so the whole test suite runs offline against
 * recorded fixtures (tests/fixtures/osv-*.json).
 */
export interface HttpClient {
  postJson(url: string, body: unknown, timeoutMs: number): Promise<{ status: number; json: unknown }>;
  getJson(url: string, timeoutMs: number): Promise<{ status: number; json: unknown }>;
}

export const fetchClient: HttpClient = {
  async postJson(url, body, timeoutMs) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "dep-gate/0.1" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    return { status: res.status, json: await safeJson(res) };
  },
  async getJson(url, timeoutMs) {
    const res = await fetch(url, { headers: { "user-agent": "dep-gate/0.1" }, signal: AbortSignal.timeout(timeoutMs) });
    return { status: res.status, json: await safeJson(res) };
  },
};

async function safeJson(res: Response): Promise<unknown> {
  try {
    return await res.json();
  } catch {
    return null;
  }
}

export interface CacheOptions {
  cacheDir: string; // absolute, e.g. <root>/.cache/dep-gate
  ttlMs: number;
}

export function cacheKey(ecosystem: Ecosystem, name: string, version: string): string {
  return createHash("sha256").update(`${ecosystem}\u0000${name}\u0000${version}`).digest("hex").slice(0, 32);
}

/**
 * OSV's query API names Maven "Maven" (the DB pages say "Java"). Translate at
 * the wire boundary only; findings and reports keep the user-facing label.
 */
export function toOsvEcosystem(ecosystem: Ecosystem): string {
  return ecosystem === "Java" ? "Maven" : ecosystem;
}

interface CacheRecord {
  fetchedAt: number;
  status: "ok" | "error";
  data: unknown;
}

function readCache(opts: CacheOptions, key: string): CacheRecord | undefined {
  const file = path.join(opts.cacheDir, `${key}.json`);
  try {
    const rec = JSON.parse(fs.readFileSync(file, "utf8")) as CacheRecord;
    if (rec.status !== "ok") return undefined;
    if (Date.now() - rec.fetchedAt > opts.ttlMs) return undefined;
    return rec;
  } catch {
    return undefined;
  }
}

function writeCache(opts: CacheOptions, key: string, rec: CacheRecord): void {
  try {
    fs.mkdirSync(opts.cacheDir, { recursive: true });
    fs.writeFileSync(path.join(opts.cacheDir, `${key}.json`), JSON.stringify(rec));
  } catch {
    // cache is best-effort; never fail a scan because of it
  }
}

export interface QueryManyOptions {
  client: HttpClient;
  cache?: CacheOptions;
  offline: boolean;
  concurrency: number;
  timeoutMs?: number;
  retries?: number;
  /** test seam */
  sleep?: (ms: number) => Promise<void>;
  /** test seam for jitter */
  random?: () => number;
}

const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Exponential backoff with full jitter; only 429/5xx/network errors retry. */
async function withRetry<T>(
  attempts: number,
  baseMs: number,
  fn: () => Promise<{ retryable: boolean; value?: T }>,
  sleep: (ms: number) => Promise<void>,
  random: () => number,
): Promise<T> {
  let lastError = "unknown OSV query failure";
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fn();
      if (!res.retryable) return res.value as T;
      lastError = "retryable HTTP status";
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    if (i < attempts - 1) {
      const cap = baseMs * Math.pow(2, i);
      await sleep(Math.round(cap * (0.5 + random() * 0.5)));
    }
  }
  throw new Error(lastError);
}

/** Query OSV for every component. Never throws: failures come back as outcomes. */
export async function queryOsv(components: Component[], opts: QueryManyOptions): Promise<QueryOutcome[]> {
  const timeoutMs = opts.timeoutMs ?? 15000;
  const retries = opts.retries ?? 3;
  const baseMs = 400;
  const sleep = opts.sleep ?? defaultSleep;
  const random = opts.random ?? Math.random;
  const results: QueryOutcome[] = new Array(components.length);
  let next = 0;

  const worker = async (): Promise<void> => {
    for (;;) {
      const i = next++;
      if (i >= components.length) return;
      const comp = components[i];
      const key = opts.cache ? cacheKey(comp.ecosystem, comp.name, comp.version) : "";
      if (opts.cache) {
        const hit = readCache(opts.cache, key);
        if (hit) {
          results[i] = { component: comp, vulns: normalizeVulns(hit.data), fromCache: true };
          continue;
        }
      }
      if (opts.offline) {
        results[i] = { component: comp, failure: "offline-cache-miss", fromCache: false };
        continue;
      }
      try {
        const outcome = await withRetry<{ vulns?: OsvVuln[]; failed?: boolean }>(
          retries,
          baseMs,
          async () => {
            const res = await opts.client.postJson(
              `${OSV_API_BASE}/v1/query`,
              { package: { name: comp.name, ecosystem: toOsvEcosystem(comp.ecosystem) }, version: comp.version },
              timeoutMs,
            );
            if (res.status === 429 || res.status >= 500) return { retryable: true };
            if (res.status !== 200) return { retryable: false, value: { failed: true } };
            const vulns = (res.json as { vulns?: OsvVuln[] } | null)?.vulns;
            return { retryable: false, value: { vulns: vulns ?? [] } };
          },
          sleep,
          random,
        );
        if (outcome.failed) {
          results[i] = { component: comp, failure: "http-error", fromCache: false };
        } else {
          if (opts.cache) writeCache(opts.cache, key, { fetchedAt: Date.now(), status: "ok", data: outcome.vulns ?? [] });
          results[i] = { component: comp, vulns: outcome.vulns, fromCache: false };
        }
      } catch {
        results[i] = { component: comp, failure: "network-error", fromCache: false };
      }
    }
  };

  const n = Math.max(1, Math.min(opts.concurrency, components.length));
  await Promise.all(Array.from({ length: n }, () => worker()));
  return results;
}

function normalizeVulns(data: unknown): OsvVuln[] | undefined {
  if (Array.isArray(data)) return data as OsvVuln[];
  return undefined;
}

/** GET one advisory by id (GHSA-*, CVE-*, ALSA*, etc.) for `dep-gate explain`. */
export async function explainVuln(
  id: string,
  client: HttpClient,
  timeoutMs = 15000,
): Promise<OsvVuln | undefined> {
  const res = await client.getJson(`${OSV_API_BASE}/v1/vulns/${encodeURIComponent(id)}`, timeoutMs);
  if (res.status !== 200) return undefined;
  const v = res.json as OsvVuln | null;
  return v && typeof v.id === "string" ? v : undefined;
}

export function toUnscanned(outcome: QueryOutcome): UnscannedEntry {
  return {
    file: outcome.component.file,
    name: outcome.component.name,
    version: outcome.component.version,
    ecosystem: outcome.component.ecosystem,
    reason: outcome.failure === "offline-cache-miss" ? "offline-cache-miss" : "query-failed",
  };
}
