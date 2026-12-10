import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import type { Component } from "./types.js";
import type { HttpClient } from "./osv.js";

/**
 * License metadata lookup for npm + PyPI (the ecosystems where a package-level
 * SPDX-ish id is reliably published). composer.lock carries licenses in the
 * lockfile itself, so no lookup is needed there. Anything we cannot resolve is
 * returned as undefined and the caller records a review item — never "clean".
 */

export interface LicenseLookupOptions {
  client: HttpClient;
  cacheDir: string;
  ttlMs: number;
  offline: boolean;
  timeoutMs?: number;
}

export interface LicenseLookup {
  /** SPDX string when known; undefined = unresolved (caller counts it). */
  lookup(component: Component): Promise<string | undefined>;
}

function registryUrl(component: Component): string | undefined {
  if (component.ecosystem === "npm") {
    return `https://registry.npmjs.org/${encodeURIComponent(component.name).replace(/%2f/gi, "/")}/${encodeURIComponent(component.version)}`;
  }
  if (component.ecosystem === "PyPI") {
    return `https://pypi.org/pypi/${encodeURIComponent(component.name)}/${encodeURIComponent(component.version)}/json`;
  }
  return undefined;
}

function extractLicense(component: Component, json: unknown): string | undefined {
  if (!json || typeof json !== "object") return undefined;
  const doc = json as Record<string, unknown>;
  if (component.ecosystem === "npm") {
    const lic = doc.license;
    if (typeof lic === "string") return lic;
    const legacy = doc.licenses;
    if (Array.isArray(legacy)) {
      const types = legacy.map((l) => (l && typeof l === "object" ? (l as { type?: string }).type : undefined)).filter((t): t is string => typeof t === "string");
      if (types.length) return types.join(" AND ");
    }
    return undefined;
  }
  if (component.ecosystem === "PyPI") {
    const info = doc.info as Record<string, unknown> | undefined;
    if (!info) return undefined;
    const direct = info.license;
    if (typeof direct === "string" && direct.trim() !== "" && direct.trim().toUpperCase() !== "NONE" && direct.trim() !== "NULL") {
      // some projects dump the full text there; keep only short expressions
      if (direct.length <= 120 && !direct.includes("\n")) return direct.trim();
    }
    const expr = info.license_expression;
    if (typeof expr === "string" && expr.trim() !== "") return expr.trim();
    const classifiers = info.classifiers;
    if (Array.isArray(classifiers)) {
      for (const c of classifiers) {
        if (typeof c === "string" && c.startsWith("License ::")) {
          const seg = c.split("::").map((s) => s.trim());
          const last = seg[seg.length - 1];
          if (last && last !== "OSI Approved" && !last.includes("Unknown")) {
            // "Apache Software License" style — map common names, else keep raw for unknown-classification
            const map: Record<string, string> = {
              "MIT License": "MIT",
              "BSD License": "BSD-3-Clause",
              "Apache Software License": "Apache-2.0",
              "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
              "GNU Lesser General Public License v3 or later (LGPLv3+)": "LGPL-3.0-or-later",
              "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
              "GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
              "GNU Affero General Public License v3": "AGPL-3.0-only",
            };
            return map[last] ?? last;
          }
        }
      }
    }
    return undefined;
  }
  return undefined;
}

export function createLicenseLookup(opts: LicenseLookupOptions): LicenseLookup {
  const timeoutMs = opts.timeoutMs ?? 15000;
  const mem = new Map<string, string | undefined>();
  return {
    async lookup(component) {
      if (component.license) return component.license;
      const url = registryUrl(component);
      if (!url) return undefined;
      const key = createHash("sha256").update(`license\u0000${url}`).digest("hex").slice(0, 32);
      const cacheFile = path.join(opts.cacheDir, `lic-${key}.json`);
      try {
        const rec = JSON.parse(fs.readFileSync(cacheFile, "utf8")) as { fetchedAt: number; license?: string };
        if (Date.now() - rec.fetchedAt <= opts.ttlMs) return rec.license;
      } catch {
        /* cache miss */
      }
      if (mem.has(key)) return mem.get(key);
      if (opts.offline) return undefined;
      try {
        const res = await opts.client.getJson(url, timeoutMs);
        const license = res.status === 200 ? extractLicense(component, res.json) : undefined;
        mem.set(key, license);
        if (license) {
          try {
            fs.mkdirSync(opts.cacheDir, { recursive: true });
            fs.writeFileSync(cacheFile, JSON.stringify({ fetchedAt: Date.now(), license }));
          } catch {
            /* best effort */
          }
        }
        return license;
      } catch {
        mem.set(key, undefined);
        return undefined;
      }
    },
  };
}
