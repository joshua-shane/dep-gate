/**
 * Compact, versioned SPDX license classification.
 *
 * Source of truth for identifiers: SPDX License List 3.24 (published
 * 2024-11-05, https://spdx.org/licenses/). We embed only the classifications
 * dep-gate needs — anything not listed is reported as `unknown` (a review
 * item), never as "no problem". This is a risk-triage aid, NOT legal advice.
 */

export type LicenseClass =
  | "permissive"
  | "weak-copyleft"
  | "copyleft"
  | "network-copyleft"
  | "other"
  | "unknown"
  | "none";

export const SPDX_LIST_VERSION = "3.24";
export const SPDX_LIST_DATE = "2024-11-05";

/** Ordered most→least restrictive for "worst-of" combination semantics. */
export const CLASS_RESTRICTION: Record<LicenseClass, number> = {
  permissive: 0,
  other: 1,
  "weak-copyleft": 2,
  copyleft: 3,
  "network-copyleft": 4,
  unknown: 3, // treated as copyleft-level review, not clean
  none: 3, // missing license is a review item too
};

export const SPDX_CLASSES: Record<string, LicenseClass> = {
  // permissive
  "MIT": "permissive",
  "MIT-0": "permissive",
  "Apache-1.1": "permissive",
  "Apache-2.0": "permissive",
  "BSD-1-Clause": "permissive",
  "BSD-2-Clause": "permissive",
  "BSD-2-Clause-Patent": "permissive",
  "BSD-3-Clause": "permissive",
  "BSD-3-Clause-LBNL": "permissive",
  "BSL-1.0": "permissive",
  "ISC": "permissive",
  "Zlib": "permissive",
  "libtiff": "permissive",
  "PostgreSQL": "permissive",
  "Python-2.0": "permissive",
  "PSF-2.0": "permissive",
  "0BSD": "permissive",
  "AFL-2.1": "permissive",
  "AFL-3.0": "permissive",
  "Artistic-1.0": "permissive",
  "Artistic-2.0": "permissive",
  "Unlicense": "permissive",
  "WTFPL": "permissive",
  "X11": "permissive",
  "curl": "permissive",
  "zlib-acknowledgement": "permissive",
  "bzip2-1.0.6": "permissive",
  "JSON": "permissive",
  "ODC-By-1.0": "permissive",
  "OFL-1.1": "permissive",
  "W3C": "permissive",
  // weak copyleft
  "MPL-1.1": "weak-copyleft",
  "MPL-2.0": "weak-copyleft",
  "LGPL-2.1-only": "weak-copyleft",
  "LGPL-2.1-or-later": "weak-copyleft",
  "LGPL-3.0-only": "weak-copyleft",
  "LGPL-3.0-or-later": "weak-copyleft",
  "EPL-1.0": "weak-copyleft",
  "EPL-2.0": "weak-copyleft",
  "CDDL-1.0": "weak-copyleft",
  "CDDL-1.1": "weak-copyleft",
  "CECILL-B": "weak-copyleft",
  "MS-RL": "weak-copyleft",
  // copyleft
  "GPL-2.0-only": "copyleft",
  "GPL-2.0-or-later": "copyleft",
  "GPL-3.0-only": "copyleft",
  "GPL-3.0-or-later": "copyleft",
  "LGPL-2.0-only": "copyleft",
  "LGPL-2.0-or-later": "copyleft",
  "AGPL-1.0": "network-copyleft",
  "QPL-1.0": "copyleft",
  "RPL-1.5": "copyleft",
  "CPAL-1.0": "copyleft",
  "OSL-3.0": "copyleft",
  "APSL-2.0": "copyleft",
  // network copyleft
  "AGPL-3.0-only": "network-copyleft",
  "AGPL-3.0-or-later": "network-copyleft",
  "BitTorrent-1.1": "network-copyleft", // has network-use clauses; review-adjacent
  // other / special
  "CC0-1.0": "other",
  "PDDL-1.0": "other",
  "OpenSSL": "other",
  "PHP-3.01": "other",
  "OSET-PL-2.1": "other",
  "Ruby": "other",
  "dlopen-exception": "other",
};

// lowercase fallback index for legacy/loose metadata (npm often writes "mit")
const LOWER_INDEX = new Map<string, LicenseClass>();
for (const [id, cls] of Object.entries(SPDX_CLASSES)) LOWER_INDEX.set(id.toLowerCase(), cls);
// common aliases seen in the wild
LOWER_INDEX.set("gplv2", "copyleft");
LOWER_INDEX.set("gplv3", "copyleft");
LOWER_INDEX.set("lgpl", "weak-copyleft");
LOWER_INDEX.set("apache", "permissive");
LOWER_INDEX.set("apache2", "permissive");
LOWER_INDEX.set("bsd", "permissive");
LOWER_INDEX.set("public domain", "other");
LOWER_INDEX.set("public-domain", "other");
LOWER_INDEX.set("gnu GPL", "copyleft");

export interface LicenseTerm {
  id: string;
  classification: LicenseClass;
}

export interface LicenseExpression {
  expression: string;
  ok: boolean;
  /** worst applicable class across mandatory paths */
  classification: LicenseClass;
  terms: LicenseTerm[];
  /** exception identifiers seen with WITH */
  exceptions: string[];
  error?: string;
}

/** Ordered least→most restrictive for combining semantics. */
const RESTRICTION_ORDER: LicenseClass[] = [
  "permissive",
  "other",
  "weak-copyleft",
  "unknown",
  "copyleft",
  "network-copyleft",
];

function rankOf(c: LicenseClass): number {
  const i = RESTRICTION_ORDER.indexOf(c);
  return i === -1 ? RESTRICTION_ORDER.indexOf("unknown") : i;
}

/** AND: both obligations apply → take the most restrictive class. */
function worse(a: LicenseClass, b: LicenseClass): LicenseClass {
  return rankOf(a) >= rankOf(b) ? a : b;
}

/** OR: choose the friendliest branch, unless a branch is unknown (then review). */
function better(a: LicenseClass, b: LicenseClass): LicenseClass {
  if (a === "unknown" || b === "unknown") return "unknown";
  return rankOf(a) <= rankOf(b) ? a : b;
}

function classifyId(idRaw: string): LicenseClass {
  let id = idRaw;
  if (id.endsWith("+")) {
    // GPL-2.0+ style → treat as -or-later if known
    const base = id.slice(0, -1);
    if (SPDX_CLASSES[`${base}-or-later`]) return SPDX_CLASSES[`${base}-or-later`];
    id = base;
  }
  if (SPDX_CLASSES[id]) return SPDX_CLASSES[id];
  const lower = LOWER_INDEX.get(id.toLowerCase());
  if (lower) return lower;
  if (id.startsWith("LicenseRef-") || id.startsWith("DocumentRef-")) return "unknown";
  return "unknown";
}

/**
 * Recursive-descent parser for SPDX expressions: `(MIT OR Apache-2.0) AND
 * GPL-2.0-only WITH Classpath-exception-2.0`. Grammar per SPDX spec 2.x:
 *   or-expr  := and-expr ( "OR" and-expr )*
 *   and-expr := with-expr ( "AND" with-expr )*
 *   with-expr:= term ( "WITH" exception-id )*
 */
export function parseLicenseExpression(input: string): LicenseExpression {
  const expression = input.trim();
  const tokens: string[] = [];
  const tokenRe = /\(|\)|[^\s()]+/g; // /g everywhere: engine clones flags
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(expression)) !== null) tokens.push(m[0]);

  const terms: LicenseTerm[] = [];
  const exceptions: string[] = [];
  let pos = 0;
  const peek = () => tokens[pos];
  const opIs = (t: string | undefined, op: string) => (t ?? "").toUpperCase() === op;

  const parseTerm = (): { cls: LicenseClass } | null => {
    const t = peek();
    if (t === undefined) return null;
    if (t === "(") {
      pos++;
      const inner = parseOr();
      if (inner === null || peek() !== ")") return null;
      pos++;
      return inner;
    }
    pos++;
    if (t.startsWith('"') && t.endsWith('"')) {
      const inner = t.slice(1, -1);
      const cls = classifyId(inner);
      terms.push({ id: inner, classification: cls });
      return { cls };
    }
    const cls = classifyId(t);
    terms.push({ id: t, classification: cls });
    return { cls };
  };

  const parseWith = (): { cls: LicenseClass } | null => {
    const left = parseTerm();
    if (left === null) return null;
    while (opIs(peek(), "WITH")) {
      pos++;
      const ex = peek();
      if (ex === undefined || ex === "(" || ex === ")") return null;
      exceptions.push(ex);
      pos++;
    }
    return left;
  };

  const parseAnd = (): { cls: LicenseClass } | null => {
    let left = parseWith();
    if (left === null) return null;
    while (opIs(peek(), "AND")) {
      pos++;
      const right = parseWith();
      if (right === null) return null;
      left = { cls: worse(left.cls, right.cls) };
    }
    return left;
  };

  const parseOr = (): { cls: LicenseClass } | null => {
    let left = parseAnd();
    if (left === null) return null;
    while (opIs(peek(), "OR")) {
      pos++;
      const right = parseAnd();
      if (right === null) return null;
      left = { cls: better(left.cls, right.cls) };
    }
    return left;
  };

  const fail = (error: string): LicenseExpression => ({
    expression,
    ok: false,
    classification: "unknown",
    terms,
    exceptions,
    error,
  });

  if (expression === "") return { expression, ok: true, classification: "none", terms, exceptions };
  const root = parseOr();
  if (root === null) return fail("unparsable expression");
  if (pos !== tokens.length) return fail(`unexpected token '${peek()}'`);
  return { expression, ok: true, classification: root.cls, terms, exceptions };
}
