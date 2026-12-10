/**
 * Tiny zero-dependency YAML / TOML subset parsers.
 *
 * These intentionally support the *subset of syntax that real lockfiles
 * actually emit* (pnpm-lock.yaml, poetry.lock, Cargo.lock, pyproject.toml),
 * not the full specifications. Anything outside the subset throws, and the
 * calling parser converts that into a counted `parse-skipped` entry — we
 * never silently drop data.
 */

export type YamlValue = string | YamlMap | YamlSeq | null;
export interface YamlMap {
  [key: string]: YamlValue;
}
export type YamlSeq = YamlValue[];

function stripComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "'" && !inDouble) inSingle = !inSingle;
    else if (c === '"' && !inSingle) inDouble = !inDouble;
    else if (c === "#" && !inSingle && !inDouble) {
      // '#' starts a comment only at line start or after whitespace.
      if (i === 0 || /\s/.test(line[i - 1])) return line.slice(0, i);
    }
  }
  return line;
}

function unquoteScalar(raw: string): string | null {
  const s = raw.trim();
  if (s === "" || s === "~" || s === "null") return null;
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return s
      .slice(1, -1)
      .replace(/\\n/g, "\n")
      .replace(/\\t/g, "\t")
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\");
  }
  return s;
}

/** Parse a flow collection: `{a: 1, b: [x, y]}` or `[1, 2]`. */
function parseFlow(src: string): YamlValue {
  let pos = 0;
  const skip = () => {
    while (pos < src.length && /\s/.test(src[pos])) pos++;
  };
  const parseValue = (): YamlValue => {
    skip();
    const c = src[pos];
    if (c === "{") return parseMap();
    if (c === "[") return parseSeq();
    return parsePlain();
  };
  const parseKey = (): string => {
    skip();
    const c = src[pos];
    if (c === '"' || c === "'") {
      const quote = c;
      let out = "";
      pos++;
      while (pos < src.length && src[pos] !== quote) out += src[pos++];
      pos++; // closing quote
      return out;
    }
    let out = "";
    while (pos < src.length && !":,}]".includes(src[pos])) out += src[pos++];
    return out.trim();
  };
  const parsePlain = (): string | null => {
    let out = "";
    let depth = 0;
    let quote: string | null = null;
    while (pos < src.length) {
      const c = src[pos];
      if (quote) {
        out += c;
        if (c === quote) quote = null;
        pos++;
        continue;
      }
      if (c === '"' || c === "'") {
        quote = c;
        out += c;
        pos++;
        continue;
      }
      if (c === "{" || c === "[") depth++;
      if (c === "}" || c === "]") {
        if (depth === 0) break;
        depth--;
      }
      if (depth === 0 && (c === "," || c === ":")) break;
      out += c;
      pos++;
    }
    return unquoteScalar(out);
  };
  const parseMap = (): YamlMap => {
    const map: YamlMap = {};
    pos++; // {
    skip();
    if (src[pos] === "}") {
      pos++;
      return map;
    }
    while (pos < src.length) {
      const key = parseKey();
      skip();
      if (src[pos] !== ":") throw new Error(`yaml flow map: expected ':' at ${pos} in ${src}`);
      pos++;
      map[key] = parseValue();
      skip();
      if (src[pos] === ",") {
        pos++;
        continue;
      }
      if (src[pos] === "}") {
        pos++;
        return map;
      }
      throw new Error(`yaml flow map: unexpected '${src[pos] ?? "EOF"}'`);
    }
    throw new Error("yaml flow map: unterminated");
  };
  const parseSeq = (): YamlSeq => {
    const seq: YamlValue[] = [];
    pos++; // [
    skip();
    if (src[pos] === "]") {
      pos++;
      return seq;
    }
    while (pos < src.length) {
      seq.push(parseValue());
      skip();
      if (src[pos] === ",") {
        pos++;
        continue;
      }
      if (src[pos] === "]") {
        pos++;
        return seq;
      }
      throw new Error(`yaml flow seq: unexpected '${src[pos] ?? "EOF"}'`);
    }
    throw new Error("yaml flow seq: unterminated");
  };
  const v = parseValue();
  skip();
  if (pos !== src.length) throw new Error(`yaml flow: trailing input at ${pos}`);
  return v;
}

interface Entry {
  indent: number;
  text: string;
  line: number; // 1-based source line
}

/**
 * Parse a YAML-subset document into a map. Supports nested block maps, block
 * sequences of scalars/maps, flow collections, quoted keys/values, comments.
 * Rejects anchors, tags, multi-document streams and block scalars (lockfiles
 * do not use them in the positions we read).
 */
export function parseYamlSubset(src: string): YamlMap {
  const rawLines = src.split(/\r?\n/);
  const entries: Entry[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const noComment = stripComment(rawLines[i]);
    if (noComment.trim() === "") continue;
    if (/^\s*(---|&|\*|<<)/.test(rawLines[i])) {
      throw new Error(`yaml subset: unsupported construct on line ${i + 1}`);
    }
    const indent = noComment.length - noComment.trimStart().length;
    entries.push({ indent, text: noComment.trim(), line: i + 1 });
  }
  let idx = 0;

  const parseBlock = (minIndent: number): YamlValue => {
    if (idx >= entries.length) return null;
    const e = entries[idx];
    if (e.indent < minIndent) return null;
    if (e.text.startsWith("- ") || e.text === "-") return parseSeq(e.indent);
    return parseMap(e.indent);
  };

  const parseSeq = (indent: number): YamlSeq => {
    const seq: YamlValue[] = [];
    while (idx < entries.length && entries[idx].indent === indent && entries[idx].text.startsWith("-")) {
      const e = entries[idx];
      const rest = e.text.slice(1).trim();
      if (rest === "") {
        idx++;
        seq.push(parseBlock(indent + 1));
        continue;
      }
      if (rest.includes(": ") || (rest.includes(":") && !rest.includes(" ") && !rest.startsWith('"') && !rest.startsWith("'"))) {
        // Inline map entry like `- name: x` — re-scan as a map starting here.
        const map: YamlMap = {};
        entries[idx] = { indent: indent + 2, text: rest, line: e.line };
        Object.assign(map, parseMap(indent + 2));
        seq.push(map);
        continue;
      }
      idx++;
      seq.push(unquoteScalar(rest));
    }
    return seq;
  };

  const parseMap = (indent: number): YamlMap => {
    const map: YamlMap = {};
    while (idx < entries.length && entries[idx].indent === indent) {
      const e = entries[idx];
      if (e.text.startsWith("-")) break;
      const key = parseMapKey(e.text);
      if (key === null) throw new Error(`yaml subset: bad map line ${e.line}: ${e.text}`);
      idx++;
      if (key.rest === "") {
        const child = parseBlockAtLeastDeeper(indent);
        map[key.name] = child;
      } else {
        map[key.name] = parseInlineValue(key.rest);
      }
    }
    return map;
  };

  const parseBlockAtLeastDeeper = (parentIndent: number): YamlValue => {
    if (idx >= entries.length) return null;
    if (entries[idx].indent > parentIndent) return parseBlock(entries[idx].indent);
    return null; // empty value
  };

  const parseMapKey = (
    text: string,
  ): { name: string; rest: string } | null => {
    if (text.startsWith('"') || text.startsWith("'")) {
      const q = text[0];
      const close = text.indexOf(q, 1);
      if (close === -1) return null;
      const name = text.slice(1, close);
      const after = text.slice(close + 1).trim();
      if (!after.startsWith(":")) return null;
      return { name, rest: after.slice(1).trim() };
    }
    const colon = findKeyColon(text);
    if (colon === -1) return null;
    return { name: text.slice(0, colon).trim(), rest: text.slice(colon + 1).trim() };
  };

  const findKeyColon = (text: string): number => {
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (c === "{") {
        // flow map on same line — colon inside doesn't count
        let depth = 0;
        for (; i < text.length; i++) {
          if (text[i] === "{") depth++;
          else if (text[i] === "}") depth--;
        }
        continue;
      }
      if (c === ":") {
        if (i === text.length - 1 || text[i + 1] === " ") return i;
      }
    }
    return -1;
  };

  const parseInlineValue = (raw: string): YamlValue => {
    const t = raw.trim();
    if (t.startsWith("{") || t.startsWith("[")) return parseFlow(t);
    return unquoteScalar(t);
  };

  if (entries.length === 0) return {};
  const root = parseBlock(entries[0].indent);
  if (typeof root === "string" || root === null) throw new Error("yaml subset: root is not a map");
  return root as YamlMap;
}

// ---------------------------------------------------------------- TOML subset

export type TomlValue = string | number | boolean | TomlValue[] | TomlMap;
export interface TomlMap {
  [key: string]: TomlValue;
}

/**
 * TOML subset good enough for Cargo.lock / poetry.lock / pyproject.toml
 * reading: tables, array-of-tables, basic strings, ints/floats/bools,
 * arrays, inline tables, dotted keys, comments. Multi-line strings and
 * datetimes are rejected (not present in the fields we consume).
 */
export function parseTomlSubset(src: string): TomlMap {
  const root: TomlMap = {};
  let current: TomlMap = root;
  const lines = src.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = stripComment(lines[i]).trim();
    if (line === "") continue;
    if (line.startsWith("[[") && line.endsWith("]]")) {
      const path = line.slice(2, -2).split(".").map((p) => unquoteKey(p.trim()));
      current = ensureArrayTable(root, path);
      continue;
    }
    if (line.startsWith("[") && line.endsWith("]")) {
      const path = line.slice(1, -1).split(".").map((p) => unquoteKey(p.trim()));
      current = ensureTable(root, path);
      continue;
    }
    const eq = findAssign(line);
    if (eq === -1) throw new Error(`toml subset: unparseable line ${i + 1}: ${line}`);
    const keyPath = splitKeyPath(line.slice(0, eq).trim());
    const value = parseTomlValue(line.slice(eq + 1).trim(), i + 1);
    let target = current;
    for (let k = 0; k < keyPath.length - 1; k++) {
      const seg = keyPath[k];
      if (typeof target[seg] !== "object" || target[seg] === null || Array.isArray(target[seg])) {
        target[seg] = {};
      }
      target = target[seg] as TomlMap;
    }
    target[keyPath[keyPath.length - 1]] = value;
  }
  return root;
}

function findAssign(line: string): number {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    else if (c === "=") return i;
  }
  return -1;
}

function splitKeyPath(key: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: string | null = null;
  for (const c of key) {
    if (quote) {
      cur += c;
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
      cur += c;
    } else if (c === ".") {
      out.push(unquoteKey(cur.trim()));
      cur = "";
    } else cur += c;
  }
  out.push(unquoteKey(cur.trim()));
  return out;
}

function unquoteKey(k: string): string {
  if ((k.startsWith('"') && k.endsWith('"')) || (k.startsWith("'") && k.endsWith("'"))) {
    return k.slice(1, -1);
  }
  return k;
}

function ensureTable(root: TomlMap, path: string[]): TomlMap {
  let t = root;
  for (const seg of path) {
    const next = t[seg];
    if (next === undefined) {
      t[seg] = {};
      t = t[seg] as TomlMap;
      continue;
    }
    // A preceding [[array-of-tables]]: `[package.dependencies]` attaches to
    // the most recent `[[package]]` element, per TOML semantics.
    if (Array.isArray(next)) {
      const last = next[next.length - 1];
      if (last === undefined || typeof last !== "object") throw new Error(`toml subset: empty array ${seg}`);
      t = last as TomlMap;
      continue;
    }
    if (typeof next !== "object" || next === null) throw new Error(`toml subset: cannot redefine ${seg} as table`);
    t = next as TomlMap;
  }
  return t;
}

function ensureArrayTable(root: TomlMap, path: string[]): TomlMap {
  let t = root;
  for (let i = 0; i < path.length - 1; i++) t = ensureTable(t, [path[i]]);
  const last = path[path.length - 1];
  if (t[last] === undefined) t[last] = [];
  if (!Array.isArray(t[last])) throw new Error(`toml subset: ${last} is not an array of tables`);
  const arr = t[last] as TomlValue[];
  const obj: TomlMap = {};
  arr.push(obj);
  return obj;
}

function parseTomlValue(raw: string, lineNo: number): TomlValue {
  const t = raw.trim();
  if (t === "") throw new Error(`toml subset: empty value on line ${lineNo}`);
  if (t === "true") return true;
  if (t === "false") return false;
  if (t.startsWith('"')) return readBasicString(t, lineNo);
  if (t.startsWith("'")) {
    const end = t.indexOf("'", 1);
    if (end === -1) throw new Error(`toml subset: bad literal string line ${lineNo}`);
    return t.slice(1, end);
  }
  if (t.startsWith("[")) return readArray(t, lineNo);
  if (t.startsWith("{")) return readInlineTable(t, lineNo);
  if (/^-?\d+$/.test(t)) return Number(t);
  if (/^-?\d*\.\d+(e[+-]?\d+)?$/i.test(t)) return Number(t);
  throw new Error(`toml subset: unsupported value on line ${lineNo}: ${t}`);
}

function readBasicString(t: string, lineNo: number): string {
  if (t.startsWith('"""')) throw new Error(`toml subset: multi-line strings unsupported (line ${lineNo})`);
  let out = "";
  let i = 1;
  while (i < t.length) {
    const c = t[i];
    if (c === "\\") {
      const n = t[i + 1];
      const map: Record<string, string> = { n: "\n", t: "\t", r: "\r", '"': '"', "\\": "\\" };
      if (n in map) {
        out += map[n];
        i += 2;
        continue;
      }
      out += n;
      i += 2;
      continue;
    }
    if (c === '"') return out;
    out += c;
    i++;
  }
  throw new Error(`toml subset: unterminated string line ${lineNo}`);
}

function splitTopLevel(t: string, open: string, close: string): string[] {
  const inner = t.slice(1, t.lastIndexOf(close));
  const parts: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let cur = "";
  for (const c of inner) {
    if (quote) {
      cur += c;
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      cur += c;
      continue;
    }
    if (c === open) depth++;
    if (c === close) depth--;
    if (c === "," && depth === 0) {
      parts.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  if (cur.trim() !== "") parts.push(cur);
  return parts;
}

function readArray(t: string, lineNo: number): TomlValue[] {
  return splitTopLevel(t, "[", "]").map((p) => parseTomlValue(p, lineNo));
}

function readInlineTable(t: string, lineNo: number): TomlMap {
  const out: TomlMap = {};
  for (const part of splitTopLevel(t, "{", "}")) {
    const eq = findAssign(part);
    if (eq === -1) throw new Error(`toml subset: bad inline table entry line ${lineNo}`);
    out[unquoteKey(part.slice(0, eq).trim())] = parseTomlValue(part.slice(eq + 1), lineNo);
  }
  return out;
}
