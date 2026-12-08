// A strict YAML subset reader for the workflow check (U4.11a, review r3 M2). It reads block mappings
// and sequences, one-line plain and quoted scalars, literal blocks (|, |-, and |+ read as |: only the
// trailing newlines differ), flow lists of words
// and {}. Anything else (flow mappings, quoted keys, anchors, aliases, merge keys, tags, folded
// blocks, values over several lines, tabs, ...) throws "line N: ...", so the check fails closed
// instead of reading a file differently from GitHub.
export type Yaml = string | Yaml[] | { [key: string]: Yaml };

const KEY = /^([A-Za-z0-9_][\w.-]*):(?: +(.*))?$/;
// A plain flow item may not hold ": " or end in ":", nor start with "?" or "- ": GitHub reads those
// as a mapping or a nested list inside the list (review r4 S3).
const ITEM = /^(?:"[^"\\,]*"|'[^',]*'|(?!-( |$))(?!.*:( |$))[^\s'"[\]{},&*!#|>%@`?][^'"[\]{},#]*)$/;

export function parseYamlSubset(src: string): Yaml {
  const raw = src.replace(/^\uFEFF/, "").split(/\r?\n/);
  let i = 0;
  const fail = (j: number, why: string): never => {
    throw new Error(`line ${j + 1}: ${why}`);
  };
  // GitHub's YAML reader (YamlDotNet) also ends a line at a lone CR, NEL, LS or PS, so text after one
  // inside a comment would be a step there and a comment here (PR #108 review r1 M1).
  // YAML whitespace is only space and tab, but JS trim() and \s also match NBSP, U+3000 and more, so a
  // line led by one is a comment here and a scalar continuation there (r2 M1). Only printable ASCII
  // and LF (CRLF is split off above) may appear anywhere; the rest fails closed. A tab fails too: after
  // "key:" it is a separator in YAML 1.2 but a plain-scalar character here (r3 S1, N-a).
  for (const [j, l] of raw.entries()) {
    if (/[\r\u0085\u2028\u2029]/.test(l)) fail(j, "a line break other than LF or CRLF");
    if (l.includes("\t")) fail(j, "a tab");
    const c = /[^\x20-\x7e]/u.exec(l)?.[0];
    if (c !== undefined) {
      fail(j, `a character outside printable ASCII (U+${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0")})`);
    }
  }
  const peek = () => {
    let j = i;
    while (j < raw.length && (raw[j].trim() === "" || raw[j].trim().startsWith("#"))) j++;
    return j;
  };
  const indentOf = (j: number) => {
    const n = /^ */.exec(raw[j])?.[0].length ?? 0;
    if (raw[j][n] === "\t") fail(j, "a tab in indentation");
    return n;
  };
  const isItem = (t: string) => t === "-" || t.startsWith("- ");

  // A one-line value with any trailing comment removed.
  function value(text: string, j: number): string {
    const q = text[0];
    if (q === "'" || q === '"') {
      let k = 1;
      while (k < text.length) {
        if (q === '"' && text[k] === "\\") k += 2;
        else if (q === "'" && text[k] === "'" && text[k + 1] === "'") k += 2;
        else if (text[k] === q) break;
        else k++;
      }
      if (k >= text.length) fail(j, "a quoted value must end on its line");
      if (!/^\s*(#.*)?$/.test(text.slice(k + 1))) fail(j, "text after a quoted value");
      return text.slice(0, k + 1);
    }
    const c = /(^|\s)#/.exec(text);
    return (c ? text.slice(0, c.index) : text).trimEnd();
  }

  function scalar(text: string, j: number): Yaml {
    if (text.startsWith("'")) return text.slice(1, -1).replaceAll("''", "'");
    if (text.startsWith('"')) {
      try {
        return JSON.parse(text) as string;
      } catch {
        return fail(j, "an escape in a double-quoted value");
      }
    }
    if (text === "{}") return Object.create(null);
    if (text.startsWith("[")) {
      const inner = /^\[(.*)\]$/.exec(text)?.[1] ?? fail(j, "a flow list must end on its line");
      if (inner.trim() === "") return [];
      return inner.split(",").map((x) => {
        const t = x.trim();
        if (!ITEM.test(t)) fail(j, `flow list item ${t} (only words)`);
        return t[0] === '"' || t[0] === "'" ? t.slice(1, -1) : t;
      });
    }
    if (/^[{&*!%@`|>?]/.test(text) || text === "-" || text.startsWith("- ")) {
      fail(j, `value ${text} (flow mapping, anchor, alias, tag, block or nested list)`);
    }
    if (/: |:$/.test(text)) fail(j, "a plain value with ': '");
    return text;
  }

  function block(header: string, ind: number, j: number): string {
    const m = /^\|([-+]?)$/.exec(header) ?? fail(j, `block ${header} (only |, |- or |+)`);
    const body: string[] = [];
    let n = -1;
    while (i < raw.length) {
      const l = raw[i];
      const sp = /^ */.exec(l)?.[0].length ?? 0;
      if (l.trim() === "") body.push("");
      else {
        if (n < 0) n = sp;
        if (sp < n || n <= ind) break;
        body.push(l.slice(n));
      }
      i++;
    }
    while (body.length > 0 && body[body.length - 1] === "") {
      body.pop();
      i--;
    }
    const text = body.join("\n");
    return m[1] === "-" || text === "" ? text : `${text}\n`;
  }

  function node(min: number): Yaml {
    const j = peek();
    if (j >= raw.length || indentOf(j) < min) return "";
    return isItem(raw[j].slice(indentOf(j))) ? seq(indentOf(j)) : map(indentOf(j));
  }

  function map(ind: number): Yaml {
    const out: Record<string, Yaml> = Object.create(null);
    for (;;) {
      const j = peek();
      if (j >= raw.length || indentOf(j) < ind) break;
      if (indentOf(j) > ind) fail(j, "unexpected indentation (a value cannot go on to the next line)");
      const t = raw[j].slice(ind);
      if (isItem(t)) break;
      const m = KEY.exec(t) ?? fail(j, "not a plain key: value line (flow style, quoted key, anchor, alias, tag or complex key)");
      if (Object.hasOwn(out, m[1])) fail(j, `duplicate key ${m[1]}`);
      i = j + 1;
      const rest = value(m[2] ?? "", j);
      if (rest === "") {
        const k = peek();
        out[m[1]] = k < raw.length && indentOf(k) === ind && isItem(raw[k].slice(ind)) ? seq(ind) : node(ind + 1);
      } else if (/^[|>]/.test(rest)) out[m[1]] = block(rest, ind, j);
      else out[m[1]] = scalar(rest, j);
    }
    return out;
  }

  function seq(ind: number): Yaml {
    const out: Yaml[] = [];
    for (;;) {
      const j = peek();
      if (j >= raw.length || indentOf(j) < ind) break;
      if (indentOf(j) > ind) fail(j, "unexpected indentation");
      const t = raw[j].slice(ind);
      if (!isItem(t)) break;
      const after = t.slice(1);
      const sp = /^ */.exec(after)?.[0].length ?? 0;
      const content = after.slice(sp);
      if (content === "" || content.startsWith("#")) {
        i = j + 1;
        out.push(node(ind + 1));
      } else if (KEY.test(value(content, j)) || /^[A-Za-z0-9_][\w.-]*: /.test(content)) {
        raw[j] = " ".repeat(ind + 1 + sp) + content;
        out.push(map(ind + 1 + sp));
      } else {
        i = j + 1;
        out.push(scalar(value(content, j), j));
      }
    }
    return out;
  }

  const doc = node(0);
  const j = peek();
  if (j < raw.length) fail(j, "unexpected line (outside the YAML subset)");
  return doc;
}
