// Inventory CSV parsing and row validation (docs/csv-spec.md, spec version 1.0).
// Scope (U4.4a): bytes in, typed result out. No file I/O, no catalog resolution (U4.4b).
// Rule 2: a row that fails is returned as unverified with a reason and its 1-based
// source line. It is never dropped. File-level failures are a typed `FileError`.

/** The eight known columns (spec section 2). */
export const KNOWN_COLUMNS = [
  "client",
  "device",
  "vendor",
  "product",
  "version",
  "model",
  "internet_facing",
  "criticality",
] as const;
export type KnownColumn = (typeof KNOWN_COLUMNS)[number];

/** Spec section 4. "MB" is 10,000,000 bytes. Lengths count Unicode code points. */
export const MAX_FILE_BYTES = 10_000_000;
export const MAX_ROWS = 20_000;
export const MAX_LENGTH: Readonly<Record<"client" | "device" | "vendor" | "product" | "model" | "version" | "criticality", number>> = {
  client: 200,
  device: 200,
  vendor: 200,
  product: 200,
  model: 200,
  version: 100,
  criticality: 20,
};

/** Spec section 9, level "file". The run stops with exit code 1 and no results. */
export type FileErrorCode =
  | "invalid_utf8"
  | "lone_cr"
  | "empty_file"
  | "header_only"
  | "file_too_large"
  | "too_many_rows"
  | "header_delimiter"
  | "header_malformed_quote"
  | "header_line_break"
  | "missing_column"
  | "duplicate_header"
  | "unterminated_quote";

export type FileError = {
  code: FileErrorCode;
  /** Section 9 wording. */
  message: string;
  /** 1-based line the message names (lone_cr, header_delimiter, header_malformed_quote, header_line_break, missing_column, duplicate_header, unterminated_quote). */
  line?: number;
  /** invalid_utf8: byte offset of the first bad byte. */
  offset?: number;
  /** missing_column and duplicate_header: the known column concerned. */
  column?: KnownColumn;
};

/** Spec section 9, level "row" (the row becomes unverified). */
export type UnverifiedReasonCode =
  | "wrong_cell_count"
  | "required_blank"
  | "cell_too_long"
  | "conflicting_duplicate"
  | "malformed_quote"
  | "line_break_in_cell";

export type UnverifiedRow = {
  /** 1-based line where the record starts. */
  line: number;
  code: UnverifiedReasonCode;
  /** Section 9 wording, "Line N: ...". */
  reason: string;
  /** required_blank and cell_too_long: the column concerned. */
  column?: KnownColumn;
  /** conflicting_duplicate: the lines of the other rows of the same device. */
  otherLines?: number[];
  /** Raw values of known columns only (never unknown columns). Absent where the cells cannot be mapped. */
  raw?: Partial<Record<KnownColumn, string>>;
};

/** A row that passed validation; U4.4b resolves vendor and product against the catalog. */
export type ValidRow = {
  line: number;
  /** The first spelling seen for this client (spec section 3, key rule). */
  client: string;
  device: string;
  vendor: string;
  product: string;
  /** Text, never coerced. */
  version: string;
  model?: string;
  /** Parsed tag; undefined when blank, invalid or dropped by a differing duplicate. */
  internetFacing?: boolean;
  /** low=1, medium=2, high=3. Undefined when blank, invalid or dropped. */
  criticality?: 1 | 2 | 3;
  /** The full trimmed text of an invalid tag, not clipped or escaped (kept for the priority code, spec section 5). */
  internetFacingInvalid?: string;
  criticalityInvalid?: string;
};

/** Spec section 9, level "warning". The row keeps its verdict. */
export type WarningCode =
  | "duplicate_repeat"
  | "duplicate_tag_differs"
  | "duplicate_tag_blank"
  | "duplicate_row_failed"
  | "row_spans_lines"
  | "client_spelling_merged"
  | "internet_facing_invalid"
  | "criticality_invalid";

export type CsvWarning = {
  line: number;
  code: WarningCode;
  /** Section 9 wording, "Line N: ...". */
  message: string;
  /** The earlier line named in duplicate and spelling warnings. */
  otherLine?: number;
  /** row_spans_lines: the line where the record ends (equal to `line` when only a lone CR is inside quotes). */
  endLine?: number;
  column?: KnownColumn;
  /** Structured fields (r1 S8) so callers need not parse `message`. Raw, not escaped. */
  client?: string;
  device?: string;
  /** The later spelling merged into `client` (client_spelling_merged only). */
  spelling?: string;
};

export type CsvParseOk = {
  ok: true;
  /** Valid rows in file order. */
  rows: ValidRow[];
  /** Every failed row in file order. */
  unverified: UnverifiedRow[];
  /** Warnings in file order. */
  warnings: CsvWarning[];
  /** Data rows read, not counting ignored blank lines. */
  rowsRead: number;
  /** True if any row used 1, 2 or 3 in criticality (summary note, spec section 5). */
  criticalityNumbersUsed: boolean;
};
export type CsvParseFailed = { ok: false; error: FileError };
export type CsvParseResult = CsvParseOk | CsvParseFailed;

// ---------------------------------------------------------------- helpers

const REQUIRED = ["client", "device", "vendor", "product", "version"] as const;
const LENGTH_ORDER = ["client", "device", "vendor", "product", "model", "version", "criticality"] as const;
const ECHO_MAX = 100;

/**
 * Key rule (spec section 3): NFC, case folding (locale independent), NFC.
 * Folds through lower, upper, lower so that U+00DF and U+1E9E both become "ss" (full folding).
 * Deviation, on the safe side: U+0131 (dotless i) also merges with "i"; CaseFolding.txt keeps it apart.
 */
export function keyOf(s: string): string {
  return s.normalize("NFC").toLowerCase().toUpperCase().toLowerCase().normalize("NFC");
}

/** Comma, LF or CR. */
const isTerminator = (c: number): boolean => c === 44 || c === 10 || c === 13;

const isWs = (c: number): boolean => c === 32 || c === 9 || c === 0xa0;

/** Trim spaces, tabs and NBSP. Linear time, even for long runs of blanks. */
function trim(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && isWs(s.charCodeAt(a))) a++;
  while (b > a && isWs(s.charCodeAt(b - 1))) b--;
  return a === 0 && b === s.length ? s : s.slice(a, b);
}

/** True if `s` has more than `max` Unicode code points. */
function overLimit(s: string, max: number): boolean {
  if (s.length <= max) return false;
  if (s.length > 2 * max) return true;
  let n = 0;
  for (const _ of s) if (++n > max) return true;
  return false;
}

/**
 * Makes cell text safe to print (r1 S7): escapes C0 and C1 controls, DEL, U+2028, U+2029, bidi controls
 * (with LRM, RLM and ALM, r2 S4), zero-width marks U+200B to U+200D, U+FEFF, the quote and the backslash,
 * so a cell cannot clear the screen, forge a message line or hide a difference.
 */
export function esc(s: string): string {
  let out = "";
  for (const ch of s) {
    const c = ch.codePointAt(0) as number;
    if (ch === '"' || ch === "\\") out += `\\${ch}`;
    else if (
      c < 0x20 ||
      (c >= 0x7f && c <= 0x9f) ||
      c === 0x061c ||
      (c >= 0x200b && c <= 0x200f) ||
      c === 0xfeff ||
      c === 0x2028 ||
      c === 0x2029 ||
      (c >= 0x202a && c <= 0x202e) ||
      (c >= 0x2066 && c <= 0x2069)
    )
      out += `\\u${c.toString(16).padStart(4, "0")}`;
    else out += ch;
  }
  return out;
}

/** At most `n` code points, so a hostile cell is never echoed whole. */
function clip(s: string, n: number): string {
  if (s.length <= n) return s;
  let out = "";
  let k = 0;
  for (const ch of s) {
    if (k++ >= n) return `${out}...`;
    out += ch;
  }
  return out;
}

/** Offset of the first byte that is not valid UTF-8, or -1. */
function firstBadUtf8(b: Uint8Array): number {
  const n = b.length;
  let i = 0;
  while (i < n) {
    const c = b[i];
    if (c < 0x80) {
      i++;
      continue;
    }
    let need: number;
    let lo = 0x80;
    let hi = 0xbf;
    if (c >= 0xc2 && c <= 0xdf) need = 1;
    else if (c >= 0xe0 && c <= 0xef) {
      need = 2;
      if (c === 0xe0) lo = 0xa0;
      else if (c === 0xed) hi = 0x9f;
    } else if (c >= 0xf0 && c <= 0xf4) {
      need = 3;
      if (c === 0xf0) lo = 0x90;
      else if (c === 0xf4) hi = 0x8f;
    } else return i;
    if (i + need >= n) return i;
    const d = b[i + 1];
    if (d < lo || d > hi) return i;
    for (let k = 2; k <= need; k++) {
      const x = b[i + k];
      if (x < 0x80 || x > 0xbf) return i;
    }
    i += need + 1;
  }
  return -1;
}

// ---------------------------------------------------------------- scanner

type Rec = {
  /** 1-based line where the record starts. */
  line: number;
  /** 1-based line where the record ends (r2 M2). */
  endLine: number;
  /** Total cells, stored or not. */
  count: number;
  /** Flat [start, end, quoted] per stored cell. */
  spans: number[];
  /** Every cell unquoted and only spaces, tabs or NBSP: not a row (spec section 3). */
  blank: boolean;
  /** A quoted cell has text after its closing quote. */
  malformed: boolean;
  /** A quoted cell holds a lone CR, which many editors show as a line break (r3 S1). */
  cr: boolean;
};
type ScanFail = { code: "lone_cr" | "unterminated_quote"; line: number };

/**
 * Split text into records. Cells are kept as spans so that values of columns the CLI
 * ignores are never turned into strings. `limit.n` caps the stored cells per record.
 */
function scan(t: string, limit: { n: number }, onRecord: (r: Rec) => void): ScanFail | undefined {
  const n = t.length;
  let i = 0;
  let line = 1;
  while (i < n) {
    const rec: Rec = { line, endLine: line, count: 0, spans: [], blank: true, malformed: false, cr: false };
    for (;;) {
      let j = i;
      let c = 0;
      while (j < n && isWs(t.charCodeAt(j))) j++; // r2 N7: NBSP too, as in the value trim
      let s: number;
      let e: number;
      let q = 0;
      if (j < n && t.charCodeAt(j) === 34) {
        const quoteLine = line;
        let k = j + 1;
        let closed = false;
        for (; k < n; k++) {
          c = t.charCodeAt(k);
          if (c === 34) {
            if (k + 1 < n && t.charCodeAt(k + 1) === 34) {
              k++;
              continue;
            }
            closed = true;
            break;
          }
          if (c === 10) line++;
          else if (c === 13) {
            if (k + 1 < n && t.charCodeAt(k + 1) === 10) {
              line++;
              k++;
            } else rec.cr = true;
          }
        }
        if (!closed) return { code: "unterminated_quote", line: quoteLine };
        s = j + 1;
        e = k;
        q = 1;
        rec.blank = false;
        k++;
        while (k < n && isWs(t.charCodeAt(k))) k++;
        if (k < n && !isTerminator(t.charCodeAt(k))) {
          rec.malformed = true;
          while (k < n && !isTerminator(t.charCodeAt(k))) k++;
        }
        i = k;
      } else {
        let k = i;
        while (k < n) {
          c = t.charCodeAt(k);
          if (c === 44 || c === 10 || c === 13) break;
          if (!isWs(c)) rec.blank = false;
          k++;
        }
        s = i;
        e = k;
        i = k;
      }
      if (rec.count < limit.n) rec.spans.push(s, e, q);
      rec.count++;
      rec.endLine = line;
      if (i >= n) break;
      c = t.charCodeAt(i);
      if (c === 44) {
        i++;
        continue;
      }
      if (c === 10) {
        i++;
        line++;
        break;
      }
      // c is CR: only CRLF is a line end.
      if (i + 1 < n && t.charCodeAt(i + 1) === 10) {
        i += 2;
        line++;
        break;
      }
      return { code: "lone_cr", line };
    }
    onRecord(rec);
  }
  return undefined;
}

function cellText(t: string, rec: Rec, idx: number): string {
  const s = rec.spans[idx * 3];
  const e = rec.spans[idx * 3 + 1];
  let v = t.slice(s, e);
  if (rec.spans[idx * 3 + 2] === 1 && v.includes('""')) v = v.replaceAll('""', '"');
  return trim(v);
}

// ---------------------------------------------------------------- tags

/**
 * A parsed optional cell. `key` is the canonical value when valid. `invalid` is the full trimmed text of an
 * invalid value (r2 S3: compared whole, clipped only when echoed). `num`: criticality written as 1, 2 or 3.
 */
type Tag = { set: boolean; key?: string; invalid?: string; num?: boolean };
const UNSET: Tag = { set: false };
const TAG_COLUMNS = ["model", "internet_facing", "criticality"] as const;
type TagColumn = (typeof TAG_COLUMNS)[number];

function parseInternetFacing(v: string): Tag {
  if (v === "") return UNSET;
  const l = v.length <= 5 ? v.toLowerCase() : "";
  if (l === "yes" || l === "true" || l === "1") return { set: true, key: "true" };
  if (l === "no" || l === "false" || l === "0") return { set: true, key: "false" };
  return { set: true, invalid: v };
}

function parseCriticality(v: string): Tag {
  if (v === "") return UNSET;
  const l = v.length <= 6 ? v.toLowerCase() : "";
  if (l === "low" || l === "high" || l === "medium") return { set: true, key: l === "low" ? "1" : l === "medium" ? "2" : "3" };
  if (l === "1" || l === "2" || l === "3") return { set: true, key: l, num: true };
  return { set: true, invalid: v };
}

/** Two set values agree only if both are valid and equal (an invalid value differs from everything). */
const sameTag = (a: Tag, b: Tag): boolean =>
  a.key !== undefined ? a.key === b.key : a.invalid !== undefined && a.invalid === b.invalid;

// ---------------------------------------------------------------- parser

type RowState = {
  line: number;
  values: Record<KnownColumn, string>;
  /** The row's own error, if any. */
  own?: UnverifiedRow;
  clientKey?: string;
  deviceKey?: string;
  /** First spelling of this client (spec section 3). */
  clientCanon?: string;
  tags: Record<TagColumn, Tag>;
  /** Tags after duplicate handling. */
  eff: Record<TagColumn, Tag>;
  conflictWith?: number[];
  /** All other rows of the conflicting device (conflictWith lists only the first few). */
  conflictTotal?: number;
};

/** Most other lines a conflicting row names (r1 M2). */
const MAX_OTHER_LINES = 10;

const fileError = (e: FileError): CsvParseFailed => ({ ok: false, error: e });

/** Parse an inventory CSV from raw file bytes. Pure: no I/O. Never throws on bad input. */
export function parseInventoryCsv(bytes: Uint8Array): CsvParseResult {
  if (bytes.length > MAX_FILE_BYTES) {
    return fileError({ code: "file_too_large", message: "File is larger than 10 MB. Split it by client." });
  }
  const bad = firstBadUtf8(bytes);
  if (bad >= 0) {
    return fileError({
      code: "invalid_utf8",
      offset: bad,
      message: `Not valid UTF-8 (first bad byte at offset ${bad}). In Excel choose CSV UTF-8 (Comma delimited).`,
    });
  }
  // The default decoder removes one leading BOM.
  const text = new TextDecoder("utf-8").decode(bytes);

  let header: Rec | undefined;
  const data: Rec[] = [];
  let dataCount = 0;
  const limit = { n: Number.POSITIVE_INFINITY };
  const failed = scan(text, limit, (r) => {
    if (r.blank) return;
    if (!header) {
      header = r;
      limit.n = r.count;
      return;
    }
    dataCount++;
    if (dataCount <= MAX_ROWS) data.push(r);
  });
  if (failed) {
    const message =
      failed.code === "lone_cr"
        ? `Line ${failed.line}: this line ends with a lone CR. Use CRLF or LF line endings. In Excel choose CSV UTF-8 (Comma delimited).`
        : `Line ${failed.line}: quoted field is never closed.`;
    return fileError({ code: failed.code, line: failed.line, message });
  }
  const head: Rec | undefined = header;
  if (!head) return fileError({ code: "empty_file", message: "File is empty. Expected a header row." });

  // ---- header
  const names: string[] = [];
  if (head.malformed) {
    // r2 N1: a header cell cannot be read, so which columns exist would be a guess.
    return fileError({
      code: "header_malformed_quote",
      line: head.line,
      message: `Line ${head.line}: a quoted header cell has text after its closing quote.`,
    });
  }
  if (head.endLine !== head.line || head.cr) {
    // r3 M1: a line break in a header cell may have swallowed device lines into a header name.
    const span = head.endLine !== head.line ? ` (the header spans lines ${head.line} to ${head.endLine})` : "";
    return fileError({
      code: "header_line_break",
      line: head.line,
      message: `Line ${head.line}: a header cell holds a line break${span}; check for a stray quote.`,
    });
  }
  // r2 N9: only a BOM at the very start of the first header cell is removed (the decoder takes one already).
  // r3 N2: trimmed again after the BOM, so a space after it is not part of the name.
  for (let k = 0; k < head.count; k++) {
    const nm = cellText(text, head, k);
    names.push(k === 0 ? trim(nm.replace(/^﻿+/, "")) : nm);
  }
  const index = new Map<KnownColumn, number>();
  const dupes: KnownColumn[] = [];
  names.forEach((nm, k) => {
    const key = keyOf(nm) as KnownColumn;
    if (!(KNOWN_COLUMNS as readonly string[]).includes(key)) return;
    if (index.has(key)) dupes.push(key);
    else index.set(key, k);
  });
  const missing = REQUIRED.find((c) => !index.has(c));
  if (missing) {
    if (names.some((nm) => nm.includes(";") || nm.includes("\t"))) {
      return fileError({
        code: "header_delimiter",
        line: head.line,
        message: `Line ${head.line}: the header uses semicolons or tabs. Only commas are accepted. In Excel choose CSV UTF-8 (Comma delimited).`,
      });
    }
    const found = names.filter((nm) => nm !== "");
    const shown = found.slice(0, 50).map((nm) => esc(clip(nm, ECHO_MAX)));
    const more = found.length > 50 ? ` and ${found.length - 50} more` : "";
    return fileError({
      code: "missing_column",
      line: head.line,
      column: missing,
      message: `Line ${head.line}: missing required column "${missing}". Found: ${shown.join(", ")}${more}.`,
    });
  }
  if (dupes.length > 0) {
    return fileError({
      code: "duplicate_header",
      line: head.line,
      column: dupes[0],
      message: `Line ${head.line}: column "${esc(dupes[0])}" appears twice.`,
    });
  }
  if (dataCount === 0) return fileError({ code: "header_only", message: "No data rows after the header." });
  if (dataCount > MAX_ROWS) {
    return fileError({ code: "too_many_rows", message: `More than ${MAX_ROWS} rows. Split the file.` });
  }

  // ---- rows, pass 1: each row on its own
  const warnings: CsvWarning[] = [];
  const states: RowState[] = [];
  const unverified: UnverifiedRow[] = [];
  let numbersUsed = false;

  for (const rec of data) {
    const empty = {} as Record<KnownColumn, string>;
    const st: RowState = { line: rec.line, values: empty, tags: { ...emptyTags() }, eff: { ...emptyTags() } };
    states.push(st);
    if (rec.malformed) {
      st.own = {
        line: rec.line,
        code: "malformed_quote",
        reason: `Line ${rec.line}: a quoted cell has text after its closing quote.`,
      };
      continue;
    }
    if (rec.count !== head.count) {
      st.own = {
        line: rec.line,
        code: "wrong_cell_count",
        reason: `Line ${rec.line}: expected ${head.count} cells (the header has ${head.count}), found ${rec.count}.`,
      };
      continue;
    }
    for (const col of KNOWN_COLUMNS) {
      const idx = index.get(col);
      st.values[col] = idx === undefined ? "" : cellText(text, rec, idx);
    }
    const v = st.values;
    const raw = () => rawKnown(v);
    const blank = REQUIRED.find((c) => v[c] === "");
    if (blank) {
      st.own = {
        line: rec.line,
        code: "required_blank",
        column: blank,
        reason: `Line ${rec.line}: "${blank}" is required and is blank.`,
        raw: raw(),
      };
    } else if (KNOWN_COLUMNS.some((c) => /[\r\n]/.test(v[c]))) {
      // r2 M2: every known column is a short single value, so a line break is almost always a stray quote.
      const lb = KNOWN_COLUMNS.find((c) => /[\r\n]/.test(v[c])) as KnownColumn;
      st.own = {
        line: rec.line,
        code: "line_break_in_cell",
        column: lb,
        reason: `Line ${rec.line}: "${lb}" holds a line break; check for a stray quote.`,
        raw: raw(),
      };
    } else {
      const long = LENGTH_ORDER.find((c) => overLimit(v[c], MAX_LENGTH[c]));
      if (long) {
        st.own = {
          line: rec.line,
          code: "cell_too_long",
          column: long,
          reason: `Line ${rec.line}: "${long}" is longer than ${MAX_LENGTH[long]} characters.`,
          raw: raw(),
        };
      }
    }
    // Rows with a usable client and device take part in duplicate detection.
    const usable = (c: "client" | "device") => v[c] !== "" && !overLimit(v[c], MAX_LENGTH[c]);
    if (usable("client") && usable("device")) {
      st.clientKey = keyOf(v.client);
      st.deviceKey = keyOf(v.device);
      st.clientCanon = v.client;
    }
    if (!st.own) {
      st.tags.model = v.model === "" ? UNSET : { set: true, key: v.model };
      st.tags.internet_facing = parseInternetFacing(v.internet_facing);
      st.tags.criticality = parseCriticality(v.criticality);
      st.eff = { ...st.tags };
    }
  }
  // r2 M2: a record that spans lines may have swallowed the next row through a stray quote in a
  // column the CLI does not read. The span is positional, so it is reported without reading the cell.
  // r3 S2: given with line_break_in_cell too, so the swallowed lines are named.
  // r3 S1: a lone CR inside quotes looks like a line end in most editors, so it warns too (unless the
  // row already has the line-break error, which says the same).
  data.forEach((rec, i) => {
    let message: string;
    if (rec.endLine !== rec.line) {
      message = `Line ${rec.line}: this row spans lines ${rec.line} to ${rec.endLine}; check for a stray quote.`;
    } else if (rec.cr && states[i].own?.code !== "line_break_in_cell") {
      message = `Line ${rec.line}: a quoted cell holds a lone CR, which many editors show as a line break; check for a stray quote.`;
    } else return;
    warnings.push({ line: rec.line, code: "row_spans_lines", endLine: rec.endLine, message });
  });

  // ---- client spellings
  const clients = new Map<string, { canon: string; line: number; seen: Set<string> }>();
  for (const st of states) {
    if (st.clientKey === undefined || st.clientCanon === undefined) continue;
    const first = clients.get(st.clientKey);
    if (!first) {
      clients.set(st.clientKey, { canon: st.clientCanon, line: st.line, seen: new Set([st.clientCanon.normalize("NFC")]) });
      continue;
    }
    // r2 N6: spellings equal after NFC look the same, so they are one spelling. One warning per spelling (spec 5).
    const nfc = st.clientCanon.normalize("NFC");
    if (!first.seen.has(nfc)) {
      first.seen.add(nfc);
      warnings.push({
        line: st.line,
        code: "client_spelling_merged",
        otherLine: first.line,
        client: first.canon,
        device: st.values.device,
        spelling: st.clientCanon,
        message: `Line ${st.line}: client "${esc(st.clientCanon)}" is treated as "${esc(first.canon)}" from line ${first.line}.`,
      });
    }
    st.clientCanon = first.canon;
  }

  // ---- duplicates
  const groups = new Map<string, RowState[]>();
  for (const st of states) {
    if (st.clientKey === undefined || st.deviceKey === undefined) continue;
    const gk = `${st.clientKey.length}:${st.clientKey}${st.deviceKey}`;
    const g = groups.get(gk);
    if (g) g.push(st);
    else groups.set(gk, [st]);
  }
  const repeatRows = new Set<RowState>();
  for (const members of groups.values()) {
    if (members.length < 2) continue;
    // A row's own error wins over a conflict (r1 rulings 2 and 4): only error-free rows are compared.
    const valid = members.filter((m) => !m.own);
    const failed = members.filter((m) => m.own);
    const sig = (m: RowState) => `${keyOf(m.values.vendor)}\u0000${keyOf(m.values.product)}\u0000${m.values.version}`;
    const first = valid.length ? sig(valid[0]) : "";
    const agree = valid.every((m) => sig(m) === first);
    if (!agree) {
      // Bounded per row (r1 M2): at most MAX_OTHER_LINES lines are named; the total is kept.
      const head = valid.slice(0, MAX_OTHER_LINES + 1);
      for (const m of valid) {
        m.conflictWith = head.filter((o) => o !== m).slice(0, MAX_OTHER_LINES).map((o) => o.line);
        m.conflictTotal = valid.length - 1;
      }
      continue;
    }
    if (valid.length >= 1) {
      // r1 S6: the used row says which lines of the same device failed, once per failed line (r2 S1).
      for (const f of failed) {
        warnings.push({
          line: valid[0].line,
          code: "duplicate_row_failed",
          otherLine: f.line,
          client: valid[0].clientCanon,
          device: valid[0].values.device,
          message: `Line ${valid[0].line}: device "${esc(valid[0].values.device)}" for client "${esc(valid[0].clientCanon ?? "")}" also appears on line ${f.line}, which failed. Check that line.`,
        });
      }
    }
    if (valid.length < 2) continue;
    const used = valid[0];
    const cur: Record<TagColumn, Tag> = { ...used.tags };
    // The two differing values that caused a drop: the first value and its line, and the line of the second.
    type Drop = { first: Tag; firstLine: number; secondLine: number };
    const dropped: Partial<Record<TagColumn, Drop>> = {};
    // Source line of each current value (r1 S4); a later row's value takes over when it fills a blank.
    const curLine: Record<TagColumn, number> = { model: used.line, internet_facing: used.line, criticality: used.line };
    const who = (m: RowState) => `device "${esc(m.values.device)}" for client "${esc(used.clientCanon ?? "")}"`;
    for (const m of valid.slice(1)) {
      repeatRows.add(m);
      warnings.push({
        line: m.line,
        code: "duplicate_repeat",
        otherLine: used.line,
        client: used.clientCanon,
        device: m.values.device,
        message: `Line ${m.line}: ${who(m)} repeats line ${used.line}. This row is ignored.`,
      });
      for (const col of TAG_COLUMNS) {
        const t = m.tags[col];
        const d = dropped[col];
        if (d) {
          // r2 M1: the two values that caused the drop differ, so any later set value differs from one of them.
          // r2 S2: name that one (the first, unless the new value equals it).
          if (t.set) {
            const other = sameTag(d.first, t) ? d.secondLine : d.firstLine;
            warnings.push({
              line: m.line,
              code: "duplicate_tag_differs",
              otherLine: other,
              column: col, client: used.clientCanon, device: m.values.device,
              message: `Line ${m.line}: ${who(m)} repeats line ${other} but "${col}" differs. The value is ignored for this device.`,
            });
          }
          continue;
        }
        if (!t.set && !cur[col].set) continue;
        if (t.set !== cur[col].set) {
          // r3 S3: a blank repeat names the line the set value came from; a repeat that fills a blank names the used row.
          const other = t.set ? used.line : curLine[col];
          if (t.set) {
            cur[col] = t;
            curLine[col] = m.line;
          }
          const lowers =
            col === "internet_facing" && cur[col].key === "false"
              ? " This lowers priority: a blank would be treated as internet-facing."
              : "";
          warnings.push({
            line: m.line,
            code: "duplicate_tag_blank",
            otherLine: other,
            column: col, client: used.clientCanon, device: m.values.device,
            message: `Line ${m.line}: ${who(m)} repeats line ${other}; "${col}" is blank on one row. The set value is used.${lowers}`,
          });
        } else if (!sameTag(cur[col], t)) {
          const other = curLine[col];
          dropped[col] = { first: cur[col], firstLine: other, secondLine: m.line };
          cur[col] = UNSET;
          warnings.push({
            line: m.line,
            code: "duplicate_tag_differs",
            otherLine: other,
            column: col, client: used.clientCanon, device: m.values.device,
            message: `Line ${m.line}: ${who(m)} repeats line ${other} but "${col}" differs. The value is ignored for this device.`,
          });
        }
      }
    }
    used.eff = cur;
  }

  // ---- assemble in file order
  const rows: ValidRow[] = [];
  for (const st of states) {
    if (st.conflictWith) {
      const v = st.values;
      const others = st.conflictWith;
      const more = (st.conflictTotal ?? others.length) - others.length;
      const named = others.length === 1 ? `line ${others[0]}` : `lines ${others.join(", ")}`;
      const lines = more > 0 ? `${named} and ${more} more` : named;
      unverified.push({
        line: st.line,
        code: "conflicting_duplicate",
        otherLines: others,
        reason: `Line ${st.line}: device "${esc(v.device)}" for client "${esc(st.clientCanon ?? "")}" conflicts with ${lines}. All rows of this device are unverified.`,
        raw: rawKnown(v),
      });
      continue;
    }
    if (st.own) {
      unverified.push(st.own);
      continue;
    }
    const tagIf = st.tags;
    if (tagIf.internet_facing.invalid !== undefined) {
      warnings.push({
        line: st.line,
        code: "internet_facing_invalid",
        column: "internet_facing",
        client: st.clientCanon,
        device: st.values.device,
        message: `Line ${st.line}: "internet_facing" must be yes, no, true, false, 1 or 0, not "${esc(clip(tagIf.internet_facing.invalid, ECHO_MAX))}". This tag is ignored.`,
      });
    }
    if (tagIf.criticality.invalid !== undefined) {
      warnings.push({
        line: st.line,
        code: "criticality_invalid",
        column: "criticality",
        client: st.clientCanon,
        device: st.values.device,
        message: `Line ${st.line}: "criticality" must be low, medium, high, 1, 2 or 3, not "${esc(clip(tagIf.criticality.invalid, ECHO_MAX))}". This tag is ignored.`,
      });
    }
    if (repeatRows.has(st)) continue;
    const v = st.values;
    const row: ValidRow = {
      line: st.line,
      client: st.clientCanon ?? v.client,
      device: v.device,
      vendor: v.vendor,
      product: v.product,
      version: v.version,
    };
    const e = st.eff;
    if (e.model.set && e.model.key !== undefined) row.model = e.model.key;
    if (e.internet_facing.key !== undefined) row.internetFacing = e.internet_facing.key === "true";
    if (e.criticality.key !== undefined) row.criticality = Number(e.criticality.key) as 1 | 2 | 3;
    // r2 N4: only a number that reaches a used row needs the summary note.
    if (e.criticality.num) numbersUsed = true;
    if (e.internet_facing.invalid !== undefined) row.internetFacingInvalid = e.internet_facing.invalid;
    if (e.criticality.invalid !== undefined) row.criticalityInvalid = e.criticality.invalid;
    rows.push(row);
  }

  warnings.sort((a, b) => a.line - b.line);
  return {
    ok: true,
    rows,
    unverified,
    warnings,
    rowsRead: data.length,
    criticalityNumbersUsed: numbersUsed,
  };
}

function emptyTags(): Record<TagColumn, Tag> {
  return { model: UNSET, internet_facing: UNSET, criticality: UNSET };
}

/** Known-column values that are short enough to show; over-long ones are left out. */
function rawKnown(v: Record<KnownColumn, string>): Partial<Record<KnownColumn, string>> {
  const out: Partial<Record<KnownColumn, string>> = {};
  for (const col of KNOWN_COLUMNS) {
    const max = (MAX_LENGTH as Record<string, number | undefined>)[col] ?? ECHO_MAX;
    if (!overLimit(v[col], max)) out[col] = v[col];
  }
  return out;
}
