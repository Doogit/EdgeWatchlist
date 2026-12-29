// U4.7: the output of `check` (ARCHITECTURE 4.3 and 7.2, csv-spec sections 5, 7, 9 and 10, D-21, D-47,
// D-48, D-56, review C23). Per client, one JSON file (schemas/v1/cli-output.1.0.schema.json) and one CSV
// file in the output folder; the run summary and the row messages for the terminal; the exit code.
// Rule 2: every input row that is a device or cannot be read is in some file, as a device or an input row
// (a repeat of an earlier device is neither: the JSON names it in a duplicate_repeat warning, the CSV has
// no warnings). Rule 3: the files stay on this
// machine; the issue link is printed, never fetched, and carries no inventory value. Rule 5: fetched text
// (reasons, notes, the catalog's out-of-scope reason, the attribution) is written as plain JSON strings,
// neutralised in CSV cells and escaped when printed.
import type { CheckDevice, CheckFix, CheckItem, CheckResult, OutputWriter } from "./check.ts";
import { esc, keyOf } from "./csv.ts";
import { ensureDir, writePrivateFile } from "./dirs.ts";
import { EOL_BANNER } from "./eol.ts";
import type { HistoryRow, HistoryView } from "./state.ts";
import { type LocalIndex, readLocalIndex, sha256Hex, type Store } from "./sync.ts";
import { CLI_VERSION } from "./version.ts";

export const OUTPUT_SCHEMA_VERSION = "1.1";
/** D-48: where to ask for a missing product. No query values: nothing from the inventory goes in it. */
export const ISSUE_URL = "https://github.com/Doogit/EdgeWatchlist/issues/new?template=product-not-in-catalog.md";
export const PUBLIC_ISSUE_NOTE = "This goes to a public issue. Use the vendor's product name, not your client's.";
/** The file for rows whose client cell cannot be read. A slug name never starts with "_". */
export const NO_CLIENT_FILE = "_no-client";

// C0 and C1 controls, DEL, ALM, zero-width marks with LRM and RLM, bidi embeddings and isolates, the
// line and paragraph separators, the BOM and other invisible format characters: they can move the cursor,
// forge a line or hide a difference.
const UNSAFE_RANGES: ReadonlyArray<readonly [number, number]> = [
  [0x00, 0x1f],
  [0x7f, 0x9f],
  [0xad, 0xad], // soft hyphen
  [0x34f, 0x34f], // combining grapheme joiner
  [0x61c, 0x61c],
  [0x115f, 0x1160], // Hangul fillers
  [0x17b4, 0x17b5],
  [0x180b, 0x180f], // Mongolian free variation selectors and vowel separator
  [0x200b, 0x200f],
  [0x2028, 0x202e],
  [0x2060, 0x206f], // word joiner, invisible operators, isolates, deprecated format controls
  [0x3164, 0x3164], // Hangul filler
  [0xfe00, 0xfe0f], // variation selectors
  [0xfeff, 0xfeff],
  [0xffa0, 0xffa0], // halfwidth Hangul filler
  [0xfff9, 0xfffb], // interlinear annotation
  [0xd800, 0xdfff], // lone surrogates (a valid pair is one code point above this range)
  [0xe0000, 0xe007f], // tag characters
  [0xe0100, 0xe01ef], // variation selectors supplement
];
const isUnsafe = (cp: number) => UNSAFE_RANGES.some(([a, b]) => cp >= a && cp <= b);
const hex = (cp: number) => `\\u${cp.toString(16).padStart(4, "0")}`;
const BOM = String.fromCodePoint(0xfeff);

/** Unsafe characters written as \uXXXX; everything else as it is. */
function escapeUnsafe(s: string): string {
  let out = "";
  for (const ch of s) {
    const cp = ch.codePointAt(0) as number;
    out += isUnsafe(cp) ? hex(cp) : ch;
  }
  return out;
}

/** Text safe to print: unsafe characters written as \uXXXX; everything else as it is. */
export function termSafe(s: string): string {
  return escapeUnsafe(s);
}

/**
 * One quoted CSV cell. A cell that starts with = + - @ tab or CR gets a leading single quote, so a
 * spreadsheet never reads it as a formula (C23, csv-spec section 7); a backslash is doubled and unsafe
 * characters, line breaks included, are written as \uXXXX, so every row is one line and a typed
 * "‮" never reads the same as the real character.
 */
export function csvCell(s: string): string {
  const lead = /^[=+\-@\t\r]/.test(s) ? "'" : "";
  return `"${escapeUnsafe((lead + s).replaceAll("\\", "\\\\")).replaceAll('"', '""')}"`;
}

/**
 * ARCHITECTURE 7.2, D-56: a client's file name is a slug of the name plus 8 hex digits of the SHA-256 of
 * its key (csv-spec section 3), so names that slug alike ("Acme Inc", "Acme-Inc") never share a file, and
 * the name is the same on every run. Only [a-z0-9-]: no separator, dot, reserved device name or
 * trailing dot can reach the file system.
 */
export async function clientFileName(client: string | null): Promise<string> {
  if (client === null) return NO_CLIENT_FILE;
  const key = keyOf(client);
  const slug = key.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+/, "").slice(0, 40).replace(/-+$/, "");
  const hash = (await sha256Hex(new TextEncoder().encode(key))).slice(0, 8);
  return `${slug || "client"}-${hash}`;
}

/** The words for a `later_than` bound: the record names no fixed version, and a later one may still be affected. */
export const listedUpTo = (version: string): string => `listed up to ${version}; check the advisory for a fixed version`;

/** ARCHITECTURE 5.1. */
export function fixText(fix: CheckFix | null): string {
  if (fix === null) return "";
  return fix.kind === "first_fixed" ? `fixed in ${fix.version}` : listedUpTo(fix.version);
}

/** Two clients give one output file name (ARCHITECTURE 4.3). The message names no client. */
export class OutputCollisionError extends Error {}
/** The files could not be written. The message names no client, device or path (rule 3). */
export class OutputWriteError extends Error {}

export type OutputHeader = {
  generated_at: string;
  cli_version: string;
  rules_format: string;
  data: { seq: number; generated_at: string; last_ingest_at: string; age_minutes: number };
  coverage: { since: string; plus_kev: boolean };
  attribution: string;
};

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The file header from the local index (sync checked its shape). Throws when a field is missing. */
export function headerFrom(index: LocalIndex, now: Date): OutputHeader {
  const c = index.coverage;
  if (!isObj(c) || typeof c.since !== "string" || typeof c.plus_kev !== "boolean" || typeof index.attribution !== "string" || typeof index.generated_at !== "string") {
    throw new Error("the local index has no coverage, attribution or generated_at");
  }
  const last = index.status.last_ingest_at;
  return {
    generated_at: now.toISOString(),
    cli_version: CLI_VERSION,
    rules_format: index.rules_format,
    data: {
      seq: index.seq,
      generated_at: index.generated_at,
      last_ingest_at: last,
      age_minutes: Math.max(0, Math.floor((now.getTime() - Date.parse(last)) / 60_000)),
    },
    coverage: { since: c.since, plus_kev: c.plus_kev },
    attribution: index.attribution,
  };
}

/**
 * The state step's `history` (U4.6, state.ts) gives each row's change, first_seen, acknowledged_at and the
 * acknowledgement's note by CSV line and CVE (`cve` null for a whole-device row). Anything else is ignored.
 */
const isHistory = (h: unknown): h is HistoryView => isObj(h) && typeof h.get === "function";

export type ClientFile = { name: string; client: string | null; json: Record<string, unknown>; csv: string };

const INPUT_CODES = new Set(["vendor_product_unknown", "vendor_product_ambiguous", "out_of_scope"]);
/** A row that maps to no device goes in `input_rows` (ARCHITECTURE 4.3). */
const isInputRow = (d: CheckDevice) => d.row === null || d.status === "out_of_scope" || INPUT_CODES.has(d.code ?? "");
const RANK: Record<string, number> = { act: 0, schedule: 1, track: 2, check: 3, unknown: 4 };
const CSV_COLUMNS = [
  "schema_version", "generated_at", "data_seq", "data_as_of", "line", "client", "device", "vendor", "product", "version", "model",
  "cve", "verdict", "code", "reason", "note", "fix", "priority", "priority_reasons", "change", "first_seen", "acknowledged_at", "ack_note",
  "condition", "upgrade_url",
] as const;

// The final two header cells carry their values so a valid, header-only CSV still states its window.
// Keep the existing columns and their order stable for positional readers.
const coverageColumns = (header: OutputHeader) => [
  `coverage_since=${header.coverage.since}`,
  `coverage_plus_kev=${header.coverage.plus_kev}`,
] as const;

/** Spaces, tabs and NBSP, as the CSV reader trims (csv-spec section 3). */
const isTrimmed = (c: number) => c === 0x20 || c === 0x09 || c === 0xa0;
function trimCell(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && isTrimmed(s.charCodeAt(a))) a++;
  while (b > a && isTrimmed(s.charCodeAt(b - 1))) b--;
  return s.slice(a, b);
}

function typedClient(d: CheckDevice): string | null {
  const raw = d.failed?.raw?.client;
  // A cell with a line break is unreadable (a stray quote swallowed lines): _no-client (ARCHITECTURE 4.3).
  if (raw === undefined || trimCell(raw) === "" || /[\r\n]/.test(raw)) return null;
  return trimCell(raw);
}

/**
 * The parser keys a client only when its client and device cells are both non-blank and not over-long (csv.ts); a
 * line break does not stop it, and an over-long cell is absent from `raw`. It warns about a merged spelling only
 * then. A failed row without a usable device cell is never merged: it shows what was typed (r17 C-N1, r19 C-S1).
 */
function keyedFailed(d: CheckDevice): boolean {
  const dev = d.failed?.raw?.device;
  return dev !== undefined && trimCell(dev) !== "";
}

function clientOf(d: CheckDevice, canon: Map<string, string>): string | null {
  if (d.row) return d.row.client;
  const t = typedClient(d);
  return t === null ? null : keyedFailed(d) ? (canon.get(keyOf(t)) ?? t) : t;
}

type Group = { client: string | null; devices: Record<string, unknown>[]; rows: Record<string, unknown>[]; input_rows: Record<string, unknown>[]; warnings: Record<string, unknown>[] };

/** One file per client, in order of first line. Pure apart from hashing. */
export async function buildClientFiles(result: CheckResult, header: OutputHeader, history?: unknown): Promise<ClientFile[]> {
  const hist = isHistory(history) ? history : null;
  const today = header.generated_at.slice(0, 10);
  const groups = new Map<string, Group>(); // by file name
  const keyByName = new Map<string, string | null>();
  const nameByLine = new Map<number, string>();

  const groupFor = async (client: string | null): Promise<Group> => {
    const name = await clientFileName(client);
    const key = client === null ? null : keyOf(client);
    if (keyByName.has(name) && keyByName.get(name) !== key) throw new OutputCollisionError("two clients give the same output file name");
    keyByName.set(name, key);
    let g = groups.get(name);
    if (!g) {
      g = { client: client === null ? null : (canon.get(keyOf(client)) ?? client), devices: [], rows: [], input_rows: [], warnings: [] };
      groups.set(name, g);
    }
    return g;
  };

  // The history rows grouped by line once, so the change-row step is linear in devices plus rows (r10 C-S1).
  const histByLine = new Map<number, HistoryRow[]>();
  if (hist && Array.isArray(hist.rows)) {
    for (const h of hist.rows) {
      const list = histByLine.get(h.line);
      if (list) list.push(h);
      else histByLine.set(h.line, [h]);
    }
  }

  // `canon` maps a client key to the spelling the devices carry (the first one, csv-spec section 5).
  const canon = new Map<string, string>();
  for (const d of result.devices) if (d.row && !canon.has(keyOf(d.row.client))) canon.set(keyOf(d.row.client), d.row.client);
  // A client with no valid row merges its typed spellings to the first one, as the parser's warning says (r16 C-N1).
  for (const d of result.devices) {
    const t = d.row || !keyedFailed(d) ? null : typedClient(d);
    if (t !== null && !canon.has(keyOf(t))) canon.set(keyOf(t), t);
  }
  for (const d of result.devices) {
    const client = clientOf(d, canon);
    const g = await groupFor(client);
    nameByLine.set(d.line, await clientFileName(client));
    const raw = d.failed?.raw;
    // A failed row's cells are as typed: trim them and make a blank one null, as a device's are (r5 K-N1).
    // A cell with a line break swallowed other rows' text (a stray quote): it is unreadable, so null (r8 K-S1).
    const cell = (v: string | undefined): string | null => (v === undefined || trimCell(v) === "" || /[\r\n]/.test(v) ? null : trimCell(v));
    const who = {
      client,
      device: d.row?.device ?? cell(raw?.device),
      vendor: d.row?.vendor ?? cell(raw?.vendor),
      product: d.row?.product ?? cell(raw?.product),
      version: d.row?.version ?? cell(raw?.version),
      model: d.row?.model ?? cell(raw?.model),
    };
    const past = (cve: string | null) => {
      const h = hist?.get(d.line, cve);
      return { change: h?.change ?? null, first_seen: h?.first_seen ?? today, acknowledged_at: h?.acknowledged_at ?? null, ack_note: h?.note ?? null };
    };
    // A CVE that stopped being listed this run (withdrawn, or its verdict moved to not_affected or not_listed)
    // has a history row but no item: report the change so the item does not vanish without a word (rule 2, r9 C-S1).
    // A line that is an input row now has no items, so its withdrawn CVEs are reported too (r10 C-N1).
    // On an input-row line only withdrawn rows count: a verdict_changed row there would turn a vanished CVE
    // (unverified, record_vanished) into a non-finding with priority none (r11 K-S1).
    const changeRows = (listed: Set<string>, onlyWithdrawn = false) => {
      for (const h of histByLine.get(d.line) ?? []) {
        if (h.cve === null || listed.has(h.cve)) continue;
        if (h.change !== "withdrawn" && (onlyWithdrawn || h.change !== "verdict_changed")) continue;
        const withdrawn = h.change === "withdrawn";
        g.rows.push({
          line: d.line,
          ...who,
          cve: h.cve,
          verdict: withdrawn ? "withdrawn" : h.verdict,
          code: withdrawn ? "withdrawn" : "verdict_changed",
          reason: withdrawn ? "this CVE was withdrawn since the last run" : "the verdict for this CVE changed since the last run",
          note: null,
          fix: null,
          fix_text: "",
          priority: "none",
          priority_label: "none",
          priority_reasons: [],
          condition: null,
          upgrade_url: null,
          ...past(h.cve),
        });
      }
    };
    const itemRows = (): CheckDevice["items"] => {
      const items = d.items.filter((i) => i.verdict === "affected" || i.verdict === "unverified").sort(byPriority);
      for (const i of items) {
        g.rows.push({
          line: d.line,
          ...who,
          cve: i.cve,
          verdict: i.verdict,
          code: i.code,
          reason: i.reason,
          note: i.note,
          fix: i.fix,
          fix_text: fixText(i.fix),
          priority: i.priority?.level ?? "check",
          priority_label: i.priority?.label ?? "check",
          priority_reasons: i.priority ? [...i.priority.priority_reasons] : [],
          condition: i.condition ?? "CVSS vector not available",
          upgrade_url: d.upgradeUrl ?? null,
          ...past(i.cve),
        });
      }
      return items;
    };
    if (isInputRow(d)) {
      // A CVE that vanished on a line that is an input row now is still an item (unverified, record_vanished): write it,
      // so its move and cleared acknowledgement are reported (r12 C-S1).
      const kept = itemRows();
      changeRows(new Set(kept.map((i) => i.cve)), true);
      const x: Record<string, unknown> = {
        line: d.line,
        ...who,
        verdict: d.status === "out_of_scope" ? "out_of_scope" : "unverified",
        code: d.code,
        reason: d.reason ?? "",
      };
      if (d.status === "out_of_scope") x.catalog_reason = d.catalogReason;
      if (d.code === "vendor_product_unknown") x.issue_url = ISSUE_URL;
      g.input_rows.push(x);
      continue;
    }
    g.devices.push({ line: d.line, ...who, status: d.status, code: d.code, reason: d.reason, counts: { ...d.counts }, eol: d.eol });
    if (d.status === "unverified") {
      g.rows.push({ line: d.line, ...who, cve: null, verdict: "unverified", code: d.code, reason: d.reason ?? "", note: null, fix: null, fix_text: "", priority: "check", priority_label: "check", priority_reasons: [], condition: null, upgrade_url: null, ...past(null) });
    }
    const items = itemRows();
    changeRows(new Set(items.map((i) => i.cve)));
  }
  // A repeat row makes no device, so a warning on its line (a row spanning lines, an invalid tag) has no
  // client of its own: a sibling warning on that line that names the client files it (r1 C-S1).
  for (const w of result.warnings) {
    if (w.client !== undefined && !nameByLine.has(w.line)) nameByLine.set(w.line, await clientFileName(w.client));
  }
  for (const w of result.warnings) {
    const name = nameByLine.get(w.line);
    const g = name !== undefined && groups.has(name) ? (groups.get(name) as Group) : await groupFor(w.client === undefined ? null : w.client);
    g.warnings.push({ line: w.line, code: w.code, message: w.message });
  }

  const files: ClientFile[] = [];
  for (const [name, g] of groups) {
    const json = {
      schema_version: OUTPUT_SCHEMA_VERSION,
      generated_at: header.generated_at,
      client: g.client,
      cli_version: header.cli_version,
      rules_format: header.rules_format,
      data: header.data,
      coverage: header.coverage,
      attribution: header.attribution,
      devices: g.devices,
      rows: g.rows,
      input_rows: g.input_rows,
      warnings: g.warnings,
    };
    files.push({ name, client: g.client, json, csv: toCsv(header, g) });
  }
  return files;
}

function byPriority(a: CheckItem, b: CheckItem): number {
  const r = (RANK[a.priority?.level ?? "check"] ?? 5) - (RANK[b.priority?.level ?? "check"] ?? 5);
  return r !== 0 ? r : a.cve < b.cve ? -1 : a.cve > b.cve ? 1 : 0;
}

function toCsv(header: OutputHeader, g: Group): string {
  const lines = [...g.rows, ...g.input_rows].sort((a, b) => (a.line as number) - (b.line as number));
  const text = (v: unknown): string => (v === null || v === undefined ? "" : Array.isArray(v) ? v.join(" ") : String(v));
  const out = [[...CSV_COLUMNS, ...coverageColumns(header)].map(csvCell).join(",")];
  for (const r of lines) {
    const cells: Record<(typeof CSV_COLUMNS)[number], unknown> = {
      schema_version: OUTPUT_SCHEMA_VERSION,
      generated_at: header.generated_at,
      data_seq: header.data.seq,
      data_as_of: header.data.last_ingest_at,
      line: r.line,
      client: r.client,
      device: r.device,
      vendor: r.vendor,
      product: r.product,
      version: r.version,
      model: r.model,
      cve: r.cve,
      verdict: r.verdict,
      code: r.code,
      reason: r.catalog_reason ? `${r.reason}: ${r.catalog_reason}` : r.reason,
      note: r.note,
      fix: r.fix_text,
      priority: r.priority,
      priority_reasons: r.priority_reasons,
      change: r.change,
      first_seen: r.first_seen,
      acknowledged_at: r.acknowledged_at,
      ack_note: r.ack_note,
      condition: r.condition,
      upgrade_url: r.upgrade_url,
    };
    out.push([...CSV_COLUMNS.map((c) => csvCell(text(cells[c]))), csvCell(header.coverage.since), csvCell(String(header.coverage.plus_kev))].join(","));
  }
  // A BOM so spreadsheet tools read the file as UTF-8; CRLF line ends (RFC 4180).
  return `${BOM}${out.join("\r\n")}\r\n`;
}

/** Writes each client's files into `dir` (0700), each file 0600 on Unix and replaced by rename (D-56). */
export function fileOutputWriter(opts: { dir: string; store: Store; now: () => Date; index?: LocalIndex }): OutputWriter & { written: string[] } {
  const written: string[] = [];
  return {
    written,
    async write(result: CheckResult, history?: unknown) {
      // The header describes the data the verdicts came from: the index the run itself read (r1 C-S2), not
      // index.json as it is now (a sync or a state step may have rewritten it since).
      const index = opts.index ?? result.index ?? readLocalIndex(opts.store);
      if (!index) throw new Error("no local index");
      const files = await buildClientFiles(result, headerFrom(index, opts.now()), history);
      try {
        ensureDir(opts.dir);
        for (const f of files) {
          for (const [ext, body] of [["json", `${JSON.stringify(f.json, null, 2)}\n`], ["csv", f.csv]] as const) {
            const path = `${opts.dir}/${f.name}.${ext}`;
            writePrivateFile(path, body);
            written.push(path);
          }
        }
      } catch {
        // A system error can name a path built from a client name (rule 3): keep none of it.
        throw new OutputWriteError("the output files could not be written");
      }
    },
  };
}

/**
 * csv-spec section 10: 1 when no data row got a verdict (unverified and out-of-scope rows count as no
 * verdict), with or without --strict; 2 with --strict and anything unverified; otherwise 0. Findings do
 * not change the code. File errors, usage errors and runs that cannot finish are 1 in the command.
 */
export function exitCodeOf(result: CheckResult, strict: boolean): 0 | 1 | 2 {
  if (!result.devices.some((d) => d.status === "checked")) return 1;
  if (strict && result.counts.unverified > 0) return 2;
  return 0;
}

/** The run summary (csv-spec section 5), printed on every run, even when every count is zero. */
export function summaryLines(result: CheckResult): string[] {
  const ds = result.devices;
  const n = (f: (d: CheckDevice) => boolean) => ds.filter(f).length;
  // A repeat that agrees with an earlier row is read but adds no device; it has a duplicate_repeat warning.
  const repeats = new Set(result.warnings.filter((w) => w.code === "duplicate_repeat").map((w) => w.line)).size;
  const c = result.counts;
  const lines = [
    `Rows read: ${ds.length + repeats}; with a verdict: ${n((d) => d.status === "checked")}; unverified rows: ${n((d) => d.status === "unverified")}; warnings: ${result.warnings.length}; out of scope: ${n((d) => d.status === "out_of_scope")}.`,
    `Devices assumed internet-facing: ${n((d) => d.row !== null && d.status !== "out_of_scope" && d.row.internetFacing === undefined)}. Merged client spellings: ${result.warnings.filter((w) => w.code === "client_spelling_merged").length}.`,
    `Devices: ${n((d) => !isInputRow(d))}. Affected: ${c.affected}, unverified: ${c.unverified}, not affected: ${c.not_affected}, not listed: ${c.not_listed}.`,
  ];
  const coverage = result.index?.coverage;
  if (isObj(coverage) && typeof coverage.since === "string" && typeof coverage.plus_kev === "boolean") {
    const { since, plus_kev } = coverage;
    lines.unshift(`Coverage window: CVEs since ${since}; ${plus_kev ? "includes older CISA KEV entries" : "older CISA KEV entries not included"}.`);
  }
  const pairs = new Map<string, { shown: string; count: number; line: number }>();
  for (const d of ds) {
    if (d.code !== "vendor_product_unknown" || !d.row) continue;
    const k = `${keyOf(d.row.vendor)}\u0000${keyOf(d.row.product)}`;
    const p = pairs.get(k);
    if (p) p.count++;
    else pairs.set(k, { shown: `"${esc(d.row.vendor)} / ${esc(d.row.product)}"`, count: 1, line: d.line });
  }
  if (pairs.size > 0) {
    const top = [...pairs.values()].sort((a, b) => b.count - a.count || a.line - b.line).slice(0, 5);
    lines.push(`Unmatched vendor/product pairs: ${pairs.size}; top: ${top.map((p) => `${p.shown} (${p.count})`).join(", ")}.`);
    lines.push(`A product missing from the catalog? Ask for it at ${ISSUE_URL}`);
    lines.push(PUBLIC_ISSUE_NOTE);
  }
  const eolCount = n((d) => d.eol.banner !== null);
  if (eolCount > 0) lines.push(`End-of-life releases: ${eolCount} device(s). ${EOL_BANNER}`);
  if (!result.signalsAvailable) lines.push('Signals were missing, stale or failed their hash check: every priority is "unknown (signals unavailable)". Verdicts are not changed.');
  if (result.criticalityNumbersUsed) lines.push("criticality 1 read as low, 3 as high; use low/medium/high to avoid doubt.");
  return lines.map(termSafe);
}

/** One line per row error, unresolved or out-of-scope row, unverified device and warning, by line (csv-spec section 9). */
export function messageLines(result: CheckResult): string[] {
  const out: Array<[number, string]> = [];
  for (const d of result.devices) {
    const pair = d.row ? `"${esc(d.row.vendor)} / ${esc(d.row.product)}"` : "";
    if (d.failed) out.push([d.line, d.reason ?? `Line ${d.line}: unverified.`]);
    else if (d.status === "out_of_scope") out.push([d.line, `Line ${d.line}: vendor/product ${pair} is out of scope: ${esc(d.catalogReason ?? "")}.`]);
    else if (d.code === "vendor_product_unknown") out.push([d.line, `Line ${d.line}: vendor/product ${pair} is not in the catalog. Unverified.`]);
    else if (d.code === "vendor_product_ambiguous") out.push([d.line, `Line ${d.line}: vendor/product ${pair} matches more than one catalog product. Unverified.`]);
    else if (d.status === "unverified") out.push([d.line, `Line ${d.line}: ${d.reason ?? "unverified"}.`]);
  }
  for (const w of result.warnings) out.push([w.line, w.message]);
  return out.sort((a, b) => a[0] - b[0]).map(([, s]) => termSafe(s));
}
