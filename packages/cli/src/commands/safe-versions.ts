import type { Dirs } from "../main.ts";
import { loadLocalFile } from "../local-data.ts";
import { diskStore, type Store } from "../sync.ts";

// U4.8: prints the published safe-version table (ARCHITECTURE 4.2) from the synced local copy.
// Exit codes: 0 printed; 2 not printed: an argument was given, there is no synced data, the data is
// stale (older than 24 hours: refused, never printed; run sync), the table is missing or malformed. A refusal never prints an empty table. The output says "lowest version with no
// listed CVE" (D-68) and never the word the command is named for.

// The statuses this CLI knows (ARCHITECTURE 4.2). Any other value is shown as unknown, never as clear (D-47).
const STATUSES = new Set([
  "clear_from",
  "no_fix",
  "enumerated_only",
  "unparsed",
  "unmapped",
  "no_data_in_window",
  "pattern_not_set",
]);
const KINDS = new Set(["first_fixed", "later_than"]);
const MAX_CELL = 200;

// Fetched strings are untrusted (rule 5): control, format, surrogate and line-separator characters
// are shown as \xNN or \u{N}, as are combining marks and spaces other than U+0020. Runs of spaces
// collapse to one so a cell cannot draw columns, and a long string is clipped.
function show(s: string): string {
  const chars = Array.from(s);
  const clipped = chars.length > MAX_CELL ? `${chars.slice(0, MAX_CELL).join("")}...` : s;
  const body = Array.from(clipped, (c) => {
    if (c === "\\") return "\\\\";
    if (c === " " || !/[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}\p{M}\u115f\u1160\u3164\uffa0]/u.test(c)) return c;
    const n = c.codePointAt(0) as number;
    return n < 0x100 ? `\\x${n.toString(16).padStart(2, "0")}` : `\\u{${n.toString(16)}}`;
  }).join("").replace(/ {2,}/g, " ");
  // A single edge space is hidden by column padding, so it is shown as \x20.
  return body.replace(/^ /, "\\x20").replace(/ $/, "\\x20");
}

const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/i;

type Row = { product: string; train: string; status: unknown; lowest_clear: unknown; lowest_clear_kind: unknown };

function asRows(data: Record<string, unknown>): Row[] | null {
  if (!Array.isArray(data.rows)) return null;
  for (const r of data.rows) {
    if (typeof r !== "object" || r === null || Array.isArray(r)) return null;
    if (typeof r.product !== "string" || typeof r.train !== "string" || typeof r.status !== "string") return null;
    if (r.lowest_clear !== null && typeof r.lowest_clear !== "string") return null;
    if (r.lowest_clear_kind !== null && typeof r.lowest_clear_kind !== "string") return null;
  }
  return data.rows as Row[];
}

// The window the table covers, from the file's own top-level coverage (fetched text, so escaped).
function windowText(coverage: unknown): string {
  if (typeof coverage !== "object" || coverage === null || Array.isArray(coverage)) return "CVE window not stated";
  const c = coverage as Record<string, unknown>;
  const since = typeof c.since === "string" ? show(c.since) : "an unstated date";
  return `CVEs published since ${since}${c.plus_kev === true ? ", plus KEV" : ""}`;
}

// The table's own date: the earliest row as_of by instant (rows may differ). A missing or malformed
// value makes the date unstated.
function earliestAsOf(rows: Row[]): string | null {
  const dates = rows.map((r) => (r as { as_of?: unknown }).as_of);
  const ok = (d: unknown): d is string => typeof d === "string" && RFC3339.test(d) && !Number.isNaN(Date.parse(d));
  if (dates.length === 0 || !dates.every(ok)) return null;
  return [...dates].sort((a, b) => Date.parse(a) - Date.parse(b))[0];
}

const tableDate = (rows: Row[]): string => {
  const d = earliestAsOf(rows);
  return d === null ? "an unstated date" : show(d);
};

// The index's last_ingest_at only tells that ingest went on; a table far older than it may have
// stopped being rebuilt (checked here, not a refusal: the date is printed either way).
function tableLags(rows: Row[], dataAt: string): boolean {
  const d = earliestAsOf(rows);
  return d !== null && Date.parse(dataAt) - Date.parse(d) > 24 * 3600 * 1000;
}

// The other direction: a table dated well after the data it claims to describe.
function tableAhead(rows: Row[], dataAt: string): boolean {
  const d = earliestAsOf(rows);
  return d !== null && Date.parse(d) - Date.parse(dataAt) > 24 * 3600 * 1000;
}

// Every row carries its own coverage; the top-level window is stated only if no row differs.
function windowsDiffer(rows: Row[], top: unknown): boolean {
  const want = windowText(top);
  return rows.some((r) => windowText((r as { coverage?: unknown }).coverage) !== want);
}

export async function safeVersions(
  store: Store,
  now: () => Date,
): Promise<{ exitCode: 0 | 2; out: string[]; err: string[] }> {
  const fail = (why: string) => ({ exitCode: 2 as const, out: [], err: [`safe-versions: ${why}`] });
  const r = await loadLocalFile(store, "safe-versions", now);
  if (!r.ok) return fail(r.reason);
  const rows = asRows(r.data);
  if (rows === null) return fail("the local table is malformed; run `edge-watchlist sync`");

  const table: string[][] = [["product", "train", "lowest", "kind", "status"]];
  // A (product, train) pair that appears more than once is contradictory: every copy prints as unknown.
  // Keyed on what the user sees, since escaping, collapsing and clipping are not one-to-one.
  const keyOf = (row: Row) => JSON.stringify([show(row.product), show(row.train)]);
  const seen = new Map<string, number>();
  for (const row of rows) seen.set(keyOf(row), (seen.get(keyOf(row)) ?? 0) + 1);
  for (const row of rows) {
    if ((seen.get(keyOf(row)) ?? 0) > 1) {
      table.push([show(row.product), show(row.train), "-", "-", "unknown"]);
      continue;
    }
    // A version is shown only for a known status of clear_from with a version and a known kind; any
    // other row prints as unknown or with its own known status and no version.
    const known = STATUSES.has(row.status as string);
    const clear = row.status === "clear_from";
    const usable = clear && typeof row.lowest_clear === "string" && row.lowest_clear.trim() !== "" && KINDS.has(row.lowest_clear_kind as string);
    if (clear && !usable) table.push([show(row.product), show(row.train), "-", "-", "unknown"]);
    else if (!known) table.push([show(row.product), show(row.train), "-", "-", "unknown"]);
    else if (usable) {
      // later_than is an inclusive bound: the bound itself is affected, only later versions are clear.
      const v = show(row.lowest_clear as string);
      const shown = row.lowest_clear_kind === "later_than" ? `after ${v}` : v;
      table.push([show(row.product), show(row.train), shown, row.lowest_clear_kind as string, "clear_from"]);
    } else table.push([show(row.product), show(row.train), "-", "-", row.status as string]);
  }
  const width = [0, 1, 2, 3].map((i) => Math.max(...table.map((t) => Array.from(t[i]).length)));
  const lines = table.map((t) => `${t.slice(0, 4).map((c, i) => c + " ".repeat(width[i] - Array.from(c).length)).join("  ")}  ${t[4]}`);
  const out = [
    "Per product and release train: the lowest version with no listed CVE.",
    `Window: ${windowsDiffer(rows, r.data.coverage) ? "the window differs between rows" : windowText(r.data.coverage)}. Table as of ${tableDate(rows)}. Data as of ${r.index.status.last_ingest_at}.`,
    ...(tableLags(rows, r.index.status.last_ingest_at)
      ? ["Warning: the table is more than 24 hours older than the data; it may have stopped being rebuilt."]
      : []),
    ...(tableAhead(rows, r.index.status.last_ingest_at)
      ? ["Warning: the table is dated more than 24 hours after the data; its date cannot be trusted."]
      : []),
    "",
    ...(rows.length === 0 ? ["no rows in the published table"] : lines),
    "",
    "Statuses:",
    "  clear_from: a version is given; \"after X\" means X itself is listed and only later versions in this train have no listed CVE in the window",
    "  no_fix: a CVE in this train has no fixed version, or its record does not state the versions above its fix",
    "  enumerated_only: only exact versions are listed, so nothing can be called clear",
    "  unparsed: data that could not be read, or a product with too many rules or checks for the table to be worked out",
    "  unmapped: the vendor has unmapped product strings",
    "  no_data_in_window: no CVE in the window gives an affected or unknown range or a fix in this train (cves may still count CVEs that name it); not a claim that it is clear",
    "  pattern_not_set: the product has no version pattern yet",
    "  unknown: a status this CLI does not know, or a train listed more than once",
    "A train with no row is unknown, never clear.",
  ];
  return { exitCode: 0, out, err: [] };
}

export async function run(args: string[], dirs: Dirs): Promise<number> {
  if (args.length > 0) {
    console.error("safe-versions: takes no arguments");
    return 2;
  }
  try {
    const r = await safeVersions(diskStore(dirs.data), () => new Date());
    for (const l of r.out) console.log(l);
    for (const l of r.err) console.error(l);
    return r.exitCode;
  } catch (e) {
    console.error(`safe-versions: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }
}
