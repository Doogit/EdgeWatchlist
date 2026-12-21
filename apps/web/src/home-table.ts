// U6.7: the home page's "lowest version with no listed CVE" table (D-68), read from the published safe-versions
// file (ARCHITECTURE 4.2). Pure: the caller passes today's date and the data's ingest time.
// A wrong version here is a silent miss (rule 2), so a version is shown only for a known `clear_from` row with a
// version and a known kind, as the CLI's `safe-versions` does; any other row shows its cause in words, and a row that
// cannot be read shows Unknown. No row is dropped. Every string here is fetched text: render it as text only.
import { show } from "../../../packages/display/src/cell.ts";
import { type EolRow, eolDisplay, isDate } from "../../../packages/display/src/eol.ts";

export type TableRow = { product: string; train: string; lowest: string; cause: boolean; eol: string; stale: boolean };
export type TableView = { ok: true; asOf: string; asOfText: string | null; window: string; lags: boolean; ahead: boolean; rows: TableRow[] } | { ok: false };

export const UNKNOWN = "Unknown: this row could not be read";
const CAUSES: Record<string, string> = {
  no_fix: "No fixed version published by vendor",
  enumerated_only: "Records list only exact versions, so no version can be named",
  unparsed: "Version data could not be read",
  unmapped: "Some of this vendor's product names are not mapped yet",
  no_data_in_window: "No CVE in the window gives a range or fix for this train",
  pattern_not_set: "This product has no version pattern yet",
};
const KINDS = new Set(["first_fixed", "later_than"]);
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/i;
const DAY_MS = 24 * 3600_000;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
// Fetched text is escaped and clipped by the same `show()` as the CLI's `safe-versions`; React then renders it as plain text.
const text = (v: unknown) => (typeof v === "string" ? show(v) : "(unreadable)");

// `cause` is true when the text is a sentence from this file, not a version.
function lowest(r: Obj, duplicate: boolean): { text: string; cause: boolean } {
  const cause = (text: string) => ({ text, cause: true });
  if (duplicate || typeof r.product !== "string" || typeof r.train !== "string") return cause(UNKNOWN);
  if (r.status !== "clear_from") return cause(Object.hasOwn(CAUSES, r.status as string) ? CAUSES[r.status as string] : UNKNOWN);
  if (typeof r.lowest_clear !== "string" || r.lowest_clear.trim() === "" || !KINDS.has(r.lowest_clear_kind as string)) return cause(UNKNOWN);
  // later_than is an inclusive bound: the bound itself is listed, only later versions are clear.
  const v = show(r.lowest_clear);
  return { text: r.lowest_clear_kind === "later_than" ? `after ${v}` : v, cause: false };
}

function eolRow(v: unknown): EolRow | null {
  if (!isObj(v) || typeof v.status !== "string" || typeof v.as_of !== "string") return null;
  if (v.eol_date !== null && typeof v.eol_date !== "string") return null;
  return { status: v.status, eol_date: v.eol_date as string | null, source_url: typeof v.source_url === "string" ? v.source_url : null, as_of: v.as_of };
}

function eolCell(v: unknown, today: string): { eol: string; stale: boolean } {
  const row = eolRow(v);
  const d = eolDisplay(row, today);
  if (d.status === "supported" && row) return { eol: `Vendor lists as supported (as of ${show(row.as_of)})`, stale: d.stale };
  if (d.status === "end_of_life") return { eol: row && isDate(row.eol_date) ? `End of life (${show(row.eol_date)})` : "End of life", stale: d.stale };
  return { eol: "Unknown", stale: d.stale };
}

function windowText(c: unknown): string {
  if (!isObj(c)) return "CVE window not stated";
  return `CVEs published since ${typeof c.since === "string" ? show(c.since) : "an unstated date"}${c.plus_kev === true ? ", plus KEV" : ""}`;
}

export function tableView(file: unknown, today: string, dataAt: string): TableView {
  if (!isObj(file) || !Array.isArray(file.rows) || !file.rows.every(isObj)) return { ok: false };
  const rows = file.rows as Obj[];
  // A (product, train) pair listed more than once is contradictory: every copy shows Unknown.
  // The key is the shown text, as in the CLI: trains that look the same in a cell are the same train.
  const key = (r: Obj) => JSON.stringify([text(r.product), text(r.train)]);
  const count = new Map<string, number>();
  for (const r of rows) count.set(key(r), (count.get(key(r)) ?? 0) + 1);
  // The table's date is its earliest row date; any missing or malformed date leaves it unstated.
  const dates = rows.map((r) => r.as_of);
  const ok = dates.length > 0 && dates.every((d) => typeof d === "string" && RFC3339.test(d) && !Number.isNaN(Date.parse(d)));
  const earliest = ok ? [...(dates as string[])].sort((a, b) => Date.parse(a) - Date.parse(b))[0] : null;
  // Every row carries its own coverage; the file's window is stated only if no row differs (as the CLI does).
  const top = windowText(file.coverage);
  const gap = earliest === null ? Number.NaN : Date.parse(dataAt) - Date.parse(earliest);
  return {
    ok: true,
    asOf: earliest ?? "an unstated date",
    asOfText: earliest ? `${new Date(earliest).toISOString().slice(0, 10)} ${new Date(earliest).toISOString().slice(11, 16)} UTC` : null,
    window: rows.some((r) => windowText(r.coverage) !== top) ? "the window differs between rows" : top,
    lags: gap > DAY_MS,
    ahead: gap < -DAY_MS,
    rows: rows.map((r) => {
      const l = lowest(r, (count.get(key(r)) ?? 0) > 1);
      return { product: text(r.product), train: text(r.train), lowest: l.text, cause: l.cause, ...eolCell(r.eol, today) };
    }),
  };
}
