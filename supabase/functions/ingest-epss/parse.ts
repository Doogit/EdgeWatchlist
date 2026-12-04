// U1.6 ingest-epss: pure parsing (no network, no DB).
//
// Source: FIRST's EPSS API (primary-source check 2026-12-03/04, see the unit's
// sources notes): GET https://api.first.org/data/v1/epss?cve=<id,id,...>&limit=<n>
// answers {status, status-code, version, access, total, offset, limit, data:
// [{cve, epss, percentile, date}]} with the numbers as strings. A CVE with no
// score is absent from data. Rows are NOT in request order. A query string
// longer than about 2000 characters is answered 200 with total 0 and no data
// (silent), so a batch is capped at BATCH_SIZE ids (about 1.1k characters).

import { clip } from "../ingest-cves/parse.ts";
import type { SignalIssue } from "../ingest-kev/parse.ts";

export const EPSS_API = "https://api.first.org/data/v1/epss";

export const EPSS_LIMITS = {
  batchSize: 50, // CVE ids per request: 50 x 15 chars + the prefix stays far under the silent 2000-character cut-off
  maxResponseChars: 1_048_576, // a 50-row response is about 8 KB
};

export class EpssError extends Error {}

export interface EpssScore {
  cve_id: string;
  epss: number; // 0..1, rounded to 5 decimals (the column is numeric(6,5))
  percentile: number; // 0..1, rounded to 5 decimals
  date: string; // YYYY-MM-DD, a real calendar date
}

export interface EpssBatch {
  scores: EpssScore[];
  issues: SignalIssue[]; // 'invalid_signal' rows: out-of-range or malformed values, an unrequested cve, a duplicate
  date: string | null; // the newest valid score date in the response, null if there is none
}

const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/; // cve_records.cve_id's own pattern
const DATE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const DECIMAL = /^[0-9]{1,3}(?:\.[0-9]{1,20})?$/; // no sign, no exponent, no hex
const MAX_ISSUE_TEXT = 1000;

// biome-ignore lint/suspicious/noExplicitAny: fetched JSON of unknown shape, checked field by field
type Json = any;
const isObject = (x: unknown): x is Record<string, Json> => typeof x === "object" && x !== null && !Array.isArray(x);

function isRealDate(s: unknown): s is string {
  if (typeof s !== "string" || !DATE.test(s) || s < "1900-01-01") return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

/** A probability in [0,1] from a decimal string or a number, rounded to 5 decimals; null if not valid. */
function probability(x: unknown): number | null {
  let n: number;
  if (typeof x === "string") {
    if (!DECIMAL.test(x)) return null;
    n = Number(x);
  } else if (typeof x === "number") {
    n = x;
  } else {
    return null;
  }
  if (!Number.isFinite(n) || n < 0 || n > 1) return null;
  return Math.round(n * 1e5) / 1e5;
}

function bad(i: number, cve: unknown, why: string, value?: unknown): SignalIssue {
  const id = typeof cve === "string" && CVE_ID.test(cve) ? cve : "";
  const shown = value === undefined ? "" : ` (${clip(JSON.stringify(value) ?? "undefined", 100)})`; // JSON.stringify escapes control characters
  return { kind: "invalid_signal", cve_id: id, vendor_raw: "", product_raw: "", raw_value: clip(`EPSS row ${i}: ${why}${shown}`, MAX_ISSUE_TEXT) };
}

/**
 * The request URL for one batch of ids, or null when ids is empty, longer than
 * batchSize, or holds anything that is not ^CVE-[0-9]{4}-[0-9]{4,}$. Ids are
 * joined with a comma, ?cve=<ids>&limit=<ids.length>; nothing else is added.
 */
export function epssUrl(ids: readonly string[]): string | null {
  if (ids.length === 0 || ids.length > EPSS_LIMITS.batchSize) return null;
  if (!ids.every((id) => typeof id === "string" && CVE_ID.test(id))) return null;
  return `${EPSS_API}?cve=${ids.join(",")}&limit=${ids.length}`;
}

/**
 * Parses one response. Throws EpssError when the response cannot be trusted:
 * not JSON, not an object, status not "OK", `data` not an array, `total` not
 * equal to data.length (the response was paged or cut), or text longer than
 * maxResponseChars. A bad row is skipped and reported in `issues`: cve not in
 * `requested` or not a CVE id, epss or percentile that is not a decimal string
 * (or number) in [0,1], a date that is not a real YYYY-MM-DD date, a second
 * row for the same cve. An empty `data` is valid (no score for any id).
 */
export function parseEpssResponse(text: string, requested: readonly string[]): EpssBatch {
  if (typeof text !== "string") throw new EpssError("EPSS response is not text");
  if (text.length > EPSS_LIMITS.maxResponseChars) throw new EpssError(`EPSS response is longer than ${EPSS_LIMITS.maxResponseChars} characters`);
  let root: Json;
  try {
    root = JSON.parse(text);
  } catch {
    throw new EpssError("EPSS response is not JSON");
  }
  if (!isObject(root)) throw new EpssError("EPSS response is not a JSON object");
  if (root.status !== "OK") throw new EpssError("EPSS response status is not OK");
  if (!Array.isArray(root.data)) throw new EpssError("EPSS response has no data list");
  if (root.total !== root.data.length) {
    throw new EpssError(`EPSS response total ${JSON.stringify(root.total)} does not match its ${root.data.length} rows (paged or cut)`);
  }

  const want = new Set(requested);
  const scores: EpssScore[] = [];
  const issues: SignalIssue[] = [];
  const seen = new Set<string>();
  let date: string | null = null;
  root.data.forEach((row: Json, i: number) => {
    if (!isObject(row)) {
      issues.push(bad(i, null, "row is not an object"));
      return;
    }
    const id = row.cve;
    if (typeof id !== "string" || !CVE_ID.test(id)) {
      issues.push(bad(i, id, "cve is not a CVE id", id));
      return;
    }
    if (!want.has(id)) {
      issues.push(bad(i, id, "cve was not requested"));
      return;
    }
    const epss = probability(row.epss);
    if (epss === null) {
      issues.push(bad(i, id, "epss is not a number in [0,1]", row.epss));
      return;
    }
    const percentile = probability(row.percentile);
    if (percentile === null) {
      issues.push(bad(i, id, "percentile is not a number in [0,1]", row.percentile));
      return;
    }
    if (!isRealDate(row.date)) {
      issues.push(bad(i, id, "date is not a YYYY-MM-DD date", row.date));
      return;
    }
    if (seen.has(id)) {
      issues.push(bad(i, id, "cve listed more than once; the first row is used"));
      return;
    }
    seen.add(id);
    scores.push({ cve_id: id, epss, percentile, date: row.date });
    if (date === null || row.date > date) date = row.date;
  });
  return { scores, issues, date };
}

/**
 * ingest_state('epss').cursor: null (never run), "<date>|<last cve_id>" (a pass
 * of that score date is under way, ids up to and including last are done) or
 * "<date>|done" (that date's pass is complete). Anything else throws EpssError.
 */
export function parseEpssCursor(cursor: string | null): { date: string | null; after: string; done: boolean } {
  if (cursor === null) return { date: null, after: "", done: false };
  const parts = typeof cursor === "string" ? cursor.split("|") : [];
  if (parts.length !== 2 || !isRealDate(parts[0])) throw new EpssError("the stored EPSS cursor is not <date>|<last cve_id> or <date>|done");
  if (parts[1] === "done") return { date: parts[0], after: "", done: true };
  if (!CVE_ID.test(parts[1])) throw new EpssError("the stored EPSS cursor is not <date>|<last cve_id> or <date>|done");
  return { date: parts[0], after: parts[1], done: false };
}

/** `after` null means the pass is complete: "<date>|done". */
export function formatEpssCursor(date: string, after: string | null): string {
  return `${date}|${after === null ? "done" : after}`;
}
