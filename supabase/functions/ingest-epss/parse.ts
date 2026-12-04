// U1.6 ingest-epss: pure parsing (no network, no DB). STUB: the test stage
// fixed the interface; every body throws until the build stage.
//
// Source: FIRST's EPSS API (primary-source check 2026-12-03/04, see the unit's
// sources notes): GET https://api.first.org/data/v1/epss?cve=<id,id,...>&limit=<n>
// answers {status, status-code, version, access, total, offset, limit, data:
// [{cve, epss, percentile, date}]} with the numbers as strings. A CVE with no
// score is absent from data. Rows are NOT in request order. A query string
// longer than about 2000 characters is answered 200 with total 0 and no data
// (silent), so a batch is capped at BATCH_SIZE ids (about 1.1k characters).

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

/**
 * The request URL for one batch of ids, or null when ids is empty, longer than
 * batchSize, or holds anything that is not ^CVE-[0-9]{4}-[0-9]{4,12}$. Ids are
 * joined with a comma, ?cve=<ids>&limit=<ids.length>; nothing else is added.
 */
export function epssUrl(_ids: readonly string[]): string | null {
  throw new Error("not implemented");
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
export function parseEpssResponse(_text: string, _requested: readonly string[]): EpssBatch {
  throw new Error("not implemented");
}

/**
 * ingest_state('epss').cursor: null (never run), "<date>|<last cve_id>" (a pass
 * of that score date is under way, ids up to and including last are done) or
 * "<date>|done" (that date's pass is complete). Anything else throws EpssError.
 */
export function parseEpssCursor(_cursor: string | null): { date: string | null; after: string; done: boolean } {
  throw new Error("not implemented");
}

/** `after` null means the pass is complete: "<date>|done". */
export function formatEpssCursor(_date: string, _after: string | null): string {
  throw new Error("not implemented");
}
