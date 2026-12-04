// U1.6 ingest-kev request handler. STUB: the test stage fixed the interface;
// handle() throws until the build stage. Everything outside the pure parse is
// injected (Deps), so tests run offline with fakes.
//
// Planned flow: checkSecret -> db.start() (null: lock held, 200 skipped) ->
// fetch KEV_URL (retry 429/5xx, check content type and size) -> parseKevFeed ->
// fingerprint equal to the stored one and complete: db.skip, done -> db.held +
// db.catalog -> planPullIns -> fetch up to maxPullIns records from recordUrl()
// -> parseRecord -> db.apply (one RPC, one transaction: pulled records,
// signals for every entry, removals, issues, jobs, cursor, run). Any fetch or
// parse failure of the feed or of a record fetch calls db.fail and leaves the
// cursor alone.

import type { Catalog, RecordRow } from "../ingest-cves/parse.ts";
import type { KevEntry, SignalIssue } from "./parse.ts";

// STUB values (0): the build stage sets them. The test pins their sum:
// DEADLINE_MS + MAX_RETRY_WAIT_MS + FETCH_TIMEOUT_MS + 2 * RPC_TIMEOUT_MS <= 145_000.
export const DEADLINE_MS = 0;
export const FETCH_TIMEOUT_MS = 0;
export const RPC_TIMEOUT_MS = 0;
export const MAX_RETRY_WAIT_MS = 0;
export const FETCH_CONCURRENCY = 0; // record fetches in flight at once
export const MAX_PULL_INS = 0; // records pulled in per run (production default for Deps.maxPullIns)

export interface KevRunStats {
  duration_ms: number;
  cpu_ms: number; // summed time of the synchronous parse sections (no network)
  entries: number; // valid KEV rows
  invalid: number; // rejected rows plus pull-in records that failed
  held: number; // KEV ids found in cve_records
  candidates: number; // pull-in candidates after planPullIns
  pulled: number; // records sent in p_pulled
  pull_deferred: number; // candidates not attempted because of the cap or the deadline
  near_miss: number;
  skipped?: boolean; // feed unchanged and no pending pull-ins
  deadline_cut?: boolean;
}

export interface KevApplyEntry {
  cve_id: string;
  date_added: string;
  due_date: string;
  ransomware: boolean;
}

export interface KevApplyArgs {
  runId: number;
  cursorFrom: string | null; // ingest_state('kev').cursor as start() returned it
  cursorTo: string; // formatKevCursor(fingerprint, complete)
  entries: KevApplyEntry[]; // EVERY valid KEV entry (the database clears kev_* of held records not listed)
  pulled: RecordRow[]; // pulled-in records, in the ingest-cves RecordRow shape
  issues: SignalIssue[];
  stats: KevRunStats;
}

// Maps 1:1 to the RPCs in migration 0008 (service_role only).
export interface Db {
  start(): Promise<{ runId: number; cursor: string | null } | null>; // ingest_kev_start
  catalog(): Promise<Catalog>; // vendors + product_aliases (source cna), as ingest-cves
  held(cveIds: string[]): Promise<{ cve_id: string; in_scope: string }[]>; // ingest_kev_held
  apply(args: KevApplyArgs): Promise<unknown>; // ingest_kev_apply
  skip(runId: number, stats: KevRunStats): Promise<void>; // ingest_signals_skip('kev', ...)
  fail(runId: number, error: string, stats: KevRunStats): Promise<void>; // ingest_signals_fail('kev', ...)
}

export interface FetchResult {
  status: number;
  text: string;
  contentType: string | null; // the Content-Type header, null if absent
}

export interface Deps {
  secret: string | undefined;
  db: Db;
  fetchText(url: string): Promise<FetchResult>;
  log(line: string): void;
  maxPullIns: number;
  now(): number; // milliseconds, monotonic (performance.now in production)
  sleep(ms: number): Promise<void>;
}

export type { KevEntry };

export function handle(_req: Request, _deps: Deps): Promise<Response> {
  throw new Error("not implemented");
}
