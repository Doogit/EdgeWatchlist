// U1.6 ingest-epss request handler. STUB: the test stage fixed the interface;
// handle() throws until the build stage. Everything outside the pure parse is
// injected (Deps), so tests run offline with fakes.
//
// Planned flow: checkSecret -> db.start() (null: lock held, 200 skipped) ->
// parseEpssCursor -> db.heldIds(after, maxIds) (CVE ids we hold with in_scope
// <> 'none', ascending, keyset after the cursor's last id) -> none: db.skip ->
// fetch the FIRST batch alone: a cursor of "<D>|done" and a response date not
// newer than D: db.skip (nothing new today), else fetch the other batches
// FETCH_CONCURRENCY at a time until DEADLINE_MS -> parseEpssResponse ->
// db.apply (one RPC, one transaction: scores, issues, publish_signals once,
// cursor, run). The cursor moves to "<date>|<last id>" when ids remain after
// this run's slice, to "<date>|done" when the slice reached the end of the
// held list. Any fetch or parse failure calls db.fail and leaves the cursor.

import type { SignalIssue } from "../ingest-kev/parse.ts";
import type { EpssScore } from "./parse.ts";

// STUB values (0): the build stage sets them. The test pins their sum:
// DEADLINE_MS + MAX_RETRY_WAIT_MS + FETCH_TIMEOUT_MS + 2 * RPC_TIMEOUT_MS <= 145_000.
export const DEADLINE_MS = 0;
export const FETCH_TIMEOUT_MS = 0;
export const RPC_TIMEOUT_MS = 0;
export const MAX_RETRY_WAIT_MS = 0;
export const FETCH_CONCURRENCY = 0; // batch requests in flight at once
export const MAX_IDS = 0; // held ids read per run (production default for Deps.maxIds)

export interface EpssRunStats {
  duration_ms: number;
  cpu_ms: number; // summed time of the synchronous parse sections (no network)
  ids: number; // held ids read this run
  batches: number; // requests that completed
  scored: number; // valid score rows
  unscored: number; // requested ids with no row in any response
  invalid: number; // rows reported in issues
  complete: boolean; // this run finished the pass ("<date>|done")
  skipped?: boolean; // nothing to do: no held ids, or no newer score date
  deadline_cut?: boolean;
}

export interface EpssApplyArgs {
  runId: number;
  cursorFrom: string | null;
  cursorTo: string;
  scores: EpssScore[];
  issues: SignalIssue[];
  stats: EpssRunStats;
}

// Maps 1:1 to the RPCs in migration 0008 (service_role only).
export interface Db {
  start(): Promise<{ runId: number; cursor: string | null } | null>; // ingest_epss_start
  heldIds(after: string, limit: number): Promise<string[]>; // ingest_epss_held_ids
  apply(args: EpssApplyArgs): Promise<unknown>; // ingest_epss_apply
  skip(runId: number, stats: EpssRunStats): Promise<void>; // ingest_signals_skip('epss', ...)
  fail(runId: number, error: string, stats: EpssRunStats): Promise<void>; // ingest_signals_fail('epss', ...)
}

export interface FetchResult {
  status: number;
  text: string;
  contentType: string | null;
}

export interface Deps {
  secret: string | undefined;
  db: Db;
  fetchText(url: string): Promise<FetchResult>;
  log(line: string): void;
  maxIds: number;
  now(): number; // milliseconds, monotonic (performance.now in production)
  sleep(ms: number): Promise<void>;
}

export function handle(_req: Request, _deps: Deps): Promise<Response> {
  throw new Error("not implemented");
}
