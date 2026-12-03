// U1.4 ingest-cves request handler. STUB from the test stage: the build stage
// fills it in. Everything outside the pure parse is injected (Deps), so tests
// run offline with fakes.
//
// Flow: checkSecret -> db.start() (null: lock held, 200 skipped) -> fetch
// DELTALOG_URL -> pendingEntries -> deltaErrors (non-empty: db.fail, 500) ->
// planBatch -> fetch recordUrl() per item -> parseRecord -> db.apply (one RPC,
// one transaction: records, entries, jobs, issues, publish_log, cursor, run).
// Any fetch or deltaLog failure calls db.fail and leaves the cursor alone.

import type { Catalog, Change, IssueRow, RecordRow } from "./parse.ts";

export interface RunStats {
  duration_ms: number;
  cpu_ms: number | null; // null where the runtime gives no CPU time
  entries: number;
  items: number;
  fetched: number;
  stored: number;
  out_of_scope: number;
  invalid: number;
  refs_dropped: number;
}

export interface ApplyArgs {
  runId: number;
  cursorFrom: string | null;
  cursorTo: string;
  records: RecordRow[];
  issues: IssueRow[];
  changes: Change[];
  stats: RunStats;
}

// Maps 1:1 to the RPCs in migration 0007 (service_role only).
export interface Db {
  start(): Promise<{ runId: number; cursor: string | null } | null>; // ingest_cvelist_start
  catalog(): Promise<Catalog>; // vendors + product_aliases (source cna)
  apply(args: ApplyArgs): Promise<unknown>; // ingest_cvelist_apply
  fail(runId: number, error: string, stats: RunStats): Promise<void>; // ingest_cvelist_fail
}

export interface Deps {
  secret: string | undefined;
  db: Db;
  fetchText(url: string): Promise<{ status: number; text: string }>;
  log(line: string): void;
  maxItems: number;
}

export function handle(_req: Request, _deps: Deps): Promise<Response> {
  return Promise.reject(new Error("not implemented"));
}
