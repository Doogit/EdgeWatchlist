// U1.7 backfill: loads cvelistV5 records published in a date window and writes
// them through the same path as the ingest-cves function (same parse, same
// ingest_cvelist_apply RPC), so a backfilled record and an ingested record are
// the same rows. Also the recovery procedure (D-44, docs/ops/backfill-recovery.md).
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx backfill.ts \
//     --from 2026-10-01 --to 2026-11-24 --dir <cvelistV5 checkout>/cves
//
// Window: cveMetadata.datePublished in [from 00:00Z, the day after to 00:00Z).
// Records come from a cvelistV5 baseline zip or shallow clone (C18) on disk;
// the script itself fetches nothing but the database API.
//
// Cursor and lock rule (ingest_state 'cvelist', 0007):
//   - Refused before any write when ingest_state has no cursor yet (run
//     ingest-cves once first).
//   - Each batch takes the ingest lock with ingest_cvelist_start, so it never
//     races the scheduled ingest; while the lock is held by another run it waits
//     LOCK_WAIT_MS, at most LOCK_WAITS times, then fails.
//   - Each batch applies with p_cursor_from = p_cursor_to = the cursor that start
//     returned: the deltaLog cursor never moves. The apply clears the lock.
//   - Under the lock it reads the stored record_updated_at of the batch's ids and
//     drops any file older than the stored row (skipped_newer), so a stale
//     snapshot never overwrites a newer ingested version.
//   - The run's stats carry "backfill": true, so its ingest_runs rows are
//     distinguishable.
//
// Resume: re-run the same command. Applied batches are unchanged rows to the
// RPC, so they write nothing again.
//
// The key is only ever sent as a request header; it is redacted from every
// message, including database error bodies.

// parse.ts is imported, not copied, so the parse cannot drift. handler.ts is not
// imported (its auth import needs Deno); RunStats and ApplyArgs mirror its shapes.
import type { Catalog, Change, DescopedRow, IssueRow, RecordRow } from "../supabase/functions/ingest-cves/parse.ts";

export class BackfillArgError extends Error {}

/**
 * A failed database call. retryable: a network error, HTTP 429 or 5xx, or
 * SQLSTATE 40001 (the stored cursor moved: retry from a new start). Any other
 * error fails the run at once. The message never holds the key.
 */
export class DbError extends Error {
  constructor(
    message: string,
    readonly retryable: boolean,
  ) {
    super(message);
  }
}

export const DEFAULT_BATCH_RECORDS = 50; // records + descoped rows per apply
export const DEFAULT_BATCH_BYTES = 4_000_000; // JSON size of one apply body (one larger record goes alone)
export const MAX_ATTEMPTS = 3; // per batch, for a network error, 429, 5xx or SQLSTATE 40001
export const RETRY_DELAY_MS = 2_000; // x attempt
export const LOCK_WAITS = 20; // times start() may find the lock held, per batch
export const LOCK_WAIT_MS = 15_000;

export interface Config {
  from: string; // ISO UTC, inclusive: the start of the --from day
  to: string; // ISO UTC, exclusive: the start of the day after --to
  dir: string; // the cvelistV5 cves/ directory
  url: string;
  key: string;
  batchRecords: number;
  batchBytes: number;
}

/** One record file under cves/; name is the file name (CVE-YYYY-N.json). */
export interface RecordFile {
  name: string;
  size: number; // bytes on disk
  read(): Promise<string>;
}

export interface RecordSource {
  list(): AsyncIterable<RecordFile>; // every CVE-*.json under the root, any order
}

// ingest-cves handler.ts RunStats, plus the backfill marker. Fields that only
// mean something for a deltaLog run (lag_seconds, entries, items) are null/0.
export interface RunStats {
  backfill: true;
  duration_ms: number;
  cpu_ms: number;
  lag_seconds: null;
  entries: number;
  items: number;
  fetched: number; // record files read in this batch
  stored: number;
  out_of_scope: number;
  invalid: number;
  refs_dropped: number;
  skipped_newer: number;
}

// ingest-cves handler.ts ApplyArgs (cursorFrom equals cursorTo for a backfill).
export interface ApplyArgs {
  runId: number;
  cursorFrom: string;
  cursorTo: string;
  records: RecordRow[];
  issues: IssueRow[];
  changes: Change[];
  descoped: DescopedRow[];
  stats: RunStats;
}

export interface BackfillDb {
  state(): Promise<{ cursor: string | null; lockedUntil: string | null } | null>; // ingest_state 'cvelist'
  catalog(): Promise<Catalog>; // vendors + product_aliases (source cna), as ingest-cves reads them
  start(): Promise<{ runId: number; cursor: string | null } | null>; // ingest_cvelist_start
  storedUpdatedAt(ids: string[]): Promise<Map<string, string | null>>; // cve_records.record_updated_at by id
  apply(args: ApplyArgs): Promise<{ replay: boolean; written: number; skipped: number }>; // ingest_cvelist_apply
  fail(runId: number, error: string, stats: RunStats): Promise<void>; // ingest_cvelist_fail
}

export interface Report {
  scanned: number; // record files listed
  in_window: number;
  stored: number; // record rows sent (published and withdrawn)
  withdrawn: number;
  out_of_scope: number; // sent as descoped rows
  invalid: number; // invalid_record issues (malformed, oversized, no datePublished, ...)
  skipped_newer: number; // the stored row is newer than the file
  batches: number;
  written: number; // summed from apply
  skipped: number; // summed from apply
  per_vendor: Record<string, number>; // vendor slug -> in-window records with a CNA entry matched to it
}

export interface BackfillDeps {
  db: BackfillDb;
  source: RecordSource;
  log(line: string): void;
  sleep(ms: number): Promise<void>;
}

export interface MainDeps {
  fetch: typeof fetch;
  openSource(dir: string): RecordSource;
  log(line: string): void; // stdout
  error(line: string): void; // stderr
  sleep(ms: number): Promise<void>;
}

/** Reads argv (--from, --to, --dir, optional --batch-records, --batch-bytes) and env (SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY). */
export function parseArgs(_argv: string[], _env: Record<string, string | undefined>): Config {
  throw new Error("not implemented");
}

/** Walks a cves/ directory with node:fs. */
export function dirSource(_root: string): RecordSource {
  throw new Error("not implemented");
}

/** The database over PostgREST with plain fetch, as ingest-cves/index.ts does it. */
export function restDb(_url: string, _key: string, _fetch: typeof fetch): BackfillDb {
  throw new Error("not implemented");
}

export async function backfill(_cfg: Config, _deps: BackfillDeps): Promise<Report> {
  throw new Error("not implemented");
}

/** Exit code: 0 ok (issues are reported, not fatal), 1 failed or refused. */
export async function main(_argv: string[], _env: Record<string, string | undefined>, _deps: MainDeps): Promise<number> {
  throw new Error("not implemented");
}
