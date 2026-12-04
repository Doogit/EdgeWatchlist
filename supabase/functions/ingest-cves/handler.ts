// U1.4 ingest-cves request handler. Everything outside the pure parse is
// injected (Deps), so tests run offline with fakes.
//
// Flow: checkSecret -> db.start() (null: lock held, 200 skipped) -> fetch
// DELTALOG_URL -> pendingEntries (gap or duplicate fetchTime: fail) ->
// deltaErrors (non-empty: db.fail, 500) -> planBatch -> fetch recordUrl() per
// item, FETCH_CONCURRENCY at a time, until DEADLINE_MS -> parseRecord ->
// db.apply (one RPC, one transaction: records, entries, descopes, jobs,
// issues, publish_log, cursor, run). Any fetch or deltaLog failure calls
// db.fail and leaves the cursor alone.

import { checkSecret } from "../_shared/auth.ts";
import {
  type Batch,
  type Catalog,
  type Change,
  clip,
  cutBatch,
  DELTALOG_URL,
  type DescopedRow,
  deltaErrors,
  type IssueRow,
  LIMITS,
  parseCursor,
  parseRecord,
  pendingEntries,
  planBatch,
  type RecordRow,
  recordUrl,
} from "./parse.ts";

// Records fetched per run. docs/research/deltalog-schema.md: 88,778 items
// (17,068 new + 71,710 updated) over 29.98 days, about 2,960 a day. At 96 runs
// a day (every 15 minutes), 100 a run is 9,600 a day: 3.2x the average, so a
// backlog (one entry can hold 3,024 items) drains in about half a day.
export const MAX_ITEMS = 100;

// Record fetches in flight at once. 100 fetches of about 0.1-0.5 s each take
// 2-7 s at 8 in flight, far inside the deadline, while staying polite to
// raw.githubusercontent.com and holding at most 8 records (1 MB cap each) in
// flight.
export const FETCH_CONCURRENCY = 8;

// No new record fetch starts after this (from the start of the request).
// Worst case after it: one retry wait, one fetch still in flight, the apply
// RPC and, if that times out, the fail RPC: 55 + 2 + 30 + 25 + 25 = 137 s,
// inside the 150 s Edge Function wall clock and the 160 s lock lease (test
// R6b). A timed-out apply may still commit; the fail RPC is then a no-op.
export const DEADLINE_MS = 55_000;
export const FETCH_TIMEOUT_MS = 30_000; // one deltaLog or record fetch
export const RPC_TIMEOUT_MS = 25_000; // one database call

// A 429 or 5xx is tried this many times in all, RETRY_DELAY_MS x attempt apart.
const MAX_ATTEMPTS = 3;
const RETRY_DELAY_MS = 1000;
export const MAX_RETRY_WAIT_MS = RETRY_DELAY_MS * (MAX_ATTEMPTS - 1); // the longest single wait

export interface RunStats {
  duration_ms: number;
  cpu_ms: number; // summed time of the synchronous parse sections (no network)
  lag_seconds: number | null; // newest deltaLog fetchTime minus the cursor after the run; null if unknown
  entries: number;
  items: number;
  fetched: number;
  stored: number;
  out_of_scope: number;
  invalid: number;
  refs_dropped: number;
  deadline_cut?: boolean; // the deadline stopped the run before the whole batch was fetched
}

export interface ApplyArgs {
  runId: number;
  cursorFrom: string | null;
  cursorTo: string;
  records: RecordRow[];
  issues: IssueRow[];
  changes: Change[];
  descoped: DescopedRow[];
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
  now(): number; // milliseconds, monotonic (performance.now in production)
  sleep(ms: number): Promise<void>;
}

// The deltaLog is about 27 MB (docs/research/deltalog-schema.md); refuse
// anything far larger rather than parse it.
const MAX_DELTALOG_CHARS = 128 * 1024 * 1024;

class RunError extends Error {}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const fetchTimeOf = (cursor: string): number => Date.parse(parseCursor(cursor).fetchTime);

export async function handle(req: Request, deps: Deps): Promise<Response> {
  const denied = checkSecret(req, deps.secret);
  if (denied) return denied;

  const t0 = deps.now();
  const deadline = t0 + DEADLINE_MS;
  const stats: RunStats = {
    duration_ms: 0,
    cpu_ms: 0,
    lag_seconds: null,
    entries: 0,
    items: 0,
    fetched: 0,
    stored: 0,
    out_of_scope: 0,
    invalid: 0,
    refs_dropped: 0,
  };
  const done = () => {
    stats.duration_ms = Math.round(deps.now() - t0);
    stats.cpu_ms = Math.round(stats.cpu_ms * 1000) / 1000;
    return stats;
  };
  // Times a synchronous parse section into stats.cpu_ms.
  function timed<T>(fn: () => T): T {
    const a = deps.now();
    try {
      return fn();
    } finally {
      stats.cpu_ms += Math.max(0, deps.now() - a);
    }
  }
  async function timedAsync<T>(fn: () => Promise<T>): Promise<T> {
    const a = deps.now();
    try {
      return await fn();
    } finally {
      stats.cpu_ms += Math.max(0, deps.now() - a);
    }
  }

  const run = await deps.db.start();
  if (run === null) {
    deps.log("ingest-cves: another run holds the lock; skipped");
    return json(200, { status: "skipped" });
  }

  // Lag is counted in whole entries: a cursor inside an entry (F#k) counts as F.
  let newest: number | null = null; // newest pending fetchTime (ms)
  const lag = (cursor: string | null): number | null => {
    if (newest === null) return cursor === null ? null : 0;
    if (cursor === null) return null;
    return Math.max(0, (newest - fetchTimeOf(cursor)) / 1000);
  };

  try {
    const res = await deps.fetchText(DELTALOG_URL);
    if (res.status !== 200) throw new RunError(`deltaLog fetch returned HTTP ${res.status}`);
    if (res.text.length > MAX_DELTALOG_CHARS) throw new RunError("deltaLog is larger than expected");
    const entries = timed(() => {
      let log: unknown;
      try {
        log = JSON.parse(res.text);
      } catch {
        throw new RunError("deltaLog is not JSON");
      }
      return pendingEntries(log, run.cursor);
    });
    if (entries.length > 0) newest = Date.parse(entries[entries.length - 1].fetchTime);
    stats.lag_seconds = lag(run.cursor);
    const errors = deltaErrors(entries);
    if (errors !== null) throw new RunError(errors);

    let batch: Batch = timed(() => planBatch(entries, run.cursor, deps.maxItems));
    const catalog = batch.fetch.length > 0 ? await deps.db.catalog() : { vendors: [], aliases: [] };

    // Fetch phase: concurrent, capped, under the deadline. Parsing waits until
    // every fetch has settled, so network time never lands in cpu_ms.
    const texts = new Map<string, string | null>(); // cveId -> text, or null for a 404
    let next = 0;
    let failure: unknown = null;
    const fetchOne = async (cveId: string): Promise<void> => {
      const url = recordUrl(cveId);
      if (url === null) throw new RunError(`no record URL for ${cveId}`); // planBatch only passes valid ids
      for (let attempt = 1; ; attempt++) {
        const r = await deps.fetchText(url);
        if (r.status === 200) {
          texts.set(cveId, r.text);
          return;
        }
        if (r.status === 404) {
          texts.set(cveId, null);
          return;
        }
        const retryable = r.status === 429 || r.status >= 500;
        if (!retryable || attempt >= MAX_ATTEMPTS || failure !== null || deps.now() >= deadline) {
          throw new RunError(`record fetch for ${cveId} returned HTTP ${r.status}${retryable ? ` after ${attempt} attempts` : ""}`);
        }
        await deps.sleep(RETRY_DELAY_MS * attempt);
      }
    };
    const worker = async (): Promise<void> => {
      while (failure === null && next < batch.fetch.length && deps.now() < deadline) {
        const item = batch.fetch[next++];
        try {
          await fetchOne(item.cveId);
        } catch (e) {
          if (failure === null) failure = e;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, batch.fetch.length) }, worker));
    if (failure !== null) throw failure;

    // Deadline: keep the prefix of items whose records were all fetched.
    if (texts.size < batch.fetch.length) {
      const cut = cutBatch(batch, new Set(texts.keys()));
      if (cut === null) throw new RunError(`deadline of ${DEADLINE_MS} ms passed before any record of the batch was fetched`);
      batch = cut;
      stats.deadline_cut = true;
    }
    const cursorTo = batch.cursorTo ?? run.cursor; // nothing pending: end the run without moving the cursor
    if (cursorTo === null) throw new RunError("deltaLog has no entries to start from");
    stats.entries = batch.entries;
    stats.items = batch.items;
    stats.invalid = batch.invalid.length;
    stats.lag_seconds = lag(cursorTo);

    // Parse phase.
    const records: RecordRow[] = [];
    const descoped: DescopedRow[] = [];
    const issues: IssueRow[] = [...batch.invalid];
    for (const item of batch.fetch) {
      const text = texts.get(item.cveId);
      if (text === undefined) throw new RunError(`record ${item.cveId} was not fetched`); // cutBatch keeps only fetched ids
      stats.fetched++;
      if (text === null) {
        // A poison record: the deltaLog names it, but the repo has no file for it.
        issues.push({ kind: "invalid_record", cve_id: item.cveId, vendor_raw: "", product_raw: "", raw_value: "record fetch returned HTTP 404" });
        stats.invalid++;
        continue;
      }
      const o = await timedAsync(() => parseRecord(text, item, catalog));
      issues.push(...o.issues);
      if (o.kind === "record") {
        records.push(o.row);
        stats.stored++;
        stats.refs_dropped += o.refsDropped;
      } else if (o.kind === "out_of_scope") {
        descoped.push(o.descoped);
        stats.out_of_scope++;
      } else {
        stats.invalid++;
      }
    }

    await deps.db.apply({
      runId: run.runId,
      cursorFrom: run.cursor,
      cursorTo,
      records,
      issues,
      changes: batch.changes,
      descoped,
      stats: done(),
    });
    deps.log(`ingest-cves run ${run.runId} ok: cursor ${cursorTo}, ${JSON.stringify(stats)}`);
    return json(200, { status: "ok", run_id: run.runId, cursor: cursorTo, stats });
  } catch (e) {
    const text = clip(e instanceof Error ? e.message : String(e), LIMITS.maxErrorText);
    deps.log(`ingest-cves run ${run.runId} failed: ${text}`);
    try {
      await deps.db.fail(run.runId, text, done());
    } catch (f) {
      deps.log(`ingest-cves run ${run.runId}: marking the run failed also failed: ${f instanceof Error ? f.message : String(f)}`);
    }
    return json(500, { status: "failed", run_id: run.runId });
  }
}
