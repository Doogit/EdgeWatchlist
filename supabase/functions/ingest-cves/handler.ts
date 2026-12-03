// U1.4 ingest-cves request handler. Everything outside the pure parse is
// injected (Deps), so tests run offline with fakes.
//
// Flow: checkSecret -> db.start() (null: lock held, 200 skipped) -> fetch
// DELTALOG_URL -> pendingEntries -> deltaErrors (non-empty: db.fail, 500) ->
// planBatch -> fetch recordUrl() per item -> parseRecord -> db.apply (one RPC,
// one transaction: records, entries, jobs, issues, publish_log, cursor, run).
// Any fetch or deltaLog failure calls db.fail and leaves the cursor alone.

import { checkSecret } from "../_shared/auth.ts";
import {
  type Catalog,
  type Change,
  DELTALOG_URL,
  deltaErrors,
  type IssueRow,
  LIMITS,
  parseRecord,
  pendingEntries,
  planBatch,
  type RecordRow,
  recordUrl,
} from "./parse.ts";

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

// The deltaLog is about 27 MB (docs/research/deltalog-schema.md); refuse
// anything far larger rather than parse it.
const MAX_DELTALOG_CHARS = 128 * 1024 * 1024;

class RunError extends Error {}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

export async function handle(req: Request, deps: Deps): Promise<Response> {
  const denied = checkSecret(req, deps.secret);
  if (denied) return denied;

  const t0 = performance.now();
  const stats: RunStats = {
    duration_ms: 0,
    cpu_ms: null, // the Edge Runtime exposes no per-request CPU time
    entries: 0,
    items: 0,
    fetched: 0,
    stored: 0,
    out_of_scope: 0,
    invalid: 0,
    refs_dropped: 0,
  };
  const done = () => {
    stats.duration_ms = Math.round(performance.now() - t0);
    return stats;
  };

  const run = await deps.db.start();
  if (run === null) {
    deps.log("ingest-cves: another run holds the lock; skipped");
    return json(200, { status: "skipped" });
  }

  try {
    const res = await deps.fetchText(DELTALOG_URL);
    if (res.status !== 200) throw new RunError(`deltaLog fetch returned HTTP ${res.status}`);
    if (res.text.length > MAX_DELTALOG_CHARS) throw new RunError("deltaLog is larger than expected");
    let log: unknown;
    try {
      log = JSON.parse(res.text);
    } catch {
      throw new RunError("deltaLog is not JSON");
    }
    const entries = pendingEntries(log, run.cursor);
    const errors = deltaErrors(entries);
    if (errors !== null) throw new RunError(errors);

    const batch = planBatch(entries, run.cursor, deps.maxItems);
    // Nothing pending: end the run without moving the cursor.
    const cursorTo = batch.cursorTo ?? run.cursor;
    if (cursorTo === null) throw new RunError("deltaLog has no entries to start from");
    stats.entries = batch.entries;
    stats.items = batch.items;
    stats.invalid = batch.invalid.length;

    const catalog = batch.fetch.length > 0 ? await deps.db.catalog() : { vendors: [], aliases: [] };
    const records: RecordRow[] = [];
    const issues: IssueRow[] = [...batch.invalid];
    for (const item of batch.fetch) {
      const url = recordUrl(item.cveId);
      if (url === null) throw new RunError(`no record URL for ${item.cveId}`); // planBatch only passes valid ids
      const r = await deps.fetchText(url);
      if (r.status !== 200) throw new RunError(`record fetch for ${item.cveId} returned HTTP ${r.status}`);
      stats.fetched++;
      const o = await parseRecord(r.text, item, catalog);
      issues.push(...o.issues);
      if (o.kind === "record") {
        records.push(o.row);
        stats.stored++;
        stats.refs_dropped += o.refsDropped;
      } else if (o.kind === "out_of_scope") {
        stats.out_of_scope++;
      } else {
        stats.invalid++;
      }
    }

    await deps.db.apply({ runId: run.runId, cursorFrom: run.cursor, cursorTo, records, issues, changes: batch.changes, stats: done() });
    deps.log(`ingest-cves run ${run.runId} ok: cursor ${cursorTo}, ${JSON.stringify(stats)}`);
    return json(200, { status: "ok", run_id: run.runId, cursor: cursorTo, stats });
  } catch (e) {
    const text = (e instanceof Error ? e.message : String(e)).slice(0, LIMITS.maxErrorText);
    deps.log(`ingest-cves run ${run.runId} failed: ${text}`);
    try {
      await deps.db.fail(run.runId, text, done());
    } catch (f) {
      deps.log(`ingest-cves run ${run.runId}: marking the run failed also failed: ${f instanceof Error ? f.message : String(f)}`);
    }
    return json(500, { status: "failed", run_id: run.runId });
  }
}
