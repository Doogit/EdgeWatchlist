// U1.6 ingest-epss request handler. Everything outside the pure parse is
// injected (Deps), so tests run offline with fakes.
//
// Flow: checkSecret -> db.start() (null: lock held, 200 skipped) ->
// parseEpssCursor -> db.heldIds(after, maxIds) (CVE ids we hold with in_scope
// <> 'none', ascending, keyset after the cursor's last id) -> none: db.skip (or,
// mid-pass, close the pass with an empty apply) -> fetch the FIRST batch alone
// (a systemic failure then costs one request series, not one per worker): a
// cursor of "<D>|done" and a response date not newer than D: db.skip (nothing
// new today), else fetch the other batches FETCH_CONCURRENCY at a time until
// DEADLINE_MS -> parseEpssResponse -> db.apply (one RPC, one transaction:
// scores, issues, publish_signals once, cursor, run). The cursor moves to
// "<date>|<last id>" when ids remain after this run's slice, to "<date>|done"
// when the slice reached the end of the held list; a mid-pass run that sees a
// newer score date writes "<old date>|done" instead. Any fetch or parse failure
// calls db.fail and leaves the cursor.

import { checkSecret } from "../_shared/auth.ts";
import { clip, LIMITS } from "../ingest-cves/parse.ts";
import type { SignalIssue } from "../ingest-kev/parse.ts";
import { type EpssBatch, type EpssScore, EPSS_LIMITS, epssUrl, formatEpssCursor, parseEpssCursor, parseEpssResponse } from "./parse.ts";

// No new request starts after this (from the start of the request). Worst case
// after it: one retry wait, one fetch still in flight, the apply RPC and, if
// that times out, the fail RPC: 55 + 2 + 30 + 25 + 25 = 137 s (test T1).
export const DEADLINE_MS = 55_000;
export const FETCH_TIMEOUT_MS = 30_000; // one API request
export const RPC_TIMEOUT_MS = 25_000; // one database call

// A 429 or 5xx is tried this many times in all, RETRY_DELAY_MS x attempt apart.
const MAX_ATTEMPTS = 3;
const RETRY_DELAY_MS = 1000;
export const MAX_RETRY_WAIT_MS = RETRY_DELAY_MS * (MAX_ATTEMPTS - 1); // the longest single wait

// Batch requests in flight at once (polite to a free API without a stated limit).
export const FETCH_CONCURRENCY = 4;

// Held ids read per run: 3000 ids are 60 requests of 50, 15 rounds of 4 at
// about 0.3 s each (about 5 s), and 3000 score rows of parse and JSON, a few
// tens of ms of CPU. Far inside 2 s CPU and the deadline. The pass resumes
// from the cursor, so a larger held set just takes more runs a day.
export const MAX_IDS = 3000;

export interface EpssRunStats {
  duration_ms: number;
  cpu_ms: number; // summed time of the synchronous parse sections (no network)
  ids: number; // held ids read this run
  batches: number; // requests that completed
  scored: number; // valid score rows
  unscored: number; // ids of the covered batches with no valid score row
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

// Maps 1:1 to the RPCs in migration 0010 (service_role only).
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

class RunError extends Error {}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

export async function handle(req: Request, deps: Deps): Promise<Response> {
  const denied = checkSecret(req, deps.secret);
  if (denied) return denied;

  const t0 = deps.now();
  const deadline = t0 + DEADLINE_MS;
  const stats: EpssRunStats = { duration_ms: 0, cpu_ms: 0, ids: 0, batches: 0, scored: 0, unscored: 0, invalid: 0, complete: false };
  const done = (): EpssRunStats => {
    stats.duration_ms = Math.round(deps.now() - t0);
    stats.cpu_ms = Math.round(stats.cpu_ms * 1000) / 1000;
    return stats;
  };
  function timed<T>(fn: () => T): T {
    const a = deps.now();
    try {
      return fn();
    } finally {
      stats.cpu_ms += Math.max(0, deps.now() - a);
    }
  }

  const run = await deps.db.start();
  if (run === null) {
    deps.log("ingest-epss: another run holds the lock; skipped");
    return json(200, { status: "skipped" });
  }

  let failure: unknown = null;

  try {
    const cursor = parseEpssCursor(run.cursor);
    const ids = await deps.db.heldIds(cursor.done ? "" : cursor.after, deps.maxIds);
    stats.ids = ids.length;

    const skip = async (why: string): Promise<Response> => {
      stats.skipped = true;
      await deps.db.skip(run.runId, done());
      deps.log(`ingest-epss run ${run.runId} skipped: ${why}`);
      return json(200, { status: "skipped", run_id: run.runId });
    };

    if (ids.length === 0) {
      if (cursor.date === null || cursor.done) return await skip("no held ids");
      // A pass that stopped exactly at the end of the list: close it, no request.
      stats.complete = true;
      const cursorTo = formatEpssCursor(cursor.date, null);
      await deps.db.apply({ runId: run.runId, cursorFrom: run.cursor, cursorTo, scores: [], issues: [], stats: done() });
      deps.log(`ingest-epss run ${run.runId} ok: cursor ${cursorTo}, ${JSON.stringify(stats)}`);
      return json(200, { status: "ok", run_id: run.runId, cursor: cursorTo, stats });
    }

    const batches: string[][] = [];
    for (let i = 0; i < ids.length; i += EPSS_LIMITS.batchSize) batches.push(ids.slice(i, i + EPSS_LIMITS.batchSize));
    const results: EpssBatch[] = [];

    // One request, retried on 429 and 5xx; the answer is parsed at once.
    const fetchBatch = async (i: number): Promise<void> => {
      const url = epssUrl(batches[i]);
      if (url === null) throw new RunError(`no request URL for batch ${i}`); // held ids are CVE ids, batches are within the limit
      for (let attempt = 1; ; attempt++) {
        const r = await deps.fetchText(url);
        if (r.status === 200) {
          if (!(r.contentType ?? "").toLowerCase().startsWith("application/json")) {
            throw new RunError(`EPSS answer content type is ${clip(r.contentType ?? "none", 100)}, not application/json`);
          }
          results[i] = timed(() => parseEpssResponse(r.text, batches[i]));
          return;
        }
        const retryable = r.status === 429 || r.status >= 500;
        // A retryable answer after the deadline is not retried: it fails the
        // run, and the next hourly run redoes it from the stored cursor (c-6).
        if (!retryable || attempt >= MAX_ATTEMPTS || failure !== null || deps.now() >= deadline) {
          throw new RunError(`EPSS request returned HTTP ${r.status}${retryable ? ` after ${attempt} attempts` : ""}`);
        }
        await deps.sleep(RETRY_DELAY_MS * attempt);
      }
    };

    // The first batch alone, then the rest FETCH_CONCURRENCY at a time.
    await fetchBatch(0);
    // Only batch 0's date is read. If none of its ids has a score (date null),
    // the run does not skip and re-applies the whole list for the same date:
    // safe, as the apply writes and counts only rows whose values differ, at
    // the cost of the requests, up to 4 runs a day. Unlikely: the
    // lowest ids are old KEV-window CVEs, which EPSS scores (r5 N3).
    if (cursor.done && cursor.date !== null) {
      const d = results[0].date;
      if (d !== null && d <= cursor.date) return await skip(`score date ${d} already applied`);
    }
    let next = 1;
    const worker = async (): Promise<void> => {
      while (failure === null && next < batches.length && deps.now() < deadline) {
        const i = next++;
        try {
          await fetchBatch(i);
        } catch (e) {
          if (failure === null) failure = e;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, batches.length - 1) }, worker));
    if (failure !== null) throw failure;

    // Every started batch has completed, so the fetched batches are a prefix.
    const fetched = next;
    const cut = fetched < batches.length;
    if (cut) stats.deadline_cut = true;
    const covered = Math.min(ids.length, fetched * EPSS_LIMITS.batchSize);
    const scores: EpssScore[] = [];
    const issues: SignalIssue[] = [];
    let date: string | null = null;
    for (let i = 0; i < fetched; i++) {
      scores.push(...results[i].scores);
      issues.push(...results[i].issues);
      const d = results[i].date;
      if (d !== null && (date === null || d > date)) date = d;
    }
    scores.sort((a, b) => (a.cve_id < b.cve_id ? -1 : a.cve_id > b.cve_id ? 1 : 0)); // held-id order, whatever order the API answered in
    date = date ?? cursor.date; // every id unscored: the pass keeps the date it had
    if (date === null) throw new RunError("EPSS answers hold no score date and no pass is under way");

    stats.batches = fetched;
    stats.scored = scores.length;
    stats.unscored = covered - scores.length;
    stats.invalid = issues.length;
    stats.complete = !cut && ids.length < deps.maxIds;
    // A pass under way for an older score date that now sees a newer one (FIRST
    // published mid-pass): the ids before the resume point still hold the old
    // date's scores, so close the old pass ("<old date>|done") and the next run
    // starts a full pass for the new date (E1).
    const crossed = !cursor.done && cursor.date !== null && date > cursor.date;
    const cursorTo = crossed
      ? formatEpssCursor(cursor.date as string, null)
      : formatEpssCursor(date, stats.complete ? null : ids[covered - 1]);

    await deps.db.apply({ runId: run.runId, cursorFrom: run.cursor, cursorTo, scores, issues, stats: done() });
    deps.log(`ingest-epss run ${run.runId} ok: cursor ${cursorTo}, ${JSON.stringify(stats)}`);
    return json(200, { status: "ok", run_id: run.runId, cursor: cursorTo, stats });
  } catch (e) {
    const text = clip(e instanceof Error ? e.message : String(e), LIMITS.maxErrorText);
    deps.log(`ingest-epss run ${run.runId} failed: ${text}`);
    try {
      await deps.db.fail(run.runId, text, done());
    } catch (f) {
      deps.log(`ingest-epss run ${run.runId}: marking the run failed also failed: ${f instanceof Error ? f.message : String(f)}`);
    }
    return json(500, { status: "failed", run_id: run.runId });
  }
}
