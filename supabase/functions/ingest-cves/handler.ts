// U1.4 ingest-cves request handler. Everything outside the pure parse is
// injected (Deps), so tests run offline with fakes.
//
// Flow: checkSecret -> db.start() (null: lock held, 200 skipped) -> fetch
// DELTALOG_URL and parse it, once per invocation -> pendingEntries (gap or
// duplicate fetchTime: fail) -> deltaErrors (non-empty: db.fail, 500). Then a
// batch: planBatch from the cursor its db.start() returned -> fetch recordUrl()
// per item, FETCH_CONCURRENCY at a time, until DEADLINE_MS -> parseRecord ->
// db.apply (one RPC, one transaction: records, entries, descopes, jobs,
// issues, publish_log, cursor, run). D1: the next batch takes a new db.start()
// (its own run row) unless nothing is pending ("caught_up"), the fetch deadline
// cut the batch or BATCH_START_DEADLINE_MS has passed ("time"), CPU_BUDGET_MS
// is used up, the deltaLog parse aside ("cpu"), one more batch could fetch past
// MAX_FETCHED_PER_INVOCATION ("items"), the lock is held elsewhere ("lock"), or a
// fetched record is older than its deltaLog item and is held for the next
// invocation ("stale", see STALE_HOLD_MS). Any fetch or
// deltaLog failure calls db.fail for that batch's run, leaves the cursor where
// the batch before left it, and ends the invocation (500). A start RPC that
// throws between batches is logged and ends the invocation (500, stopped
// "start_error"); the batches before it stay applied.

import { checkSecret } from "../_shared/auth.ts";
import {
  type Batch,
  type Catalog,
  type Change,
  clip,
  cutBatch,
  type DeltaEntry,
  DELTALOG_URL,
  type DescopedRow,
  deltaErrors,
  type IssueRow,
  LIMITS,
  MAX_DELTALOG_CHARS,
  type ParseOutcome,
  parseCursor,
  parseRecord,
  pendingEntries,
  planBatch,
  type RecordRow,
  recordUrl,
  type Slot,
} from "./parse.ts";

// Records fetched per batch (one run row). docs/research/deltalog-schema.md:
// about 2,960 items a day. One batch per invocation was too slow: planBatch
// stops before an entry that does not fit, so a batch averaged 85 items (about
// 8,190 a day at every 15 minutes). Against about 2,870 arriving a day, that
// drains a 30-day initial backlog (about 86,000 items, the null-cursor start)
// in about 16 days (86,000 / (8,190 - 2,870)), and a 3,024-item entry
// takes 7.5 to 9 hours (ingest lag trace, 2026-12-09). So one
// invocation now runs several batches, within BATCH_START_DEADLINE_MS and
// CPU_BUDGET_MS. A batch stays at 100 items, so the first batch alone costs
// no more than a whole invocation did before.
export const MAX_ITEMS = 100;

// No new batch starts after this (from the start of the request). A batch that
// starts just before it runs its start RPC, then fetches until DEADLINE_MS,
// (The catalog read is two RPCs, made once, in the first batch; the 2 x 25
// below is a bound, not a count of calls.) Then the apply and fail RPCs: max(55 + 2 + 30, 38 + 2 x 25) + 2 x
// 25 = 138 s, inside the 160 s lock lease (test D1-H9a). This deadline, not the
// platform's wall clock (400 s on Pro), is what keeps a run inside the lease.
export const BATCH_START_DEADLINE_MS = 38_000;

// No new batch starts once the batches of this invocation have used this much
// summed cpu_ms, not counting the deltaLog parse. The platform allows 2 s of
// CPU per request (Supabase limits page); how it enforces that is **verify**
// (the Edge Function logs could not be read on 2026-12-08). Hosted evidence,
// 474 live ok runs before D1 (read 2026-12-09): cpu_ms fits 1,395 + 3.91 per
// fetched record (r2 0.014), p95 about 3,100, max 5,130, and none failed. So
// the deltaLog parse, paid once per invocation, is the bulk; counting it would
// stop most invocations after batch 1 (review r1). With it left out, an
// invocation's cpu_ms is about the deltaLog parse plus this budget plus one
// batch, near the p95 of the runs that already ended ok. At the pre-D1 4 ms
// per record, that is 4 batches of 100 (test D1-H10). The throughput is
// unproven on hosted until batches and stopped per invocation are read back.
export const CPU_BUDGET_MS = 1_500;

// No batch starts that could take this invocation's fetched records past this.
// Hosted, 2026-12-10 (v7 catch-up): the platform ended 16 invocations with
// WORKER_RESOURCE_LIMIT (HTTP 546). Every invocation that fetched 1,796 or more
// records in all was killed except one; every one at 1,771 or fewer finished
// its batches, one of them (1,774) then answering 546. Summed cpu_ms did not
// predict it (killed at 1,142, clean at 3,432): the cost is per fetched record,
// outside the timed parse sections. 800 is under half of 1,774 and still drains
// at most 76,800 records a day against about 2,870 arriving (test D1-H14d). On
// hosted, batches after the first cost 15 to 71 cpu_ms, so this cap, not
// CPU_BUDGET_MS, usually ends a catch-up invocation.
export const MAX_FETCHED_PER_INVOCATION = 800;

// Record fetches in flight at once. 100 fetches of about 0.1-0.5 s each take
// 2-7 s at 8 in flight, far inside the deadline, while staying polite to
// raw.githubusercontent.com.
export const FETCH_CONCURRENCY = 8;

// A batch keeps every fetched text, and the parsed raw of every stored record,
// until its apply, which sends them all in one RPC body. So no new record fetch
// starts once the batch's fetched text reaches this; the items not fetched go to
// the next batch of the same invocation (stats.budget_cut). The fetches still in
// flight finish, so a batch holds at most this plus FETCH_CONCURRENCY records at
// LIMITS.maxRecordChars (4 MiB): 40 MiB of text, and several times that once
// parsed and serialised for apply. Fetches start in item order and every started
// one finishes, so a budget cut keeps them all (a whole prefix): none is fetched
// and thrown away (HS4). Real records are about 20 KB
// (a 100-item batch about 2 MB), only a handful pass 1 MiB (largest 2.3 MB), and
// parseRecord of that one takes 64 to 92 ms (local Deno). index.ts reads a
// record body whole before the cap is checked.
export const BATCH_TEXT_CHARS = 8 * 1024 * 1024;

// No new record fetch starts after this (from the start of the request).
// Worst case after it: one retry wait, one fetch still in flight, the apply
// RPC and, if that times out, the fail RPC: 55 + 2 + 30 + 25 + 25 = 137 s,
// inside the 160 s lock lease (test R6b). This deadline, not the platform's
// wall clock (400 s on Pro), is what keeps a run inside the lease. A
// timed-out apply may still commit; the fail RPC is then a no-op.
export const DEADLINE_MS = 55_000;
export const FETCH_TIMEOUT_MS = 30_000; // one deltaLog or record fetch
export const RPC_TIMEOUT_MS = 25_000; // one database call

// A fetched record may be newer than its deltaLog item, never older; an older one
// is a stale copy (2026-12-16: five records were served in the version before the
// one the log named). It is held, with the cursor before it, so the next invocation
// fetches it again, while the wall clock is within this of the fetchTime of the
// entry that first lists it in the batch. After that the served copy is applied
// with an invalid_record issue, so one bad record cannot stop ingest. The limit
// counts both ways, so a fetchTime far in the future cannot hold ingest either.
export const STALE_HOLD_MS = 60 * 60_000;

// A 429 or 5xx is tried this many times in all, RETRY_DELAY_MS x attempt apart.
const MAX_ATTEMPTS = 3;
const RETRY_DELAY_MS = 1000;
export const MAX_RETRY_WAIT_MS = RETRY_DELAY_MS * (MAX_ATTEMPTS - 1); // the longest single wait

export interface RunStats {
  duration_ms: number;
  cpu_ms: number; // summed time of the synchronous parse sections (no network)
  lag_seconds: number | null; // newest deltaLog fetchTime minus the cursor after the run; whole entries, so a cursor inside the newest entry reads 0; null if unknown
  entries: number;
  items: number;
  fetched: number;
  stored: number;
  out_of_scope: number;
  invalid: number;
  refs_dropped: number;
  deadline_cut?: boolean; // the deadline stopped the run before the whole batch was fetched
  budget_cut?: boolean; // BATCH_TEXT_CHARS stopped new fetches; the rest goes to the next batch
  held_cve?: string; // its fetched copy is older than its deltaLog item; the batch was cut before it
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
  batchStartMs: number; // no new batch once this long has passed since the request start
  cpuBudgetMs: number; // no new batch once this invocation's summed cpu_ms reaches this
  maxFetched: number; // no new batch once maxItems more fetched records could pass this
  batchTextChars: number; // no new record fetch in a batch once its fetched text reaches this
  now(): number; // milliseconds, monotonic (performance.now in production)
  wallNow(): number; // epoch milliseconds (Date.now in production)
  sleep(ms: number): Promise<void>;
}


class RunError extends Error {}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const fetchTimeOf = (cursor: string): number => Date.parse(parseCursor(cursor).fetchTime);

// True when cursor a is before cursor b in the log (a whole entry is past every offset in it).
function behind(a: string, b: string): boolean {
  const ca = parseCursor(a);
  const cb = parseCursor(b);
  const ta = Date.parse(ca.fetchTime);
  const tb = Date.parse(cb.fetchTime);
  return ta < tb || (ta === tb && (ca.offset ?? Number.POSITIVE_INFINITY) < (cb.offset ?? Number.POSITIVE_INFINITY));
}

// The entries still pending at a cursor: those after it, and its own entry when the cursor is inside it.
function pendingAt(entries: DeltaEntry[], cursor: string): DeltaEntry[] {
  const c = parseCursor(cursor);
  const t = Date.parse(c.fetchTime);
  return entries.filter((e) => {
    const et = Date.parse(e.fetchTime);
    return et > t || (et === t && c.offset !== null);
  });
}

// The record's own dateUpdated: null when it has no readable one. For an invalid record (it has
// its own issue) only a date older than the item's, else undefined.
function recordDate(o: ParseOutcome): string | null | undefined {
  if (o.kind === "record") return o.row.record_updated_at;
  if (o.kind === "out_of_scope") return o.dateMissing ? null : o.descoped.date_updated;
  return o.staleAt;
}

type Run = { runId: number; cursor: string | null };
type Stopped = "caught_up" | "time" | "cpu" | "items" | "lock" | "stale";

export async function handle(req: Request, deps: Deps): Promise<Response> {
  const denied = checkSecret(req, deps.secret);
  if (denied) return denied;

  const t0 = deps.now();
  const deadline = t0 + DEADLINE_MS; // from the request start, for every batch

  const first = await deps.db.start();
  if (first === null) {
    deps.log("ingest-cves: another run holds the lock; skipped");
    return json(200, { status: "skipped" });
  }

  // Shared by the batches of one invocation: the deltaLog is fetched and parsed once.
  let pending: DeltaEntry[] | null = null; // entries pending at the first batch's cursor, oldest first
  let catalog: Catalog | null = null;
  // Lag is counted in whole entries: a cursor inside an entry (F#k) counts as F.
  let newest: number | null = null; // newest pending fetchTime (ms)
  let logCpu = 0; // cpu_ms of the deltaLog parse (in batch 1's stats, outside the budget)
  const lag = (cursor: string | null): number | null => {
    if (newest === null) return cursor === null ? null : 0;
    if (cursor === null) return null;
    return Math.max(0, (newest - fetchTimeOf(cursor)) / 1000);
  };

  let run: Run = first;
  let started = t0;
  let prev: string | null = null; // the cursor the batch before left
  let cpuUsed = 0;
  let fetchedTotal = 0;
  for (let batches = 1; ; batches++) {
    const done = await runBatch(run, started, prev);
    if (done === null) return json(500, { status: "failed", run_id: run.runId });
    cpuUsed += done.stats.cpu_ms;
    fetchedTotal += done.stats.fetched;
    let stopped: Stopped;
    if (done.stats.held_cve !== undefined) stopped = "stale";
    else if (done.caughtUp) stopped = "caught_up";
    else if (done.stats.deadline_cut || deps.now() - t0 >= deps.batchStartMs) stopped = "time";
    else if (cpuUsed - logCpu >= deps.cpuBudgetMs) stopped = "cpu";
    else if (fetchedTotal + deps.maxItems > deps.maxFetched) stopped = "items";
    else {
      started = deps.now();
      let next: Run | null;
      try {
        next = await deps.db.start();
      } catch (e) {
        // No run id to fail. If the start committed and only its response was lost, its run row
        // stays 'running' until the lease expires and the next start marks it failed.
        const text = clip(e instanceof Error ? e.message : String(e), LIMITS.maxErrorText);
        deps.log(`ingest-cves: the start RPC for batch ${batches + 1} failed after ${batches} applied batch(es), cursor ${done.cursor}: ${text}`);
        return json(500, { status: "failed", cursor: done.cursor, batches, stopped: "start_error" });
      }
      if (next !== null) {
        run = next;
        prev = done.cursor;
        continue;
      }
      deps.log(`ingest-cves: another run took the lock after batch ${batches}; this invocation stops`);
      stopped = "lock";
    }
    deps.log(`ingest-cves: ${batches} batch(es), stopped: ${stopped}, cursor ${done.cursor}, cpu_ms ${Math.round(cpuUsed)} (deltaLog parse ${Math.round(logCpu)})`);
    return json(200, { status: "ok", run_id: run.runId, cursor: done.cursor, stats: done.stats, batches, stopped });
  }

  // One batch: a full run (its own start, run row and apply). Null when the run failed (db.fail was called).
  async function runBatch(run: Run, started: number, prev: string | null): Promise<{ cursor: string; stats: RunStats; caughtUp: boolean } | null> {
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
      stats.duration_ms = Math.round(deps.now() - started);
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

    try {
      let entries: DeltaEntry[];
      if (pending === null) {
        // First batch: fetch and parse the deltaLog (its parse time counts in this
        // batch's cpu_ms, and as logCpu outside the CPU budget).
        const res = await deps.fetchText(DELTALOG_URL);
        if (res.status !== 200) throw new RunError(`deltaLog fetch returned HTTP ${res.status}`);
        if (res.text.length > MAX_DELTALOG_CHARS) throw new RunError("deltaLog is larger than expected");
        const before = stats.cpu_ms;
        entries = timed(() => {
          let log: unknown;
          try {
            log = JSON.parse(res.text);
          } catch {
            throw new RunError("deltaLog is not JSON");
          }
          return pendingEntries(log, run.cursor);
        });
        logCpu = stats.cpu_ms - before;
        if (entries.length > 0) newest = Date.parse(entries[entries.length - 1].fetchTime);
        stats.lag_seconds = lag(run.cursor);
        const errors = deltaErrors(entries);
        if (errors !== null) throw new RunError(errors);
        pending = entries;
      } else {
        // A later batch plans from the cursor its own start returned. Another
        // invocation may have moved it on between batches, which pendingAt handles;
        // a cursor behind the batch before would replay or skip, so it fails loudly.
        const from = run.cursor;
        if (from === null || prev === null || behind(from, prev)) {
          throw new RunError(`the stored cursor ${from} is behind where this invocation's last batch left it (${prev})`);
        }
        const all = pending;
        entries = timed(() => pendingAt(all, from));
        stats.lag_seconds = lag(from);
      }

      let batch: Batch = timed(() => planBatch(entries, run.cursor, deps.maxItems));
      if (batch.fetch.length > 0 && catalog === null) catalog = await deps.db.catalog();
      const cat: Catalog = catalog ?? { vendors: [], aliases: [], partialListProductIds: [] };

      // Fetch phase: concurrent, capped, under the deadline. Parsing waits until
      // every fetch has settled, so network time never lands in cpu_ms.
      const texts = new Map<string, string | null>(); // cveId -> text, or null for a 404
      let next = 0;
      let textChars = 0;
      let failure: unknown = null;
      const fetchOne = async (cveId: string): Promise<void> => {
        const url = recordUrl(cveId);
        if (url === null) throw new RunError(`no record URL for ${cveId}`); // planBatch only passes valid ids
        for (let attempt = 1; ; attempt++) {
          const r = await deps.fetchText(url);
          if (r.status === 200) {
            texts.set(cveId, r.text);
            textChars += r.text.length;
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
        while (failure === null && next < batch.fetch.length && deps.now() < deadline && textChars < deps.batchTextChars) {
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

      // Deadline or text budget: keep the prefix of items whose records were all fetched.
      if (texts.size < batch.fetch.length) {
        const cut = cutBatch(batch, new Set(texts.keys()));
        if (cut === null) throw new RunError(`deadline of ${DEADLINE_MS} ms passed before any record of the batch was fetched`);
        batch = cut;
        // The first fetch always starts (textChars 0), so a budget cut keeps at least one item.
        if (deps.now() >= deadline) stats.deadline_cut = true;
        else stats.budget_cut = true;
      }

      // Parse phase.
      const records: RecordRow[] = [];
      const descoped: DescopedRow[] = [];
      const issues: IssueRow[] = [];
      const recordIssue = (cveId: string, why: string) =>
        issues.push({ kind: "invalid_record", cve_id: cveId, vendor_raw: "", product_raw: "", raw_value: why });
      for (const [i, item] of batch.fetch.entries()) {
        const text = texts.get(item.cveId);
        if (text === undefined) throw new RunError(`record ${item.cveId} was not fetched`); // cutBatch keeps only fetched ids
        if (text === null) {
          // A poison record: the deltaLog names it, but the repo has no file for it.
          recordIssue(item.cveId, "record fetch returned HTTP 404");
          stats.invalid++;
          continue;
        }
        const o = await timedAsync(() => parseRecord(text, item, cat));
        const date = recordDate(o);
        const stale = typeof date === "string" && Date.parse(date) < Date.parse(item.upstreamAt);
        if (stale) {
          const slot = batch.slots.find((s) => !("invalid" in s.item) && s.item.cveId === item.cveId) as Slot; // every fetched id has one
          const held = Math.abs(deps.wallNow() - fetchTimeOf(slot.cursorAfter)) < STALE_HOLD_MS;
          deps.log(`ingest-cves: ${item.cveId} was served as of ${date}, older than its deltaLog item (${item.upstreamAt}); ${held ? "held" : "applied"}`);
          if (held) {
            const cut = cutBatch(batch, new Set(batch.fetch.slice(0, i).map((f) => f.cveId)));
            if (cut === null && run.cursor === null) {
              throw new RunError(`the record for ${item.cveId} is older than its deltaLog item, and there is no cursor to hold at`);
            }
            batch = cut ?? planBatch([], run.cursor, 1); // nothing before it: an empty batch
            stats.held_cve = item.cveId;
            break;
          }
          recordIssue(item.cveId, "record is older than its deltaLog item");
        } else if (date === null) recordIssue(item.cveId, "record has no valid dateUpdated");
        for (const x of o.issues) issues.push(x); // a loop, not a spread: a long list must not overflow the stack
        if (o.kind === "record") {
          records.push(o.row);
          stats.stored++;
          stats.refs_dropped += o.refsDropped;
        } else if (o.kind === "out_of_scope") {
          if (!stale) descoped.push(o.descoped); // a descope deletes the stored entries: never on an old copy
          stats.out_of_scope++;
        } else {
          stats.invalid++;
        }
      }

      const cursorTo = batch.cursorTo ?? run.cursor; // nothing pending, or the first item held: end the run without moving the cursor
      if (cursorTo === null) throw new RunError("deltaLog has no entries to start from");
      stats.entries = batch.entries;
      stats.items = batch.items;
      stats.fetched = batch.fetch.length;
      stats.invalid += batch.invalid.length;
      stats.lag_seconds = lag(cursorTo);

      await deps.db.apply({
        runId: run.runId,
        cursorFrom: run.cursor,
        cursorTo,
        records,
        issues: [...batch.invalid, ...issues],
        changes: batch.changes,
        descoped,
        stats: done(),
      });
      deps.log(`ingest-cves run ${run.runId} ok: cursor ${cursorTo}, ${JSON.stringify(stats)}`);
      return { cursor: cursorTo, stats, caughtUp: pendingAt(entries, cursorTo).length === 0 };
    } catch (e) {
      const text = clip(e instanceof Error ? e.message : String(e), LIMITS.maxErrorText);
      deps.log(`ingest-cves run ${run.runId} failed: ${text}`);
      try {
        await deps.db.fail(run.runId, text, done());
      } catch (f) {
        deps.log(`ingest-cves run ${run.runId}: marking the run failed also failed: ${f instanceof Error ? f.message : String(f)}`);
      }
      return null;
    }
  }
}
