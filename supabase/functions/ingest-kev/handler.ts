// U1.6 ingest-kev request handler. Everything outside the pure parse is
// injected (Deps), so tests run offline with fakes.
//
// Flow: checkSecret -> db.start() (null: lock held, 200 skipped) ->
// fetch KEV_URL (retry 429/5xx, check content type and size) -> parseKevFeed ->
// fingerprint equal to the stored one and complete: db.skip, done -> db.held +
// db.catalog -> planPullIns -> fetch up to maxPullIns records from recordUrl()
// -> parseRecord -> db.apply (one RPC, one transaction: pulled records,
// signals for every entry, removals, issues, jobs, cursor, run). Any fetch or
// parse failure of the feed or of a record fetch calls db.fail and leaves the
// cursor alone.

import { checkSecret } from "../_shared/auth.ts";
import { type Catalog, clip, LIMITS, parseRecord, type RecordRow, recordUrl } from "../ingest-cves/parse.ts";
import { formatKevCursor, KEV_URL, type KevEntry, kevFingerprint, parseKevCursor, parseKevFeed, planPullIns, type SignalIssue } from "./parse.ts";

// No new record fetch starts after this (from the start of the request).
// Worst case after it: one retry wait, one fetch still in flight, the apply
// RPC and, if that times out, the fail RPC: 55 + 2 + 30 + 25 + 25 = 137 s,
// inside the 150 s Edge Function wall clock and the 160 s lock lease (test T1).
export const DEADLINE_MS = 55_000;
export const FETCH_TIMEOUT_MS = 30_000; // one feed or record fetch
export const RPC_TIMEOUT_MS = 25_000; // one database call

// A 429 or 5xx is tried this many times in all, RETRY_DELAY_MS x attempt apart.
const MAX_ATTEMPTS = 3;
const RETRY_DELAY_MS = 1000;
export const MAX_RETRY_WAIT_MS = RETRY_DELAY_MS * (MAX_ATTEMPTS - 1); // the longest single wait

// Record fetches in flight at once: at most 4 records (1 MB cap each) held.
export const FETCH_CONCURRENCY = 4;

// Records pulled in per run. A record fetch is about 0.1-0.5 s and its parse
// a few ms of CPU (a 1 MB record, the cap, costs more); 20 keeps the run far
// inside 2 s CPU and the deadline. The rest wait for the next run (cursor
// "pending").
export const MAX_PULL_INS = 20;

const HELD_CHUNK = 2000; // ids per ingest_kev_held call
const PLACEHOLDER_UPSTREAM_AT = "1970-01-01T00:00:00.000Z"; // parseRecord needs a DeltaItem; the pull-in path ignores it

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

class RunError extends Error {}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function recordIssue(cveId: string, why: string): SignalIssue {
  return { kind: "invalid_record", cve_id: cveId, vendor_raw: "", product_raw: "", raw_value: clip(why, LIMITS.maxIssueText) };
}

export async function handle(req: Request, deps: Deps): Promise<Response> {
  const denied = checkSecret(req, deps.secret);
  if (denied) return denied;

  const t0 = deps.now();
  const deadline = t0 + DEADLINE_MS;
  const stats: KevRunStats = {
    duration_ms: 0,
    cpu_ms: 0,
    entries: 0,
    invalid: 0,
    held: 0,
    candidates: 0,
    pulled: 0,
    pull_deferred: 0,
    near_miss: 0,
  };
  const done = (): KevRunStats => {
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
    deps.log("ingest-kev: another run holds the lock; skipped");
    return json(200, { status: "skipped" });
  }

  // One fetch with a bounded retry of 429 and 5xx; a 404 comes back as null
  // when allowed. No wait is started once the deadline has passed.
  async function fetchRetry(url: string, what: string, notFoundOk: boolean): Promise<FetchResult | null> {
    for (let attempt = 1; ; attempt++) {
      const r = await deps.fetchText(url);
      if (r.status === 200) return r;
      if (r.status === 404 && notFoundOk) return null;
      const retryable = r.status === 429 || r.status >= 500;
      if (!retryable || attempt >= MAX_ATTEMPTS || deps.now() >= deadline) {
        throw new RunError(`${what} returned HTTP ${r.status}${retryable ? ` after ${attempt} attempts` : ""}`);
      }
      await deps.sleep(RETRY_DELAY_MS * attempt);
    }
  }

  try {
    const cursor = parseKevCursor(run.cursor);
    const res = await fetchRetry(KEV_URL, "KEV feed fetch", false);
    if (res === null) throw new RunError("KEV feed fetch returned no answer"); // unreachable: notFoundOk is false
    if (!(res.contentType ?? "").toLowerCase().startsWith("application/json")) {
      throw new RunError(`KEV feed content type is ${clip(res.contentType ?? "none", 100)}, not application/json`);
    }
    const feed = timed(() => parseKevFeed(res.text));
    const fingerprint = kevFingerprint(feed);
    stats.entries = feed.entries.length;
    stats.invalid = feed.issues.length;
    // The database clears the KEV fields of held records the batch does not list,
    // so a feed with no usable row must fail the run, not wipe every record.
    if (feed.entries.length === 0) throw new RunError(`KEV feed holds no valid entry (${feed.issues.length} rows rejected)`);

    if (cursor.fingerprint === fingerprint && cursor.complete) {
      stats.skipped = true;
      await deps.db.skip(run.runId, done());
      deps.log(`ingest-kev run ${run.runId} skipped: catalog ${fingerprint} unchanged`);
      return json(200, { status: "skipped", run_id: run.runId });
    }

    // Which KEV ids are stored, and which of the others to pull in.
    const held = new Map<string, string>();
    const ids = feed.entries.map((e) => e.cve_id);
    for (let i = 0; i < ids.length; i += HELD_CHUNK) {
      for (const h of await deps.db.held(ids.slice(i, i + HELD_CHUNK))) held.set(h.cve_id, h.in_scope);
    }
    stats.held = held.size;
    const catalog = await deps.db.catalog();
    const plan = timed(() => planPullIns(feed.entries, held, catalog));
    stats.candidates = plan.candidates.length;
    stats.near_miss = plan.issues.length;

    // Fetch phase: the first maxPullIns candidates in feed order, concurrent,
    // under the deadline. Parsing waits until every fetch has settled.
    const wanted = plan.candidates.slice(0, Math.max(0, deps.maxPullIns));
    const texts: (string | null)[] = []; // by index into wanted; null for a 404
    let next = 0;
    let failure: unknown = null;
    const worker = async (): Promise<void> => {
      while (failure === null && next < wanted.length && deps.now() < deadline) {
        const i = next++;
        try {
          const url = recordUrl(wanted[i].cve_id);
          if (url === null) throw new RunError(`no record URL for ${wanted[i].cve_id}`); // entries hold valid ids only
          const r = await fetchRetry(url, `record fetch for ${wanted[i].cve_id}`, true);
          texts[i] = r === null ? null : r.text;
        } catch (e) {
          if (failure === null) failure = e;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, wanted.length) }, worker));
    if (failure !== null) throw failure;
    const attempted = next;
    if (attempted < wanted.length) stats.deadline_cut = true;
    stats.pull_deferred = plan.candidates.length - attempted;

    // Parse phase.
    const pulled: RecordRow[] = [];
    const issues: SignalIssue[] = [...feed.issues, ...plan.issues];
    for (let i = 0; i < attempted; i++) {
      const id = wanted[i].cve_id;
      const text = texts[i];
      if (text === null || text === undefined) {
        issues.push(recordIssue(id, "record fetch returned HTTP 404"));
        stats.invalid++;
        continue;
      }
      const o = await timedAsync(() => parseRecord(text, { cveId: id, upstreamAt: PLACEHOLDER_UPSTREAM_AT }, catalog));
      issues.push(...o.issues);
      if (o.kind === "record" && o.row.state === "published") {
        pulled.push(o.row);
      } else {
        stats.invalid++;
        if (o.kind === "out_of_scope") issues.push(recordIssue(id, "record names no catalog vendor in its CNA data; not pulled in"));
        else if (o.kind === "record") issues.push(recordIssue(id, "record is withdrawn upstream; not pulled in"));
      }
    }
    stats.pulled = pulled.length;

    const cursorTo = formatKevCursor(fingerprint, stats.pull_deferred === 0);
    await deps.db.apply({
      runId: run.runId,
      cursorFrom: run.cursor,
      cursorTo,
      entries: feed.entries.map((e) => ({ cve_id: e.cve_id, date_added: e.date_added, due_date: e.due_date, ransomware: e.ransomware })),
      pulled,
      issues,
      stats: done(),
    });
    deps.log(`ingest-kev run ${run.runId} ok: cursor ${cursorTo}, ${JSON.stringify(stats)}`);
    return json(200, { status: "ok", run_id: run.runId, cursor: cursorTo, stats });
  } catch (e) {
    const text = clip(e instanceof Error ? e.message : String(e), LIMITS.maxErrorText);
    deps.log(`ingest-kev run ${run.runId} failed: ${text}`);
    try {
      await deps.db.fail(run.runId, text, done());
    } catch (f) {
      deps.log(`ingest-kev run ${run.runId}: marking the run failed also failed: ${f instanceof Error ? f.message : String(f)}`);
    }
    return json(500, { status: "failed", run_id: run.runId });
  }
}
