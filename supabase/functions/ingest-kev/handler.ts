// U1.6 ingest-kev request handler. Everything outside the pure parse is
// injected (Deps), so tests run offline with fakes.
//
// Flow: checkSecret -> db.start() (null: lock held, 200 skipped) ->
// fetch KEV_URL (retry 429/5xx, check content type and size) -> parseKevFeed ->
// kevRegression against the stored cursor (older or shrunken feed: fail) ->
// db.held + db.catalog -> planPullIns -> fetch up to maxPullIns records from
// recordUrl() -> parseRecord -> db.apply (one RPC, one transaction: pulled
// records, signals for every entry, removals, issues, jobs, cursor, run). Every
// run applies the whole feed (K1, hourly, no unchanged-feed skip); the apply is
// idempotent and writes nothing, and queues no publish, when nothing differs.
// The cursor "<catalogVersion>|<count>|complete|pending" feeds the K2 guard and
// ops status; it does not gate work. A fetch or parse failure of the feed calls
// db.fail and leaves the cursor alone. A record 404 is an invalid_record issue
// naming the CVE (tried); any other record fetch failure after its retries is a
// record_fetch_failed issue (retried next run; after 7 days it counts as tried).
//
// Recovery from a refused feed (K2): a catalogVersion older than the stored
// one, a count more than 10 below it, or (in ingest_kev_apply) more than 10
// held records losing their KEV fields in one call fails the run every hour,
// and ops-check reports the failures. If CISA really did shrink or roll back
// the catalog, a maintainer checks the live feed by hand, then: for the
// handler guard, sets ingest_state('kev').cursor to null (the next run takes
// the feed as a first run); for the database bound, clears kev_added, kev_due
// and kev_ransomware by hand on the records the feed no longer lists. The next
// hourly run then passes.

import { checkSecret } from "../_shared/auth.ts";
import { type Catalog, clip, LIMITS, parseRecord, type RecordRow, recordUrl } from "../ingest-cves/parse.ts";
import {
  formatKevCursor,
  KEV_URL,
  type KevEntry,
  kevFingerprint,
  kevRegression,
  kevVersionsComparable,
  parseKevCursor,
  parseKevFeed,
  planPullIns,
  type SignalIssue,
} from "./parse.ts";

// No new step starts after this (from the start of the request) except the
// closing apply or fail. The feed fetch is checked after it ends and a held
// or catalog read before it starts, so a slow start of the run fails it early.
// Worst cases: a fetch phase ends after one retry wait and one fetch still in
// flight, then the apply RPC and, if that times out, the fail RPC:
// 55 + 2 + 30 + 25 + 25 = 137 s; a read that starts just before the deadline
// (the catalog's two calls run in parallel) ends by 55 + 25, then apply and
// fail: 130 s. Both are inside the 160 s lock lease (test T1). This deadline,
// not the platform's wall clock (400 s on Pro), is what keeps a run inside it.
export const DEADLINE_MS = 55_000;
export const FETCH_TIMEOUT_MS = 30_000; // one feed or record fetch
export const RPC_TIMEOUT_MS = 25_000; // one database call

// A 429 or 5xx is tried this many times in all, RETRY_DELAY_MS x attempt apart.
const MAX_ATTEMPTS = 3;
const RETRY_DELAY_MS = 1000;
export const MAX_RETRY_WAIT_MS = RETRY_DELAY_MS * (MAX_ATTEMPTS - 1); // the longest single wait

// Record fetches in flight at once. Fetched texts are kept until the apply;
// PULL_TEXT_CHARS bounds what one run holds.
export const FETCH_CONCURRENCY = 4;

// Records pulled in per run. A record fetch is about 0.1-0.5 s and its parse
// a few ms of CPU (the 2.3 MB CVE-2024-20481 takes 64 to 92 ms locally; one at
// the 4 MiB cap perhaps 250 ms, more on hosted). Large records are bounded by
// PULL_TEXT_CHARS (about 4 to 6 records at the 4 MiB cap per run), so 20 is for
// normal-size records. The rest wait for the next run (cursor "pending").
export const MAX_PULL_INS = 20;

// A run keeps every fetched record text until its apply, which sends the parsed
// rows in one RPC body. So no new record fetch starts once the fetched text
// reaches this (stats.budget_cut); the candidates not fetched are deferred and
// the cursor stays pending, so the next run takes them. Fetches still in flight
// finish and are kept: at most this plus FETCH_CONCURRENCY records at
// LIMITS.maxRecordChars (each up to one chunk over), about 24 MiB, not
// MAX_PULL_INS x 4 MiB. Same as ingest-cves's BATCH_TEXT_CHARS.
export const PULL_TEXT_CHARS = 8 * 1024 * 1024;

const HELD_CHUNK = 2000; // ids per ingest_kev_held call
const PLACEHOLDER_UPSTREAM_AT = "1970-01-01T00:00:00.000Z"; // parseRecord needs a DeltaItem; the pull-in path ignores it

export interface KevRunStats {
  duration_ms: number;
  cpu_ms: number; // summed time of the synchronous parse sections (no network)
  entries: number; // valid KEV rows
  invalid: number; // rejected rows plus pull-in records that failed
  held: number; // KEV ids found in cve_records
  candidates: number; // pull-in candidates after planPullIns
  pulled: number; // records sent in p_pulled; after the apply, the ones it stored
  pull_skipped?: number; // after the apply: pulls it kept out (held or newer record, K4)
  pull_deferred: number; // candidates not attempted because of the cap, the text budget or the deadline
  near_miss: number;
  pull_skipped_tried: number; // candidates left out because their pull-in failed within the last 7 days
  deadline_cut?: boolean;
  budget_cut?: boolean; // PULL_TEXT_CHARS stopped new record fetches; the rest wait for the next run
  version_unchecked?: boolean; // stored or fetched catalogVersion is not YYYY.MM.DD: the older-feed check was off
}

export interface KevApplyEntry {
  cve_id: string;
  date_added: string;
  due_date?: string; // absent: unknown, the database keeps its stored value (null for a new row)
  ransomware?: boolean; // absent: as due_date
}

export interface KevApplyArgs {
  runId: number;
  cursorFrom: string | null; // ingest_state('kev').cursor as start() returned it
  cursorTo: string; // formatKevCursor(fingerprint, complete)
  entries: KevApplyEntry[]; // EVERY valid KEV entry (the database clears kev_* of held records not listed)
  keep: string[]; // ids of rejected rows that name a CVE: the database leaves their kev_* alone; "*": clear nothing
  pulled: RecordRow[]; // pulled-in records, in the ingest-cves RecordRow shape
  issues: SignalIssue[];
  stats: KevRunStats;
}

// Maps 1:1 to the RPCs in migration 0010 (service_role only).
export interface Db {
  start(): Promise<{ runId: number; cursor: string | null } | null>; // ingest_kev_start
  catalog(): Promise<Catalog>; // vendors + product_aliases (source cna) + kev_attributions, as ingest-cves
  // ingest_kev_held: stored ids with their in_scope, plus not-stored ids whose pull-in failed recently (in_scope null,
  // tried true) or whose record fetch failed transiently (flaky_at: when last seen)
  held(cveIds: string[]): Promise<{ cve_id: string; in_scope: string | null; tried?: boolean; flaky_at?: string }[]>;
  apply(args: KevApplyArgs): Promise<unknown>; // ingest_kev_apply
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
  pullTextChars: number; // no new record fetch once this run's fetched record text reaches this
  now(): number; // milliseconds, monotonic (performance.now in production)
  sleep(ms: number): Promise<void>;
}

export type { KevEntry };

class RunError extends Error {}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function recordIssue(cveId: string, why: string, kind: "invalid_record" | "record_fetch_failed" = "invalid_record"): SignalIssue {
  return { kind, cve_id: cveId, vendor_raw: "", product_raw: "", raw_value: clip(why, LIMITS.maxIssueText) };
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
    pull_skipped_tried: 0,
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
    // No step that is not the closing apply starts after the deadline (see DEADLINE_MS).
    const checkDeadline = (after: string): void => {
      if (deps.now() >= deadline) throw new RunError(`deadline passed ${after}`);
    };
    checkDeadline("after the feed fetch");
    stats.entries = feed.entries.length;
    stats.invalid = feed.issues.length;
    // The database clears the KEV fields of held records the batch does not list,
    // so a feed with no usable row must fail the run, not wipe every record.
    if (feed.entries.length === 0) throw new RunError(`KEV feed holds no valid entry (${feed.issues.length} rows rejected)`);
    // An older or shrunken feed is refused (K2); the cursor is left as it is.
    const regression = kevRegression(cursor.fingerprint, feed);
    if (regression !== null) throw new RunError(regression);
    if (cursor.fingerprint !== null && !kevVersionsComparable(cursor.fingerprint, feed.catalogVersion)) {
      stats.version_unchecked = true;
      deps.log(
        `ingest-kev run ${run.runId}: catalogVersion ${clip(feed.catalogVersion, 100)} and the stored fingerprint ${clip(cursor.fingerprint, 300)} are not both YYYY.MM.DD; versions not compared, only the count guard applies`,
      );
    }

    // Which KEV ids are stored, and which of the others to pull in.
    const held = new Map<string, string>();
    const tried = new Set<string>(); // pull-in failed recently: not a candidate for now
    const flaky = new Map<string, number>(); // record fetch failed transiently: retried after fresh candidates
    const ids = feed.entries.map((e) => e.cve_id);
    for (let i = 0; i < ids.length; i += HELD_CHUNK) {
      checkDeadline("before a database read");
      for (const h of await deps.db.held(ids.slice(i, i + HELD_CHUNK))) {
        if (h.in_scope !== null) held.set(h.cve_id, h.in_scope);
        if (h.tried === true) tried.add(h.cve_id);
        if (typeof h.flaky_at === "string") flaky.set(h.cve_id, Date.parse(h.flaky_at) || 0);
      }
    }
    stats.held = held.size;
    checkDeadline("before the catalog read");
    // The database catalog's KEV set lists stored records only; a pull-in is on KEV by this feed (D-13, 2026-12-14).
    const catalog: Catalog = { ...(await deps.db.catalog()), kevIds: new Set(ids) };
    const plan = timed(() => planPullIns(feed.entries, held, catalog));
    // Fresh candidates in feed order, then flaky ones, the oldest failure first,
    // so a block of ids that always fail cannot hold every slot.
    const notTried = plan.candidates.filter((c) => !tried.has(c.cve_id));
    const eligible = [
      ...notTried.filter((c) => !flaky.has(c.cve_id)),
      ...notTried.filter((c) => flaky.has(c.cve_id)).sort((a, b) => (flaky.get(a.cve_id) ?? 0) - (flaky.get(b.cve_id) ?? 0)),
    ];
    stats.candidates = plan.candidates.length;
    stats.pull_skipped_tried = plan.candidates.length - eligible.length;
    stats.near_miss = plan.issues.length;

    // Fetch phase: the first maxPullIns eligible candidates, concurrent, under
    // the deadline and the text budget (PULL_TEXT_CHARS). Parsing waits until
    // every fetch has settled.
    const wanted = eligible.slice(0, Math.max(0, deps.maxPullIns));
    // A record fetch that fails after its retries (5xx, 403, timeout, refused
    // redirect) is that CVE's own problem and may pass: it becomes a
    // record_fetch_failed issue, the CVE is not tried, the cursor stays pending
    // and the KEV feed is still applied.
    const texts: (string | null)[] = []; // by index into wanted; null for a 404
    const fetchErrors: (string | undefined)[] = []; // by index into wanted
    let next = 0;
    let textChars = 0;
    const worker = async (): Promise<void> => {
      while (next < wanted.length && deps.now() < deadline && textChars < deps.pullTextChars) {
        const i = next++;
        try {
          const url = recordUrl(wanted[i].cve_id);
          if (url === null) throw new RunError(`no record URL for ${wanted[i].cve_id}`); // entries hold valid ids only
          const r = await fetchRetry(url, `record fetch for ${wanted[i].cve_id}`, true);
          texts[i] = r === null ? null : r.text;
          textChars += r === null ? 0 : r.text.length;
        } catch (e) {
          fetchErrors[i] = e instanceof Error ? e.message : String(e);
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, wanted.length) }, worker));
    const attempted = next;
    // Each limit that held when the fetches stopped is reported; both may.
    if (attempted < wanted.length) {
      if (deps.now() >= deadline) stats.deadline_cut = true;
      if (textChars >= deps.pullTextChars) stats.budget_cut = true;
    }
    stats.pull_deferred = eligible.length - attempted;

    // Parse phase.
    const pulled: RecordRow[] = [];
    const issues: SignalIssue[] = [...feed.issues, ...plan.issues];
    let transient = 0;
    for (let i = 0; i < attempted; i++) {
      const id = wanted[i].cve_id;
      const text = texts[i];
      const fetchError = fetchErrors[i];
      if (fetchError !== undefined) {
        issues.push(recordIssue(id, `record fetch failed: ${fetchError}`, "record_fetch_failed"));
        stats.invalid++;
        transient++;
        continue;
      }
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

    // Pending (shown in ops status) while pull-ins wait, a record fetch failed
    // transiently, or a rejected row had no usable id (then "*" in keep stops
    // the database clearing any KEV fields, as a removal cannot be told).
    const cursorTo = formatKevCursor(fingerprint, stats.pull_deferred === 0 && transient === 0 && feed.unidentified === 0);
    const applied = await deps.db.apply({
      runId: run.runId,
      cursorFrom: run.cursor,
      cursorTo,
      entries: feed.entries.map((e) => {
        const a: KevApplyEntry = { cve_id: e.cve_id, date_added: e.date_added };
        if (e.due_date !== undefined) a.due_date = e.due_date;
        if (e.ransomware !== undefined) a.ransomware = e.ransomware;
        return a;
      }),
      keep: feed.unidentified > 0 ? [...feed.keep, "*"] : feed.keep,
      pulled,
      issues,
      stats: done(),
    });
    // The apply's own counts (the run row already holds them, from the RPC).
    const a = applied as { pulled?: unknown; pull_skipped?: unknown } | null;
    if (typeof a?.pulled === "number") stats.pulled = a.pulled;
    if (typeof a?.pull_skipped === "number") stats.pull_skipped = a.pull_skipped;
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
