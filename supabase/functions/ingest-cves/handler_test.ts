// U1.4 tests for the request handler, with injected fakes: no env, no network,
// no DB. The secret below is a fake test value, not a real secret.
import fortinetRec from "./fixtures/fortinet-CVE-2025-62675.json" with { type: "json" };
import pfsenseRec from "./fixtures/pfsense-CVE-2026-92182.json" with { type: "json" };
import qnapRec from "./fixtures/qnap-CVE-2025-62839.json" with { type: "json" };
import ubiquitiRec from "./fixtures/ubiquiti-CVE-2026-132802.json" with { type: "json" };
import deltaLog from "./fixtures/synthetic-deltalog.json" with { type: "json" };
import { SECRET_HEADER } from "../_shared/auth.ts";
import { type ApplyArgs, type Db, type Deps, handle, type RunStats } from "./handler.ts";
// The review-round-1 constants (R1, R6) are read through the namespace, so a
// missing export fails those tests one by one instead of the whole file.
import * as H from "./handler.ts";
import { type Catalog, DELTALOG_URL, recordUrl } from "./parse.ts";

// D1 constants that do not exist before the build, read loosely so the file still type-checks.
const HX = H as unknown as Record<string, unknown>;

const SECRET = "test-only-not-a-secret-u14-deno";
const START_CURSOR = "2026-11-18T17:09:00.000Z";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}
// biome-ignore lint/suspicious/noExplicitAny: tests mutate fixture JSON of arbitrary shape
type Json = any;

const CATALOG: Catalog = {
  vendors: [
    { id: 2, slug: "fortinet", name: "Fortinet", vendorStrings: ["Fortinet"], ownFilers: [], ownFilerOrgIds: [] },
    { id: 3, slug: "pfsense", name: "Netgate (pfSense)", vendorStrings: ["Netgate"], ownFilers: [], ownFilerOrgIds: [] },
    { id: 4, slug: "qnap", name: "QNAP", vendorStrings: ["QNAP Systems Inc."], ownFilers: [], ownFilerOrgIds: [] },
    { id: 6, slug: "ubiquiti", name: "Ubiquiti", vendorStrings: ["Ubiquiti Inc"], ownFilers: [], ownFilerOrgIds: [] },
  ],
  aliases: [
    { vendorId: 2, vendorString: "Fortinet", productString: "FortiOS", productId: 1, outOfScope: false },
    { vendorId: 2, vendorString: "Fortinet", productString: "FortiPAM", productId: 2, outOfScope: false },
    { vendorId: 2, vendorString: "Fortinet", productString: "FortiProxy", productId: 3, outOfScope: false },
    { vendorId: 3, vendorString: "Netgate", productString: "pfSense", productId: 4, outOfScope: false },
    { vendorId: 4, vendorString: "QNAP Systems Inc.", productString: "Hybrid Backup Sync", productId: 5, outOfScope: false },
    { vendorId: 6, vendorString: "Ubiquiti Inc", productString: "UniFi Access Application", productId: 6, outOfScope: false },
  ],
  partialListProductIds: [],
};

interface Calls {
  start: number;
  catalog: number;
  apply: ApplyArgs[];
  fail: { runId: number; error: string; stats: RunStats }[];
  fetched: string[];
  logs: string[];
  sleeps: number[];
}

type Fetched = { status: number; text: string };

function fakeDeps(opts: {
  secret?: string | undefined;
  log?: unknown;
  locked?: boolean;
  recordStatus?: number;
  cursor?: string | null; // the stored cursor ingest_cvelist_start returns (default START_CURSOR)
  maxItems?: number;
  records?: Json[]; // extra records served at their recordUrl (replace a fixture with the same id)
  texts?: Record<string, string>; // raw text served at a URL (wins over records)
  // Wraps the default fetch: gets the URL and the default answer's producer.
  fetch?: (url: string, base: () => Promise<Fetched>) => Promise<Fetched>;
  now?: () => number; // the injected clock (default performance.now)
  wallNow?: () => number; // the injected wall clock, epoch ms (default 5 minutes after BIG_F)
  // D1: the fake database keeps the cursor like ingest_cvelist_start/apply do (0007): start returns
  // the stored cursor and a new run id (77, 78, ...); apply refuses a stale cursorFrom, treats a
  // stored cursor already at cursorTo as a replay, and otherwise moves the cursor.
  store?: { cursor: string | null }; // shared between fakeDeps calls to model later invocations
  lockedAfter?: number; // start returns null (lock held elsewhere) once this many starts succeeded
  afterApply?: (args: ApplyArgs, n: number) => void; // runs after the fake commit; may throw (a lost response)
  batchStartMs?: number; // Deps.batchStartMs (default: H.BATCH_START_DEADLINE_MS)
  cpuBudgetMs?: number; // Deps.cpuBudgetMs (default: H.CPU_BUDGET_MS)
  maxFetched?: number; // Deps.maxFetched (default: H.MAX_FETCHED_PER_INVOCATION)
  batchTextChars?: number; // Deps.batchTextChars (default: H.BATCH_TEXT_CHARS)
} = {}): { deps: Deps; calls: Calls; store: { cursor: string | null } } {
  const calls: Calls = { start: 0, catalog: 0, apply: [], fail: [], fetched: [], logs: [], sleeps: [] };
  const texts = new Map<string, string>();
  texts.set(DELTALOG_URL, JSON.stringify(opts.log ?? deltaLog));
  for (const rec of [fortinetRec, pfsenseRec, qnapRec, ubiquitiRec, ...(opts.records ?? [])] as Json[]) {
    texts.set(recordUrl(rec.cveMetadata.cveId) ?? `bad id ${rec.cveMetadata.cveId}`, JSON.stringify(rec));
  }
  for (const [url, text] of Object.entries(opts.texts ?? {})) texts.set(url, text);
  const store = opts.store ?? { cursor: "cursor" in opts ? (opts.cursor ?? null) : START_CURSOR };
  let granted = 0;
  const db: Db = {
    start: () => {
      calls.start++;
      if (opts.locked || (opts.lockedAfter !== undefined && granted >= opts.lockedAfter)) return Promise.resolve(null);
      granted++;
      return Promise.resolve({ runId: 76 + granted, cursor: store.cursor });
    },
    catalog: () => {
      calls.catalog++;
      return Promise.resolve(CATALOG);
    },
    apply: (args) => {
      calls.apply.push(args);
      let replay = false;
      if (args.cursorFrom !== store.cursor) {
        if (store.cursor !== args.cursorTo) {
          return Promise.reject(new Error(`stale cursor: stored ${store.cursor}, batch from ${args.cursorFrom} to ${args.cursorTo}`));
        }
        replay = true;
      }
      store.cursor = args.cursorTo;
      opts.afterApply?.(args, calls.apply.length);
      return Promise.resolve({ replay, records_written: replay ? 0 : args.records.length });
    },
    fail: (runId, error, stats) => {
      calls.fail.push({ runId, error, stats });
      return Promise.resolve();
    },
  };
  // Built loosely so this file type-checks before Deps has the D1 budget fields.
  const deps = {
    secret: "secret" in opts ? opts.secret : SECRET,
    db,
    fetchText: (url: string) => {
      calls.fetched.push(url);
      const base = (): Promise<Fetched> => {
        const text = texts.get(url);
        if (text === undefined) return Promise.resolve({ status: 404, text: "not found" });
        if (url !== DELTALOG_URL && opts.recordStatus) return Promise.resolve({ status: opts.recordStatus, text: "busy" });
        return Promise.resolve({ status: 200, text });
      };
      return opts.fetch ? opts.fetch(url, base) : base();
    },
    log: (line: string) => calls.logs.push(line),
    maxItems: opts.maxItems ?? 10,
    // Injected so tests never sleep and control time (R3, R5, R6).
    now: opts.now ?? (() => performance.now()),
    wallNow: opts.wallNow ?? (() => Date.parse(BIG_F) + 5 * 60_000),
    sleep: (ms: number) => {
      calls.sleeps.push(ms);
      return Promise.resolve();
    },
    batchStartMs: opts.batchStartMs ?? (HX.BATCH_START_DEADLINE_MS as number | undefined) ?? 38_000,
    cpuBudgetMs: opts.cpuBudgetMs ?? (HX.CPU_BUDGET_MS as number | undefined) ?? 1_000,
    maxFetched: opts.maxFetched ?? (HX.MAX_FETCHED_PER_INVOCATION as number | undefined) ?? 800,
    batchTextChars: opts.batchTextChars ?? (HX.BATCH_TEXT_CHARS as number | undefined) ?? 8 * 1024 * 1024,
  } as Deps;
  return { deps, calls, store };
}

function req(secret?: string): Request {
  const headers = new Headers({ "Content-Type": "application/json" });
  if (secret !== undefined) headers.set(SECRET_HEADER, secret);
  return new Request("http://127.0.0.1:54321/functions/v1/ingest-cves", { method: "POST", headers, body: "{}" });
}

function untouched(calls: Calls, what: string): void {
  eq([calls.start, calls.catalog, calls.apply.length, calls.fail.length, calls.fetched.length], [0, 0, 0, 0, 0], `${what}: no DB or fetch call`);
}

Deno.test("H1 a call without the shared secret is rejected", async () => {
  const { deps, calls } = fakeDeps();
  const res = await handle(req(), deps);
  eq(res.status, 401, "status");
  untouched(calls, "no header");
});

Deno.test("H2 a call with a wrong secret is rejected", async () => {
  const { deps, calls } = fakeDeps();
  const res = await handle(req("test-only-wrong-value"), deps);
  eq(res.status, 401, "status");
  untouched(calls, "wrong secret");
});

Deno.test("H3 no configured secret fails closed", async () => {
  const { deps, calls } = fakeDeps({ secret: undefined });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  untouched(calls, "no secret configured");
});

Deno.test("H4 the secret is never in output or logs", async () => {
  for (const variant of [fakeDeps(), fakeDeps({ recordStatus: 503 })]) {
    const res = await handle(req(SECRET), variant.deps);
    const body = await res.text();
    ok(!body.includes(SECRET), "response body has no secret");
    for (const line of variant.calls.logs) ok(!line.includes(SECRET), `log line has no secret: ${line}`);
    for (const f of variant.calls.fail) ok(!f.error.includes(SECRET), "fail text has no secret");
    for (const a of variant.calls.apply) ok(!JSON.stringify(a).includes(SECRET), "apply payload has no secret");
  }
});

Deno.test("H5 a non-empty deltaLog error list fails the run and the cursor does not move", async () => {
  const log: Json[] = structuredClone(deltaLog);
  log[0].error = [{ cveId: "CVE-2026-1001", message: "synthetic upstream error" }];
  log[0].numberOfChanges = 3;
  const { deps, calls } = fakeDeps({ log });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.length, 0, "apply not called, so the cursor does not move");
  eq(calls.fail.length, 1, "fail called once");
  eq(calls.fail[0].runId, 77, "fail names the run");
  ok(calls.fail[0].error.includes("synthetic upstream error"), `error text: ${calls.fail[0].error}`);
  eq((await res.json()).status, "failed", "body status");
});

Deno.test("H6 a run applies the batch and moves the cursor with it", async () => {
  const { deps, calls } = fakeDeps();
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.apply.length, 1, "apply once");
  const a = calls.apply[0];
  eq([a.runId, a.cursorFrom, a.cursorTo], [77, START_CURSOR, "2026-11-20T05:46:00.000Z"], "run and cursors");
  eq(a.records.map((r) => r.cve_id).sort(), ["CVE-2025-62675", "CVE-2025-62839", "CVE-2026-132802"], "records after the cursor");
  eq(a.changes, [
    { cve_id: "CVE-2026-132802", upstream_at: "2026-11-19T19:59:47.836Z" },
    { cve_id: "CVE-2025-62839", upstream_at: "2026-11-20T05:42:53.599Z" },
    { cve_id: "CVE-2025-62675", upstream_at: "2026-10-15T01:09:32.466Z" },
  ], "changes, oldest entry first, all UTC");
  ok(typeof a.stats.duration_ms === "number" && a.stats.duration_ms >= 0, "duration_ms recorded");
  ok("cpu_ms" in a.stats, "cpu_ms key present (null where unavailable)");
  eq([a.stats.entries, a.stats.items, a.stats.fetched, a.stats.stored], [2, 3, 3, 3], "counts");
  const fortinet = a.records.find((r) => r.cve_id === "CVE-2025-62675");
  ok(fortinet?.entries.some((e) => e.container === "siemens-SADP"), "ADP entry carried separately");
});

Deno.test("HS1 a record over 1 MiB raw goes through the handler into apply with its raw intact", async () => {
  const big = structuredClone(fortinetRec) as Json;
  big.containers.adp = [...(big.containers.adp ?? []), { providerMetadata: { orgId: "134c704f-9b21-4f2e-91b3-4a467353bcc0", shortName: "CISA-ADP" }, x_pad: "a".repeat(1_500_000) }];
  const { deps, calls } = fakeDeps({ records: [big] });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  const row = calls.apply.flatMap((a) => a.records).find((r) => r.cve_id === "CVE-2025-62675") as Json;
  ok(row !== undefined, "the large record is applied");
  eq(row.raw.containers.adp.at(-1).x_pad.length, 1_500_000, "raw kept whole, ADP included");
});

Deno.test("HS2 a batch stops starting fetches once its fetched text passes the budget; the rest goes to the next batch", async () => {
  const log: Json[] = structuredClone(deltaLog);
  const extra: Json[] = [];
  for (let i = 1; i <= 9; i++) {
    const id = `CVE-2026-9000${i}`;
    const rec = structuredClone(fortinetRec) as Json;
    rec.cveMetadata.cveId = id;
    extra.push(rec);
    log[0].updated.push({ ...log[0].updated[0], cveId: id, dateUpdated: rec.cveMetadata.dateUpdated });
  }
  log[0].numberOfChanges += 9;
  log[0].numberOfUpdatedCves = log[0].updated.length;
  const { deps, calls } = fakeDeps({ log, records: extra, maxItems: 20, batchTextChars: 1 });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  ok(calls.apply.length >= 2, `split into batches: ${calls.apply.length}`);
  eq(calls.apply[0].stats.budget_cut, true, "batch 1 was cut by the text budget");
  ok(calls.apply[0].stats.deadline_cut !== true, "not reported as a deadline cut");
  const ids = calls.apply.flatMap((a) => a.records.map((r) => r.cve_id));
  eq(ids.length, new Set(ids).size, "no record applied twice");
  eq(ids.length, 12, "every in-scope record applied in the one invocation");
  eq((await res.json()).stopped, "caught_up", "the invocation went on after the cut");
});

Deno.test("HS3 a budget cut whose fetches finish after the deadline is a deadline cut and stops the invocation", async () => {
  const { log, records } = bigRun(20);
  let t = 0;
  const { deps, calls } = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: 20,
    batchTextChars: 1,
    now: () => t,
    cpuBudgetMs: 1e12,
    // The 8 first fetches all start at t = 0; the first to finish moves the clock past the deadline.
    fetch: async (url, base) => {
      if (!isRecordUrl(url)) return base();
      await tick();
      t = Math.max(t, H.DEADLINE_MS);
      return base();
    },
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.apply.length, 1, "one batch");
  eq([calls.apply[0].stats.deadline_cut, calls.apply[0].stats.budget_cut], [true, undefined], "labelled a deadline cut");
  eq((await res.json()).stopped, "time", "stopped by time");
});

Deno.test("HS4 a budget cut fetches no record it does not apply: every started fetch is in the kept prefix", async () => {
  const { log, records } = bigRun(30);
  const { deps, calls } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 20, batchTextChars: 1, cpuBudgetMs: 1e12 });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  ok(calls.apply.length >= 2 && calls.apply[0].stats.budget_cut === true, "batch 1 cut by the budget");
  const fetched = calls.fetched.filter(isRecordUrl);
  const applied = calls.apply.reduce((n, a) => n + a.stats.fetched, 0);
  eq(fetched.length, applied, "record fetches equal fetched counts in the applied batches (nothing fetched and thrown away)");
  eq(new Set(fetched).size, fetched.length, "no record fetched twice");
});

Deno.test("H7 a failed record fetch fails the run", async () => {
  const { deps, calls } = fakeDeps({ recordStatus: 503 });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.length, 0, "no apply");
  eq(calls.fail.length, 1, "fail once");
});

Deno.test("H8 a malformed deltaLog fails the run", async () => {
  const { deps, calls } = fakeDeps({ log: { not: "an array" } });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.length, 0, "no apply");
  eq(calls.fail.length, 1, "fail once");
});

Deno.test("H9 a run that finds the lock held does nothing", async () => {
  const { deps, calls } = fakeDeps({ locked: true });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq((await res.json()).status, "skipped", "body status");
  eq([calls.fetched.length, calls.apply.length, calls.fail.length], [0, 0, 0], "no fetch, apply or fail");
});

Deno.test("H10 the handler fetches only URLs it built", async () => {
  const log: Json[] = structuredClone(deltaLog);
  log[0].updated[0].githubLink = "https://evil.example/steal.json";
  const { deps, calls } = fakeDeps({ log });
  await handle(req(SECRET), deps);
  ok(calls.fetched.length > 0, "something was fetched");
  for (const url of calls.fetched) {
    ok(url === DELTALOG_URL || /^https:\/\/raw\.githubusercontent\.com\/CVEProject\/cvelistV5\/main\/cves\/\d{4}\/\d+xxx\/CVE-\d{4}-\d{4,}\.json$/.test(url),
      `unexpected fetch ${url}`);
  }
});

// ------------------------------------------------- review round 1 helpers

async function sha256Hex(text: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 0));

// A log whose newest entry (fetchTime BIG_F) holds n distinct items, on top of
// the synthetic log, read from cursor LAST_F (the synthetic log's newest entry),
// so only the big entry is pending. Each item's record is the ubiquiti record
// under a new id, so every one is in scope, and carries its item's dateUpdated,
// as upstream's records do (a served record is never older than its item).
const LAST_F = "2026-11-20T05:46:00.000Z";
const BIG_F = "2026-11-21T00:00:00.000Z";
const BIG_AT = "2026-11-20T23:59:00.000Z";
const bigId = (i: number): string => `CVE-2026-${200001 + i}`;
function cloneRecord(id: string, at: string): Json {
  const r: Json = structuredClone(ubiquitiRec);
  r.cveMetadata.cveId = id;
  r.cveMetadata.dateUpdated = at;
  return r;
}
function bigRun(n: number): { log: Json[]; records: Json[]; ids: string[] } {
  const ids = Array.from({ length: n }, (_, i) => bigId(i));
  const records = ids.map((id) => cloneRecord(id, BIG_AT));
  const updated = ids.map((id) => ({
    cveId: id,
    cveOrgLink: `https://www.cve.org/CVERecord?id=${id}`,
    githubLink: `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/200xxx/${id}.json`,
    dateUpdated: BIG_AT,
  }));
  const log: Json[] = [{ fetchTime: BIG_F, numberOfChanges: n, new: [], updated, error: [] }, ...structuredClone(deltaLog)];
  return { log, records, ids };
}
const isRecordUrl = (url: string): boolean => url !== DELTALOG_URL;

// -------------------------------------------------------- R1 throughput

Deno.test("R1a record fetches run concurrently, capped at FETCH_CONCURRENCY", async () => {
  const cap = H.FETCH_CONCURRENCY;
  ok(Number.isInteger(cap) && cap >= 2, `FETCH_CONCURRENCY is an integer >= 2, got ${cap}`);
  const n = cap * 2 + 3;
  const { log, records } = bigRun(n);
  let inFlight = 0;
  let maxInFlight = 0;
  const { deps, calls } = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: n,
    fetch: async (url, base) => {
      if (!isRecordUrl(url)) return base();
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await tick();
      inFlight--;
      return base();
    },
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fetched.filter(isRecordUrl).length, n, "every item fetched once");
  ok(maxInFlight > 1, `fetches overlap (max in flight ${maxInFlight})`);
  ok(maxInFlight <= cap, `no more than ${cap} in flight (max ${maxInFlight})`);
  eq(calls.apply[0]?.records.length, n, "every record applied");
  eq(calls.apply[0]?.cursorTo, BIG_F, "cursor at the big entry");
});

Deno.test("R1b MAX_ITEMS x 96 runs a day is at least 3x the deltaLog daily average", () => {
  // docs/research/deltalog-schema.md: 17068 new + 71710 updated items between
  // fetchTime 2026-10-29T05:18:20.975Z and 2026-11-28T04:56:32.627Z.
  const days = (Date.parse("2026-11-28T04:56:32.627Z") - Date.parse("2026-10-29T05:18:20.975Z")) / 86_400_000;
  const dailyAverage = (17068 + 71710) / days; // about 2,960
  const perRun = H.MAX_ITEMS;
  ok(Number.isInteger(perRun) && perRun > 0, `MAX_ITEMS is a positive integer, got ${perRun}`);
  ok(perRun * 96 >= 3 * dailyAverage, `MAX_ITEMS ${perRun} x 96 = ${perRun * 96} < 3 x ${Math.round(dailyAverage)}`);
  ok(perRun * 96 >= 9000 && perRun >= 94, `at least 9,000 a day (94 a run), got ${perRun}`);
});

Deno.test("R1c stats.lag_seconds is the newest fetchTime minus the cursor after the run", async () => {
  // maxItems 1: the run takes the 2026-11-19T20:03 entry only; the newest is 2026-11-20T05:46.
  const behind = fakeDeps({ maxItems: 1 });
  eq((await handle(req(SECRET), behind.deps)).status, 200, "status (behind)");
  eq(behind.calls.apply[0]?.cursorTo, "2026-11-19T20:03:00.000Z", "cursor after the run");
  eq(behind.calls.apply[0]?.stats.lag_seconds, (Date.parse(LAST_F) - Date.parse("2026-11-19T20:03:00.000Z")) / 1000, "lag_seconds");

  const caughtUp = fakeDeps();
  await handle(req(SECRET), caughtUp.deps);
  eq(caughtUp.calls.apply[0]?.stats.lag_seconds, 0, "0 when the run catches up");

  const idle = fakeDeps({ cursor: LAST_F });
  await handle(req(SECRET), idle.deps);
  const closed = idle.calls.apply[0]?.stats ?? idle.calls.fail[0]?.stats;
  eq(closed?.lag_seconds, 0, "0 when nothing is pending");
});

// ------------------------------------------------------------ R2 gap

Deno.test("R2a a cursor older than the oldest deltaLog entry fails the run and names the gap", async () => {
  const { deps, calls } = fakeDeps({ cursor: "2026-11-01T00:00:00.000Z" });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.length, 0, "no apply, so the cursor does not move");
  eq(calls.fail.length, 1, "fail once");
  ok(/gap/i.test(calls.fail[0].error) && /backfill/i.test(calls.fail[0].error), `error names the gap and the backfill: ${calls.fail[0].error}`);
  eq(calls.fetched.filter(isRecordUrl), [], "no record fetched");
});

// ------------------------------------------------------- R3 poison record

Deno.test("R3a a record fetch that returns 404 is an invalid_record issue and the batch goes on", async () => {
  const fortinetUrl = recordUrl("CVE-2025-62675") as string;
  const { deps, calls } = fakeDeps({
    fetch: (url, base) => (url === fortinetUrl ? Promise.resolve({ status: 404, text: "404: Not Found" }) : base()),
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.apply.length, 1, "apply once");
  const a = calls.apply[0];
  eq(a.records.map((r) => r.cve_id).sort(), ["CVE-2025-62839", "CVE-2026-132802"], "the other records are applied");
  const iss = a.issues.filter((i) => i.kind === "invalid_record" && i.cve_id === "CVE-2025-62675");
  eq(iss.length, 1, `one invalid_record issue for the 404: ${JSON.stringify(a.issues)}`);
  ok(iss[0].raw_value.includes("404"), `the issue names the status: ${iss[0].raw_value}`);
  eq(a.cursorTo, LAST_F, "the cursor moves past it");
  eq(calls.fetched.filter((u) => u === fortinetUrl).length, 1, "a 404 is not retried");
});

Deno.test("R3b a 503 is retried with an injected delay and then succeeds", async () => {
  const qnapUrl = recordUrl("CVE-2025-62839") as string;
  let seen = 0;
  const { deps, calls } = fakeDeps({
    fetch: (url, base) => (url === qnapUrl && ++seen <= 2 ? Promise.resolve({ status: 503, text: "busy" }) : base()),
  });
  const t0 = performance.now();
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.fetched.filter((u) => u === qnapUrl).length, 3, "two failures, then the good answer");
  ok(calls.sleeps.length >= 2, `the injected sleep is used between attempts (${calls.sleeps.length})`);
  ok(performance.now() - t0 < 1000, "no real sleeping");
  eq(calls.apply[0]?.records.length, 3, "all three records applied");
});

Deno.test("R3c a 429 or 5xx that keeps failing is retried a bounded number of times, then fails the run", async () => {
  for (const status of [429, 500, 503]) {
    const { deps, calls } = fakeDeps({ recordStatus: status });
    const t0 = performance.now();
    const res = await handle(req(SECRET), deps);
    eq(res.status, 500, `${status}: status`);
    eq(calls.apply.length, 0, `${status}: no apply`);
    eq(calls.fail.length, 1, `${status}: fail once`);
    const perUrl = new Map<string, number>();
    for (const u of calls.fetched.filter(isRecordUrl)) perUrl.set(u, (perUrl.get(u) ?? 0) + 1);
    const most = Math.max(...perUrl.values());
    ok(most >= 2 && most <= 10, `${status}: retried, but bounded (${most} attempts)`);
    ok(calls.sleeps.length >= 1, `${status}: the injected sleep is used`);
    ok(performance.now() - t0 < 1000, `${status}: no real sleeping`);
  }
});

Deno.test("R3d a record with U+0000 or an unpaired surrogate is an invalid_record issue, not sent to the database", async () => {
  const nul: Json = structuredClone(qnapRec);
  nul.containers.cna.descriptions[0].value = "before\u0000after";
  const lone: Json = structuredClone(ubiquitiRec);
  lone.containers.cna.title = "half a pair \uD800 here";
  const { deps, calls } = fakeDeps({ records: [nul, lone] });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  const a = calls.apply[0];
  eq(a?.records.map((r) => r.cve_id), ["CVE-2025-62675"], "only the clean record is sent");
  for (const id of ["CVE-2025-62839", "CVE-2026-132802"]) {
    ok(a.issues.some((i) => i.kind === "invalid_record" && i.cve_id === id), `${id} is an invalid_record issue`);
  }
  const bad = badStrings(a);
  eq(bad, [], "no NUL or lone surrogate in any key or string of the apply payload");
});

// Every key or string value in x that holds U+0000 or an unpaired surrogate
// (Postgres jsonb refuses both).
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
function badStrings(x: unknown, out: string[] = []): string[] {
  const check = (s: string) => {
    if (s.includes("\u0000") || LONE_SURROGATE.test(s)) out.push(JSON.stringify(s).slice(0, 80));
  };
  if (typeof x === "string") check(x);
  else if (Array.isArray(x)) for (const v of x) badStrings(v, out);
  else if (typeof x === "object" && x !== null) {
    for (const [k, v] of Object.entries(x)) {
      check(k);
      badStrings(v, out);
    }
  }
  return out;
}

// ----------------------------------------------------- R4 descoped update

Deno.test("R4a an out-of-scope record is sent as descoped {cve_id, date_updated, raw_sha256}", async () => {
  const gone: Json = structuredClone(ubiquitiRec);
  gone.containers.cna.affected = [{ vendor: "Microsoft", product: "Windows", defaultStatus: "unknown", versions: [{ version: "10", status: "affected" }] }];
  const text = JSON.stringify(gone);
  const { deps, calls } = fakeDeps({ texts: { [recordUrl("CVE-2026-132802") as string]: text } });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  const a = calls.apply[0];
  eq(a?.records.map((r) => r.cve_id).sort(), ["CVE-2025-62675", "CVE-2025-62839"], "in-scope records only");
  eq(a.descoped, [{ cve_id: "CVE-2026-132802", date_updated: gone.cveMetadata.dateUpdated, raw_sha256: await sha256Hex(text) }],
    "descoped list");
  eq(a.stats.out_of_scope, 1, "counted as out of scope");
});

Deno.test("R4b a batch with no out-of-scope record sends an empty descoped list", async () => {
  const { deps, calls } = fakeDeps();
  await handle(req(SECRET), deps);
  eq(calls.apply[0]?.descoped, [], "descoped is []");
});

// ------------------------------------------------------------ R5 cpu_ms

Deno.test("R5 stats.cpu_ms is the summed injected-clock time of the parse sections, network excluded", async () => {
  // The clock moves 1 ms per read, and 1,000 ms whenever a fetch completes. Each
  // parse section (deltaLog JSON.parse, planBatch, each parseRecord) reads it at
  // least twice, so it adds at least 1; network time must not be counted.
  let t = 0;
  const { deps, calls } = fakeDeps({
    now: () => ++t,
    fetch: async (_url, base) => {
      await tick();
      t += 1000;
      return base();
    },
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  const s = calls.apply[0]?.stats;
  ok(typeof s?.cpu_ms === "number" && s.cpu_ms >= 0, `cpu_ms is a non-negative number: ${s?.cpu_ms}`);
  const sections = 2 + (s?.fetched ?? 0);
  ok((s?.cpu_ms as number) >= sections, `cpu_ms ${s?.cpu_ms} counts every one of ${sections} parse sections`);
  ok((s?.cpu_ms as number) < 1000, `cpu_ms ${s?.cpu_ms} excludes the 1,000 ms fetches`);
  ok((s?.duration_ms as number) >= 4000, `duration_ms ${s?.duration_ms} uses the injected clock (4 fetches)`);
});

// ------------------------------------------------------- R6 deadline

Deno.test("R6b the deadline, a last retry wait, one in-flight fetch, the apply RPC and the fail RPC after it fit in the 150 s gateway idle timeout and the 160 s lock", () => {
  const { DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS } = H;
  for (const [name, v] of Object.entries({ DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS })) {
    ok(Number.isInteger(v) && v > 0, `${name} is a positive integer`);
  }
  // A timed-out apply is followed by the fail RPC, so the RPC timeout counts
  // twice. 5 s are left for the parse phase and the response.
  const worst = DEADLINE_MS + MAX_RETRY_WAIT_MS + FETCH_TIMEOUT_MS + 2 * RPC_TIMEOUT_MS;
  ok(worst <= 145_000, `worst case ${worst} ms is at most 145,000 ms (150 s gateway idle timeout, 160 s lock lease)`);
});

Deno.test("R6c past the deadline no new fetch starts and the fetched prefix is applied with the matching cursor", async () => {
  const cap = H.FETCH_CONCURRENCY;
  const n = (Number.isInteger(cap) ? cap : 4) * 3 + 2;
  const { log, records, ids } = bigRun(n);
  let t = 0;
  const { deps, calls } = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: n,
    now: () => t,
    // Every record fetch takes 200 s on the fake clock: once one completes, the deadline has passed.
    fetch: async (url, base) => {
      if (!isRecordUrl(url)) return base();
      await tick();
      t += 200_000;
      return base();
    },
  });
  const res = await handle(req(SECRET), deps);
  const started = calls.fetched.filter(isRecordUrl);
  ok(started.length >= 1 && started.length < n, `some fetches ran, not all (${started.length} of ${n})`);
  ok(started.length <= cap, `none started after the deadline: ${started.length} <= ${cap}`);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.apply.length, 1, "apply once (the run row is closed)");
  const a = calls.apply[0];
  const k = started.length;
  eq(a.cursorTo, `${BIG_F}#${k}`, "the cursor stops at the item boundary of what was fetched");
  eq(started.map((u) => u.slice(u.lastIndexOf("/") + 1, -5)), ids.slice(0, k), "the fetches that started are the first k items");
  eq(a.records.map((r) => r.cve_id).sort(), ids.slice(0, k), "exactly the fetched prefix is applied");
});

Deno.test("R6d a deadline that passes before any record fetch closes the run without skipping items", async () => {
  let t = 0;
  const { deps, calls } = fakeDeps({
    now: () => t,
    fetch: async (url, base) => {
      const r = await base();
      if (url === DELTALOG_URL) t += 200_000; // the deltaLog download alone uses up the time
      return r;
    },
  });
  const res = await handle(req(SECRET), deps);
  eq(calls.fetched.filter(isRecordUrl), [], "no record fetch starts");
  eq(calls.apply.length + calls.fail.length, 1, "the run row is closed exactly once");
  if (calls.apply.length === 1) {
    eq([calls.apply[0].cursorTo, calls.apply[0].records.length], [START_CURSOR, 0], "an apply does not move the cursor");
  } else {
    eq(res.status, 500, "a failed run answers 500");
  }
});

// ------------------------------------------------- R9 duplicate fetchTime

Deno.test("R9a two pending deltaLog entries with one fetchTime fail the run, naming it", async () => {
  const log: Json[] = structuredClone(deltaLog);
  log[1].fetchTime = log[0].fetchTime;
  const { deps, calls } = fakeDeps({ log });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.length, 0, "no apply");
  eq(calls.fail.length, 1, "fail once");
  ok(/duplicate/i.test(calls.fail[0].error) && calls.fail[0].error.includes(LAST_F), `error names the duplicate: ${calls.fail[0].error}`);
});

// ------------------------------------------------- D1 batch loop (catch-up)
// docs/reviews/2026-12-09-ingest-lag-trace.md section 6, H1-H11. One invocation runs normal
// batches (each its own start, run row and apply; the cursor rules are unchanged) until nothing is
// pending, the batch-start budget (Deps.batchStartMs, from the request start) or the summed cpu_ms
// budget (Deps.cpuBudgetMs) is used up, or the lock is lost. The deltaLog is fetched and parsed
// once. The 200 body gains `batches` (runs this invocation closed) and `stopped`
// ("caught_up" | "time" | "cpu" | "lock"); `cursor` is the cursor after the last applied batch.

const HOUR = 3_600_000;
const iso = (ms: number): string => new Date(ms).toISOString();
const GENEROUS = { batchStartMs: 1e12, cpuBudgetMs: 1e12, maxFetched: 1e12 };

// k entries after LAST_F, one an hour, each with `per` in-scope items (the ubiquiti record under new ids).
function multiRun(k: number, per: number): { log: Json[]; records: Json[]; ids: string[][]; times: string[] } {
  const ids: string[][] = [];
  const times: string[] = [];
  const records: Json[] = [];
  const entries: Json[] = [];
  for (let i = 1; i <= k; i++) {
    const f = iso(Date.parse(LAST_F) + i * HOUR);
    const row = Array.from({ length: per }, (_, j) => `CVE-2026-${300000 + i * 1000 + j}`);
    ids.push(row);
    times.push(f);
    const at = iso(Date.parse(f) - 60_000);
    for (const id of row) records.push(cloneRecord(id, at));
    const updated = row.map((id) => ({ cveId: id, cveOrgLink: "", githubLink: "", dateUpdated: at }));
    entries.unshift({ fetchTime: f, numberOfChanges: per, new: [], updated, error: [] });
  }
  return { log: [...entries, ...structuredClone(deltaLog)], records, ids, times };
}
const idOfUrl = (u: string): string => u.slice(u.lastIndexOf("/") + 1, -5);

Deno.test("D1-H1 (+) 350 pending items, maxItems 100: one invocation applies 100, 100, 100 and 50, chained, each its own run", async () => {
  const { log, records, ids } = bigRun(350);
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, ...GENEROUS });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.apply.map((a) => a.records.length), [100, 100, 100, 50], "batch sizes");
  eq(calls.apply.map((a) => a.cursorFrom), [LAST_F, `${BIG_F}#100`, `${BIG_F}#200`, `${BIG_F}#300`], "each cursorFrom is the previous cursorTo");
  eq(calls.apply.map((a) => a.cursorTo), [`${BIG_F}#100`, `${BIG_F}#200`, `${BIG_F}#300`, BIG_F], "cursorTo per batch");
  eq(calls.apply.map((a) => a.runId), [77, 78, 79, 80], "each batch has its own run");
  eq(calls.start, 4, "one start per batch, none after catching up");
  eq(calls.apply.flatMap((a) => a.records.map((r) => r.cve_id)), ids, "every item applied once, in order");
  eq(store.cursor, BIG_F, "the stored cursor is the newest entry");
  const body = await res.json();
  eq([body.status, body.cursor, body.batches, body.stopped], ["ok", BIG_F, 4, "caught_up"], "body");
});

Deno.test("D1-H2 the deltaLog is fetched and JSON-parsed once per invocation, whatever the number of batches", async () => {
  const { log, records } = bigRun(350);
  const logText = JSON.stringify(log); // the text the fake serves
  const { deps, calls } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, ...GENEROUS });
  const realParse = JSON.parse;
  let parses = 0;
  JSON.parse = ((text: string, reviver?: (this: unknown, key: string, value: unknown) => unknown) => {
    if (text === logText) parses++;
    return realParse(text, reviver);
  }) as typeof JSON.parse;
  try {
    eq((await handle(req(SECRET), deps)).status, 200, "status");
  } finally {
    JSON.parse = realParse;
  }
  ok(calls.apply.length >= 2, `several batches ran (${calls.apply.length})`);
  eq(calls.fetched.filter((u) => u === DELTALOG_URL).length, 1, "one deltaLog fetch");
  eq(parses, 1, "one JSON.parse of the deltaLog");
});

Deno.test("D1-H3 wall budget: no batch starts after batchStartMs; the cursor is after the last applied batch; later items untouched", async () => {
  const { log, records, ids } = bigRun(1000);
  let t = 0;
  const startedAt: number[] = [];
  const { deps, calls, store } = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: 100,
    now: () => t,
    batchStartMs: 25_000,
    cpuBudgetMs: 1e12,
    // Each record fetch takes 100 ms of fake wall time, so a batch of 100 takes 10 s.
    fetch: async (url, base) => {
      if (!isRecordUrl(url)) return base();
      await tick();
      t += 100;
      return base();
    },
  });
  const start = deps.db.start.bind(deps.db);
  deps.db.start = () => {
    startedAt.push(t);
    return start();
  };
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  ok(startedAt.every((s) => s < 25_000), `every batch started before 25,000 ms: ${startedAt}`);
  eq(calls.apply.length, 3, "batches started at 0, 10 and 20 s; none at 30 s");
  eq(calls.start, 3, "no start after the budget");
  eq(store.cursor, `${BIG_F}#300`, "stored cursor after the third batch");
  const fetchedIds = calls.fetched.filter(isRecordUrl).map(idOfUrl);
  eq(fetchedIds.sort(), ids.slice(0, 300).sort(), "items after the last batch are not fetched");
  const body = await res.json();
  eq([body.status, body.cursor, body.batches, body.stopped], ["ok", `${BIG_F}#300`, 3, "time"], "body");
});

Deno.test("D1-H4 CPU budget: once the summed cpu_ms reaches cpuBudgetMs, no new batch starts", async () => {
  const { log, records } = bigRun(1000);
  let t = 0;
  const budget = 250;
  // Every clock read moves time 1 ms, so each timed parse section costs at least 1 ms of cpu_ms (R5).
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, now: () => ++t, batchStartMs: 1e12, cpuBudgetMs: budget });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  const cpu = calls.apply.map((a) => a.stats.cpu_ms);
  ok(cpu.length >= 2 && cpu.length < 10, `the budget stopped the loop part way (${cpu.length} batches, cpu_ms ${cpu})`);
  let sum = 0;
  for (let k = 0; k < cpu.length; k++) {
    ok(sum < budget, `batch ${k + 1} started with ${sum} summed cpu_ms, under the ${budget} budget`);
    sum += cpu[k];
  }
  ok(sum >= budget, `the loop stopped because the budget was reached (${sum} >= ${budget})`);
  eq(calls.start, cpu.length, "no start after the budget");
  eq(store.cursor, calls.apply[calls.apply.length - 1].cursorTo, "stored cursor after the last batch");
  const body = await res.json();
  eq([body.status, body.cursor, body.stopped], ["ok", store.cursor, "cpu"], "body");
});

// Review r1: the deltaLog parse is paid once per invocation (about 1,400 cpu_ms on hosted, see H10),
// so it does not count against the budget; otherwise batch 1 alone would use it up and D1 would
// run one batch per invocation, as before. It still counts in batch 1's stored cpu_ms.
Deno.test("D1-H4b CPU budget: the once-per-invocation deltaLog parse does not count against cpuBudgetMs", async () => {
  const { log, records } = bigRun(1000);
  const logText = JSON.stringify(log); // the text the fake serves
  const LOG_COST = 5_000;
  let t = 0;
  const budget = 250;
  const { deps, calls } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, now: () => ++t, batchStartMs: 1e12, cpuBudgetMs: budget });
  const realParse = JSON.parse;
  JSON.parse = ((text: string, reviver?: (this: unknown, key: string, value: unknown) => unknown) => {
    if (text === logText) t += LOG_COST; // the deltaLog parse takes 5 s of the fake clock
    return realParse(text, reviver);
  }) as typeof JSON.parse;
  let res: Response;
  try {
    res = await handle(req(SECRET), deps);
  } finally {
    JSON.parse = realParse;
  }
  eq(res.status, 200, "status");
  const cpu = calls.apply.map((a) => a.stats.cpu_ms);
  ok(cpu[0] >= LOG_COST, `batch 1's stored cpu_ms still includes the deltaLog parse (${cpu[0]})`);
  ok(cpu.length >= 2 && cpu.length < 10, `the loop ran on past batch 1 and the budget stopped it part way (${cpu.length} batches, cpu_ms ${cpu})`);
  let work = 0; // summed cpu_ms without the deltaLog parse
  for (let k = 0; k < cpu.length; k++) {
    ok(work < budget, `batch ${k + 1} started with ${work} cpu_ms of batch work, under the ${budget} budget`);
    work += k === 0 ? cpu[k] - LOG_COST : cpu[k];
  }
  ok(work >= budget, `the loop stopped because the batch work reached the budget (${work} >= ${budget})`);
  eq(calls.start, cpu.length, "no start after the budget");
  eq((await res.json()).stopped, "cpu", "stopped by cpu");
});

Deno.test("D1-H5(-) a record fetch failure in batch 3: batches 1-2 stay applied, batch 3 fails with the cursor unchanged, no batch 4, 500", async () => {
  const { log, records, ids } = bigRun(500);
  const badUrl = recordUrl(ids[250]) as string;
  const { deps, calls, store } = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: 100,
    ...GENEROUS,
    fetch: (url, base) => (url === badUrl ? Promise.resolve({ status: 403, text: "forbidden" }) : base()),
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.map((a) => a.cursorTo), [`${BIG_F}#100`, `${BIG_F}#200`], "batches 1 and 2 applied");
  eq(calls.fail.map((f) => f.runId), [79], "batch 3's run is marked failed");
  ok(calls.fail[0].error.includes("403") && calls.fail[0].error.includes(ids[250]), `the error names the record and status: ${calls.fail[0].error}`);
  eq(store.cursor, `${BIG_F}#200`, "the cursor stays at the end of batch 2");
  eq(calls.start, 3, "no batch 4");
  eq((await res.json()).status, "failed", "body status");
});

Deno.test("D1-H6 (-) the lock is lost between batches: the loop stops, batch 1 stays applied, and it is logged and reported", async () => {
  const { log, records } = bigRun(300);
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, lockedAfter: 1, ...GENEROUS });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status: batch 1 is a success");
  eq(calls.start, 2, "a second start was tried");
  eq(calls.apply.map((a) => a.cursorTo), [`${BIG_F}#100`], "batch 1 applied");
  eq(calls.fail.length, 0, "no run to fail (start returned none)");
  eq(store.cursor, `${BIG_F}#100`, "stored cursor");
  ok(calls.logs.some((l) => /lock/i.test(l)), `a log line names the lock: ${JSON.stringify(calls.logs)}`);
  const body = await res.json();
  eq([body.status, body.cursor, body.batches, body.stopped], ["ok", `${BIG_F}#100`, 1, "lock"], "body");
});

// Review r2: a start RPC that throws between batches (timeout, HTTP 5xx) must not escape handle()
// as a bare 500 with nothing logged.
Deno.test("D1-H6b (-) the start RPC throws before batch 2: batch 1 stays applied, the failure is logged and the response says so", async () => {
  const { log, records } = bigRun(300);
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, ...GENEROUS });
  const start = deps.db.start.bind(deps.db);
  deps.db.start = () => {
    if (calls.start !== 1) return start();
    calls.start++;
    return Promise.reject(new Error("RPC timed out after 25000 ms"));
  };
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status: the invocation ended on a failure");
  eq(calls.start, 2, "a second start was tried, no third");
  eq(calls.apply.map((a) => a.cursorTo), [`${BIG_F}#100`], "batch 1 applied");
  eq(calls.fail.length, 0, "no run id to fail (start did not return one)");
  eq(store.cursor, `${BIG_F}#100`, "stored cursor after batch 1");
  const line = calls.logs.find((l) => /start/i.test(l) && l.includes("RPC timed out after 25000 ms"));
  ok(line?.includes(`${BIG_F}#100`), `a log line names the start failure, its error and the last applied cursor: ${JSON.stringify(calls.logs)}`);
  const body = await res.json();
  eq([body.status, body.cursor, body.batches, body.stopped], ["failed", `${BIG_F}#100`, 1, "start_error"], "body");
});

Deno.test("D1-H7 nothing pending: one start, the run is closed once, the cursor is unchanged, no loop", async () => {
  const { deps, calls, store } = fakeDeps({ cursor: LAST_F, ...GENEROUS });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.start, 1, "one start");
  eq(calls.apply.length + calls.fail.length, 1, "the run row is closed once");
  eq(calls.fetched.filter(isRecordUrl), [], "no record fetch");
  eq(store.cursor, LAST_F, "cursor unchanged");
  const body = await res.json();
  eq([body.status, body.cursor, body.batches, body.stopped], ["ok", LAST_F, 1, "caught_up"], "body");
});

Deno.test("D1-H8 (-) a lost apply response in batch 2 fails that run and stops; the next invocation resumes from the stored cursor", async () => {
  const { log, records, ids } = bigRun(400);
  const store = { cursor: LAST_F as string | null };
  // The apply of batch 2 commits (the fake moves the cursor) but its response is lost.
  const first = fakeDeps({
    log,
    records,
    store,
    maxItems: 100,
    ...GENEROUS,
    afterApply: (_a, n) => {
      if (n === 2) throw new Error("apply response lost (timeout)");
    },
  });
  const res1 = await handle(req(SECRET), first.deps);
  eq(res1.status, 500, "first invocation: status");
  eq(first.calls.apply.length, 2, "two applies were sent");
  eq(first.calls.fail.map((f) => f.runId), [78], "batch 2's run is marked failed (a no-op in SQL once it committed)");
  eq(first.calls.start, 2, "no batch 3 after the failure");
  eq(store.cursor, `${BIG_F}#200`, "the committed cursor");

  const second = fakeDeps({ log, records, store, maxItems: 100, ...GENEROUS });
  const res2 = await handle(req(SECRET), second.deps);
  eq(res2.status, 200, "second invocation: status");
  eq(second.calls.apply.map((a) => a.cursorFrom), [`${BIG_F}#200`, `${BIG_F}#300`], "resumes from the stored cursor");
  const refetched = second.calls.fetched.filter(isRecordUrl).map(idOfUrl).filter((id) => ids.slice(0, 200).includes(id));
  eq(refetched, [], "nothing from batches 1-2 is fetched again");
  eq(store.cursor, BIG_F, "caught up");
});

Deno.test("D1-H9a worst case after the last batch start fits the 150 s gateway idle timeout and the 160 s lease", () => {
  const B = HX.BATCH_START_DEADLINE_MS as number;
  const cpu = HX.CPU_BUDGET_MS as number;
  const { DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS } = H;
  ok(Number.isInteger(B) && B > 0, `BATCH_START_DEADLINE_MS is a positive integer, got ${B}`);
  ok(typeof cpu === "number" && cpu > 0, `CPU_BUDGET_MS is a positive number, got ${cpu}`);
  ok(B < DEADLINE_MS, `the batch-start deadline ${B} is before the fetch deadline ${DEADLINE_MS} (both from the request start)`);
  // A batch that starts at B: start and catalog RPCs, then either its fetches (none starts after
  // DEADLINE_MS: one retry wait and one fetch in flight) or none at all, then apply and fail RPCs.
  const worst = Math.max(DEADLINE_MS + MAX_RETRY_WAIT_MS + FETCH_TIMEOUT_MS, B + 2 * RPC_TIMEOUT_MS) + 2 * RPC_TIMEOUT_MS;
  ok(worst <= 145_000, `worst case ${worst} ms is at most 145,000 ms (150 s gateway idle timeout, 160 s lease from the batch's start)`);
});

Deno.test("D1-H9b DEADLINE_MS stays measured from the request start: a late batch fetches nothing after it and is cut, not run on", async () => {
  const { log, records } = bigRun(300);
  let t = 0;
  const fetchStarts: number[] = [];
  const { deps, calls } = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: 100,
    now: () => t,
    batchStartMs: 38_000,
    cpuBudgetMs: 1e12,
    // 300 ms per record: batch 1 runs 0-30 s, batch 2 starts at 30 s and meets the 55 s deadline.
    fetch: async (url, base) => {
      if (!isRecordUrl(url)) return base();
      fetchStarts.push(t);
      await tick();
      t += 300;
      return base();
    },
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  ok(fetchStarts.every((s) => s < H.DEADLINE_MS), `no record fetch started at or after ${H.DEADLINE_MS} ms (last ${fetchStarts[fetchStarts.length - 1]})`);
  eq(calls.apply.length, 2, "two batches");
  eq(calls.apply[1]?.stats.deadline_cut, true, "batch 2 was cut at the deadline");
  ok(/^2026-11-21T00:00:00\.000Z#1\d\d$/.test(calls.apply[1]?.cursorTo ?? ""), `batch 2's cursor stops inside the entry: ${calls.apply[1]?.cursorTo}`);
  eq(calls.start, 2, "no batch 3");
  eq((await res.json()).stopped, "time", "stopped by time");
});

// H10 target: a new in-scope record behind a 3,024-item mass update is applied within 2 hours
// (D-44's "more than 2 hours behind", the data-lag threshold of trace section 4), so within
// N = 8 invocations at one every 15 minutes (8 x 15 min = 2 h). Timing model: each record fetch
// adds 70 ms of fake wall time (trace section 1: p50 5,948 ms for 85 items at 8 in flight). Parse
// cost is hosted cpu_ms, not this machine's (review r1): a read-only query of the 474 live ok
// cvelist runs (2026-12-09) fits cpu_ms = 1,395 + 3.91 x fetched (r2 0.014: the per-run part
// dominates), so the deltaLog parse is charged LOG_CPU once per invocation and each record parse
// ITEM_CPU. ITEM_CPU is the pre-D1 figure: it assumes the cheaper out-of-scope parse saves nothing
// on hosted. Both land in cpu_ms and in wall time. Budgets and MAX_ITEMS are the production values.
Deno.test("D1-H10 mass update: a new record behind a 3,024-item entry is applied within 8 invocations (2 h at every 15 min)", async () => {
  const LOG_CPU = 1_400;
  const ITEM_CPU = 4;
  const N_MAX = 8;
  const MASS = 3024;
  const NEW_F = "2026-11-21T01:00:00.000Z";
  const newId = "CVE-2026-499999";
  const massIds = Array.from({ length: MASS }, (_, i) => `CVE-2026-${400000 + i}`);
  const records: Json[] = massIds.map((id) => {
    const r = cloneRecord(id, BIG_AT);
    r.containers.cna.affected = [{ vendor: "Microsoft", product: "Windows", defaultStatus: "unknown", versions: [{ version: "10", status: "affected" }] }];
    return r;
  });
  records.push(cloneRecord(newId, "2026-11-21T00:59:00.000Z"));
  const item = (id: string, at: string) => ({ cveId: id, cveOrgLink: "", githubLink: "", dateUpdated: at });
  const log: Json[] = [
    { fetchTime: NEW_F, numberOfChanges: 1, new: [item(newId, "2026-11-21T00:59:00.000Z")], updated: [], error: [] },
    { fetchTime: BIG_F, numberOfChanges: MASS, new: [], updated: massIds.map((id) => item(id, "2026-11-20T23:59:00.000Z")), error: [] },
    ...structuredClone(deltaLog),
  ];
  // A fully fake clock (review r2): only the model moves it, so this machine's speed cannot change N.
  let t = 0;
  const { deps, calls } = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: H.MAX_ITEMS,
    now: () => t,
    fetch: (url, base) => {
      if (isRecordUrl(url)) t += 70;
      return base();
    },
  });
  const logText = JSON.stringify(log); // the texts the fake serves
  const recordTexts = new Set(records.map((r) => JSON.stringify(r)));
  const realParse = JSON.parse;
  JSON.parse = ((text: string, reviver?: (this: unknown, key: string, value: unknown) => unknown) => {
    if (text === logText) t += LOG_CPU;
    else if (recordTexts.has(text)) t += ITEM_CPU;
    return realParse(text, reviver);
  }) as typeof JSON.parse;
  let n = 0;
  let applied = false;
  const batches: number[] = []; // body.batches per invocation
  try {
    while (!applied && n < 40) {
      n++;
      const res = await handle(req(SECRET), deps);
      eq(res.status, 200, `invocation ${n}: status`);
      batches.push((await res.json()).batches);
      applied = calls.apply.some((a) => a.records.some((r) => r.cve_id === newId));
    }
  } finally {
    JSON.parse = realParse;
  }
  eq(calls.fail.length, 0, "no failed run");
  eq(calls.apply[0].stats.cpu_ms, LOG_CPU + 100 * ITEM_CPU, "the hosted cost model is batch 1's cpu_ms exactly");
  // The margin, stated: at ITEM_CPU 4 the 1,500 budget allows 4 batches of 100 (400 cpu_ms each), so
  // invocations 1 to 7 take 2,800 of the 3,024 items and invocation 8 reaches the new record.
  // (On hosted, later batches cost far less, so the 800-item cap usually binds first; see D1-H14d.)
  eq(batches.slice(0, -1).every((b) => b === 4), true, `every invocation before the last ran 4 batches: ${batches}`);
  ok(applied && n <= N_MAX, `the new record was applied after ${applied ? n : "more than 40"} invocations; the target is ${N_MAX} (2 h)`);
});

Deno.test("D1-H11 lag: stats.lag_seconds is 0 when the last batch reaches the newest entry, positive when a budget stops it short", async () => {
  const { log, records } = multiRun(5, 100);
  const full = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, ...GENEROUS });
  eq((await handle(req(SECRET), full.deps)).status, 200, "full: status");
  eq(full.calls.apply.map((a) => a.stats.lag_seconds), [4, 3, 2, 1, 0].map((h) => h * 3600), "full: each batch's lag, 0 at the end");

  let t = 0;
  const short = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: 100,
    now: () => t,
    batchStartMs: 25_000,
    cpuBudgetMs: 1e12,
    fetch: async (url, base) => {
      if (!isRecordUrl(url)) return base();
      await tick();
      t += 100;
      return base();
    },
  });
  const res = await handle(req(SECRET), short.deps);
  eq(res.status, 200, "short: status");
  eq(short.calls.apply.map((a) => a.stats.lag_seconds), [4, 3, 2].map((h) => h * 3600), "short: three batches, 2 h still behind");
  const body = await res.json();
  eq([body.stopped, body.stats?.lag_seconds], ["time", 7200], "short: the body reports the time stop and the lag");
});

// The guard between batches: a later batch plans from the cursor its own start returned, not from
// where the batch before left it. Another invocation may move the stored cursor on in between.
Deno.test("D1-H12 the stored cursor moves forward between batches: batch 2 plans from the moved cursor and fetches nothing before it", async () => {
  const { log, records, ids, times } = multiRun(5, 100);
  const { deps, calls, store } = fakeDeps({
    log,
    records,
    cursor: LAST_F,
    maxItems: 100,
    ...GENEROUS,
    // After batch 1 (entry 1) commits, another invocation applies entries 2 and 3.
    afterApply: (_a, n) => {
      if (n === 1) store.cursor = times[2];
    },
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.apply.map((a) => a.cursorFrom), [LAST_F, times[2], times[3]], "batch 2's cursorFrom is the moved cursor");
  eq(calls.apply.map((a) => a.cursorTo), [times[0], times[3], times[4]], "cursorTo per batch");
  const fetchedIds = calls.fetched.filter(isRecordUrl).map(idOfUrl);
  eq(fetchedIds.filter((id) => ids[1].includes(id) || ids[2].includes(id)), [], "no item of entries 2-3 (before the moved cursor) is fetched");
  eq(fetchedIds, [...ids[0], ...ids[3], ...ids[4]], "only entries 1, 4 and 5 are fetched");
  eq(store.cursor, times[4], "caught up");
  const body = await res.json();
  eq([body.status, body.cursor, body.batches, body.stopped], ["ok", times[4], 3, "caught_up"], "body");
});

Deno.test("D1-H13 (-) the stored cursor moves behind (or to null) between batches: batch 2 fails naming both cursors, 500, no further apply", async () => {
  const { log, records, times } = multiRun(5, 100);
  for (const moved of [LAST_F, null]) {
    const { deps, calls, store } = fakeDeps({
      log,
      records,
      cursor: LAST_F,
      maxItems: 100,
      ...GENEROUS,
      afterApply: (_a, n) => {
        if (n === 1) store.cursor = moved;
      },
    });
    const res = await handle(req(SECRET), deps);
    eq(res.status, 500, `${moved}: status`);
    eq(calls.apply.map((a) => a.cursorTo), [times[0]], `${moved}: only batch 1 applied`);
    eq(calls.start, 2, `${moved}: no batch 3`);
    eq(calls.fail.map((f) => f.runId), [78], `${moved}: batch 2's run is marked failed`);
    const err = calls.fail[0].error;
    ok(/behind/.test(err) && err.includes(String(moved)) && err.includes(times[0]), `${moved}: the error says behind and names both cursors: ${err}`);
    eq(calls.fetched.filter(isRecordUrl).length, 100, `${moved}: no record fetched after batch 1`);
    eq(store.cursor, moved, `${moved}: the stored cursor is left as found`);
    eq((await res.json()).status, "failed", `${moved}: body status`);
  }
});

// ------------------------------------------------- item cap per invocation
// Hosted, 2026-12-10 (v7 catch-up): the platform ended 16 invocations with WORKER_RESOURCE_LIMIT
// (546; their last run's lease expired). Every invocation that fetched 1,796 or more records in all
// was killed except one, and every one at 1,771 or fewer ended its batches, one of them (1,774)
// then answering 546. The summed cpu_ms did not predict it (killed at 1,142, clean at 3,432): the
// cost is per fetched record, outside the timed parse sections. So no batch starts that could take
// the invocation's fetched total past Deps.maxFetched; the body says stopped "items".

Deno.test("D1-H14 (+) item cap: no batch starts that could take the fetched total past maxFetched", async () => {
  const { log, records, ids } = bigRun(1000);
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, batchStartMs: 1e12, cpuBudgetMs: 1e12, maxFetched: 350 });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.apply.map((a) => a.records.length), [100, 100, 100], "a 4th batch could reach 400 > 350, so it does not start");
  eq(calls.start, 3, "no start after the cap");
  eq(calls.fetched.filter(isRecordUrl).map(idOfUrl).sort(), ids.slice(0, 300).sort(), "items after the last batch are not fetched");
  eq(store.cursor, `${BIG_F}#300`, "stored cursor after the third batch");
  const body = await res.json();
  eq([body.status, body.cursor, body.batches, body.stopped], ["ok", `${BIG_F}#300`, 3, "items"], "body");
});

Deno.test("D1-H14b item cap boundary: a batch that would land exactly on maxFetched still runs", async () => {
  const { log, records } = bigRun(1000);
  const { deps, calls } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, batchStartMs: 1e12, cpuBudgetMs: 1e12, maxFetched: 400 });
  const body = await (await handle(req(SECRET), deps)).json();
  eq(calls.apply.map((a) => a.records.length), [100, 100, 100, 100], "4 batches of 100 = 400");
  eq([body.batches, body.stopped], [4, "items"], "body");
});

Deno.test("D1-H14c (-) item cap: catching up below the cap still reports caught_up, not items", async () => {
  const { log, records } = bigRun(350);
  const { deps, calls } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, batchStartMs: 1e12, cpuBudgetMs: 1e12, maxFetched: 400 });
  const body = await (await handle(req(SECRET), deps)).json();
  eq(calls.apply.map((a) => a.records.length), [100, 100, 100, 50], "all 350 applied");
  eq([body.batches, body.stopped], [4, "caught_up"], "body");
});

Deno.test("D1-H14e when the cap and another stop coincide, time and cpu are reported, not items", async () => {
  const { log, records } = bigRun(1000);
  let t = 0;
  const time = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, now: () => t, batchStartMs: 10, cpuBudgetMs: 1e12, maxFetched: 150 });
  const fetchTime = time.deps.fetchText;
  time.deps.fetchText = (url) => {
    t += 1;
    return fetchTime(url);
  };
  eq((await (await handle(req(SECRET), time.deps)).json()).stopped, "time", "time wins over items");
  let c = 0;
  const cpu = fakeDeps({ log, records, cursor: LAST_F, maxItems: 100, now: () => ++c, batchStartMs: 1e12, cpuBudgetMs: 1, maxFetched: 150 });
  eq((await (await handle(req(SECRET), cpu.deps)).json()).stopped, "cpu", "cpu wins over items");
});

Deno.test("D1-H14d the production cap leaves margin under the lowest hosted failure (1,774 fetched) and keeps catch-up fast", async () => {
  const cap = HX.MAX_FETCHED_PER_INVOCATION as number;
  ok(typeof cap === "number", "MAX_FETCHED_PER_INVOCATION is exported");
  ok(cap <= 1_774 / 2, `cap ${cap} is at most half of 1,774`);
  // 96 invocations a day (every 15 min) against about 2,870 items arriving a day: at least 10 times that.
  ok(cap >= H.MAX_ITEMS && cap * 96 >= 10 * 2_870, `cap ${cap} drains a backlog at ${cap * 96} a day`);
  // With free CPU and time, the production values fetch no more than the cap in one invocation.
  const { log, records } = bigRun(2000);
  const { deps, calls } = fakeDeps({ log, records, cursor: LAST_F, maxItems: H.MAX_ITEMS, batchStartMs: 1e12, cpuBudgetMs: 1e12 });
  const body = await (await handle(req(SECRET), deps)).json();
  const fetched = calls.fetched.filter(isRecordUrl).length;
  ok(fetched <= cap && fetched > cap - H.MAX_ITEMS, `fetched ${fetched}, cap ${cap}`);
  eq(body.stopped, "items", "stopped by the cap");
});

// ---------------------------------------- a fetched copy older than the deltaLog item

// Hosted, 2026-12-16: raw.githubusercontent.com served five records in the version before the one
// the deltaLog named. The run stored the old copy, moved past the items and reported nothing.
const STALE_ID = bigId(1);
const STALE_AT = "2026-11-20T23:10:00.000Z";
const MIN = 60_000;
const OLDER = { kind: "invalid_record", cve_id: STALE_ID, vendor_raw: "", product_raw: "", raw_value: "record is older than its deltaLog item" };
const NO_DATE = { ...OLDER, raw_value: "record has no valid dateUpdated" };
const atAge = (ms: number) => ({ wallNow: () => Date.parse(BIG_F) + ms }); // the wall clock, ms after the entry's fetchTime
const OTHER_VENDOR = [{ vendor: "Microsoft", product: "Windows", defaultStatus: "unknown", versions: [{ version: "10", status: "affected" }] }];

// Three items in one entry; the record of the one at `staleIndex` is served older than its item.
function staleRun(staleIndex = 1): { log: Json[]; records: Json[]; ids: string[] } {
  const run = bigRun(3);
  if (staleIndex !== 1) run.log[0].updated.splice(staleIndex, 0, ...run.log[0].updated.splice(1, 1));
  run.records[1].cveMetadata.dateUpdated = STALE_AT;
  return run;
}
const storedIds = (calls: Calls): string[] => calls.apply.flatMap((a) => a.records.map((r) => r.cve_id));
const allIssues = (calls: Calls): unknown[] => calls.apply.flatMap((a) => a.issues);

Deno.test("ST1 a record older than its deltaLog item is never passed in silence", async () => {
  const { log, records } = staleRun();
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F });
  await handle(req(SECRET), deps);
  const passed = store.cursor === BIG_F;
  const reported = calls.apply.flatMap((a) => a.issues).some((i) => i.cve_id === STALE_ID);
  ok(!passed || reported, `the cursor moved past ${STALE_ID} (${store.cursor}) and no issue names it`);
});

Deno.test("ST2 a stale copy mid-batch: the items before it are applied, the cursor stops before it, no issue", async () => {
  const { log, records, ids } = staleRun();
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq([calls.start, calls.apply.length], [1, 1], "one batch, then the invocation stops");
  eq([storedIds(calls), allIssues(calls), calls.apply[0].descoped], [[ids[0]], [], []], "only the item before it");
  eq(calls.apply[0].changes.map((c) => c.cve_id), [ids[0]], "no change row for the held item or the one after it");
  eq(store.cursor, `${BIG_F}#1`, "cursor before the held item");
  const s = calls.apply[0].stats as unknown as Record<string, unknown>;
  eq([s.entries, s.items, s.fetched, s.stored, s.invalid, s.held_cve], [1, 1, 1, 1, 0, STALE_ID], "stats of the cut batch");
  const body = await res.json();
  eq([body.status, body.batches, body.stopped, body.cursor], ["ok", 1, "stale", `${BIG_F}#1`], "body");
  ok(calls.logs.some((l) => l.includes(STALE_ID) && l.includes(STALE_AT) && l.includes(BIG_AT)), "a log line names the CVE and both dates");
});

Deno.test("ST3 the next run gets the new copy and goes on", async () => {
  const { log, records, ids } = staleRun();
  const first = fakeDeps({ log, records, cursor: LAST_F });
  await handle(req(SECRET), first.deps);
  const { deps, calls, store } = fakeDeps({ log, records: bigRun(3).records, store: first.store, ...atAge(20 * MIN) });
  const body = await (await handle(req(SECRET), deps)).json();
  eq([storedIds(calls), allIssues(calls)], [[ids[1], ids[2]], []], "the held item and the rest, no issue");
  eq([store.cursor, body.stopped], [BIG_F, "caught_up"], "caught up");
});

Deno.test("ST4 a stale copy first in the batch: an empty batch is applied with the cursor unchanged", async () => {
  const { log, records } = staleRun(0);
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F });
  const res = await handle(req(SECRET), deps);
  eq([res.status, calls.fail.length, calls.apply.length], [200, 0, 1], "one ok run");
  const a = calls.apply[0];
  eq([a.cursorFrom, a.cursorTo, store.cursor], [LAST_F, LAST_F, LAST_F], "cursor");
  eq([a.records, a.issues, a.changes, a.descoped], [[], [], [], []], "nothing in the batch");
  eq([a.stats.entries, a.stats.items, a.stats.fetched], [0, 0, 0], "stats");
  eq(a.stats.lag_seconds, (Date.parse(BIG_F) - Date.parse(LAST_F)) / 1000, "the lag counts the held entry");
  eq((await res.json()).stopped, "stale", "stopped");
});

Deno.test("ST5 a stale copy first with no stored cursor fails the run", async () => {
  const { log, records } = staleRun(0);
  const { deps, calls, store } = fakeDeps({ log: [log[0]], records, cursor: null });
  const res = await handle(req(SECRET), deps);
  eq([res.status, calls.apply.length, calls.fail.length, store.cursor], [500, 0, 1, null], "failed, nothing applied");
  ok(calls.fail[0].error.includes(STALE_ID), `the error names the CVE: ${calls.fail[0].error}`);
});

Deno.test("ST6 a stale copy is held under 60 minutes either side of the entry's fetchTime, then stored with one issue", async () => {
  for (const age of [60 * MIN - 1, -(60 * MIN - 1)]) {
    const { log, records } = staleRun();
    const { deps, store } = fakeDeps({ log, records, cursor: LAST_F, ...atAge(age) });
    await handle(req(SECRET), deps);
    eq(store.cursor, `${BIG_F}#1`, `age ${age} ms: held`);
  }
  for (const age of [60 * MIN, -60 * MIN]) {
    const { log, records, ids } = staleRun();
    const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F, ...atAge(age) });
    const body = await (await handle(req(SECRET), deps)).json();
    eq([store.cursor, body.stopped], [BIG_F, "caught_up"], `age ${age} ms: not held`);
    eq(storedIds(calls), ids, `age ${age} ms: the served copy is stored`);
    eq(allIssues(calls), [OLDER], `age ${age} ms: one issue, constant text`);
  }
});

Deno.test("ST7 a CVE listed twice: compared with its newest item, held before its first, aged from its first", async () => {
  // Same entry: the served copy matches the first item, not the second.
  const one = bigRun(3);
  one.records[1].cveMetadata.dateUpdated = STALE_AT;
  one.log[0].updated[1].dateUpdated = STALE_AT;
  one.log[0].updated.push({ ...one.log[0].updated[1], dateUpdated: BIG_AT });
  const a = fakeDeps({ log: one.log, records: one.records, cursor: LAST_F });
  await handle(req(SECRET), a.deps);
  eq([a.store.cursor, storedIds(a.calls)], [`${BIG_F}#1`, [one.ids[0]]], "held before the first of the two");

  // Two entries, the first 2 hours older: past the limit, although the second is 5 minutes old.
  const two = bigRun(3);
  two.records[1].cveMetadata.dateUpdated = STALE_AT;
  const early = { ...two.log[0], fetchTime: "2026-11-20T22:00:00.000Z", updated: [{ ...two.log[0].updated[1], dateUpdated: "2026-11-20T21:59:00.000Z" }] };
  two.log.splice(1, 0, early);
  const b = fakeDeps({ log: two.log, records: two.records, cursor: LAST_F });
  await handle(req(SECRET), b.deps);
  eq([b.store.cursor, allIssues(b.calls)], [BIG_F, [OLDER]], "aged from the first entry");
});

Deno.test("ST8 a stale copy that is out of scope is held, then passed with an issue and no descope", async () => {
  const { log, records, ids } = staleRun();
  records[1].containers.cna.affected = OTHER_VENDOR;
  const held = fakeDeps({ log, records, cursor: LAST_F });
  await handle(req(SECRET), held.deps);
  eq([held.store.cursor, held.calls.apply[0].descoped, allIssues(held.calls)], [`${BIG_F}#1`, [], []], "held");
  const { deps, calls, store } = fakeDeps({ log, records, store: held.store, ...atAge(60 * MIN) });
  await handle(req(SECRET), deps);
  eq([store.cursor, storedIds(calls)], [BIG_F, [ids[2]]], "passed, not stored");
  eq([calls.apply[0].descoped, allIssues(calls)], [[], [OLDER]], "issue only");
});

Deno.test("ST9 a record with no readable dateUpdated is not held: processed as before, plus an issue", async () => {
  for (const bad of [undefined, "not a date"]) {
    const stored = bigRun(3);
    stored.records[1].cveMetadata.dateUpdated = bad;
    const a = fakeDeps({ log: stored.log, records: stored.records, cursor: LAST_F });
    await handle(req(SECRET), a.deps);
    eq([a.store.cursor, storedIds(a.calls), allIssues(a.calls)], [BIG_F, stored.ids, [NO_DATE]], `in scope, ${bad}`);

    const out = bigRun(3);
    out.records[1].cveMetadata.dateUpdated = bad;
    out.records[1].containers.cna.affected = OTHER_VENDOR;
    const b = fakeDeps({ log: out.log, records: out.records, cursor: LAST_F });
    await handle(req(SECRET), b.deps);
    eq([b.store.cursor, allIssues(b.calls)], [BIG_F, [NO_DATE]], `out of scope, ${bad}`);
    eq(b.calls.apply[0].descoped.map((d) => [d.cve_id, d.date_updated]), [[STALE_ID, BIG_AT]], `still descoped, ${bad}`);
  }
});

Deno.test("ST10 (-) a record as new as its item, or newer, is passed with no issue", async () => {
  for (const at of [BIG_AT, "2026-11-20T23:59:00Z", "2026-11-21T00:03:00.000Z"]) {
    const { log, records, ids } = bigRun(3);
    records[1].cveMetadata.dateUpdated = at;
    const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F });
    await handle(req(SECRET), deps);
    eq([store.cursor, storedIds(calls), allIssues(calls)], [BIG_F, ids, []], `record date ${at}`);
  }
});

Deno.test("ST11 an old backlog is never held, even when every copy is stale", async () => {
  const { log, records, ids, times } = multiRun(3, 2);
  for (const r of records) r.cveMetadata.dateUpdated = LAST_F;
  const wallNow = () => Date.parse(times[2]) + 24 * HOUR;
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F, wallNow });
  const body = await (await handle(req(SECRET), deps)).json();
  eq([store.cursor, body.stopped, storedIds(calls)], [times[2], "caught_up", ids.flat()], "all applied");
  eq(calls.apply.flatMap((a) => a.issues.map((i) => i.cve_id)), ids.flat(), "one issue each");
});

Deno.test("ST12 an invalid deltaLog item is reported with the batch that passes it, not with the held one", async () => {
  const { log, records } = staleRun();
  log[0].updated.unshift({ cveId: "bad-before", dateUpdated: BIG_AT });
  log[0].updated.push({ cveId: "bad-after", dateUpdated: BIG_AT });
  const held = fakeDeps({ log, records, cursor: LAST_F });
  await handle(req(SECRET), held.deps);
  eq([held.store.cursor, allIssues(held.calls).length, held.calls.apply[0].stats.invalid], [`${BIG_F}#2`, 1, 1], "only the one before");
  const { deps, calls, store } = fakeDeps({ log, records: bigRun(3).records, store: held.store });
  await handle(req(SECRET), deps);
  eq([store.cursor, allIssues(calls).length, calls.apply[0].stats.invalid], [BIG_F, 1, 1], "the other, once");
});

Deno.test("ST13 a stale copy in a later batch: the batches before it stay applied", async () => {
  const { log, records, ids } = staleRun(2);
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F, maxItems: 2, ...GENEROUS });
  const body = await (await handle(req(SECRET), deps)).json();
  eq(calls.apply.map((a) => [a.cursorFrom, a.cursorTo]), [[LAST_F, `${BIG_F}#2`], [`${BIG_F}#2`, `${BIG_F}#2`]], "cursors");
  eq([storedIds(calls), store.cursor], [[ids[0], ids[2]], `${BIG_F}#2`], "the first batch is stored");
  eq([body.batches, body.stopped], [2, "stale"], "body");
});

Deno.test("ST14 a stale copy that fails validation is held too, then passed with both issues", async () => {
  const { log, records, ids } = staleRun();
  delete records[1].containers.cna.affected;
  const held = fakeDeps({ log, records, cursor: LAST_F });
  const body = await (await handle(req(SECRET), held.deps)).json();
  eq([held.store.cursor, body.stopped, allIssues(held.calls)], [`${BIG_F}#1`, "stale", []], "held, no issue");
  const { deps, calls, store } = fakeDeps({ log, records, store: held.store, ...atAge(60 * MIN) });
  await handle(req(SECRET), deps);
  eq([store.cursor, storedIds(calls), calls.apply[0].stats.invalid], [BIG_F, [ids[2]], 1], "passed, not stored");
  eq(allIssues(calls), [OLDER, { ...OLDER, raw_value: "CNA container has no affected list" }], "both issues");
});

Deno.test("ST15 a stale rejected record is held; a 404 before it is reported once", async () => {
  const { log, records } = staleRun();
  records[1].cveMetadata.state = "REJECTED";
  records[1].cveMetadata.dateRejected = STALE_AT;
  records.shift(); // the first item's record: HTTP 404
  const { deps, calls, store } = fakeDeps({ log, records, cursor: LAST_F });
  await handle(req(SECRET), deps);
  eq([store.cursor, storedIds(calls)], [`${BIG_F}#1`, []], "held before the rejected record");
  eq([calls.apply[0].issues.map((i) => i.cve_id), calls.apply[0].stats.invalid], [[bigId(0)], 1], "the 404's issue only");
});
