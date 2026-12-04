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
} = {}): { deps: Deps; calls: Calls } {
  const calls: Calls = { start: 0, catalog: 0, apply: [], fail: [], fetched: [], logs: [], sleeps: [] };
  const texts = new Map<string, string>();
  texts.set(DELTALOG_URL, JSON.stringify(opts.log ?? deltaLog));
  for (const rec of [fortinetRec, pfsenseRec, qnapRec, ubiquitiRec, ...(opts.records ?? [])] as Json[]) {
    texts.set(recordUrl(rec.cveMetadata.cveId) ?? `bad id ${rec.cveMetadata.cveId}`, JSON.stringify(rec));
  }
  for (const [url, text] of Object.entries(opts.texts ?? {})) texts.set(url, text);
  const cursor = "cursor" in opts ? (opts.cursor ?? null) : START_CURSOR;
  const db: Db = {
    start: () => {
      calls.start++;
      return Promise.resolve(opts.locked ? null : { runId: 77, cursor });
    },
    catalog: () => {
      calls.catalog++;
      return Promise.resolve(CATALOG);
    },
    apply: (args) => {
      calls.apply.push(args);
      return Promise.resolve({ records_written: args.records.length });
    },
    fail: (runId, error, stats) => {
      calls.fail.push({ runId, error, stats });
      return Promise.resolve();
    },
  };
  const deps: Deps = {
    secret: "secret" in opts ? opts.secret : SECRET,
    db,
    fetchText: (url) => {
      calls.fetched.push(url);
      const base = (): Promise<Fetched> => {
        const text = texts.get(url);
        if (text === undefined) return Promise.resolve({ status: 404, text: "not found" });
        if (url !== DELTALOG_URL && opts.recordStatus) return Promise.resolve({ status: opts.recordStatus, text: "busy" });
        return Promise.resolve({ status: 200, text });
      };
      return opts.fetch ? opts.fetch(url, base) : base();
    },
    log: (line) => calls.logs.push(line),
    maxItems: opts.maxItems ?? 10,
    // Injected so tests never sleep and control time (R3, R5, R6).
    now: opts.now ?? (() => performance.now()),
    sleep: (ms) => {
      calls.sleeps.push(ms);
      return Promise.resolve();
    },
  };
  return { deps, calls };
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
// under a new id, so every one is in scope.
const LAST_F = "2026-11-20T05:46:00.000Z";
const BIG_F = "2026-11-21T00:00:00.000Z";
const bigId = (i: number): string => `CVE-2026-${200001 + i}`;
function bigRun(n: number): { log: Json[]; records: Json[]; ids: string[] } {
  const ids = Array.from({ length: n }, (_, i) => bigId(i));
  const records = ids.map((id) => {
    const r: Json = structuredClone(ubiquitiRec);
    r.cveMetadata.cveId = id;
    return r;
  });
  const updated = ids.map((id) => ({
    cveId: id,
    cveOrgLink: `https://www.cve.org/CVERecord?id=${id}`,
    githubLink: `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/200xxx/${id}.json`,
    dateUpdated: "2026-11-20T23:59:00.000Z",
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

Deno.test("R6b the deadline, a last retry wait, one in-flight fetch, the apply RPC and the fail RPC after it fit in the 150 s wall clock", () => {
  const { DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS } = H;
  for (const [name, v] of Object.entries({ DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS })) {
    ok(Number.isInteger(v) && v > 0, `${name} is a positive integer`);
  }
  // A timed-out apply is followed by the fail RPC, so the RPC timeout counts
  // twice. 5 s are left for the parse phase and the response.
  const worst = DEADLINE_MS + MAX_RETRY_WAIT_MS + FETCH_TIMEOUT_MS + 2 * RPC_TIMEOUT_MS;
  ok(worst <= 145_000, `worst case ${worst} ms is at most 145,000 ms (150 s wall clock, 160 s lock lease)`);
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
