// U1.6 tests for the ingest-epss request handler, with injected fakes: no env,
// no network, no DB. The secret below is a fake test value, not a real secret.
import epssSample from "./fixtures/epss-response.json" with { type: "json" };
import { SECRET_HEADER } from "../_shared/auth.ts";
import * as H from "./handler.ts";
import { type Db, type Deps, type EpssApplyArgs, type EpssRunStats, handle } from "./handler.ts";
import { EPSS_API, EPSS_LIMITS, epssUrl } from "./parse.ts";

const SECRET = "test-only-not-a-secret-u16-epss";
const DATE = "2026-12-03";
const NEXT_DATE = "2026-12-04";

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

const idAt = (i: number): string => `CVE-2026-${100001 + i}`;
const ALL = Array.from({ length: 120 }, (_, i) => idAt(i)); // 120 held ids: batches of 50, 50, 20

type Fetched = { status: number; text: string; contentType: string | null };

interface Calls {
  start: number;
  heldIds: { after: string; limit: number }[];
  apply: EpssApplyArgs[];
  skip: { runId: number; stats: EpssRunStats }[];
  fail: { runId: number; error: string; stats: EpssRunStats }[];
  fetched: string[];
  logs: string[];
  sleeps: number[];
}

// The FIRST API as the fake serves it: rows for the requested ids that are
// scored, in reverse request order (the real API does not keep request order),
// as strings with 9 decimals.
function apiBody(ids: string[], date: string, unscored: Set<string>, mutate?: (body: Json) => void): string {
  const data = ids
    .filter((id) => !unscored.has(id))
    .reverse()
    .map((id) => {
      const n = Number(id.slice(-3));
      return { cve: id, epss: `${(((n % 90) + 1) / 100).toFixed(2)}0000000`, percentile: "0.500000000", date };
    });
  const body: Json = { status: "OK", "status-code": 200, version: "1.0", access: "public", total: data.length, offset: 0, limit: ids.length, data };
  mutate?.(body);
  return JSON.stringify(body);
}

function fakeDeps(opts: {
  secret?: string | undefined;
  locked?: boolean;
  cursor?: string | null;
  held?: string[]; // all held ids, ascending (default ALL)
  date?: string; // the score date the API reports (default DATE)
  unscored?: string[];
  maxIds?: number;
  status?: number; // HTTP status of every API answer
  contentType?: string | null;
  text?: string; // raw answer text for every API call (wins over the generated body)
  mutateBody?: (body: Json, url: string) => void;
  fetch?: (url: string, base: () => Promise<Fetched>) => Promise<Fetched>;
  now?: () => number;
  applyFails?: boolean;
} = {}): { deps: Deps; calls: Calls } {
  const calls: Calls = { start: 0, heldIds: [], apply: [], skip: [], fail: [], fetched: [], logs: [], sleeps: [] };
  const held = opts.held ?? ALL;
  const cursor = "cursor" in opts ? (opts.cursor ?? null) : null;
  const db: Db = {
    start: () => {
      calls.start++;
      return Promise.resolve(opts.locked ? null : { runId: 99, cursor });
    },
    heldIds: (after, limit) => {
      calls.heldIds.push({ after, limit });
      return Promise.resolve(held.filter((id) => id > after).slice(0, limit));
    },
    apply: (args) => {
      calls.apply.push(args);
      return opts.applyFails ? Promise.reject(new Error("epss_apply returned HTTP 500: boom")) : Promise.resolve({ replay: false });
    },
    skip: (runId, stats) => {
      calls.skip.push({ runId, stats });
      return Promise.resolve();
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
        const ids = new URL(url).searchParams.get("cve")?.split(",") ?? [];
        const text = opts.text ?? apiBody(ids, opts.date ?? DATE, new Set(opts.unscored ?? []), opts.mutateBody ? (b) => opts.mutateBody?.(b, url) : undefined);
        return Promise.resolve({
          status: opts.status ?? 200,
          text,
          contentType: "contentType" in opts ? (opts.contentType ?? null) : "application/json; charset=utf-8",
        });
      };
      return opts.fetch ? opts.fetch(url, base) : base();
    },
    log: (line) => calls.logs.push(line),
    maxIds: opts.maxIds ?? 1000,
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
  return new Request("http://127.0.0.1:54321/functions/v1/ingest-epss", { method: "POST", headers, body: "{}" });
}
const idsOf = (url: string): string[] => new URL(url).searchParams.get("cve")?.split(",") ?? [];
function untouched(calls: Calls, what: string): void {
  eq([calls.start, calls.heldIds.length, calls.apply.length, calls.skip.length, calls.fail.length, calls.fetched.length], [0, 0, 0, 0, 0, 0], `${what}: no DB or fetch call`);
}
async function failed(opts: Parameters<typeof fakeDeps>[0], what: string): Promise<Calls> {
  const { deps, calls } = fakeDeps(opts);
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, `${what}: status`);
  eq(calls.fail.length, 1, `${what}: the run is marked failed once`);
  eq(calls.apply.length, 0, `${what}: nothing is applied, so the cursor does not move`);
  eq(calls.skip.length, 0, `${what}: not skipped`);
  ok(calls.fail[0].error.length > 0 && calls.fail[0].error.length <= 4000, `${what}: the error is named and clipped`);
  return calls;
}

// ------------------------------------------------------------ secret and lock

Deno.test("A1 a call without the shared secret is rejected, no work", async () => {
  const { deps, calls } = fakeDeps();
  eq((await handle(req(), deps)).status, 401, "status");
  untouched(calls, "no header");
});

Deno.test("A2 a call with a wrong secret is rejected, no work", async () => {
  const { deps, calls } = fakeDeps();
  eq((await handle(req("test-only-wrong-value"), deps)).status, 401, "status");
  untouched(calls, "wrong secret");
});

Deno.test("A3 no configured secret fails closed", async () => {
  const { deps, calls } = fakeDeps({ secret: undefined });
  eq((await handle(req(SECRET), deps)).status, 500, "status");
  untouched(calls, "no secret configured");
});

Deno.test("A4 the secret is never in output, logs, fail text or the apply payload", async () => {
  const variants = [
    fakeDeps(),
    fakeDeps({ status: 503 }),
    fakeDeps({ text: "{" }),
    fakeDeps({ applyFails: true }),
    fakeDeps({ fetch: () => Promise.reject(new DOMException("The signal has been aborted", "TimeoutError")) }),
  ];
  for (const v of variants) {
    const res = await handle(req(SECRET), v.deps);
    const body = await res.text();
    ok(!body.includes(SECRET), "response body has no secret");
    for (const line of v.calls.logs) ok(!line.includes(SECRET), `log line has no secret: ${line}`);
    for (const f of v.calls.fail) ok(!f.error.includes(SECRET), "fail text has no secret");
    for (const a of v.calls.apply) ok(!JSON.stringify(a).includes(SECRET), "apply payload has no secret");
  }
});

Deno.test("A5 a run that finds the lock held does nothing", async () => {
  const { deps, calls } = fakeDeps({ locked: true });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq((await res.json()).status, "skipped", "body");
  eq([calls.heldIds.length, calls.fetched.length, calls.apply.length, calls.skip.length, calls.fail.length], [0, 0, 0, 0, 0], "no work");
});

Deno.test("A6 two runs at once: one works, the other is told the lock is held", async () => {
  let taken = false;
  const a = fakeDeps();
  const b = fakeDeps();
  for (const f of [a, b]) {
    const real = f.deps.db.start;
    f.deps.db.start = async () => {
      if (taken) return null;
      taken = true;
      return await real();
    };
  }
  await Promise.all([handle(req(SECRET), a.deps), handle(req(SECRET), b.deps)]);
  eq(a.calls.apply.length + b.calls.apply.length, 1, "exactly one apply");
});

// ---------------------------------------------------------------- a pass

Deno.test("B1 a first run covers every held id in batches of 50 and completes the pass", async () => {
  const { deps, calls } = fakeDeps();
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.heldIds, [{ after: "", limit: 1000 }], "held ids read from the start, capped at maxIds");
  eq(calls.fetched.length, 3, "three requests: 50, 50, 20");
  eq(calls.fetched.map((u) => idsOf(u).length).sort((x, y) => y - x), [50, 50, 20], "batch sizes");
  eq([...calls.fetched].sort(), [epssUrl(ALL.slice(0, 50)), epssUrl(ALL.slice(50, 100)), epssUrl(ALL.slice(100))].sort(), "URLs are the built ones");
  eq(calls.apply.length, 1, "one apply");
  const a = calls.apply[0];
  eq([a.runId, a.cursorFrom, a.cursorTo], [99, null, `${DATE}|done`], "run id and cursor");
  eq(a.scores.length, 120, "every id scored");
  eq(a.scores.map((s) => s.cve_id).sort(), [...ALL].sort(), "the scores are for the held ids");
  ok(a.scores.every((s) => s.date === DATE && s.epss >= 0 && s.epss <= 1 && s.percentile === 0.5), "score values");
  eq([a.stats.ids, a.stats.batches, a.stats.scored, a.stats.unscored, a.stats.invalid, a.stats.complete], [120, 3, 120, 0, 0, true], "stats");
});

Deno.test("B2 a run is capped at maxIds; the cursor holds the last id and the pass is not complete", async () => {
  const { deps, calls } = fakeDeps({ maxIds: 60 });
  await handle(req(SECRET), deps);
  eq(calls.heldIds, [{ after: "", limit: 60 }], "heldIds");
  eq(calls.fetched.map((u) => idsOf(u).length).sort((x, y) => y - x), [50, 10], "batches 50 and 10");
  eq(calls.apply[0].cursorTo, `${DATE}|${idAt(59)}`, "cursor at the last id read");
  eq(calls.apply[0].stats.complete, false, "not complete");
  eq(calls.apply[0].scores.length, 60, "60 scores");
});

Deno.test("B3 a resumed run starts after the cursor's last id and completes the pass", async () => {
  const { deps, calls } = fakeDeps({ maxIds: 61, cursor: `${DATE}|${idAt(59)}` }); // 60 ids remain: fewer than the cap of 61
  await handle(req(SECRET), deps);
  eq(calls.heldIds, [{ after: idAt(59), limit: 61 }], "heldIds after the cursor");
  eq(calls.apply[0].cursorFrom, `${DATE}|${idAt(59)}`, "cursorFrom");
  eq(calls.apply[0].cursorTo, `${DATE}|done`, "done: fewer ids than the cap remained");
  eq(calls.apply[0].scores.map((s) => s.cve_id).sort(), ALL.slice(60).sort(), "the second half");
});

Deno.test("B4 a pass that stopped exactly at the end of the list is closed without a request", async () => {
  const { deps, calls } = fakeDeps({ cursor: `${DATE}|${idAt(119)}` });
  await handle(req(SECRET), deps);
  eq(calls.fetched.length, 0, "no request");
  eq(calls.apply.length, 1, "closed by an apply");
  eq(calls.apply[0].cursorTo, `${DATE}|done`, "done");
  eq(calls.apply[0].scores, [], "no scores");
});

Deno.test("B5 no held ids at all: the run is skipped", async () => {
  const { deps, calls } = fakeDeps({ held: [] });
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  eq([calls.fetched.length, calls.apply.length, calls.skip.length, calls.fail.length], [0, 0, 1, 0], "skip once, nothing else");
  eq(calls.skip[0].stats.skipped, true, "stats.skipped");
});

Deno.test("B6 unscored ids are counted and sent nowhere", async () => {
  const { deps, calls } = fakeDeps({ unscored: [idAt(3), idAt(77)] });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  eq(a.scores.length, 118, "scores");
  eq(a.stats.unscored, 2, "stats.unscored");
  ok(!a.scores.some((s) => s.cve_id === idAt(3)), "unscored id absent");
});

// ------------------------------------------------- a finished day is a no-op

Deno.test("D1 a complete pass for the same score date: one request, then skip", async () => {
  const { deps, calls } = fakeDeps({ cursor: `${DATE}|done` });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq((await res.json()).status, "skipped", "body");
  eq(calls.fetched.length, 1, "only the first batch was requested");
  eq([calls.skip.length, calls.apply.length, calls.fail.length], [1, 0, 0], "skip once");
  eq(calls.skip[0].stats.skipped, true, "stats.skipped");
});

Deno.test("D2 a complete pass for an older score date starts a new pass, reusing the first answer", async () => {
  const { deps, calls } = fakeDeps({ cursor: `${DATE}|done`, date: NEXT_DATE });
  await handle(req(SECRET), deps);
  eq(calls.fetched.length, 3, "three requests in all: the probe is the first batch, not a fourth");
  eq(calls.apply.length, 1, "applied");
  eq([calls.apply[0].cursorFrom, calls.apply[0].cursorTo], [`${DATE}|done`, `${NEXT_DATE}|done`], "cursor moves to the new date");
  eq(calls.apply[0].scores.length, 120, "scores");
  ok(calls.apply[0].scores.every((s) => s.date === NEXT_DATE), "new date on every score");
});

Deno.test("D3 a new pass that does not fit in one run leaves a cursor at its last id", async () => {
  const { deps, calls } = fakeDeps({ cursor: `${DATE}|done`, date: NEXT_DATE, maxIds: 60 });
  await handle(req(SECRET), deps);
  eq(calls.apply[0].cursorTo, `${NEXT_DATE}|${idAt(59)}`, "cursorTo");
});

Deno.test("D4 a first batch with no score at all and no known date fails the run (the date is unknown)", async () => {
  await failed({ unscored: ALL }, "nothing scored on a fresh pass");
});

// -------------------------------------------------------------- bad input

Deno.test("E1 a malformed answer fails the run and the cursor does not move", async () => {
  await failed({ text: "<html>502 Bad Gateway</html>" }, "html");
  await failed({ text: "" }, "empty");
  await failed({ text: JSON.stringify({ status: "OK", total: 1, data: "x" }) }, "wrong shape");
  await failed({ mutateBody: (b) => (b.status = "Not Found") }, "status Not Found");
});

Deno.test("E2 total different from the rows (a paged or cut answer) fails the run", async () => {
  await failed({ mutateBody: (b) => (b.total = b.data.length + 5) }, "total mismatch");
});

Deno.test("E3 an oversize answer fails the run", async () => {
  await failed({ text: " ".repeat(EPSS_LIMITS.maxResponseChars + 1) }, "oversize");
});

Deno.test("E4 a wrong or missing content type fails the run", async () => {
  await failed({ contentType: "text/html" }, "html");
  await failed({ contentType: null }, "none");
});

Deno.test("E5 an HTTP error fails the run; 429 and 5xx are retried a bounded number of times first", async () => {
  const c = await failed({ status: 503 }, "503");
  ok(c.sleeps.length >= 1 && c.sleeps.length <= 2, `bounded retry waits: ${JSON.stringify(c.sleeps)}`);
  const c404 = await failed({ status: 404 }, "404");
  eq(c404.sleeps, [], "a 404 is not retried");
  let n = 0;
  const { deps, calls } = fakeDeps({
    fetch: (_url, base) => (n++ === 0 ? Promise.resolve({ status: 503, text: "busy", contentType: "text/html" }) : base()),
  });
  await handle(req(SECRET), deps);
  eq(calls.apply.length, 1, "503 then 200 succeeds");
});

Deno.test("E6 a fetch that throws (timeout, refused redirect) fails the run", async () => {
  await failed({ fetch: () => Promise.reject(new DOMException("The signal has been aborted", "TimeoutError")) }, "timeout");
});

Deno.test("E7 one failing batch among several fails the whole run: nothing is applied", async () => {
  let n = 0;
  await failed({ fetch: (_u, base) => (++n === 2 ? Promise.reject(new Error("connection reset")) : base()) }, "second batch fails");
});

Deno.test("E8 an out-of-range or malformed score becomes an invalid_signal issue and the rest is applied", async () => {
  const { deps, calls } = fakeDeps({
    mutateBody: (b, url) => {
      if (idsOf(url)[0] === ALL[0]) {
        b.data[0].epss = "7.5";
        b.data[1].percentile = "-1";
        b.data[2].date = "yesterday";
      }
    },
  });
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  const a = calls.apply[0];
  eq(a.scores.length, 117, "three rows skipped");
  eq(a.issues.filter((i) => i.kind === "invalid_signal").length, 3, "three issues");
  eq(a.stats.invalid, 3, "stats.invalid");
});

Deno.test("E9 a failing apply marks the run failed and returns 500", async () => {
  const { deps, calls } = fakeDeps({ applyFails: true });
  eq((await handle(req(SECRET), deps)).status, 500, "status");
  eq(calls.fail.length, 1, "failed once");
  ok(calls.fail[0].error.includes("epss_apply"), "the RPC error is recorded");
});

Deno.test("E10 the handler requests only the FIRST API with ids it read from the database", async () => {
  const { deps, calls } = fakeDeps();
  await handle(req(SECRET), deps);
  for (const url of calls.fetched) {
    ok(url.startsWith(`${EPSS_API}?cve=CVE-`), `unexpected url ${url}`);
    ok(idsOf(url).every((id) => ALL.includes(id)), "ids are held ids");
    ok(url.length < 1500, "far under FIRST's silent 2000-character cut-off");
  }
});

Deno.test("E11 the real FIRST response shape is served through the handler", async () => {
  const body = JSON.stringify(epssSample);
  const ids = epssSample.data.map((d) => d.cve).sort();
  const { deps, calls } = fakeDeps({ held: ids, text: body, cursor: `${DATE}|done` });
  // the served text is the real response, whose rows are for these ids and dated 2026-12-03: the pass is complete, so skip
  await handle(req(SECRET), deps);
  eq(calls.skip.length, 1, "the real answer has the done cursor's date, so the day is complete");
});

// -------------------------------------------------- resume and replay

Deno.test("G1 a run killed before apply leaves the cursor; the next run repeats the same work", async () => {
  const first = fakeDeps({ applyFails: true });
  eq((await handle(req(SECRET), first.deps)).status, 500, "the killed run fails");
  const second = fakeDeps();
  await handle(req(SECRET), second.deps);
  eq(second.calls.apply[0].cursorFrom, first.calls.apply[0].cursorFrom, "same cursorFrom");
  eq(second.calls.apply[0].cursorTo, first.calls.apply[0].cursorTo, "same cursorTo");
  eq(second.calls.apply[0].scores, first.calls.apply[0].scores, "same scores");
});

Deno.test("G2 the scores are in held-id order whatever order the API answers in", async () => {
  const { deps, calls } = fakeDeps();
  await handle(req(SECRET), deps);
  const got = calls.apply[0].scores.map((s) => s.cve_id);
  eq(got, [...got].sort(), "ascending");
});

// ----------------------------------------------------------- time budget

Deno.test("T1 the deadline, a last retry wait, one fetch, the apply RPC and the fail RPC fit in the 150 s gateway idle timeout and the 160 s lock", () => {
  const { DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS } = H;
  for (const [name, v] of Object.entries({ DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS })) {
    ok(Number.isInteger(v) && v > 0, `${name} is a positive integer`);
  }
  const worst = DEADLINE_MS + MAX_RETRY_WAIT_MS + FETCH_TIMEOUT_MS + 2 * RPC_TIMEOUT_MS;
  ok(worst <= 145_000, `worst case ${worst} ms is at most 145,000 ms (150 s gateway idle timeout, 160 s lock)`);
});

Deno.test("T2 MAX_IDS and the batch size keep a run's requests and CPU bounded", () => {
  ok(Number.isInteger(H.MAX_IDS) && H.MAX_IDS >= EPSS_LIMITS.batchSize && H.MAX_IDS <= 5000, `MAX_IDS ${H.MAX_IDS}`);
  ok(Number.isInteger(H.FETCH_CONCURRENCY) && H.FETCH_CONCURRENCY >= 1 && H.FETCH_CONCURRENCY <= 4, `FETCH_CONCURRENCY ${H.FETCH_CONCURRENCY}`);
});

Deno.test("T3 requests run concurrently, at most FETCH_CONCURRENCY at once", async () => {
  let live = 0;
  let peak = 0;
  const { deps } = fakeDeps({
    fetch: async (_u, base) => {
      live++;
      peak = Math.max(peak, live);
      await new Promise((r) => setTimeout(r, 1));
      live--;
      return base();
    },
  });
  await handle(req(SECRET), deps);
  ok(peak >= 1 && peak <= H.FETCH_CONCURRENCY && H.FETCH_CONCURRENCY > 0, `peak ${peak} within ${H.FETCH_CONCURRENCY}`);
});

Deno.test("T4 past the deadline no new request starts; the fetched prefix is applied with the matching cursor", async () => {
  let t = 0;
  const held = Array.from({ length: 1000 }, (_, i) => idAt(i)); // 20 batches
  const { deps, calls } = fakeDeps({
    held,
    now: () => t,
    fetch: async (_u, base) => {
      await new Promise((r) => setTimeout(r, 0));
      t += 200_000; // every request takes 200 s on the fake clock
      return base();
    },
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  const started = calls.fetched.length;
  ok(started >= 1 && started <= H.FETCH_CONCURRENCY && started < 20, `requests started: ${started}`);
  eq(calls.apply.length, 1, "closed by an apply");
  const a = calls.apply[0];
  const covered = Math.min(held.length, started * EPSS_LIMITS.batchSize);
  eq(a.cursorTo, `${DATE}|${held[covered - 1]}`, "the cursor stops at the end of the fetched prefix");
  eq(a.scores.length, covered, "scores of the prefix only");
  eq(a.stats.deadline_cut, true, "stats.deadline_cut");
  eq(a.stats.complete, false, "not complete");
});

Deno.test("T5 stats carry duration and cpu time from the injected clock", async () => {
  let t = 0;
  const { deps, calls } = fakeDeps({ now: () => (t += 1) });
  await handle(req(SECRET), deps);
  const s = calls.apply[0].stats;
  ok(Number.isFinite(s.cpu_ms) && s.cpu_ms > 0, `cpu_ms ${s.cpu_ms}`);
  ok(Number.isFinite(s.duration_ms) && s.duration_ms > 0, `duration_ms ${s.duration_ms}`);
});

// Round 4, E1 (r3b-correctness-4 / r3b-security-data-6): a pass that is mid-way when FIRST
// publishes the next score date applies what it fetched, but must not claim the new date's
// pass is done: the ids before the resume point still hold the old date's scores.
Deno.test("E12 a mid-pass run that sees a newer score date writes <old date>|done, and the next run scores every id for the new date", async () => {
  const held = ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004"];
  const run1 = fakeDeps({ held, cursor: "2026-12-02|CVE-2024-0002", date: "2026-12-03" });
  eq((await handle(req(SECRET), run1.deps)).status, 200, "run 1 status");
  const a1 = run1.calls.apply[0];
  eq(a1.scores.map((s) => s.cve_id), ["CVE-2024-0003", "CVE-2024-0004"], "run 1 scores the ids after the cursor");
  eq(a1.cursorTo, "2026-12-02|done", "run 1 keeps the old date and marks the pass done, so the next run starts a full pass");
  const run2 = fakeDeps({ held, cursor: a1.cursorTo, date: "2026-12-03" });
  eq((await handle(req(SECRET), run2.deps)).status, 200, "run 2 status");
  eq(run2.calls.skip.length, 0, "run 2 is not skipped");
  const a2 = run2.calls.apply[0];
  eq(a2.scores.map((s) => s.cve_id), held, "run 2 scores 0001 and 0002 too");
  ok(a2.scores.every((s) => s.date === "2026-12-03"), "for 2026-12-03");
  eq(a2.cursorTo, "2026-12-03|done", "and finishes the new pass");
});

Deno.test("E12b a mid-pass run on the same score date as the cursor keeps that date as before", async () => {
  const { deps, calls } = fakeDeps({ held: ALL, cursor: `${DATE}|${idAt(59)}`, maxIds: 61 });
  await handle(req(SECRET), deps);
  eq(calls.apply[0].cursorTo, `${DATE}|done`, "same date: done as before");
});

Deno.test("E12c a mid-pass run that sees a newer date and does not finish never claims the new date", async () => {
  const { deps, calls } = fakeDeps({ held: ALL, cursor: `${DATE}|${idAt(9)}`, date: NEXT_DATE, maxIds: 60 });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  eq(a.scores.length, 60, "scores applied");
  ok(a.cursorTo.startsWith(`${DATE}|`), `the cursor keeps ${DATE}: ${a.cursorTo}`);
});
