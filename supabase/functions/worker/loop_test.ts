// U1.5 tests for the worker loop and request handler. Offline, no DB, no env.
// Run: deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/worker/
// All secret values below are fake test values.
import { handle } from "./handler.ts";
import * as LOOP from "./loop.ts";
import { isSelftest, type Job, type JobsDb, type RunOptions, runWorker, type RunSummary } from "./loop.ts";

// Review round 2, S1. Read through the namespace so a missing export fails the
// test, not the type check of the whole file.
Deno.test("S1 the shipped lease outlasts the 400 s Pro wall clock, and one job is claimed at a time", () => {
  const c = LOOP as unknown as Record<string, unknown>;
  eq(c.BATCH, 1, "BATCH");
  if (!(typeof c.LEASE_SECONDS === "number" && c.LEASE_SECONDS >= 410)) {
    throw new Error(`LEASE_SECONDS ${c.LEASE_SECONDS} must be at least 410 (400 s Pro wall clock plus a margin)`);
  }
});
import { SECRET_HEADER } from "../_shared/auth.ts";

// Object keys are sorted before comparing, so a summary's field order does not matter.
function canon(v: unknown): string {
  return JSON.stringify(v, (_k, x) =>
    x && typeof x === "object" && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x);
}

function eq<T>(got: T, want: T, what: string): void {
  const a = canon(got);
  const b = canon(want);
  if (a !== b) throw new Error(`${what}: expected ${b}, got ${a}`);
}

const ZERO: RunSummary = {
  claimed: 0, done: 0, failed: 0, retried: 0, ignored: 0, lost: 0, superseded: 0, unstarted: 0, purged: 0,
};

// R2/R4 invariant: every claimed job is accounted for exactly once.
function balanced(s: RunSummary): void {
  const sum = s.done + s.failed + s.retried + s.ignored + s.lost + s.superseded + s.unstarted;
  if (s.claimed !== sum) throw new Error(`claimed ${s.claimed} != accounted ${sum}: ${canon(s)}`);
}

function job(id: number, kind: string, extra: Partial<Job> = {}): Job {
  return { id, kind, payload: {}, dedup_key: null, attempts: 1, max_attempts: 5, ...extra };
}

interface Fake extends JobsDb {
  calls: string[];
  claimArgs: [number, number][];
  failed: { id: number; attempts: number; error: string; retry: number }[];
  completed: number[];
  completedArgs: [number, number][];
  purgeArgs: number[];
}

// batches: what successive claimJobs calls return; after that, empty.
function fakeDb(batches: Job[][], over: Partial<JobsDb> = {}): Fake {
  const f: Fake = {
    calls: [],
    claimArgs: [],
    failed: [],
    completed: [],
    completedArgs: [],
    purgeArgs: [],
    claimJobs(batch, lease) {
      f.calls.push("claim");
      f.claimArgs.push([batch, lease]);
      return Promise.resolve(batches.shift() ?? []);
    },
    completeJob(id, attempts) {
      f.calls.push(`complete:${id}`);
      f.completed.push(id);
      f.completedArgs.push([id, attempts]);
      return Promise.resolve(true);
    },
    failJob(id, attempts, error, retry) {
      f.calls.push(`fail:${id}`);
      f.failed.push({ id, attempts, error, retry });
      return Promise.resolve("pending");
    },
    purgeDoneJobs(days) {
      f.calls.push("purge");
      f.purgeArgs.push(days);
      return Promise.resolve(3);
    },
    ...over,
  };
  return f;
}

function opts(handlers: RunOptions["handlers"] = {}, over: Partial<RunOptions> = {}): RunOptions {
  return { batch: 5, leaseSeconds: 120, retrySeconds: 300, purgeAfterDays: 7, handlers, ...over };
}

Deno.test("L1 a handler success completes the job, with the configured batch and lease", async () => {
  const db = fakeDb([[job(1, "publish_index")]]);
  const seen: Job[] = [];
  const s = await runWorker(db, opts({ publish_index: (j) => { seen.push(j); return Promise.resolve(); } }));
  eq(db.claimArgs[0], [5, 120], "claim args");
  eq(seen.map((j) => j.id), [1], "handler got the job");
  eq(db.completed, [1], "completed");
  eq(db.failed, [], "not failed");
  eq(s, { ...ZERO, claimed: 1, done: 1, purged: 3 }, "summary");
});

Deno.test("L2 each job goes to the handler for its own kind", async () => {
  const db = fakeDb([[job(1, "publish_index"), job(2, "collect_old_files")]]);
  const seen: string[] = [];
  const h = (name: string) => (j: Job) => { seen.push(`${name}:${j.id}`); return Promise.resolve(); };
  await runWorker(db, opts({ publish_index: h("a"), collect_old_files: h("b") }));
  eq(seen, ["a:1", "b:2"], "routing");
});

Deno.test("N1 a kind with no handler is failed naming the kind, never marked done", async () => {
  const db = fakeDb([[job(7, "publish_vendor")]]);
  const s = await runWorker(db, opts({}));
  eq(db.completed, [], "never completed");
  eq(db.failed.length, 1, "failed once");
  eq(db.failed[0].id, 7, "failed job id");
  if (!db.failed[0].error.includes("publish_vendor")) throw new Error(`error does not name the kind: ${db.failed[0].error}`);
  eq(db.failed[0].retry, 300, "retry seconds passed through");
  eq(s.done, 0, "done count");
  eq(s.retried, 1, "retried count (fake returns pending)");
});

Deno.test("N2 a throwing handler fails only its own job; the rest of the batch still runs", async () => {
  const db = fakeDb([[job(1, "publish_index"), job(2, "collect_old_files")]]);
  const s = await runWorker(db, opts({
    publish_index: () => Promise.reject(new Error("storage unavailable")),
    collect_old_files: () => Promise.resolve(),
  }));
  eq(db.failed.map((f) => f.id), [1], "job 1 failed");
  if (!db.failed[0].error.includes("storage unavailable")) throw new Error("error text lost");
  eq(db.completed, [2], "job 2 completed");
  eq(s.done, 1, "done");
  eq(s.retried, 1, "retried");
});

Deno.test("N3 the failure text carries the message cut to 500 chars, never the payload", async () => {
  const payload = { token: "fake-payload-secret-u15" };
  const db = fakeDb([[job(1, "publish_index", { payload })]]);
  await runWorker(db, opts({ publish_index: () => Promise.reject(new Error("x".repeat(2000))) }));
  const err = db.failed[0].error;
  if (err.length > 500) throw new Error(`error is ${err.length} chars, wanted <= 500`);
  if (err.includes("fake-payload-secret-u15")) throw new Error("payload leaked into the error");
  // A non-Error rejection (string or object) is still recorded, not lost.
  const db2 = fakeDb([[job(2, "publish_index", { payload })]]);
  await runWorker(db2, opts({ publish_index: () => Promise.reject("plain string failure") }));
  if (!db2.failed[0].error.includes("plain string failure")) throw new Error("non-Error rejection lost");
});

Deno.test("N4 failJob results are counted: failed vs retried", async () => {
  const db = fakeDb([[job(1, "publish_index", { attempts: 5 }), job(2, "publish_index")]], {
    failJob(id) { return Promise.resolve(id === 1 ? "failed" : "pending"); },
  });
  const s = await runWorker(db, opts({ publish_index: () => Promise.reject(new Error("boom")) }));
  eq([s.failed, s.retried, s.done], [1, 1, 0], "counts");
});

Deno.test("S1 selftest jobs are ignored: no handler, no complete, no fail, counted as ignored", async () => {
  const db = fakeDb([[job(1, "publish_index", { dedup_key: "anon-check-selftest-u15", max_attempts: 1 })]]);
  let called = 0;
  const s = await runWorker(db, opts({ publish_index: () => { called++; return Promise.resolve(); } }));
  eq(called, 0, "handler calls");
  eq(db.completed, [], "completed");
  eq(db.failed, [], "failed");
  eq([s.claimed, s.ignored, s.done], [1, 1, 0], "summary");
});

Deno.test("S2 isSelftest: only the dedup_key prefix counts; the payload is untrusted", () => {
  eq(isSelftest(job(1, "publish_index", { dedup_key: "anon-check-selftest-abc" })), true, "prefix");
  eq(isSelftest(job(2, "publish_index", { dedup_key: "xanon-check-selftest-abc" })), false, "not a prefix");
  eq(isSelftest(job(3, "publish_index", { dedup_key: "publish:vendor:cisco" })), false, "real key");
  eq(isSelftest(job(4, "publish_index", { dedup_key: null })), false, "null key");
  eq(isSelftest(job(5, "publish_index", { payload: { selftest: true } })), false, "payload flag does not count");
});

Deno.test("S3 a real job whose payload says selftest:true still runs", async () => {
  const db = fakeDb([[job(1, "publish_index", { payload: { selftest: true } })]]);
  await runWorker(db, opts({ publish_index: () => Promise.resolve() }));
  eq(db.completed, [1], "completed");
});

Deno.test("L3 claims batch after batch until claimJobs returns none", async () => {
  const db = fakeDb([[job(1, "publish_index")], [job(2, "publish_index")]]);
  const s = await runWorker(db, opts({ publish_index: () => Promise.resolve() }));
  eq(db.claimArgs.length, 3, "claim calls (two batches plus the empty one)");
  eq([s.claimed, s.done], [2, 2], "summary");
});

Deno.test("L4 stops claiming when the time budget is spent", async () => {
  let t = 0;
  const db = fakeDb([[job(1, "publish_index")], [job(2, "publish_index")], [job(3, "publish_index")]]);
  const s = await runWorker(db, opts(
    { publish_index: () => { t += 60_000; return Promise.resolve(); } },
    { budgetMs: 100_000, now: () => t },
  ));
  eq(db.claimArgs.length, 2, "no third claim after 120 s of a 100 s budget");
  eq(s.done, 2, "two jobs done, the third left unclaimed");
});

Deno.test("L5 purges done jobs once, with the configured age, even when there is nothing to claim", async () => {
  const db = fakeDb([]);
  const s = await runWorker(db, opts({}, { purgeAfterDays: 14 }));
  eq(db.purgeArgs, [14], "purge args");
  eq(s.purged, 3, "purged count from the db");
  eq(s.claimed, 0, "claimed");
});

Deno.test("N5 a db error propagates; it is never swallowed into a success summary", async () => {
  const db = fakeDb([], { claimJobs: () => Promise.reject(new Error("db down")) });
  let msg = "";
  try {
    await runWorker(db, opts({}));
  } catch (e) {
    msg = (e as Error).message;
  }
  eq(msg, "db down", "rejection message");
});

// ------------------------------------------------- R1, R2, R4 (review round 1)

Deno.test("R1 the loop passes job.attempts as the claim token to completeJob and failJob", async () => {
  const db = fakeDb([[job(1, "publish_index", { attempts: 3 }), job(2, "collect_old_files", { attempts: 4 })]]);
  await runWorker(db, opts({
    publish_index: () => Promise.resolve(),
    collect_old_files: () => Promise.reject(new Error("boom")),
  }));
  eq(db.completedArgs, [[1, 3]], "completeJob(id, attempts)");
  eq(db.failed.map((f) => [f.id, f.attempts]), [[2, 4]], "failJob(id, attempts, ...)");
  eq(db.failed[0].error, "boom", "failJob error is the third argument");
  eq(db.failed[0].retry, 300, "failJob retry seconds is the fourth argument");
});

Deno.test("R2a completeJob returning false (stale owner) counts as lost, not done", async () => {
  const db = fakeDb([[job(1, "publish_index")]], { completeJob: () => Promise.resolve(false) });
  const s = await runWorker(db, opts({ publish_index: () => Promise.resolve() }));
  eq(s, { ...ZERO, claimed: 1, lost: 1, purged: 3 }, "summary");
  balanced(s);
});

Deno.test("R2b failJob returning null (stale owner) counts as lost", async () => {
  const db = fakeDb([[job(1, "publish_index")]], { failJob: () => Promise.resolve(null) });
  const s = await runWorker(db, opts({ publish_index: () => Promise.reject(new Error("boom")) }));
  eq(s, { ...ZERO, claimed: 1, lost: 1, purged: 3 }, "summary");
  balanced(s);
});

Deno.test("R2c failJob returning done counts as superseded, not failed or retried", async () => {
  const db = fakeDb([[job(1, "publish_index", { dedup_key: "publish:vendor:cisco" })]], {
    failJob: () => Promise.resolve("done"),
  });
  const s = await runWorker(db, opts({ publish_index: () => Promise.reject(new Error("boom")) }));
  eq(s, { ...ZERO, claimed: 1, superseded: 1, purged: 3 }, "summary");
  balanced(s);
});

Deno.test("R2d a mixed batch: every claimed job is counted exactly once", async () => {
  // 1 ok, 2 ok but stale, 3 fails -> pending, 4 fails -> failed, 5 fails -> null,
  // 6 fails -> done (superseded), 7 selftest.
  const failResult: Record<number, string | null> = { 3: "pending", 4: "failed", 5: null, 6: "done" };
  const db = fakeDb([[
    job(1, "ok"), job(2, "ok"), job(3, "bad"), job(4, "bad"), job(5, "bad"), job(6, "bad"),
    job(7, "ok", { dedup_key: "anon-check-selftest-u15", max_attempts: 1 }),
  ]], {
    completeJob: (id) => Promise.resolve(id !== 2),
    failJob: (id) => Promise.resolve(failResult[id]),
  });
  const s = await runWorker(db, opts({ ok: () => Promise.resolve(), bad: () => Promise.reject(new Error("x")) }));
  eq(s, { ...ZERO, claimed: 7, done: 1, retried: 1, failed: 1, lost: 2, superseded: 1, ignored: 1, purged: 3 }, "summary");
  balanced(s);
});

Deno.test("R4 the budget is checked before each job; unstarted jobs of a batch are left untouched", async () => {
  let t = 0;
  let calls = 0;
  const db = fakeDb([[job(1, "publish_index"), job(2, "publish_index"), job(3, "publish_index")]]);
  const s = await runWorker(db, opts(
    { publish_index: () => { calls++; t += 100_001; return Promise.resolve(); } },
    { budgetMs: 100_000, now: () => t },
  ));
  eq(calls, 1, "handler calls");
  eq(db.completed, [1], "only job 1 completed");
  eq(db.failed, [], "no failJob for the unstarted jobs");
  eq(db.claimArgs.length, 1, "no further claim");
  eq(s, { ...ZERO, claimed: 3, done: 1, unstarted: 2, purged: 3 }, "summary");
  balanced(s);
});

// Review r3 A1: a CPU-safe cap on jobs per run, besides the wall budget.
Deno.test("C1 the shipped per-run job cap is set and CPU-safe (at most 50)", () => {
  const c = LOOP as unknown as Record<string, unknown>;
  if (!(typeof c.MAX_JOBS_PER_RUN === "number" && c.MAX_JOBS_PER_RUN >= 1 && c.MAX_JOBS_PER_RUN <= 50)) {
    throw new Error(`MAX_JOBS_PER_RUN ${c.MAX_JOBS_PER_RUN} must be between 1 and 50 (2 s CPU, loop.ts)`);
  }
});

// An endless queue of handled jobs; the clock never moves, so only the cap stops the run.
function endlessDb(): Fake {
  let next = 1;
  const f = fakeDb([], {
    claimJobs(batch, lease) {
      f.claimArgs.push([batch, lease]);
      if (next > 10_000) throw new Error("no cap: the run kept claiming");
      return Promise.resolve(Array.from({ length: batch }, () => job(next++, "renormalize_cve")));
    },
  });
  return f;
}

Deno.test("C2 by default a run stops claiming after MAX_JOBS_PER_RUN jobs, though the wall budget is not spent", async () => {
  const cap = (LOOP as unknown as Record<string, number>).MAX_JOBS_PER_RUN;
  const db = endlessDb();
  const s = await runWorker(db, opts({ renormalize_cve: () => Promise.resolve() }, { batch: 1, now: () => 0 }));
  eq(s.claimed, cap, "claimed");
  eq(s.done, cap, "done");
  eq(db.claimArgs.length, cap, "claim calls");
  balanced(s);
});

Deno.test("C3 maxJobs also bounds the last batch: no claim asks for more than is left", async () => {
  const db = endlessDb();
  const s = await runWorker(db, opts({ renormalize_cve: () => Promise.resolve() }, { batch: 5, maxJobs: 7, now: () => 0 }));
  eq(db.claimArgs.map((a) => a[0]), [5, 2], "batch sizes");
  eq(s.claimed, 7, "claimed");
  eq(s.unstarted, 0, "nothing claimed and left");
});

// ------------------------------------------------------------------ handler

const SECRET = "test-only-not-a-secret-u15-deno";
const summary: RunSummary = ZERO;

function req(secret?: string, method = "POST"): Request {
  const headers = new Headers();
  if (secret !== undefined) headers.set(SECRET_HEADER, secret);
  return new Request("http://127.0.0.1:54321/functions/v1/worker", { method, headers });
}

Deno.test("A1 a call without the shared secret is rejected with 401 and the loop does not run", async () => {
  let ran = 0;
  const res = await handle(req(), SECRET, () => { ran++; return Promise.resolve(summary); });
  eq(res.status, 401, "status");
  eq(ran, 0, "run calls");
});

Deno.test("A2 a wrong secret is rejected with 401 and the loop does not run", async () => {
  let ran = 0;
  const res = await handle(req("test-only-wrong"), SECRET, () => { ran++; return Promise.resolve(summary); });
  eq(res.status, 401, "status");
  eq(ran, 0, "run calls");
});

Deno.test("A3 no configured secret fails closed with 500 and the loop does not run", async () => {
  let ran = 0;
  const res = await handle(req(SECRET), undefined, () => { ran++; return Promise.resolve(summary); });
  eq(res.status, 500, "status");
  eq(ran, 0, "run calls");
});

Deno.test("A4 the correct secret runs the loop once and returns the summary as JSON", async () => {
  let ran = 0;
  const want: RunSummary = { ...summary, claimed: 2, done: 2 };
  const res = await handle(req(SECRET), SECRET, () => { ran++; return Promise.resolve(want); });
  eq(res.status, 200, "status");
  eq(ran, 1, "run calls");
  eq(await res.json(), want, "body");
});

Deno.test("A5 a non-POST call with the right secret gets 405; the loop does not run", async () => {
  let ran = 0;
  const res = await handle(req(SECRET, "GET"), SECRET, () => { ran++; return Promise.resolve(summary); });
  eq(res.status, 405, "status");
  eq(ran, 0, "run calls");
});

Deno.test("A6 a failing run gives 500 with a fixed body that echoes neither the error nor any secret", async () => {
  const res = await handle(req(SECRET), SECRET, () => Promise.reject(new Error(`connect failed key=${SECRET}`)));
  eq(res.status, 500, "status");
  const body = await res.text();
  eq(body, JSON.stringify({ error: "worker failed" }), "body");
});

// ------------------------------------------------------- R3 (review round 1)

const FAILED_BODY = JSON.stringify({ error: "worker failed" });
const FAKE_SERVICE_KEY = "test-only-fake-service-role-key-u15";

Deno.test("R3a a failing run logs one line with the error message; the body is unchanged", async () => {
  const lines: string[] = [];
  const res = await handle(req(SECRET), SECRET, () => Promise.reject(new Error("claim_jobs failed: timeout")), {
    log: (l) => lines.push(l),
  });
  eq(res.status, 500, "status");
  eq(await res.text(), FAILED_BODY, "body");
  eq(lines.length, 1, "log calls");
  if (!lines[0].includes("claim_jobs failed: timeout")) throw new Error(`message not logged: ${lines[0]}`);
});

Deno.test("R3b the expected secret is redacted from the logged line", async () => {
  const lines: string[] = [];
  const res = await handle(req(SECRET), SECRET, () => Promise.reject(new Error(`connect failed key=${SECRET} again ${SECRET}`)), {
    log: (l) => lines.push(l),
  });
  eq(await res.text(), FAILED_BODY, "body");
  eq(lines.length, 1, "log calls");
  if (lines[0].includes(SECRET)) throw new Error(`secret logged: ${lines[0]}`);
  if (!lines[0].includes("connect failed key=[redacted] again [redacted]")) throw new Error(`not redacted: ${lines[0]}`);
});

Deno.test("R3c each redact value (e.g. the service role key) is redacted from the logged line", async () => {
  const lines: string[] = [];
  const res = await handle(req(SECRET), SECRET, () => Promise.reject(new Error(`bad auth ${FAKE_SERVICE_KEY}`)), {
    log: (l) => lines.push(l),
    redact: [FAKE_SERVICE_KEY],
  });
  eq(await res.text(), FAILED_BODY, "body");
  eq(lines.length, 1, "log calls");
  if (lines[0].includes(FAKE_SERVICE_KEY)) throw new Error(`service key logged: ${lines[0]}`);
  if (!lines[0].includes("bad auth [redacted]")) throw new Error(`not redacted: ${lines[0]}`);
});

Deno.test("R3d with no options the line goes to console.error, once, redacted", async () => {
  const orig = console.error;
  const lines: string[] = [];
  console.error = (...a: unknown[]) => { lines.push(a.map(String).join(" ")); };
  try {
    const res = await handle(req(SECRET), SECRET, () => Promise.reject(new Error(`boom ${SECRET}`)));
    eq(await res.text(), FAILED_BODY, "body");
  } finally {
    console.error = orig;
  }
  eq(lines.length, 1, "console.error calls");
  if (lines[0].includes(SECRET)) throw new Error(`secret logged: ${lines[0]}`);
  if (!lines[0].includes("boom [redacted]")) throw new Error(`message not logged: ${lines[0]}`);
});

// ------------------------------------------------------------ U2.12 job hold

// A fake queue that honours kinds like claim_jobs(p_kinds): a job of a kind
// outside the list is never returned. Records every kinds argument.
function queueDb(queue: Job[]): Fake & { kindsSeen: (string[] | undefined)[]; left: Job[] } {
  const kindsSeen: (string[] | undefined)[] = [];
  const left = [...queue];
  const f = fakeDb([], {
    claimJobs(batch, lease, kinds) {
      f.claimArgs.push([batch, lease]);
      kindsSeen.push(kinds);
      const take = left.filter((j) => kinds === undefined || kinds.includes(j.kind)).slice(0, batch);
      for (const j of take) left.splice(left.indexOf(j), 1);
      return Promise.resolve(take);
    },
  });
  return Object.assign(f, { kindsSeen, left });
}

Deno.test("E3 runWorker passes the handler kinds to claimJobs", async () => {
  const db = queueDb([]);
  const h = () => Promise.resolve();
  await runWorker(db, opts({ renormalize_cve: h, collect_old_files: h }));
  eq(db.kindsSeen.length > 0, true, "claimJobs was called");
  for (const k of db.kindsSeen) eq([...(k ?? ["<undefined>"])].sort(), ["collect_old_files", "renormalize_cve"], "kinds argument");
});

Deno.test("E3 no handlers means an empty kinds list, never undefined (which would claim everything)", async () => {
  const db = queueDb([job(1, "publish_vendor")]);
  await runWorker(db, opts({}));
  eq(db.kindsSeen.length > 0, true, "claimJobs was called");
  for (const k of db.kindsSeen) eq(k, [], "kinds argument");
  eq(db.failed, [], "nothing failed");
});

Deno.test("E4 held jobs are never claimed, failed or completed across many runs", async () => {
  const db = queueDb([job(1, "publish_vendor"), job(2, "publish_signals"), job(3, "renormalize_cve")]);
  const seen: number[] = [];
  const handlers = { renormalize_cve: (j: Job) => { seen.push(j.id); return Promise.resolve(); } };
  for (let i = 0; i < 10; i++) await runWorker(db, opts(handlers));
  eq(seen, [3], "only the handled job ran, once");
  eq(db.failed, [], "no held job was failed");
  eq(db.completed, [3], "no held job was completed");
  eq(db.left.map((j) => j.id), [1, 2], "held jobs are still queued");
});

Deno.test("E5 held jobs at the head of the queue do not stop handled jobs being claimed", async () => {
  const db = queueDb([job(1, "publish_vendor"), job(2, "publish_vendor"), job(3, "renormalize_cve"), job(4, "renormalize_cve")]);
  const s = await runWorker(db, opts({ renormalize_cve: () => Promise.resolve() }, { batch: 2 }));
  eq(s.done, 2, "both handled jobs done");
  eq(db.left.map((j) => j.id), [1, 2], "held jobs untouched");
});

Deno.test("E7 guard: a claimed job of a kind with no handler still fails naming the kind", async () => {
  // A db that ignores kinds (e.g. p_kinds null) must not make the worker complete the job.
  const db = fakeDb([[job(9, "publish_vendor")]]);
  await runWorker(db, opts({ renormalize_cve: () => Promise.resolve() }));
  eq(db.completed, [], "never completed");
  eq(db.failed.length, 1, "failed once");
  if (!db.failed[0].error.includes("publish_vendor")) throw new Error(`error does not name the kind: ${db.failed[0].error}`);
});

// U3.5: one heavy publish job (a product's safe-version table, a large vendor file) can take most of the 2 s CPU
// limit, so the run stops claiming after a job of a stopAfter kind, whether it succeeded or failed.
Deno.test("P1 stopAfter: the run claims nothing more after a job of a listed kind", async () => {
  const ok = () => Promise.resolve();
  const light = fakeDb([[job(1, "publish_index")], [job(2, "publish_safe_versions")], [job(3, "publish_index")]]);
  const s = await runWorker(light, opts({ publish_index: ok, publish_safe_versions: ok }, { batch: 1, stopAfter: ["publish_safe_versions"] }));
  eq(light.completed, [1, 2], "the light job, then the heavy one; job 3 is not claimed");
  eq(light.calls.filter((c) => c === "claim").length, 2, "two claims");
  eq(s, { ...ZERO, claimed: 2, done: 2, purged: 3 }, "summary");

  const failing = fakeDb([[job(4, "publish_vendor")], [job(5, "publish_index")]]);
  await runWorker(failing, opts({ publish_vendor: () => Promise.reject(new Error("boom")), publish_index: ok }, { batch: 1, stopAfter: ["publish_vendor"] }));
  eq([failing.failed.map((f) => f.id), failing.completed], [[4], []], "a failed heavy job also ends the run");

  const none = fakeDb([[job(6, "publish_safe_versions")], [job(7, "publish_safe_versions")]]);
  await runWorker(none, opts({ publish_safe_versions: ok }, { batch: 1 }));
  eq(none.completed, [6, 7], "without stopAfter the run drains as before");
});

// U3.5 review r2: a per-product safe-versions backlog must not hold back the index or another vendor's publish, so
// claimLast kinds are claimed only when no other handled kind is pending.
Deno.test("P2 claimLast: other handled kinds are claimed first; claimLast kinds only when none is pending", async () => {
  const ok = () => Promise.resolve();
  const kindsSeen: string[][] = [];
  const queue = [job(1, "publish_safe_versions"), job(2, "publish_index"), job(3, "publish_safe_versions"), job(4, "publish_vendor")];
  const db = fakeDb([], {
    claimJobs(batch, _lease, kinds) {
      kindsSeen.push([...kinds].sort());
      const i = queue.findIndex((j) => kinds.includes(j.kind));
      return Promise.resolve(i === -1 ? [] : queue.splice(i, 1).slice(0, batch));
    },
  });
  const h = { publish_index: ok, publish_vendor: ok, publish_safe_versions: ok };
  await runWorker(db, opts(h, { batch: 1, claimLast: ["publish_safe_versions"] } as Partial<RunOptions>));
  eq(db.completed, [2, 4, 1, 3], "index and vendor jobs before the older safe-versions jobs");
  eq(kindsSeen[0], ["publish_index", "publish_vendor"], "the first claim leaves the claimLast kinds out");
  eq(kindsSeen.some((k) => canon(k) === canon(["publish_safe_versions"])), true, "a claim for the claimLast kinds alone");

  const none = fakeDb([[job(5, "publish_safe_versions")], [job(6, "publish_index")]]);
  await runWorker(none, opts(h, { batch: 1 }));
  eq(none.completed, [5, 6], "without claimLast the run claims in queue order as before");
});

// ============================================================== U3.7 CONTRACT for loop.ts
//   stopAfter kinds are claimed only as the first job of a run: once any job ran (done or failed) this run, no claim
//   names a stopAfter kind (an empty kinds list is not sent); the run still stops after one (nit 992).
//   RunOptions.claimFirst?: string[]  handled kinds of this list are claimed alone, ahead of every other kind; the
//   other kinds are claimed only when that claim returns none (nit 1012).
//   RunOptions.lock?: RunLock { kinds: string[]; acquire(): Promise<boolean>; release(): Promise<void> }
//   acquire() once per run, before the first claim; false -> no claim names a lock kind this run. release() once in
//   finally iff acquire() returned true, also when a db call throws. An acquire() error propagates; nothing claimed.

Deno.test("P3 a stopAfter (heavy) kind runs only as the first job of a run; after a light job the run never claims it (nit 992)", async () => {
  const ok = () => Promise.resolve();
  const h = { renormalize_cve: ok, publish_vendor: ok };
  const db = queueDb([job(1, "renormalize_cve"), job(2, "publish_vendor"), job(3, "renormalize_cve")]);
  await runWorker(db, opts(h, { batch: 1, stopAfter: ["publish_vendor"] }));
  eq(db.completed, [1, 3], "run 1: the light jobs; the heavy job is not claimed after one ran");
  for (const k of db.kindsSeen.slice(1)) eq((k ?? []).includes("publish_vendor"), false, "no later claim names the heavy kind");
  db.left.push(job(4, "renormalize_cve"));
  await runWorker(db, opts(h, { batch: 1, stopAfter: ["publish_vendor"] }));
  eq(db.completed, [1, 3, 2], "run 2: the heavy job first, then the run stops");
  eq(db.left.map((j) => j.id), [4], "job 4 waits for the next run");
});

Deno.test("P4 claimFirst: renormalize_cve jobs are claimed ahead of older publish jobs (nit 1012)", async () => {
  const ok = () => Promise.resolve();
  const db = queueDb([job(1, "publish_vendor"), job(2, "publish_index"), job(3, "renormalize_cve"), job(4, "renormalize_cve")]);
  await runWorker(db, opts({ publish_vendor: ok, publish_index: ok, renormalize_cve: ok }, { batch: 1, claimFirst: ["renormalize_cve"] } as Partial<RunOptions>));
  eq(db.completed, [3, 4, 1, 2], "renormalize first, then queue order");
  eq(db.kindsSeen[0], ["renormalize_cve"], "the first claim names only the claimFirst kinds");
});

function fakeLock(got: boolean | Error, kinds = ["publish_vendor", "publish_index"]) {
  const l = { kinds, acquired: 0, released: 0,
    acquire() { l.acquired++; return got instanceof Error ? Promise.reject(got) : Promise.resolve(got); },
    release() { l.released++; return Promise.resolve(); } };
  return l;
}

Deno.test("LK5 runWorker with a lock it does not get claims none of the lock's kinds and releases nothing", async () => {
  const ok = () => Promise.resolve();
  const db = queueDb([job(1, "publish_vendor"), job(2, "renormalize_cve")]);
  const lock = fakeLock(false);
  await runWorker(db, opts({ publish_vendor: ok, publish_index: ok, renormalize_cve: ok }, { batch: 1, lock } as Partial<RunOptions>));
  eq(lock.acquired, 1, "acquire once");
  eq(db.completed, [2], "only the renormalize job ran");
  for (const k of db.kindsSeen) eq(k, ["renormalize_cve"], "no claim names a lock kind");
  eq(lock.released, 0, "nothing to release");
});

Deno.test("LK6 runWorker with the lock acquires before the first claim and releases once, also when a db call throws", async () => {
  const ok = () => Promise.resolve();
  const db = queueDb([job(1, "publish_vendor")]);
  const lock = fakeLock(true);
  const order: string[] = [];
  const acq = lock.acquire;
  lock.acquire = () => { order.push("acquire"); return acq(); };
  const claim = db.claimJobs;
  db.claimJobs = (b, l, k) => { order.push("claim"); return claim(b, l, k); };
  await runWorker(db, opts({ publish_vendor: ok }, { batch: 1, lock } as Partial<RunOptions>));
  eq([order[0], lock.released, db.completed], ["acquire", 1, [1]], "acquire first, one release, job done");
  const bad = fakeDb([], { claimJobs: () => Promise.reject(new Error("db down")) });
  const lock2 = fakeLock(true);
  let threw = false;
  try { await runWorker(bad, opts({ publish_vendor: ok }, { lock: lock2 } as Partial<RunOptions>)); } catch { threw = true; }
  eq([threw, lock2.released], [true, 1], "the error propagates and the lock is released");
  const lock3 = fakeLock(new Error("lock rpc down"));
  const db3 = queueDb([job(5, "renormalize_cve")]);
  threw = false;
  try { await runWorker(db3, opts({ renormalize_cve: ok }, { lock: lock3 } as Partial<RunOptions>)); } catch { threw = true; }
  eq([threw, db3.kindsSeen.length, lock3.released], [true, 0, 0], "an acquire error propagates before any claim");
});

Deno.test("LK7 a release error after a drain error does not hide the drain error; after a clean drain it propagates", async () => {
  const ok = () => Promise.resolve();
  const failingRelease = () => {
    const l = fakeLock(true);
    l.release = () => { l.released++; return Promise.reject(new Error("release down")); };
    return l;
  };
  const bad = fakeDb([], { claimJobs: () => Promise.reject(new Error("db down")) });
  const lock = failingRelease();
  let msg = "";
  try { await runWorker(bad, opts({ publish_vendor: ok }, { lock } as Partial<RunOptions>)); } catch (e) { msg = (e as Error).message; }
  eq([msg, lock.released], ["db down", 1], "the drain error is the one thrown; release was tried once");
  const lock2 = failingRelease();
  msg = "";
  try { await runWorker(queueDb([]), opts({ publish_vendor: ok }, { lock: lock2 } as Partial<RunOptions>)); } catch (e) { msg = (e as Error).message; }
  eq([msg, lock2.released], ["release down", 1], "with no drain error the release error propagates");
});
