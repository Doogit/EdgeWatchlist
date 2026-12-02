// U1.5 tests for the worker loop and request handler. Offline, no DB, no env.
// Run: deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/worker/
// All secret values below are fake test values.
import { handle } from "./handler.ts";
import { isSelftest, type Job, type JobsDb, type RunOptions, runWorker, type RunSummary } from "./loop.ts";
import { SECRET_HEADER } from "../_shared/auth.ts";

function eq<T>(got: T, want: T, what: string): void {
  const a = JSON.stringify(got);
  const b = JSON.stringify(want);
  if (a !== b) throw new Error(`${what}: expected ${b}, got ${a}`);
}

function job(id: number, kind: string, extra: Partial<Job> = {}): Job {
  return { id, kind, payload: {}, dedup_key: null, attempts: 1, max_attempts: 5, ...extra };
}

interface Fake extends JobsDb {
  calls: string[];
  claimArgs: [number, number][];
  failed: { id: number; error: string; retry: number }[];
  completed: number[];
  purgeArgs: number[];
}

// batches: what successive claimJobs calls return; after that, empty.
function fakeDb(batches: Job[][], over: Partial<JobsDb> = {}): Fake {
  const f: Fake = {
    calls: [],
    claimArgs: [],
    failed: [],
    completed: [],
    purgeArgs: [],
    claimJobs(batch, lease) {
      f.calls.push("claim");
      f.claimArgs.push([batch, lease]);
      return Promise.resolve(batches.shift() ?? []);
    },
    completeJob(id) {
      f.calls.push(`complete:${id}`);
      f.completed.push(id);
      return Promise.resolve(true);
    },
    failJob(id, error, retry) {
      f.calls.push(`fail:${id}`);
      f.failed.push({ id, error, retry });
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
  eq(s, { claimed: 1, done: 1, failed: 0, retried: 0, ignored: 0, purged: 3 } as RunSummary, "summary");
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

// ------------------------------------------------------------------ handler

const SECRET = "test-only-not-a-secret-u15-deno";
const summary: RunSummary = { claimed: 0, done: 0, failed: 0, retried: 0, ignored: 0, purged: 0 };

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
