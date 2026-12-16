// U1.5 worker loop. Pure logic: all I/O goes through the injected JobsDb, so it
// runs in Deno tests with a fake and no stack.

export interface Job {
  id: number;
  kind: string;
  payload: unknown;
  dedup_key: string | null;
  attempts: number;
  max_attempts: number;
}

// Thin wrapper over the RPCs claim_jobs, complete_job, fail_job, purge_done_jobs.
export interface JobsDb {
  // kinds: claim only jobs of these kinds (claim_jobs p_kinds, required: there is no "any kind").
  claimJobs(batch: number, leaseSeconds: number, kinds: string[]): Promise<Job[]>;
  // attempts is the ownership token from claimJobs (job.attempts). false: not running or stale owner.
  completeJob(id: number, attempts: number): Promise<boolean>;
  // Returns the new status ("pending" | "failed" | "done") or null if the job was not running or the token is stale.
  failJob(id: number, attempts: number, error: string, retryInSeconds: number): Promise<string | null>;
  purgeDoneJobs(olderThanDays: number): Promise<number>;
}

export type Handler = (job: Job) => Promise<void>;

// Shipped settings (index.ts passes them; loop_test.ts pins them).
// One job per claim: a budget cutoff mid-batch would otherwise leave claimed jobs to expire.
export const BATCH = 1;
// Longer than the 400 s Edge Function wall clock of the Pro plan, so a lease cannot expire
// while the invocation that holds it is still alive (review round 2, S1). Invariant:
// lease > wall clock, and the publish lock TTL >= lease. A crashed run's job is taken
// over once the lease passes, 420 s after the claim.
export const LEASE_SECONDS = 420;
// At most this many jobs are claimed per run, so a backlog cannot pass the
// 2 s CPU limit (review r3 A1). The wall budget alone allows hundreds of jobs.
// Measured (2026-12-05, local Deno) for one renormalize_cve job's synchronous
// work (JSON.parse of the stored raw, JSON.stringify, parseRecord with its
// entry hashes, the RPC body): at most 1.2 ms for the largest real fixture
// (22 KB, GC outliers to 9 ms), 41 ms median for a synthetic 1 MiB record.
// A stored raw record can be up to 4 MiB (the 1 MiB limit applies only to
// the minified CNA container); the largest real one (2.3 MB) measured 63 to
// 74 ms locally (2026-12-11). Such records are rare, so the allowance is
// per typical job: 50 jobs at 15 ms each (parse, outliers and three
// supabase-js requests) is 750 ms. 50 a minute drains 3,000 CVEs an hour.
export const MAX_JOBS_PER_RUN = 50;

export interface RunOptions {
  batch: number;
  leaseSeconds: number;
  retrySeconds: number;
  purgeAfterDays: number;
  // Job kind -> handler. No handlers exist yet in U1.5; later units register theirs.
  handlers: Record<string, Handler>;
  // Stop claiming new batches after this many ms. Default 100000.
  // It stops claiming only: a handler in progress is bounded by the 400 s Pro wall clock, which the lease outlasts.
  budgetMs?: number;
  // Stop claiming once this many jobs were claimed in the run. Default MAX_JOBS_PER_RUN.
  maxJobs?: number;
  // Clock for the budget, injectable in tests. Default Date.now.
  now?: () => number;
  // After a job of one of these kinds is handled (done or failed), claim nothing more this run: one such job can
  // take most of the 2 s CPU limit on its own (U3.5). They are also claimed only as the first job of a run: once
  // any job ran, no claim names them (U3.7, nit 992). Default none.
  stopAfter?: string[];
  // Kinds claimed only when no other handled kind is pending, so a backlog of them (one per run with stopAfter)
  // does not hold back the jobs queued after it (U3.5 review r2). Default none: one claim in queue order.
  claimLast?: string[];
  // Kinds claimed alone, ahead of every other kind; the others are claimed only when that claim returns none
  // (U3.7, nit 1012: a re-normalisation drain runs before the publish jobs). Default none.
  claimFirst?: string[];
  // A run-level lock over some kinds (U3.7, the publish lock). Acquired once before the first claim; when it is
  // not got, no claim names its kinds this run. Released in finally iff acquired. Default none.
  lock?: RunLock;
}

export interface RunLock {
  kinds: readonly string[];
  acquire(): Promise<boolean>;
  release(): Promise<void>;
}

export interface RunSummary {
  claimed: number; // jobs returned by claimJobs, selftest ones included
  done: number; // handler succeeded and completeJob was called
  failed: number; // failJob returned "failed"
  retried: number; // failJob returned "pending"
  ignored: number; // selftest jobs left alone
  purged: number; // purgeDoneJobs result
  lost: number; // completeJob returned false or failJob returned null (stale owner or not running)
  superseded: number; // failJob returned "done" (a pending twin exists)
  unstarted: number; // claimed but not started: budget ran out mid-batch
  // claimed = done + failed + retried + ignored + lost + superseded + unstarted
}

export const SELFTEST_PREFIX = "anon-check-selftest-";
export const MAX_ERROR_CHARS = 500;

// A job is the reserved selftest job iff its dedup_key starts with
// SELFTEST_PREFIX. The payload is untrusted and never decides this.
export function isSelftest(job: Job): boolean {
  return typeof job.dedup_key === "string" && job.dedup_key.startsWith(SELFTEST_PREFIX);
}

function errorText(e: unknown): string {
  const text = e instanceof Error ? e.message : String(e);
  return text.slice(0, MAX_ERROR_CHARS);
}

// Purges done jobs once, then claims batches of the handled kinds until
// claimJobs returns none, the budget is spent or maxJobs were claimed. Selftest jobs are claimed-and-left: no handler, no
// completeJob, no failJob; the lease expires and claim_jobs fails them (their
// max_attempts is 1). A kind with no handler is failed with an error naming
// the kind, never marked done. A handler that throws fails only its own job,
// with the error message (cut to MAX_ERROR_CHARS), never the payload. A DB
// error from any db call propagates (never swallowed).
export async function runWorker(db: JobsDb, opts: RunOptions): Promise<RunSummary> {
  const now = opts.now ?? Date.now;
  const budgetMs = opts.budgetMs ?? 100_000;
  const start = now();
  const s: RunSummary = { claimed: 0, done: 0, failed: 0, retried: 0, ignored: 0, purged: 0,
    lost: 0,
    superseded: 0,
    unstarted: 0,
  };

  // An acquire error propagates before anything is claimed.
  const locked = opts.lock ? await opts.lock.acquire() : false;
  try {
    await drain(db, opts, s, now, budgetMs, start, locked);
  } catch (e) {
    // The drain error is the one reported. A release error here is dropped: the lock still expires by its time
    // to live, and the cause of the run's failure is what the log must name.
    if (locked) await opts.lock?.release().catch(() => {});
    throw e;
  }
  if (locked) await opts.lock?.release();
  return s;
}

async function drain(
  db: JobsDb,
  opts: RunOptions,
  s: RunSummary,
  now: () => number,
  budgetMs: number,
  start: number,
  locked: boolean,
): Promise<void> {
  s.purged = await db.purgeDoneJobs(opts.purgeAfterDays);

  // Only the kinds with a handler are claimed; the rest are held (claim_jobs
  // p_kinds). No handlers means an empty list, which claims nothing. Without
  // the lock, its kinds are held for this run too.
  const lockKinds = new Set(opts.lock && !locked ? opts.lock.kinds : []);
  const kinds = Object.keys(opts.handlers).filter((k) => !lockKinds.has(k));

  const maxJobs = opts.maxJobs ?? MAX_JOBS_PER_RUN;
  const stopAfter = new Set(opts.stopAfter ?? []);
  const firstSet = new Set(opts.claimFirst ?? []);
  const lastSet = new Set(opts.claimLast ?? []);
  // Claim tiers in order: claimFirst kinds, the rest, claimLast kinds. A tier is claimed only when every tier
  // before it returned none.
  const tiers = [
    kinds.filter((k) => firstSet.has(k)),
    kinds.filter((k) => !firstSet.has(k) && !lastSet.has(k)),
    kinds.filter((k) => !firstSet.has(k) && lastSet.has(k)),
  ];
  let ran = false; // a job ran this run: stopAfter kinds are no longer claimed
  let stop = false;

  while (!stop && now() - start < budgetMs && s.claimed < maxJobs) {
    const n = Math.min(opts.batch, maxJobs - s.claimed);
    const open = tiers.map((t) => (ran ? t.filter((k) => !stopAfter.has(k)) : t)).filter((t) => t.length > 0);
    let jobs: Job[] = [];
    if (open.length === 0) {
      // No kind to claim. Before any job ran this is "no handlers": one claim with the empty list, which claims
      // nothing (never undefined, which would claim everything). After a job ran, no empty claim is sent.
      if (!ran) jobs = await db.claimJobs(n, opts.leaseSeconds, kinds);
    } else {
      for (const t of open) {
        jobs = await db.claimJobs(n, opts.leaseSeconds, t);
        if (jobs.length > 0) break;
      }
    }
    if (jobs.length === 0) break;
    s.claimed += jobs.length;
    for (const job of jobs) {
      // Budget is checked before each job; unstarted jobs are left untouched
      // and their lease expires.
      if (now() - start >= budgetMs) {
        s.unstarted++;
        continue;
      }
      if (isSelftest(job)) {
        s.ignored++;
        continue;
      }
      const handler = Object.hasOwn(opts.handlers, job.kind) ? opts.handlers[job.kind] : undefined;
      let error: string | null = null;
      if (!handler) {
        error = `no handler for job kind ${job.kind}`.slice(0, MAX_ERROR_CHARS);
      } else {
        try {
          await handler(job);
        } catch (e) {
          error = errorText(e);
        }
        if (stopAfter.has(job.kind)) stop = true;
      }
      ran = true;
      if (error === null) {
        if (await db.completeJob(job.id, job.attempts)) s.done++;
        else s.lost++;
      } else {
        const status = await db.failJob(job.id, job.attempts, error, opts.retrySeconds);
        if (status === "failed") s.failed++;
        else if (status === "pending") s.retried++;
        else if (status === "done") s.superseded++;
        else s.lost++;
      }
    }
  }
}
