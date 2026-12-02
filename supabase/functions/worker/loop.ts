// U1.5 worker loop. STUB from the test stage: the types are the contract, every
// function throws. Pure logic: all I/O goes through the injected JobsDb, so it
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
  claimJobs(batch: number, leaseSeconds: number): Promise<Job[]>;
  completeJob(id: number): Promise<boolean>;
  // Returns the new status ("pending" | "failed" | "done") or null if the job was not running.
  failJob(id: number, error: string, retryInSeconds: number): Promise<string | null>;
  purgeDoneJobs(olderThanDays: number): Promise<number>;
}

export type Handler = (job: Job) => Promise<void>;

export interface RunOptions {
  batch: number;
  leaseSeconds: number;
  retrySeconds: number;
  purgeAfterDays: number;
  // Job kind -> handler. No handlers exist yet in U1.5; later units register theirs.
  handlers: Record<string, Handler>;
  // Stop claiming new batches after this many ms (the 150 s wall clock). Default 100000.
  budgetMs?: number;
  // Clock for the budget, injectable in tests. Default Date.now.
  now?: () => number;
}

export interface RunSummary {
  claimed: number; // jobs returned by claimJobs, selftest ones included
  done: number; // handler succeeded and completeJob was called
  failed: number; // failJob returned "failed"
  retried: number; // failJob returned "pending"
  ignored: number; // selftest jobs left alone
  purged: number; // purgeDoneJobs result
}

export const SELFTEST_PREFIX = "anon-check-selftest-";
export const MAX_ERROR_CHARS = 500;

// A job is the reserved selftest job iff its dedup_key starts with
// SELFTEST_PREFIX. The payload is untrusted and never decides this.
export function isSelftest(_job: Job): boolean {
  throw new Error("not implemented");
}

// Purges done jobs once, then claims batches until claimJobs returns none or the
// budget is spent. Selftest jobs are claimed-and-left: no handler, no
// completeJob, no failJob; the lease expires and claim_jobs fails them (their
// max_attempts is 1). A kind with no handler is failed with an error naming
// the kind, never marked done. A handler that throws fails only its own job,
// with the error message (cut to MAX_ERROR_CHARS), never the payload. A DB
// error from any db call propagates (never swallowed).
export function runWorker(_db: JobsDb, _opts: RunOptions): Promise<RunSummary> {
  throw new Error("not implemented");
}
