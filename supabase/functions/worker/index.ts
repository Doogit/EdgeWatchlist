// U1.5 worker Edge Function (C8). pg_cron calls it through ops.call_function
// with the shared secret; it drains the jobs table in small batches over RPC,
// as service_role. The service role key comes from the function's env and is
// never logged or returned. No job kinds have handlers yet: later units
// register theirs in HANDLERS.
import { createClient } from "npm:@supabase/supabase-js@2";
import { SECRET_ENV } from "../_shared/auth.ts";
import { handle } from "./handler.ts";
import { type Handler, type Job, type JobsDb, runWorker } from "./loop.ts";

// Note for the unit that registers the worker schedule: once a schedule exists
// the worker can claim the anon-check self-test row first. That unit must either
// pause the schedule while anon-check runs or make anon-check tolerate it.
const HANDLERS: Record<string, Handler> = {};

// One job per claim: a budget cutoff mid-batch would otherwise leave claimed jobs to expire.
const BATCH = 1;
const LEASE_SECONDS = 120;
const RETRY_SECONDS = 300;
const PURGE_AFTER_DAYS = 7;

function makeDb(): JobsDb {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !key) throw new Error("Supabase env is not configured");
  const sb = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });

  // Error messages from PostgREST carry no key; only message text is rethrown.
  async function rpc<T>(fn: string, args: Record<string, unknown>): Promise<T> {
    const { data, error } = await sb.rpc(fn, args);
    if (error) throw new Error(`${fn} failed: ${error.message}`);
    return data as T;
  }

  return {
    async claimJobs(batch, leaseSeconds) {
      const rows = await rpc<Job[] | null>("claim_jobs", {
        p_batch: batch,
        p_lease: `${leaseSeconds} seconds`,
      });
      return rows ?? [];
    },
    completeJob: (id, attempts) => rpc<boolean>("complete_job", { p_id: id, p_attempts: attempts }),
    failJob: (id, attempts, error, retryInSeconds) =>
      rpc<string | null>("fail_job", {
        p_id: id,
        p_attempts: attempts,
        p_error: error,
        p_retry_in: `${retryInSeconds} seconds`,
      }),
    purgeDoneJobs: (days) => rpc<number>("purge_done_jobs", { p_older_than: `${days} days` }),
  };
}

Deno.serve((req) =>
  handle(
    req,
    Deno.env.get(SECRET_ENV),
    () =>
      runWorker(makeDb(), {
        batch: BATCH,
        leaseSeconds: LEASE_SECONDS,
        retrySeconds: RETRY_SECONDS,
        purgeAfterDays: PURGE_AFTER_DAYS,
        handlers: HANDLERS,
      }),
    { redact: [Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""] },
  )
);
