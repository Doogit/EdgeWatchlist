// U1.5 worker Edge Function (C8). pg_cron calls it through ops.call_function
// with the shared secret; it drains the jobs table in small batches over RPC,
// as service_role. The service role key comes from the function's env and is
// never logged or returned. It claims only the kinds in HANDLERS (claim_jobs
// p_kinds, 0012); every other kind is held until a later unit registers its
// handler.
import { createClient } from "npm:@supabase/supabase-js@2";
import { NORMALIZER_VERSION } from "../../../packages/matcher/src/version.ts";
import { SECRET_ENV } from "../_shared/auth.ts";
import type { Catalog } from "../ingest-cves/parse.ts";
import { handle } from "./handler.ts";
import { BATCH, type Handler, type Job, type JobsDb, LEASE_SECONDS, runWorker } from "./loop.ts";
import { type ApplyArgs, makeRenormalizeHandler } from "./renormalize.ts";

// The anon-check self-test row is a publish_index job, which this worker never
// claims, so a running schedule cannot take it (U1.5 review R5).

const RETRY_SECONDS = 300;
const PURGE_AFTER_DAYS = 7;
// renormalize_cve jobs queued per run (queue_renormalize p_limit). One set-based
// RPC; the jobs themselves are drained one per claim, at most MAX_JOBS_PER_RUN
// (loop.ts, the CPU cap) within the wall budget.
const RENORMALIZE_QUEUE_LIMIT = 200;
const CATALOG_ROW_LIMIT = 1000; // PostgREST max_rows; a full page may be truncated

type Rpc = <T>(fn: string, args: Record<string, unknown>) => Promise<T>;

function makeClient() {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !key) throw new Error("Supabase env is not configured");
  const sb = createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });

  // Error messages from PostgREST carry no key; only message text is rethrown.
  const rpc: Rpc = async <T>(fn: string, args: Record<string, unknown>): Promise<T> => {
    const { data, error } = await sb.rpc(fn, args);
    if (error) throw new Error(`${fn} failed: ${error.message}`);
    return data as T;
  };
  return { sb, rpc };
}

function makeDb(rpc: Rpc): JobsDb {
  return {
    async claimJobs(batch, leaseSeconds, kinds) {
      const rows = await rpc<Job[] | null>("claim_jobs", {
        p_batch: batch,
        p_lease: `${leaseSeconds} seconds`,
        p_kinds: kinds,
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

type Sb = ReturnType<typeof makeClient>["sb"];

// Same shape as ingest-cves' catalog (index.ts). Read once per run, before any
// job is claimed: a failed read fails the run, not every job (review r2 C2).
async function readCatalog(sb: Sb): Promise<Catalog> {
  async function rows(table: string, select: string, filter?: [string, string]): Promise<Record<string, unknown>[]> {
    let q = sb.from(table).select(select).order("id");
    if (filter) q = q.eq(filter[0], filter[1]);
    const { data, error } = await q;
    if (error) throw new Error(`${table} read failed: ${error.message}`);
    const r = (data ?? []) as unknown as Record<string, unknown>[];
    if (r.length >= CATALOG_ROW_LIMIT) throw new Error(`${table} may be truncated at ${r.length} rows`);
    return r;
  }

  const vendors = await rows("vendors", "id,slug,name,own_filers,own_filer_org_ids");
  const partial = await rows("products", "id", ["partial_exact_lists", "true"]);
  const aliases = await rows("product_aliases", "vendor_id,vendor_string,product_string,product_id,out_of_scope_reason", [
    "source",
    "cna",
  ]);
  return {
    vendors: vendors.map((v) => ({
      id: v.id as number,
      slug: v.slug as string,
      name: v.name as string,
      vendorStrings: [...new Set(aliases.filter((a) => a.vendor_id === v.id).map((a) => a.vendor_string as string))],
      ownFilers: v.own_filers as string[],
      ownFilerOrgIds: v.own_filer_org_ids as string[],
    })),
    aliases: aliases.map((a) => ({
      vendorId: a.vendor_id as number,
      vendorString: a.vendor_string as string,
      productString: a.product_string as string,
      productId: (a.product_id as number | null) ?? null,
      outOfScope: a.out_of_scope_reason !== null,
    })),
    partialListProductIds: partial.map((p) => p.id as number),
  };
}

function makeHandlers(sb: Sb, rpc: Rpc, catalog: Catalog): Record<string, Handler> {
  return {
    renormalize_cve: makeRenormalizeHandler({
      version: NORMALIZER_VERSION,
      catalog,
      async loadRecord(cveId) {
        const { data, error } = await sb.from("cve_records").select("raw,raw_sha256").eq("cve_id", cveId).maybeSingle();
        if (error) throw new Error(`cve_records read failed: ${error.message}`);
        if (data === null) return null;
        const d = data as { raw: unknown; raw_sha256: string };
        return { raw: d.raw, rawSha256: d.raw_sha256 };
      },
      apply: (a: ApplyArgs) =>
        rpc<number>("renormalize_cve_apply", {
          p_job_id: a.jobId,
          p_attempts: a.attempts,
          p_cve_id: a.cveId,
          p_version: a.version,
          p_raw_sha256: a.rawSha256,
          p_entries: a.entries,
          p_issues: a.issues,
        }),
    }),
  };
}

async function run() {
  const { sb, rpc } = makeClient();
  // Queue stale entries for this worker's normalizer version first; a later run
  // queues the rest (resumable, never for entries newer than this version).
  await rpc<number>("queue_renormalize", { p_version: NORMALIZER_VERSION, p_limit: RENORMALIZE_QUEUE_LIMIT });
  // Throws before any claim if the catalog cannot be read (review r2 C2).
  const catalog = await readCatalog(sb);
  return runWorker(makeDb(rpc), {
    batch: BATCH,
    leaseSeconds: LEASE_SECONDS,
    retrySeconds: RETRY_SECONDS,
    purgeAfterDays: PURGE_AFTER_DAYS,
    handlers: makeHandlers(sb, rpc, catalog),
  });
}

Deno.serve((req) =>
  handle(req, Deno.env.get(SECRET_ENV), run, { redact: [Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""] })
);
