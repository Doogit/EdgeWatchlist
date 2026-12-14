// U1.5 worker Edge Function (C8). pg_cron calls it through ops.call_function
// with the shared secret; it drains the jobs table in small batches over RPC,
// as service_role. The service role key comes from the function's env and is
// never logged or returned. It claims only the kinds in HANDLERS (claim_jobs
// p_kinds, 0012); every other kind is held until a later unit registers its
// handler. The publish kinds (publish.ts, 0019) are registered since U3.7
// released them (PUBLISH_RELEASED); a run handles them only while it holds the
// publish lock (0022), and claims renormalize_cve ahead of them.
import { createClient } from "npm:@supabase/supabase-js@2";
import { CLI_VERSION } from "../../../packages/cli/src/version.ts";
import { NORMALIZER_VERSION } from "../../../packages/matcher/src/version.ts";
import { SECRET_ENV } from "../_shared/auth.ts";
import { type Catalog, kevCatalogFrom } from "../ingest-cves/parse.ts";
import { handle } from "./handler.ts";
import { BATCH, type Handler, type Job, type JobsDb, LEASE_SECONDS, runWorker } from "./loop.ts";
import {
  CLAIM_FIRST_KINDS,
  CLAIM_LAST_KINDS,
  HEAVY_KINDS,
  type CatalogSource,
  type FileRef,
  type IndexRecord,
  makePublishLock,
  type PublishDb,
  type PublishLockDb,
  registeredPublishHandlers,
  type SafeVersionSource,
  type SignalRow,
  type VendorSource,
} from "./publish.ts";
import { type ApplyArgs, makeRenormalizeHandler } from "./renormalize.ts";
import { makeStorage } from "./storage.ts";

// The anon-check self-test row is a publish_index job. The worker claims
// publish_index once PUBLISH_RELEASED, but the loop leaves a job whose dedup_key starts with
// SELFTEST_PREFIX alone (loop.ts isSelftest), so it is never handled (U1.5
// review R5; publish_test.ts K3).

const BUCKET = "published"; // 0018
// Shown in index.json; the CLI prints an update notice when it is newer than itself (ARCHITECTURE 4.1). It is the
// CLI_VERSION of the source this worker was deployed from, so the worker is redeployed only after that version's
// binaries are released, and again after each release (review r3).
const LATEST_CLI_VERSION = CLI_VERSION;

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
  return { sb, rpc, url, key };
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
  // Stored records on KEV and the attribution rows (0024), so a re-normalise keeps a pulled-in record in scope.
  const { data: kev, error: kevError } = await sb.rpc("catalog_kev", {});
  if (kevError) throw new Error(`catalog_kev failed: ${kevError.message}`);
  return {
    ...kevCatalogFrom(kev),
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

// The publisher's database: one RPC per method (0019), each returning one jsonb value.
function makePublishDb(rpc: Rpc): PublishDb {
  return {
    loadVendor: (slug) => rpc<VendorSource | null>("publish_vendor_source", { p_vendor: slug }),
    loadSignals: () => rpc<SignalRow[]>("publish_signals_source", {}),
    loadCatalog: () => rpc<CatalogSource>("publish_catalog_source", {}),
    loadSafeVersionSource: (product) => rpc<SafeVersionSource | null>("publish_safe_versions_source", { p_product: product }),
    saveSafeVersionRows: (product, rows) => rpc<void>("publish_safe_versions_save", { p_product: product, p_rows: rows }),
    loadSafeVersionRows: () => rpc("publish_safe_versions_rows", {}),
    currentFiles: () => rpc<FileRef[]>("publish_files", {}),
    setCurrentFile: (f, expectedSha256) =>
      rpc<void>("publish_file_set", {
        p_kind: f.kind,
        p_name: f.name,
        p_path: f.path,
        p_sha256: f.sha256,
        p_bytes: f.bytes,
        p_expected_sha256: expectedSha256,
      }),
    nextSeq: async () => Number(await rpc<number | string>("publish_next_seq", {})),
    recordIndex: (r) => rpc<void>("publish_index_record", { p_seq: r.seq, p_at: r.at, p_paths: r.paths }),
    liveIndex: async () => (await rpc<{ live: IndexRecord | null }>("publish_indexes", { p_since: null })).live,
    indexesSince: async (cutoff) => {
      const since = (await rpc<{ since: IndexRecord | null }>("publish_indexes", { p_since: cutoff })).since;
      return since ? [since] : [];
    },
    ingestStatus: () => rpc("publish_ingest_status", {}),
    stampPublished: (logIds, at) => rpc<number>("publish_stamp", { p_log_ids: logIds, p_at: at }),
    queue: (kind, payload, dedupKey) => rpc<void>("publish_queue", { p_kind: kind, p_payload: payload, p_dedup_key: dedupKey }),
  };
}

function makeLockDb(rpc: Rpc): PublishLockDb {
  return {
    tryLock: (holder, ttlSeconds) => rpc<boolean>("publish_lock_try", { p_holder: holder, p_ttl_seconds: ttlSeconds }),
    releaseLock: (holder) => rpc<void>("publish_lock_release", { p_holder: holder }),
  };
}

function makeHandlers(sb: Sb, rpc: Rpc, catalog: Catalog, url: string, key: string): Record<string, Handler> {
  return {
    ...registeredPublishHandlers({
      storage: makeStorage({ url, key, bucket: BUCKET }),
      db: makePublishDb(rpc),
      now: () => new Date(),
      latestCliVersion: LATEST_CLI_VERSION,
    }),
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
  const { sb, rpc, url, key } = makeClient();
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
    handlers: makeHandlers(sb, rpc, catalog, url, key),
    stopAfter: [...HEAVY_KINDS],
    claimLast: [...CLAIM_LAST_KINDS],
    claimFirst: [...CLAIM_FIRST_KINDS],
    // One holder per run (0022 ops.publish_lock): a run that does not get the lock claims no publish kind.
    lock: makePublishLock(makeLockDb(rpc), crypto.randomUUID()),
  });
}

Deno.serve((req) =>
  handle(req, Deno.env.get(SECRET_ENV), run, { redact: [Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""] })
);
