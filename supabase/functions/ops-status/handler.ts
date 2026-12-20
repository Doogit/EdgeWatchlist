// U1.8 ops-status request handler (D-58 dated line 2026-12-03).
// Public by design: verify_jwt = false and no secret. GET only (anything else
// 405, nothing read). Every parameter, header and body is ignored: a request
// costs one single-row read. Any error or missing row gives the fixed 503 body.
// 1.1 (D2, additive): cvelist_data_lag_seconds. 1.2 (U3.7, 0022, additive): held_jobs, oldest_held_at,
// queue_depth, oldest_pending_at, stuck_running_jobs. 1.3 (0024, additive): kev_not_pulled_in_over_24h, a sorted
// list of at most 400 CVE ids, and kev_not_pulled_in_bad_ids, the count of such issues whose cve_id is not a CVE id.
// 1.4 (U7.4, 0027, additive): oldest_unpublished_at, index_last_at, and the open issue counts over 24 hours by kind
// (unparsed_version, vendor_near_miss, invalid_record, invalid_signal, record_fetch_failed, other).
// 1.5 (U7.10, 0028, additive): database_bytes (all databases) and wal_bytes (pg_wal), integers or null.
// 1.6 (U7.3e, 0029, additive): custom_login_roles, non-null integer >= 0 (no role names).
export const SCHEMA_VERSION = "1.6";
export const SNAPSHOT_TABLE = "ops_status";
export const SNAPSHOT_FIELDS = [
  "generated_at",
  "cvelist_last_ok_at",
  "kev_last_ok_at",
  "epss_last_ok_at",
  "alias_reconcile_last_ok_at",
  "failed_jobs",
  "function_failures",
  "unmapped_over_24h",
  "cvelist_data_lag_seconds",
  "held_jobs",
  "oldest_held_at",
  "queue_depth",
  "oldest_pending_at",
  "stuck_running_jobs",
  "kev_not_pulled_in_over_24h",
  "kev_not_pulled_in_bad_ids",
  "oldest_unpublished_at",
  "index_last_at",
  "unparsed_version_over_24h",
  "vendor_near_miss_over_24h",
  "invalid_record_over_24h",
  "invalid_signal_over_24h",
  "record_fetch_failed_over_24h",
  "other_issues_over_24h",
  "database_bytes",
  "wal_bytes",
  "custom_login_roles",
] as const;
export const FAILED_BODY = '{"error":"status unavailable"}';
export type SnapshotField = (typeof SNAPSHOT_FIELDS)[number];
export type Snapshot = Record<SnapshotField, string | number | string[] | null>;
export type ReadSnapshot = () => Promise<Snapshot | null>;
export interface SnapshotClient {
  from(table: string): {
    select(columns: string): {
      eq(column: string, value: number): {
        maybeSingle(): PromiseLike<{ data: Record<string, unknown> | null; error: { message: string } | null }>;
      };
    };
  };
}
export function makeReader(client: SnapshotClient): ReadSnapshot {
  return async () => {
    const { data, error } = await client.from(SNAPSHOT_TABLE).select(SNAPSHOT_FIELDS.join(",")).eq("id", 1).maybeSingle();
    if (error) throw new Error("snapshot read failed");
    return data as Snapshot | null;
  };
}
const H = { "Content-Type": "application/json", "Cache-Control": "no-store" };
export async function handle(req: Request, read: ReadSnapshot, opts: { log?: (l: string) => void } = {}): Promise<Response> {
  if (req.method !== "GET") return new Response('{"error":"method not allowed"}', { status: 405, headers: H });
  try {
    const row = await read();
    if (!row) return new Response(FAILED_BODY, { status: 503, headers: H });
    const out: Record<string, unknown> = { schema_version: SCHEMA_VERSION };
    for (const f of SNAPSHOT_FIELDS) out[f] = row[f];
    return new Response(JSON.stringify(out), { status: 200, headers: H });
  } catch {
    (opts.log ?? console.error)("ops-status: snapshot read failed");
    return new Response(FAILED_BODY, { status: 503, headers: H });
  }
}
