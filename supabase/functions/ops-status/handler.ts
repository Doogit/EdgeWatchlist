// U1.8 ops-status request handler (D-58 dated line 2026-12-03). STUB: the test
// stage pins the interface; handle and makeReader throw "not implemented".
//
// Public by design: verify_jwt = false and no secret. GET only (anything else
// 405, and nothing is read). Every query parameter, header and body is ignored:
// a request costs one single-row read whatever the caller sends. 200 returns
// { schema_version, ...SNAPSHOT_FIELDS } and no other field. A missing row or any
// error returns the fixed 503 body FAILED_BODY with no detail. Pure: the reader
// is injected, so tests need no env, DB or network.

export const SCHEMA_VERSION = "1.0";
export const SNAPSHOT_TABLE = "ops_status";
// The only fields served; a new snapshot column is served only once added here.
export const SNAPSHOT_FIELDS = [
  "generated_at",
  "cvelist_last_ok_at",
  "kev_last_ok_at",
  "epss_last_ok_at",
  "failed_jobs",
  "function_failures",
] as const;
export const FAILED_BODY = '{"error":"status unavailable"}';

export type SnapshotField = (typeof SNAPSHOT_FIELDS)[number];
export type Snapshot = Record<SnapshotField, string | number | null>;

// Reads the one snapshot row; null when there is none. Takes no arguments, so no
// part of a request can reach the query.
export type ReadSnapshot = () => Promise<Snapshot | null>;

// The slice of supabase-js that makeReader uses:
//   from(SNAPSHOT_TABLE).select(SNAPSHOT_FIELDS.join(",")).eq("id", 1).maybeSingle()
export interface SnapshotClient {
  from(table: string): {
    select(columns: string): {
      eq(column: string, value: number): {
        maybeSingle(): PromiseLike<{ data: Record<string, unknown> | null; error: { message: string } | null }>;
      };
    };
  };
}

export function makeReader(_client: SnapshotClient): ReadSnapshot {
  throw new Error("not implemented");
}

export function handle(
  _req: Request,
  _read: ReadSnapshot,
  _opts: { log?: (line: string) => void } = {},
): Promise<Response> {
  throw new Error("not implemented");
}
