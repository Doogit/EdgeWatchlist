// U1.8 daily ops check (D-44, D-58 dated line 2026-12-03). STUB: the test stage
// pins the interface; every function throws "not implemented".
//
// Reads the `ops-status` Edge Function with no credential at all (it is public,
// verify_jwt = false) and exits 1 when any rule fails, so GitHub emails the
// owner. The request is the D-44 keepalive.
//
//   SUPABASE_URL=https://<ref>.supabase.co npx tsx ops-check.ts   (ops-check.yml)
//
// The status body is untrusted input: size-limited, parsed, type-checked field by
// field; unknown fields are ignored. Text from the response is never interpreted
// and reaches the log only through sanitize().
//
// Later units (U2.1, U3.11, U7.4) each add one row to RULES and, if they need a
// new snapshot field, one optional field to OpsStatus.
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

// Bodies larger than this fail closed without being parsed.
export const MAX_BODY_BYTES = 16 * 1024;
// A fetch that takes longer fails closed (status missing).
export const FETCH_TIMEOUT_MS = 15_000;
// The snapshot is refreshed every 5 minutes by pg_cron; older than this is stale.
export const STALE_AFTER_MS = 30 * 60 * 1000;
// generated_at may be ahead of the runner's clock by at most this much.
export const FUTURE_SKEW_MS = 5 * 60 * 1000;
// D-44: alert when cvelist ingestion is more than 2 hours behind.
export const CVELIST_MAX_LAG_MS = 2 * 60 * 60 * 1000;
// Longest excerpt of response text that may reach the log.
export const MAX_EXCERPT = 200;

// The validated status. Timestamps are kept as the ISO strings received.
export interface OpsStatus {
  schema_version: string; // major must be 1
  generated_at: string;
  cvelist_last_ok_at: string | null;
  kev_last_ok_at: string | null;
  epss_last_ok_at: string | null;
  failed_jobs: number; // non-negative integer
  function_failures: number; // non-negative integer
}

export type ParseResult = { ok: true; status: OpsStatus } | { ok: false; problems: string[] };

// One row per check. `check` returns null when healthy, else a one-line reason.
export interface Rule {
  id: string;
  check: (s: OpsStatus, now: Date) => string | null;
}

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

export type FetchResult = { ok: true; body: string } | { ok: false; reason: string };

export interface RunDeps {
  supabaseUrl: string | undefined;
  fetch: FetchLike;
  now: () => Date;
  log: (line: string) => void;
  timeoutMs?: number;
}

// Order matters only for output; every rule runs. Rule ids:
//   snapshot-fresh      generated_at older than STALE_AFTER_MS or more than FUTURE_SKEW_MS ahead
//   cvelist-lag         cvelist_last_ok_at null or older than CVELIST_MAX_LAG_MS
//   failed-jobs         failed_jobs > 0
//   function-failures   function_failures > 0
export const RULES: Rule[] = [];

// <SUPABASE_URL>/functions/v1/ops-status; throws on a missing or non-https URL.
export function statusUrl(_supabaseUrl: string | undefined): string {
  throw new Error("not implemented");
}

// Strips control and escape characters (newlines included), and cuts to max chars.
export function sanitize(_text: string, _max: number = MAX_EXCERPT): string {
  throw new Error("not implemented");
}

// GET with no credential, no redirects, a timeout; non-2xx, network error,
// timeout and an oversized body are { ok: false }.
export async function fetchStatus(_url: string, _fetch: FetchLike, _timeoutMs: number = FETCH_TIMEOUT_MS): Promise<FetchResult> {
  throw new Error("not implemented");
}

export function parseStatus(_body: string): ParseResult {
  throw new Error("not implemented");
}

// The reasons of every failing rule, prefixed with the rule id ("<id>: <reason>").
export function evaluate(_s: OpsStatus, _now: Date, _rules: Rule[] = RULES): string[] {
  throw new Error("not implemented");
}

// Returns the exit code: 0 healthy, 1 anything failed. Logs "ok ..." or one
// "FAIL <id>: <reason>" line per failure.
export async function runOpsCheck(_deps: RunDeps): Promise<number> {
  throw new Error("not implemented");
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  runOpsCheck({
    supabaseUrl: process.env.SUPABASE_URL,
    fetch: (url, init) => fetch(url, init),
    now: () => new Date(),
    log: (line) => console.log(line),
  }).then(
    (code) => process.exit(code),
    () => process.exit(1),
  );
}
