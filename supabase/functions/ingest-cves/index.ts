// U1.4 ingest-cves Edge Function entry: wires real Deps (PostgREST RPCs with
// the service-role key, fetch, console). No client library: plain fetch.
// Needs `[functions.ingest-cves] verify_jwt = false` (see 0004_function_auth.sql).
import { SECRET_ENV } from "../_shared/auth.ts";
import { fetchCapped } from "./fetch.ts";
import {
  BATCH_START_DEADLINE_MS,
  BATCH_TEXT_CHARS,
  CPU_BUDGET_MS,
  FETCH_TIMEOUT_MS,
  handle,
  MAX_FETCHED_PER_INVOCATION,
  MAX_ITEMS,
  RPC_TIMEOUT_MS,
} from "./handler.ts";
import { restDb } from "./rest_db.ts";

function env(name: string): string {
  const v = Deno.env.get(name);
  if (!v) throw new Error(`${name} is not set`);
  return v;
}

// Read on first use, so a call without the secret is rejected before the env is touched.
async function call(path: string, init: RequestInit = {}): Promise<unknown> {
  const base = `${env("SUPABASE_URL").replace(/\/+$/, "")}/rest/v1`;
  const key = env("SUPABASE_SERVICE_ROLE_KEY");
  const headers: Record<string, string> = { apikey: key, "Content-Type": "application/json" };
  // A legacy service_role JWT also goes in Authorization; a new sb_secret_ key must not.
  if (key.split(".").length === 3) headers.Authorization = `Bearer ${key}`;
  const res = await fetch(`${base}${path}`, { ...init, headers, signal: AbortSignal.timeout(RPC_TIMEOUT_MS) });
  const text = await res.text();
  if (!res.ok) {
    // PostgREST's error body names the SQLSTATE and message; it never holds the key.
    throw new Error(`${path.split("?")[0]} returned HTTP ${res.status}: ${text.slice(0, 1000)}`);
  }
  return text === "" ? null : JSON.parse(text);
}

// Stops reading within one chunk past the URL's cap (fetch.ts).
function fetchText(url: string): Promise<{ status: number; text: string }> {
  return fetchCapped(url, FETCH_TIMEOUT_MS);
}

Deno.serve((req) =>
  handle(req, {
    secret: Deno.env.get(SECRET_ENV),
    db: restDb(call), // per request, so kevRev never comes from an earlier invocation
    fetchText,
    log: (line) => console.log(line),
    maxItems: MAX_ITEMS,
    batchStartMs: BATCH_START_DEADLINE_MS,
    cpuBudgetMs: CPU_BUDGET_MS,
    maxFetched: MAX_FETCHED_PER_INVOCATION,
    batchTextChars: BATCH_TEXT_CHARS,
    now: () => performance.now(),
    wallNow: () => Date.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  }),
);
