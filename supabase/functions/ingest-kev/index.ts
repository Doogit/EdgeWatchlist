// U1.6 ingest-kev Edge Function entry: wires real Deps (PostgREST RPCs with
// the service-role key, fetch, console). No client library: plain fetch.
// Needs `[functions.ingest-kev] verify_jwt = false` (see 0004_function_auth.sql).
import { SECRET_ENV } from "../_shared/auth.ts";
import { readCapped } from "../ingest-cves/fetch.ts";
import { LIMITS } from "../ingest-cves/parse.ts";
import { FETCH_TIMEOUT_MS, type FetchResult, handle, MAX_PULL_INS, PULL_TEXT_CHARS, RPC_TIMEOUT_MS } from "./handler.ts";
import { KEV_LIMITS, KEV_URL } from "./parse.ts";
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

// Stops reading within one chunk past the cap (readCapped): an oversize body
// comes back as text longer than the cap, which the parser rejects. No
// redirects (a redirect throws), and a timeout on the whole fetch.
async function fetchText(url: string): Promise<FetchResult> {
  const cap = url === KEV_URL ? KEV_LIMITS.maxFeedChars : LIMITS.maxRecordChars;
  const res = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  return { status: res.status, text: await readCapped(res, cap), contentType: res.headers.get("content-type") };
}

Deno.serve((req) =>
  handle(req, {
    secret: Deno.env.get(SECRET_ENV),
    db: restDb(call), // per request, so kevRev never comes from an earlier invocation
    fetchText,
    log: (line) => console.log(line),
    maxPullIns: MAX_PULL_INS,
    pullTextChars: PULL_TEXT_CHARS,
    now: () => performance.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  }),
);
