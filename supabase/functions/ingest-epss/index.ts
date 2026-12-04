// U1.6 ingest-epss Edge Function entry: wires real Deps (PostgREST RPCs with
// the service-role key, fetch, console). No client library: plain fetch.
// Needs `[functions.ingest-epss] verify_jwt = false` (see 0004_function_auth.sql).
import { SECRET_ENV } from "../_shared/auth.ts";
import { type Db, type EpssApplyArgs, FETCH_TIMEOUT_MS, type FetchResult, handle, MAX_IDS, RPC_TIMEOUT_MS } from "./handler.ts";
import { EPSS_LIMITS } from "./parse.ts";

function env(name: string): string {
  const v = Deno.env.get(name);
  if (!v) throw new Error(`${name} is not set`);
  return v;
}

function restDb(): Db {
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
  const rpc = (name: string, args: Record<string, unknown>) => call(`/rpc/${name}`, { method: "POST", body: JSON.stringify(args) });

  return {
    async start() {
      const r = (await rpc("ingest_epss_start", {})) as { run_id: number; cursor: string | null } | null;
      return r === null ? null : { runId: r.run_id, cursor: r.cursor };
    },
    async heldIds(after, limit) {
      const r = await rpc("ingest_epss_held_ids", { p_after: after, p_limit: limit });
      if (!Array.isArray(r)) throw new Error("ingest_epss_held_ids did not return a list");
      return r as string[];
    },
    apply(a: EpssApplyArgs) {
      return rpc("ingest_epss_apply", {
        p_run_id: a.runId,
        p_cursor_from: a.cursorFrom,
        p_cursor_to: a.cursorTo,
        p_scores: a.scores,
        p_issues: a.issues,
        p_stats: a.stats,
      });
    },
    async skip(runId, stats) {
      await rpc("ingest_signals_skip", { p_source: "epss", p_run_id: runId, p_stats: stats });
    },
    async fail(runId, error, stats) {
      await rpc("ingest_signals_fail", { p_source: "epss", p_run_id: runId, p_error: error, p_stats: stats });
    },
  };
}

// Reads at most maxResponseChars characters of the body, then stops: an
// oversize body comes back as text longer than the cap, which the parser
// rejects. No redirects (a redirect throws), and a timeout on the whole fetch.
async function fetchText(url: string): Promise<FetchResult> {
  const cap = EPSS_LIMITS.maxResponseChars;
  const res = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  const contentType = res.headers.get("content-type");
  if (res.body === null) return { status: res.status, text: "", contentType };
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
      if (text.length > cap) break;
    }
    if (text.length <= cap) text += decoder.decode();
  } finally {
    await reader.cancel().catch(() => {});
  }
  return { status: res.status, text, contentType };
}

Deno.serve((req) =>
  handle(req, {
    secret: Deno.env.get(SECRET_ENV),
    db: restDb(),
    fetchText,
    log: (line) => console.log(line),
    maxIds: MAX_IDS,
    now: () => performance.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  }),
);
