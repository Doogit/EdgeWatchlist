// U1.6 ingest-kev Edge Function entry: wires real Deps (PostgREST RPCs with
// the service-role key, fetch, console). No client library: plain fetch.
// Needs `[functions.ingest-kev] verify_jwt = false` (see 0004_function_auth.sql).
import { SECRET_ENV } from "../_shared/auth.ts";
import { type Catalog, LIMITS } from "../ingest-cves/parse.ts";
import { type Db, FETCH_TIMEOUT_MS, type FetchResult, handle, type KevApplyArgs, MAX_PULL_INS, RPC_TIMEOUT_MS } from "./handler.ts";
import { KEV_LIMITS, KEV_URL } from "./parse.ts";

const CATALOG_ROW_LIMIT = 1000; // PostgREST max_rows; a full page may be truncated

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

  async function rows(path: string): Promise<Record<string, unknown>[]> {
    const r = await call(path);
    if (!Array.isArray(r)) throw new Error(`${path.split("?")[0]} did not return rows`);
    if (r.length >= CATALOG_ROW_LIMIT) throw new Error(`${path.split("?")[0]} may be truncated at ${r.length} rows`);
    return r;
  }

  return {
    async start() {
      const r = (await rpc("ingest_kev_start", {})) as { run_id: number; cursor: string | null } | null;
      return r === null ? null : { runId: r.run_id, cursor: r.cursor };
    },
    async catalog(): Promise<Catalog> {
      // In parallel: the two reads cost one RPC timeout, not two (time budget in handler.ts).
      const [vendors, aliases, partial] = await Promise.all([
        rows("/vendors?select=id,slug,name,own_filers,own_filer_org_ids&order=id"),
        rows("/product_aliases?select=vendor_id,vendor_string,product_string,product_id,out_of_scope_reason&source=eq.cna&order=id"),
        rows("/products?select=id&partial_exact_lists=is.true&order=id"),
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
    },
    async held(cveIds) {
      const r = await rpc("ingest_kev_held", { p_cve_ids: cveIds });
      if (!Array.isArray(r)) throw new Error("ingest_kev_held did not return rows");
      return r as { cve_id: string; in_scope: string | null; tried?: boolean; flaky_at?: string }[];
    },
    apply(a: KevApplyArgs) {
      return rpc("ingest_kev_apply", {
        p_run_id: a.runId,
        p_cursor_from: a.cursorFrom,
        p_cursor_to: a.cursorTo,
        p_entries: a.entries,
        p_pulled: a.pulled,
        p_issues: a.issues,
        p_stats: a.stats,
        p_keep: a.keep,
      });
    },
    async fail(runId, error, stats) {
      await rpc("ingest_signals_fail", { p_source: "kev", p_run_id: runId, p_error: error, p_stats: stats });
    },
  };
}

// Reads at most capChars characters of the body, then stops: an oversize body
// comes back as text longer than the cap, which the parser rejects. No
// redirects (a redirect throws), and a timeout on the whole fetch.
async function fetchText(url: string): Promise<FetchResult> {
  const cap = url === KEV_URL ? KEV_LIMITS.maxFeedChars : LIMITS.maxRecordChars;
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
    maxPullIns: MAX_PULL_INS,
    now: () => performance.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  }),
);
