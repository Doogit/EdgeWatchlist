// ingest-kev's Db over PostgREST (index.ts builds `call` with the service-role key). Apart from index.ts, which
// calls Deno.serve at load, so the RPC bodies can be tested (rest_db_test.ts).
import type { Call } from "../ingest-cves/rest_db.ts";
import { type Catalog, catalogFromRows } from "../ingest-cves/parse.ts";
import type { Db, KevApplyArgs } from "./handler.ts";

const CATALOG_ROW_LIMIT = 1000; // PostgREST max_rows; a full page may be truncated

export function restDb(call: Call): Db {
  const rpc = (name: string, args: Record<string, unknown>) => call(`/rpc/${name}`, { method: "POST", body: JSON.stringify(args) });

  async function rows(path: string): Promise<Record<string, unknown>[]> {
    const r = await call(path);
    if (!Array.isArray(r)) throw new Error(`${path.split("?")[0]} did not return rows`);
    if (r.length >= CATALOG_ROW_LIMIT) throw new Error(`${path.split("?")[0]} may be truncated at ${r.length} rows`);
    return r;
  }

  let kevRev: string | undefined; // catalog_kev()'s rev, from the last catalog read
  return {
    async start() {
      const r = (await rpc("ingest_kev_start", {})) as { run_id: number; cursor: string | null } | null;
      return r === null ? null : { runId: r.run_id, cursor: r.cursor };
    },
    async catalog(): Promise<Catalog> {
      // In parallel: the two reads cost one RPC timeout, not two (time budget in handler.ts).
      const [vendors, aliases, partial, kev] = await Promise.all([
        rows("/vendors?select=id,slug,name,own_filers,own_filer_org_ids&order=id"),
        rows("/product_aliases?select=vendor_id,vendor_string,product_string,product_id,out_of_scope_reason&source=eq.cna&order=id"),
        rows("/products?select=id&partial_exact_lists=is.true&order=id"),
        rpc("catalog_kev", {}),
      ]);
      // The attribution rows (0024); the handler replaces kevIds with the feed's ids.
      const cat = catalogFromRows({ vendors, aliases, partial, kev });
      kevRev = cat.kevRev;
      return cat;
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
        // As ingest-cves: the database refuses the batch (40001) if a seed changed the attribution rows the
        // pulled-in records were parsed with (0024).
        p_stats: kevRev === undefined ? a.stats : { ...a.stats, kev_rev: kevRev },
        p_keep: a.keep,
      });
    },
    async fail(runId, error, stats) {
      await rpc("ingest_signals_fail", { p_source: "kev", p_run_id: runId, p_error: error, p_stats: stats });
    },
  };
}
