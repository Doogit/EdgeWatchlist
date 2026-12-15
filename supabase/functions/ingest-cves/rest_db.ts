// ingest-cves' Db over PostgREST (index.ts builds `call` with the service-role key). Apart from index.ts, which
// calls Deno.serve at load, so the RPC bodies can be tested (rest_db_test.ts).
import type { ApplyArgs, Db } from "./handler.ts";
import { type Catalog, catalogFromRows } from "./parse.ts";

const CATALOG_ROW_LIMIT = 1000; // PostgREST max_rows; a full page may be truncated

/** One PostgREST request: the path under /rest/v1, resolving to the parsed body (null if empty). */
export type Call = (path: string, init?: RequestInit) => Promise<unknown>;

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
      const r = (await rpc("ingest_cvelist_start", {})) as { run_id: number; cursor: string | null } | null;
      return r === null ? null : { runId: r.run_id, cursor: r.cursor };
    },
    async catalog(): Promise<Catalog> {
      const vendors = await rows("/vendors?select=id,slug,name,own_filers,own_filer_org_ids&order=id");
      const aliases = await rows(
        "/product_aliases?select=vendor_id,vendor_string,product_string,product_id,out_of_scope_reason&source=eq.cna&order=id",
      );
      const partial = await rows("/products?select=id&partial_exact_lists=is.true&order=id");
      // Stored records on KEV and the attribution rows (0024), so an update keeps a pulled-in record in scope.
      const kev = await rpc("catalog_kev", {});
      const cat = catalogFromRows({ vendors, aliases, partial, kev });
      kevRev = cat.kevRev;
      return cat;
    },
    apply(a: ApplyArgs) {
      return rpc("ingest_cvelist_apply", {
        p_run_id: a.runId,
        p_cursor_from: a.cursorFrom,
        p_cursor_to: a.cursorTo,
        p_records: a.records,
        p_issues: a.issues,
        p_changes: a.changes,
        // The rev of the attribution rows the batch was parsed with: the database refuses the batch (40001)
        // if a seed changed them since, and the run is retried with the new rows (0024). A batch that read no
        // catalog parsed nothing, so it has no rev and is not checked.
        p_stats: kevRev === undefined ? a.stats : { ...a.stats, kev_rev: kevRev },
        p_descoped: a.descoped,
      });
    },
    async fail(runId, error, stats) {
      await rpc("ingest_cvelist_fail", { p_run_id: runId, p_error: error, p_stats: stats });
    },
  };
}
