// Q2 round 2 (2026-12-14): a renormalize_cve job keeps a pulled-in KEV record in scope with the same entries
// ingest wrote, because the worker's Catalog carries the KEV id set and the attribution rows (worker/index.ts
// readCatalog). Expected behaviour, written before the build.
import { NORMALIZER_VERSION } from "../../../packages/matcher/src/version.ts";
import { type Catalog, parseRecord } from "../ingest-cves/parse.ts";
import { kevCatalog, recordOf } from "../ingest-cves/fixtures/kev-na-groups.ts";
import { type ApplyArgs, makeRenormalizeHandler } from "./renormalize.ts";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}

// jsonb gives keys back in another order; the re-parse must not depend on it.
function jsonbOrder(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(jsonbOrder);
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return Object.fromEntries(Object.keys(o).sort((a, b) => a.length - b.length || (a < b ? -1 : 1)).map((k) => [k, jsonbOrder(o[k])]));
  }
  return v;
}

for (const cveId of ["CVE-2017-12231", "CVE-2018-0167", "CVE-2010-5330", "CVE-2020-12812"]) {
  Deno.test(`Q2-W1 renormalize keeps pulled-in ${cveId} in scope with the entries ingest wrote`, async () => {
    const catalog = kevCatalog() as unknown as Catalog;
    const rec = recordOf(cveId);
    const ingest = await parseRecord(JSON.stringify(rec), { cveId, upstreamAt: rec.cveMetadata.dateUpdated }, catalog);
    if (ingest.kind !== "record") throw new Error(`ingest: expected record, got ${ingest.kind}`);
    const applied: ApplyArgs[] = [];
    const handler = makeRenormalizeHandler({
      version: NORMALIZER_VERSION,
      loadRecord: () => Promise.resolve({ raw: jsonbOrder(ingest.row.raw), rawSha256: ingest.row.raw_sha256 }),
      catalog,
      apply: (a) => {
        applied.push(a);
        return Promise.resolve(a.entries.length);
      },
    });
    await handler({ id: 5, kind: "renormalize_cve", payload: { cve_id: cveId, normalizer_version: NORMALIZER_VERSION }, dedup_key: `renormalize_cve:${cveId}`, attempts: 1, max_attempts: 5 });
    eq(applied.length, 1, "applied once");
    eq(applied[0].entries, ingest.row.entries, "same entries as ingest");
  });
}
