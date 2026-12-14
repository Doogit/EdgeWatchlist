// Q2 round 2 (2026-12-14): a renormalize_cve job keeps a pulled-in KEV record in scope with the same entries
// ingest wrote, because the worker's Catalog carries the KEV id set and the attribution rows (worker/index.ts
// readCatalog). Expected behaviour, written before the build.
import { NORMALIZER_VERSION } from "../../../packages/matcher/src/version.ts";
import { type Catalog, parseRecord } from "../ingest-cves/parse.ts";
import { attributionRows, KEV_IDS, kevCatalog, PID, recordOf } from "../ingest-cves/fixtures/kev-na-groups.ts";
import CISCO_2026 from "../ingest-cves/fixtures/cisco-CVE-2026-20191.json" with { type: "json" };
import { type ApplyArgs, type DescopeArgs, makeRenormalizeHandler } from "./renormalize.ts";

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
      descope: () => Promise.reject(new Error("descope not expected")),
    });
    await handler({ id: 5, kind: "renormalize_cve", payload: { cve_id: cveId, normalizer_version: NORMALIZER_VERSION }, dedup_key: `renormalize_cve:${cveId}`, attempts: 1, max_attempts: 5 });
    eq(applied.length, 1, "applied once");
    eq(applied[0].entries, ingest.row.entries, "same entries as ingest");
  });
}

// A renormalize_cve job whose record no longer parses in scope (its CVE left KEV, or a catalog change) descopes it as
// ingest does for an upstream update (D-13: kept with in_scope 'none', no entries), instead of failing every retry.
// The descope carries the out-of-scope issues; an attribution row whose stored CVE is off KEV gets a visible
// stale-attribution issue, since the worker's KEV set is authoritative for a stored record.
async function runOn(cveId: string, ingestCat: Catalog, jobCat: Catalog) {
  const rec = recordOf(cveId);
  const ingest = await parseRecord(JSON.stringify(rec), { cveId, upstreamAt: rec.cveMetadata.dateUpdated }, ingestCat);
  if (ingest.kind !== "record") throw new Error(`ingest: expected record, got ${ingest.kind}`);
  const applied: ApplyArgs[] = [];
  const descoped: DescopeArgs[] = [];
  const handler = makeRenormalizeHandler({
    version: NORMALIZER_VERSION,
    loadRecord: () => Promise.resolve({ raw: jsonbOrder(ingest.row.raw), rawSha256: ingest.row.raw_sha256 }),
    catalog: jobCat,
    apply: (a) => {
      applied.push(a);
      return Promise.resolve(a.entries.length);
    },
    descope: (a) => {
      descoped.push(a);
      return Promise.resolve(1);
    },
  });
  await handler({ id: 7, kind: "renormalize_cve", payload: { cve_id: cveId, normalizer_version: NORMALIZER_VERSION }, dedup_key: `renormalize_cve:${cveId}`, attempts: 2, max_attempts: 5 });
  return { applied, descoped, rawSha256: ingest.row.raw_sha256 };
}
const offKev = (cveId: string) => kevCatalog({ kevIds: new Set([...KEV_IDS].filter((x) => x !== cveId)) }) as unknown as Catalog;
const STALE = "attribution no longer matches CNA data";

Deno.test("Q2-W2 a pulled-in attribution record whose CVE left KEV is descoped, with a stale issue \"not on KEV\"", async () => {
  const cveId = "CVE-2018-0167";
  const r = await runOn(cveId, kevCatalog() as unknown as Catalog, offKev(cveId));
  eq(r.applied.length, 0, "nothing applied");
  eq(r.descoped.length, 1, "descoped once");
  const d = r.descoped[0];
  eq([d.jobId, d.attempts, d.cveId, d.version, d.rawSha256], [7, 2, cveId, NORMALIZER_VERSION, r.rawSha256], "descope args");
  eq(
    d.issues.filter((x) => x.raw_value.startsWith(STALE)).map((x) => [x.kind, x.cve_id, x.raw_value]),
    [["unmapped_product", cveId, `${STALE}: not on KEV`]],
    "one stale issue naming the KEV removal",
  );
});

Deno.test("Q2-W2 a gate record whose CVE left KEV is descoped with no stale issue (it has no attribution row)", async () => {
  const cveId = "CVE-2017-12231";
  const r = await runOn(cveId, kevCatalog() as unknown as Catalog, offKev(cveId));
  eq([r.applied.length, r.descoped.length], [0, 1], "descoped, not applied");
  eq(r.descoped[0].issues.filter((x) => x.raw_value.startsWith(STALE)), [], "no stale issue");
});

Deno.test("Q2-W4 a since_2024 record whose vendor left the catalog is descoped on re-normalisation, not failed", async () => {
  const cveId = "CVE-2026-20191";
  const rec = CISCO_2026;
  const text = JSON.stringify(rec);
  const full = kevCatalog() as unknown as Catalog;
  const ingest = await parseRecord(text, { cveId, upstreamAt: rec.cveMetadata.dateUpdated }, full);
  if (ingest.kind !== "record") throw new Error(`ingest: expected record, got ${ingest.kind}`);
  const ciscoId = full.vendors.find((v) => v.slug === "cisco")?.id;
  const noCisco: Catalog = {
    ...full,
    vendors: full.vendors.filter((v) => v.id !== ciscoId),
    aliases: full.aliases.filter((a) => a.vendorId !== ciscoId),
    kevAttributions: (full.kevAttributions ?? []).filter((a) => a.vendorId !== ciscoId),
  };
  const applied: ApplyArgs[] = [];
  const descoped: DescopeArgs[] = [];
  const handler = makeRenormalizeHandler({
    version: NORMALIZER_VERSION,
    loadRecord: () => Promise.resolve({ raw: jsonbOrder(ingest.row.raw), rawSha256: ingest.row.raw_sha256 }),
    catalog: noCisco,
    apply: (a) => {
      applied.push(a);
      return Promise.resolve(a.entries.length);
    },
    descope: (a) => {
      descoped.push(a);
      return Promise.resolve(1);
    },
  });
  await handler({ id: 9, kind: "renormalize_cve", payload: { cve_id: cveId, normalizer_version: NORMALIZER_VERSION }, dedup_key: `renormalize_cve:${cveId}`, attempts: 1, max_attempts: 5 });
  eq([applied.length, descoped.length], [0, 1], "descoped, not applied");
  eq([descoped[0].cveId, descoped[0].rawSha256], [cveId, ingest.row.raw_sha256], "descope args");
  eq(descoped[0].issues.filter((x) => x.raw_value.startsWith(STALE)), [], "no stale issue (no attribution row)");
});

// The worker reads the catalog once per run, so a seed can change a row while the run is still claiming. The apply and
// the descope carry the rev of the rows the job was parsed with; the database refuses a stale one (0024), and the job
// is retried by a later run that reads the new rows. No rev read: null, which the database also refuses.
Deno.test("Q2-W11 apply and descope carry the catalog's kevRev (null when the catalog has none)", async () => {
  const withRev = (c: unknown, rev: string) => ({ ...(c as Record<string, unknown>), kevRev: rev }) as unknown as Catalog;
  const revOf = (a: unknown) => (a as Record<string, unknown>).kevRev;
  const on = withRev(kevCatalog(), "rev-a");
  const a = await runOn("CVE-2017-12231", on, on);
  eq(a.applied.map(revOf), ["rev-a"], "apply carries kevRev");
  const d = await runOn("CVE-2018-0167", on, withRev(offKev("CVE-2018-0167"), "rev-b"));
  eq(d.descoped.map(revOf), ["rev-b"], "descope carries the job catalog's kevRev");
  const none = await runOn("CVE-2017-12231", kevCatalog() as unknown as Catalog, kevCatalog() as unknown as Catalog);
  eq(none.applied.map(revOf), [null], "no kevRev: null");
});

Deno.test("Q2-W3 a widened attribution row reaches a stored record on re-normalisation (2 products, then 3)", async () => {
  const cveId = "CVE-2018-0175";
  const narrow = attributionRows().map((r) => (r.cveId === cveId ? { ...r, productIds: r.productIds.slice(0, 2) } : r));
  const r = await runOn(cveId, kevCatalog({ attributions: narrow }) as unknown as Catalog, kevCatalog() as unknown as Catalog);
  eq(r.descoped.length, 0, "not descoped");
  eq(
    r.applied[0].entries.filter((e) => e.container === "cna").map((e) => e.product_id),
    ["ios", "ios-xe", "ios-xr"].map((s) => PID.get(`cisco/cisco-${s}-software`)),
    "three attributed copies",
  );
});
