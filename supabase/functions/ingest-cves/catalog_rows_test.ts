// The one mapping from the catalog reads to a Catalog (ingest-cves, ingest-kev and the worker all use it), including
// catalog_kev() (0024). A reader that drops the KEV part would put every pulled-in KEV record out of scope at the
// next re-normalisation, so the shape is pinned here. Expected behaviour, written before the build.
import { catalogFromRows, kevCatalogFrom } from "./parse.ts";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
// With `reason`, the throw must name it, so a case refused for another defect does not pass (review r5 S1).
function throws(f: () => unknown, what: string, reason?: string): void {
  try {
    f();
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (reason !== undefined && !msg.includes(reason)) throw new Error(`${what}: expected a throw naming "${reason}", got "${msg}"`);
    return;
  }
  throw new Error(`${what}: expected a throw`);
}

// The shape catalog_kev() returns (supabase/tests/kev-attributions.sql "catalog_kev returns the attribution row").
const KEV = {
  rev: "0123abcd",
  kev_ids: ["CVE-2018-0151", "CVE-2020-12812"],
  attributions: [
    {
      vendor_id: 1,
      cve_id: "CVE-2018-0151",
      assigner_org_id: "d1c1063e-7a18-46af-9102-31f8928bc633",
      cna_vendor: "n/a",
      cna_product: "n/a",
      product_ids: [101, 102],
    },
  ],
  overrides: [], // 0026
};
const ROW = { vendorId: 1, cveId: "CVE-2018-0151", assignerOrgId: "d1c1063e-7a18-46af-9102-31f8928bc633", cnaVendor: "n/a", cnaProduct: "n/a", productIds: [101, 102] };

Deno.test("Q2-R1 kevCatalogFrom maps catalog_kev()'s shape to a Set of KEV ids and the attribution rows", () => {
  const k = kevCatalogFrom(KEV);
  eq([...(k.kevIds ?? [])], KEV.kev_ids, "kevIds");
  eq(k.kevIds instanceof Set, true, "kevIds is a Set");
  eq(k.kevAttributions, [ROW], "rows");
  const empty = kevCatalogFrom({ kev_ids: [], attributions: [], overrides: [], rev: "r0" });
  eq([[...(empty.kevIds ?? [])], empty.kevAttributions], [[], []], "empty lists");
});

Deno.test("Q2-R2 kevCatalogFrom throws on any other shape, so a bad read fails the run", () => {
  // Every object case carries a valid rev, so the shape check it names is what refuses it (review r5 S1).
  const row = KEV.attributions[0];
  const rev = "r";
  const lists = "no kev_ids and attributions lists";
  const kevId = "a kev id that is not text";
  const malformed = "a malformed attribution row";
  const bad: [string, unknown, string][] = [
    ["null", null, lists],
    ["no kev_ids", { rev, attributions: [] }, lists],
    ["no attributions", { rev, kev_ids: [] }, lists],
    ["a kev id that is not text", { rev, kev_ids: [1], attributions: [] }, kevId],
    ["a row that is not an object", { rev, kev_ids: [], attributions: [null] }, malformed],
    ["a row missing cna_product", { rev, kev_ids: [], attributions: [{ ...row, cna_product: undefined }] }, malformed],
    ["a row missing cna_vendor", { rev, kev_ids: [], attributions: [{ ...row, cna_vendor: undefined }] }, malformed],
    ["a row missing cve_id", { rev, kev_ids: [], attributions: [{ ...row, cve_id: undefined }] }, malformed],
    ["a row missing assigner_org_id", { rev, kev_ids: [], attributions: [{ ...row, assigner_org_id: undefined }] }, malformed],
    ["a text vendor_id", { rev, kev_ids: [], attributions: [{ ...row, vendor_id: "1" }] }, malformed],
    ["a text product id", { rev, kev_ids: [], attributions: [{ ...row, product_ids: [101, "102"] }] }, malformed],
    ["product_ids not a list", { rev, kev_ids: [], attributions: [{ ...row, product_ids: 101 }] }, malformed],
  ];
  for (const [what, v, reason] of bad) throws(() => kevCatalogFrom(v), what, reason);
});

// catalog_kev()'s "rev" (a hash of the attribution rows) goes back to the database with every write built from them,
// so a write parsed with rows a seed has since changed is refused (0024). Typed loosely: written before the field.
// A missing rev throws (review r4 N2): ingest would otherwise send no kev_rev, and the database checks only a
// batch that carries one, so a catalog_kev() that dropped "rev" would turn the ingest check off silently.
Deno.test("Q2-R4 kevCatalogFrom keeps catalog_kev()'s rev as kevRev; a missing rev, or one that is not text, throws", () => {
  const rev = (v: unknown) => (kevCatalogFrom(v) as Record<string, unknown>).kevRev;
  eq(rev({ ...KEV, rev: "0123abcd" }), "0123abcd", "kevRev");
  throws(() => kevCatalogFrom({ ...KEV, rev: undefined }), "a missing rev", "no rev");
  throws(() => kevCatalogFrom({ ...KEV, rev: null }), "a null rev", "no rev");
  throws(() => kevCatalogFrom({ ...KEV, rev: 5 }), "a rev that is not text", "no rev");
  eq((catalogFromRows({ vendors: [], aliases: [], partial: [], kev: { ...KEV, rev: "r1" } }) as unknown as Record<string, unknown>).kevRev, "r1", "catalogFromRows keeps it");
});

Deno.test("Q2-R3 catalogFromRows builds the whole Catalog, KEV part included, from the rows the readers fetch", () => {
  const cat = catalogFromRows({
    vendors: [{ id: 1, slug: "cisco", name: "Cisco", own_filers: ["cisco"], own_filer_org_ids: ["d1c1063e-7a18-46af-9102-31f8928bc633"] }],
    aliases: [
      { vendor_id: 1, vendor_string: "Cisco", product_string: "Cisco IOS", product_id: 101, out_of_scope_reason: null },
      { vendor_id: 1, vendor_string: "Cisco", product_string: "Cisco Webex", product_id: null, out_of_scope_reason: "not edge" },
    ],
    partial: [{ id: 102 }],
    kev: KEV,
  });
  eq(cat.vendors, [{ id: 1, slug: "cisco", name: "Cisco", vendorStrings: ["Cisco"], ownFilers: ["cisco"], ownFilerOrgIds: ["d1c1063e-7a18-46af-9102-31f8928bc633"] }], "vendors");
  eq(
    cat.aliases,
    [
      { vendorId: 1, vendorString: "Cisco", productString: "Cisco IOS", productId: 101, outOfScope: false },
      { vendorId: 1, vendorString: "Cisco", productString: "Cisco Webex", productId: null, outOfScope: true },
    ],
    "aliases",
  );
  eq(cat.partialListProductIds, [102], "partial");
  eq([...(cat.kevIds ?? [])], KEV.kev_ids, "kevIds");
  eq(cat.kevAttributions, [ROW], "kevAttributions");
  throws(() => catalogFromRows({ vendors: [], aliases: [], partial: [], kev: null }), "a missing catalog_kev result");
});
