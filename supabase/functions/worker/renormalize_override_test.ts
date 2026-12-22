// U2.16 (D-47, 2026-12-16): a stored record reaches its unverified override only through seed_catalog ->
// renormalize_cve -> this handler, since old records rarely change upstream. With an override row in the worker's
// Catalog, the entries sent to apply on a listed product end with the override rule, and the others do not; with no
// row, none does.
import fortinetCat from "../../../catalog/vendors/fortinet.json" with { type: "json" };
import u216 from "../../../packages/matcher/fixtures/u2-16-cves.json" with { type: "json" };
import { NORMALIZER_VERSION } from "../../../packages/matcher/src/version.ts";
import type { Json } from "../ingest-cves/fixtures/kev-na-groups.ts";
import { type Catalog, kevCatalogFrom, parseRecord } from "../ingest-cves/parse.ts";
import { type ApplyArgs, makeRenormalizeHandler } from "./renormalize.ts";

const OVERRIDE = "u2-16:override"; // OVERRIDE_PARSER in packages/matcher/src/types.ts
const CVE = "CVE-2025-25249";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}

// The Fortinet catalog as seeded: one id per product, its CNA aliases.
const FORTINET = fortinetCat as unknown as {
  vendor: { slug: string; name: string; own_filers: string[]; own_filer_org_ids: string[] };
  products: { slug: string; aliases: { source: string; vendor: string; product: string }[] }[];
};
const FID = 2;
const PID = new Map<string, number>();
const BASE: Catalog = { vendors: [], aliases: [], partialListProductIds: [] };
{
  const strings = new Set<string>();
  for (const [i, p] of FORTINET.products.entries()) {
    PID.set(p.slug, 2000 + i);
    for (const a of p.aliases.filter((x) => x.source === "cna")) {
      strings.add(a.vendor);
      BASE.aliases.push({ vendorId: FID, vendorString: a.vendor, productString: a.product, productId: 2000 + i, outOfScope: false });
    }
  }
  BASE.vendors.push({
    id: FID,
    slug: FORTINET.vendor.slug,
    name: FORTINET.vendor.name,
    vendorStrings: [...strings],
    ownFilers: FORTINET.vendor.own_filers,
    ownFilerOrgIds: FORTINET.vendor.own_filer_org_ids,
  });
}
const pid = (slug: string): number => PID.get(slug) ?? -1;
// Through kevCatalogFrom from catalog_kev()-shaped rows (each with the Fortinet vendor id), so the map has the
// shape the build gives it.
const withOverrides = (rows: [string, number[]][]): Catalog =>
  ({
    ...BASE,
    overrides: kevCatalogFrom({ kev_ids: [], attributions: [], rev: "r", overrides: rows.map(([c, p]) => ({ cve_id: c, vendor_id: FID, product_ids: p })) }).overrides,
  }) as unknown as Catalog;

/** A whole CVE record around the u2-16 fixture's verbatim CNA affected list. */
function record(): Json {
  const f = (u216 as Json[]).find((r) => r.id === CVE);
  if (!f) throw new Error(`no fixture ${CVE}`);
  return {
    dataType: "CVE_RECORD",
    dataVersion: "5.1",
    cveMetadata: {
      cveId: CVE,
      state: "PUBLISHED",
      assignerOrgId: FORTINET.vendor.own_filer_org_ids[0],
      assignerShortName: "fortinet",
      datePublished: "2025-06-10T00:00:00.000Z",
      dateUpdated: "2026-12-08T00:00:00.000Z",
    },
    containers: { cna: { descriptions: [{ lang: "en", value: "test record" }], affected: structuredClone(f.affected), references: [] } },
  };
}

/** Runs one renormalize_cve job for the stored record with `catalog`; returns what apply got. */
async function renormalize(catalog: Catalog): Promise<ApplyArgs> {
  const rec = record();
  const stored = await parseRecord(JSON.stringify(rec), { cveId: CVE, upstreamAt: rec.cveMetadata.dateUpdated }, BASE);
  if (stored.kind !== "record") throw new Error(`stored: expected record, got ${stored.kind}`);
  const applied: ApplyArgs[] = [];
  const handler = makeRenormalizeHandler({
    version: NORMALIZER_VERSION,
    loadRecord: () => Promise.resolve({ raw: stored.row.raw, rawSha256: stored.row.raw_sha256 }),
    catalog,
    apply: (a) => {
      applied.push(a);
      return Promise.resolve(a.entries.length);
    },
    descope: () => Promise.reject(new Error("descope not expected")),
  });
  await handler({ id: 11, kind: "renormalize_cve", payload: { cve_id: CVE, normalizer_version: NORMALIZER_VERSION }, dedup_key: `renormalize_cve:${CVE}`, attempts: 1, max_attempts: 5 });
  eq(applied.length, 1, "applied once");
  return applied[0];
}

/** product slug -> does its CNA entry carry the override rule, as last rule. */
function overrideBy(a: ApplyArgs): Record<string, string> {
  const out: Record<string, string> = {};
  for (const e of a.entries.filter((x) => x.container === "cna")) {
    const slug = [...PID].find(([, id]) => id === e.product_id)?.[0] ?? "null";
    const i = e.rules.findIndex((r) => r.parser === OVERRIDE);
    out[slug] = i < 0 ? "none" : i === e.rules.length - 1 ? "last" : "not last";
  }
  return out;
}

Deno.test("U2.16-W1 renormalize with an override row on fortios adds the rule to the FortiOS entry only, as its last rule", async () => {
  const got = overrideBy(await renormalize(withOverrides([[CVE, [pid("fortios")]]])));
  eq(got.fortios, "last", "FortiOS entry");
  eq(got.fortiswitchmanager, "none", "FortiSwitchManager entry (not listed)");
});

Deno.test("U2.16-W2 renormalize with no override row adds the rule to no entry", async () => {
  const got = overrideBy(await renormalize(withOverrides([])));
  eq([got.fortios, got.fortiswitchmanager], ["none", "none"], "FortiOS and FortiSwitchManager entries");
});

// Item 15 (rule 6, D-47 2026-12-21): re-normalisation reruns parse, so a row listing a product the record has no CNA
// entry for gives it the override-only entry; once the row is removed, the next re-normalisation sends none.
Deno.test("U15-W3 renormalize gives a listed product with no CNA entry its override-only entry; with the row removed, none", async () => {
  const proxy = pid("fortiproxy");
  const only = (a: ApplyArgs) =>
    a.entries.filter((e) => e.container === "cna" && e.product_id === proxy).map((e) => ({ vendor_id: e.vendor_id, product_raw: e.product_raw, default_status: e.default_status, rules: e.rules }));
  eq(
    only(await renormalize(withOverrides([[CVE, [proxy]]]))),
    [{ vendor_id: FID, product_raw: "", default_status: "unknown", rules: [{ kind: "unparsed", status: "unknown", parser: OVERRIDE, raw: {} }] }],
    "row present: one override-only fortiproxy entry",
  );
  eq(only(await renormalize(withOverrides([]))), [], "row removed: no fortiproxy entry");
});
