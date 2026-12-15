// Q2 round 2 (2026-12-14): KEV records whose CNA vendor names no catalog vendor. Expected behaviour, written
// before the build. Two mechanisms put them in scope, both only for CVEs on KEV (Catalog.kevIds):
//   - the own-filer gate: CNA vendor empty or an NA string, assignerOrgId names exactly one vendor's
//     own_filer_org_ids; the vendor comes from the org id, the product from the normal alias lookup;
//   - a kev_attributions row (Catalog.kevAttributions): pinned to the CVE, the assigner org id and both CNA
//     strings, and only while every rule from the entry is unspecified or unparsed. The one CNA entry is then
//     emitted once per listed product. Otherwise the row is inert and raises an issue row
//     "attribution no longer matches CNA data".
// Every resulting item is unverified. Fixtures: 48 real records, trimmed (fixtures/kev-na-48.json).
// The new Catalog fields are passed through loosely typed objects, so this file type-checks against the old code.
import ciscoCat from "../../../catalog/vendors/cisco.json" with { type: "json" };
import fortinetCat from "../../../catalog/vendors/fortinet.json" with { type: "json" };
import pfsenseCat from "../../../catalog/vendors/pfsense.json" with { type: "json" };
import qnapCat from "../../../catalog/vendors/qnap.json" with { type: "json" };
import sonicwallCat from "../../../catalog/vendors/sonicwall.json" with { type: "json" };
import ubiquitiCat from "../../../catalog/vendors/ubiquiti.json" with { type: "json" };
import watchguardCat from "../../../catalog/vendors/watchguard.json" with { type: "json" };
import { evaluate } from "../../../packages/matcher/src/evaluate.ts";
import type { NormalizedEntry } from "../../../packages/matcher/src/types.ts";
import {
  attributionRows,
  GROUPS,
  type Json,
  KEV_IDS,
  KEV_NA_RECORDS,
  kevCatalog,
  ORG,
  PID,
  recordOf,
  SLUG_OF,
  VID,
} from "./fixtures/kev-na-groups.ts";
import { type Catalog, type EntryRow, type ParseOutcome, parseRecord } from "./parse.ts";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}

export const STALE = "attribution no longer matches CNA data";
const VERSIONS = ["1.0", "6.0.5", "9.8.1", "12.2(15)", "15.2(4)E", "4.3.6", "2022.1"];

async function parse(rec: Json, catalog: unknown): Promise<ParseOutcome> {
  return await parseRecord(JSON.stringify(rec), { cveId: rec.cveMetadata.cveId, upstreamAt: rec.cveMetadata.dateUpdated }, catalog as Catalog);
}
function cnaEntries(o: ParseOutcome, what: string): EntryRow[] {
  if (o.kind !== "record") throw new Error(`${what}: expected kind record, got ${o.kind} ${JSON.stringify(o.issues).slice(0, 300)}`);
  return o.row.entries.filter((e) => e.container === "cna");
}
const slugsOf = (entries: EntryRow[]) => entries.map((e) => (e.product_id === null ? null : SLUG_OF.get(e.product_id) ?? `?${e.product_id}`));
function verdicts(e: EntryRow, versions = VERSIONS): string[] {
  const entry: NormalizedEntry = { vendor: e.vendor_raw, product: e.product_raw, defaultStatus: e.default_status, rules: e.rules, profile: "generic", platforms: e.platforms };
  // A permissive pattern, so the verdict comes from the rules and not from "pattern not set".
  return versions.map((v) => evaluate([entry], { version: v, versionPattern: "^.+$" }).status);
}
function allUnverified(entries: EntryRow[], what: string, versions = VERSIONS): void {
  for (const e of entries) {
    ok(e.rules.length > 0 && e.rules.every((r) => r.kind === "unspecified" || r.kind === "unparsed"), `${what}: rules are unspecified or unparsed only`);
    for (const [i, s] of verdicts(e, versions).entries()) eq(s, "unverified", `${what} ${SLUG_OF.get(e.product_id ?? -1)} ${versions[i]}`);
  }
}

// ------------------------------------------------------------------ positive

Deno.test("Q2-P1 all 48 KEV records, KEV flag on: entries on exactly the group's products (70 in all), every verdict unverified", async () => {
  eq(KEV_NA_RECORDS.length, 48, "fixture records");
  eq(GROUPS.size, 48, "group table rows");
  const cat = kevCatalog();
  let total = 0;
  const wrong: string[] = [];
  for (const rec of KEV_NA_RECORDS) {
    const id = rec.cveMetadata.cveId as string;
    const grp = GROUPS.get(id);
    ok(grp, `${id} has a group`);
    const o = await parse(rec, cat);
    if (o.kind !== "record") {
      wrong.push(`${id}: ${o.kind}`);
      continue;
    }
    const entries = cnaEntries(o, id);
    total += entries.length;
    const got = slugsOf(entries);
    if (JSON.stringify(got) !== JSON.stringify(grp?.slugs)) wrong.push(`${id}: ${JSON.stringify(got)} != ${JSON.stringify(grp?.slugs)}`);
    for (const e of entries) {
      eq(e.vendor_id, VID.get(grp?.vendor ?? ""), `${id} vendor_id`);
      eq(e.product_raw, rec.containers.cna.affected[0].product, `${id} product_raw is the CNA string`);
    }
    allUnverified(entries, id);
    eq(o.issues.filter((x) => x.kind === "unmapped_product"), [], `${id}: no unmapped_product issue`);
    ok(!o.issues.some((x) => x.raw_value.includes(STALE)), `${id}: no stale-attribution issue`);
  }
  eq(wrong, [], "records on the wrong products or out of scope");
  eq(total, 70, "CNA entries over the 48 records");
});

Deno.test("Q2-P2 CVE-2020-12812 (gate + existing alias): FortiOS 6.0.5 6.0.9 6.2.1 6.2.4 6.4.0 7.4.1 all unverified, the prose never partly parses", async () => {
  const versions = ["6.0.5", "6.0.9", "6.2.1", "6.2.4", "6.4.0", "7.4.1"];
  const entries = cnaEntries(await parse(recordOf("CVE-2020-12812"), kevCatalog()), "12812");
  eq(slugsOf(entries), ["fortios"], "products");
  allUnverified(entries, "12812", versions);
});

Deno.test("Q2-P2 CVE-2018-0296 on ASA, and CVE-2019-7192 on Photo Station only (no QTS entry), all unverified", async () => {
  const asa = cnaEntries(await parse(recordOf("CVE-2018-0296"), kevCatalog()), "0296");
  eq(slugsOf(asa), ["cisco-secure-firewall-adaptive-security-appliance-asa-software"], "0296 products");
  allUnverified(asa, "0296", ["9.8.1", "9.9.2", "9.1.7", "9.16.1"]);
  const ps = cnaEntries(await parse(recordOf("CVE-2019-7192"), kevCatalog()), "7192");
  eq(slugsOf(ps), ["photo-station"], "7192 products: Photo Station only");
  allUnverified(ps, "7192", ["5.4.9", "5.7.10", "6.0.3", "6.0.2", "4.3.6"]);
});

Deno.test("Q2-P3 CVE-2018-0167 gives 3 entries; CVE-2016-6415 gives 3 entries with unspecified rules and product_raw n/a; CVE-2017-6739 gives IOS and IOS XE", async () => {
  const c2 = cnaEntries(await parse(recordOf("CVE-2018-0167"), kevCatalog()), "0167");
  eq(slugsOf(c2), ["cisco-ios-software", "cisco-ios-xe-software", "cisco-ios-xr-software"], "0167 products");
  for (const e of c2) eq(e.product_raw, "Cisco IOS, IOS XE, and IOS XR", "0167 product_raw");
  const d4 = cnaEntries(await parse(recordOf("CVE-2016-6415"), kevCatalog()), "6415");
  eq(d4.length, 3, "6415 entries");
  for (const e of d4) {
    eq(e.product_raw, "n/a", "6415 product_raw");
    eq(e.rules.map((r) => r.kind), ["unspecified"], "6415 rules");
  }
  const d5 = cnaEntries(await parse(recordOf("CVE-2017-6739"), kevCatalog()), "6739");
  eq(slugsOf(d5), ["cisco-ios-software", "cisco-ios-xe-software"], "6739 products (IntelliShield / Universal Product)");
  for (const e of d5) eq([e.vendor_raw, e.product_raw], ["IntelliShield", "Universal Product"], "6739 raw strings kept");
});

Deno.test("Q2-P4 MITRE records: CVE-2022-26318 gives a fireware-os entry; CVE-2010-5330 gives airmax-m and airmax-ac", async () => {
  const wg = cnaEntries(await parse(recordOf("CVE-2022-26318"), kevCatalog()), "26318");
  eq(slugsOf(wg), ["fireware-os"], "26318 products");
  eq(wg[0].vendor_id, VID.get("watchguard"), "26318 vendor");
  const ub = cnaEntries(await parse(recordOf("CVE-2010-5330"), kevCatalog()), "5330");
  eq(slugsOf(ub), ["airmax-m", "airmax-ac"], "5330 products");
  allUnverified([...wg, ...ub], "MITRE");
});

Deno.test("Q2-P5 attribution copies keep the CNA rules, status and product_raw; only product_id differs", async () => {
  const entries = cnaEntries(await parse(recordOf("CVE-2018-0175"), kevCatalog()), "0175");
  eq(entries.length, 3, "entries");
  const strip = (e: EntryRow) => ({ ...e, product_id: 0 });
  eq(strip(entries[1]), strip(entries[0]), "copy 2 equals copy 1 but for product_id");
  eq(strip(entries[2]), strip(entries[0]), "copy 3 equals copy 1 but for product_id");
  eq(entries.map((e) => e.product_id), ["ios", "ios-xe", "ios-xr"].map((s) => PID.get(`cisco/cisco-${s}-software`)), "product ids in row order");
});

Deno.test("Q2-P6 the real catalog/vendors/*.json holds the 48-record table (aliases, Secure ACS, kev_attributions)", async () => {
  // As seed_catalog would load it: vendor ids 1..7 in this order, product ids from 1000 up, cna aliases, and every
  // vendor file's kev_attributions rows (cve_id, assigner_org_id, cna_vendor, cna_product, products, basis, reviewed).
  const files = [ciscoCat, fortinetCat, pfsenseCat, qnapCat, sonicwallCat, ubiquitiCat, watchguardCat] as unknown as Json[];
  const vendors: Json[] = [];
  const aliases: Json[] = [];
  const kevAttributions: Json[] = [];
  const slugOf = new Map<number, string>();
  let pid = 1000;
  files.forEach((f, i) => {
    const id = i + 1;
    const pids = new Map<string, number>();
    for (const p of f.products) {
      const productId = pid++;
      pids.set(p.slug, productId);
      slugOf.set(productId, p.slug);
      for (const a of p.aliases) {
        if (a.source === "cna") aliases.push({ vendorId: id, vendorString: a.vendor, productString: a.product, productId, outOfScope: false });
      }
    }
    for (const r of f.kev_attributions ?? []) {
      kevAttributions.push({
        vendorId: id,
        cveId: r.cve_id,
        assignerOrgId: r.assigner_org_id,
        cnaVendor: r.cna_vendor,
        cnaProduct: r.cna_product,
        productIds: r.products.map((s: string) => pids.get(s) ?? -1),
      });
    }
    const strings = [...new Set(aliases.filter((a) => a.vendorId === id).map((a) => a.vendorString))];
    vendors.push({ id, slug: f.vendor.slug, name: f.vendor.name, vendorStrings: strings, ownFilers: f.vendor.own_filers, ownFilerOrgIds: f.vendor.own_filer_org_ids });
  });
  eq(kevAttributions.length, 30, "kev_attributions rows over all vendor files");
  const perVendor = Object.fromEntries(
    ["cisco", "qnap", "ubiquiti", "watchguard"].map((s) => [s, files.find((f) => f.vendor.slug === s)?.kev_attributions?.length ?? 0]),
  );
  eq(perVendor, { cisco: 26, qnap: 1, ubiquiti: 1, watchguard: 2 }, "rows per vendor file");
  const acs = files[0].products.find((p: Json) => p.slug === "cisco-secure-access-control-system");
  ok(acs, "cisco.json has the new product cisco-secure-access-control-system");
  const catalog = { vendors, aliases, partialListProductIds: [], kevIds: KEV_IDS, kevAttributions };
  let total = 0;
  const wrong: string[] = [];
  for (const rec of KEV_NA_RECORDS) {
    const id = rec.cveMetadata.cveId as string;
    const o = await parse(rec, catalog);
    if (o.kind !== "record") {
      wrong.push(`${id}: ${o.kind}`);
      continue;
    }
    const entries = o.row.entries.filter((e) => e.container === "cna");
    total += entries.length;
    const got = entries.map((e) => (e.product_id === null ? null : slugOf.get(e.product_id)));
    if (JSON.stringify(got) !== JSON.stringify(GROUPS.get(id)?.slugs)) wrong.push(`${id}: ${JSON.stringify(got)}`);
    if (o.issues.some((x) => x.kind === "unmapped_product")) wrong.push(`${id}: unmapped_product`);
    allUnverified(entries, id);
  }
  eq(wrong, [], "records not on their group's products with the real catalog");
  eq(total, 70, "entries");
});

Deno.test("Q2-P7 a record no attribution row names, on KEV and filed by an own filer, with an unaliased product: pulled in with unmapped_product (vendor-wide unverified)", async () => {
  const rec = recordOf("CVE-2017-12231");
  rec.containers.cna.affected[0].product = "Cisco Foo";
  rec.containers.cna.affected[0].versions[0].version = "Cisco Foo";
  const entries = cnaEntries(await parse(rec, kevCatalog()), "Cisco Foo");
  eq(entries.length, 1, "one entry");
  eq([entries[0].vendor_id, entries[0].product_id], [VID.get("cisco"), null], "vendor from the org id, no product");
  const o = await parse(rec, kevCatalog());
  ok(o.issues.some((x) => x.kind === "unmapped_product" && x.product_raw === "Cisco Foo"), "unmapped_product issue for Cisco Foo");
});

// ------------------------------------------------------------------ negative

Deno.test("Q2-N1 KEV flag off: every one of the 48 is out of scope, on the gate path and on the attribution path", async () => {
  for (const kevIds of [new Set<string>(), null]) {
    const cat = kevCatalog({ kevIds });
    for (const rec of KEV_NA_RECORDS) {
      const o = await parse(rec, cat);
      eq(o.kind, "out_of_scope", `${rec.cveMetadata.cveId} with ${kevIds === null ? "no kevIds" : "an empty kevIds"}`);
    }
  }
  // The positive control, so this test cannot pass on code that ignores both flags.
  eq((await parse(recordOf("CVE-2017-12231"), kevCatalog())).kind, "record", "control: on KEV it is in scope");
});

Deno.test("Q2-N2 an org id listed under two vendors is not pulled in by the gate", async () => {
  const cat = kevCatalog({ orgOverride: { fortinet: [ORG.fortinet, ORG.cisco] } });
  eq((await parse(recordOf("CVE-2017-12231"), cat)).kind, "out_of_scope", "12231 with the Cisco org id also under Fortinet");
  eq((await parse(recordOf("CVE-2017-12231"), kevCatalog())).kind, "record", "control: one owner, pulled in");
});

Deno.test("Q2-N3 a non-own-filer n/a KEV record with no attribution row stays out of scope", async () => {
  const rows = attributionRows().filter((r) => r.cveId !== "CVE-2010-5330");
  eq((await parse(recordOf("CVE-2010-5330"), kevCatalog({ attributions: rows }))).kind, "out_of_scope", "5330 without its row");
  eq((await parse(recordOf("CVE-2010-5330"), kevCatalog())).kind, "record", "control: with its row, pulled in");
});

Deno.test("Q2-N4 attribution inert when the CNA version becomes parseable (9.1.1 on CVE-2014-2120): gate + unmapped_product, never dropped, stale issue", async () => {
  const rec = recordOf("CVE-2014-2120");
  rec.containers.cna.affected[0].versions[0].version = "9.1.1";
  const o = await parse(rec, kevCatalog());
  const entries = cnaEntries(o, "2120 parseable");
  eq(entries.length, 1, "one entry, not one per attributed product");
  eq([entries[0].vendor_id, entries[0].product_id], [VID.get("cisco"), null], "vendor from the gate, product unmapped");
  ok(o.issues.some((x) => x.kind === "unmapped_product"), "unmapped_product issue");
  ok(o.issues.some((x) => x.cve_id === "CVE-2014-2120" && x.raw_value.startsWith(STALE)), "stale-attribution issue row");
  // The database exempts stale rows from automatic resolution within unmapped_product only (0024).
  eq(o.issues.filter((x) => x.raw_value.startsWith(STALE)).map((x) => x.kind), ["unmapped_product"], "the stale issue's kind");
});

// Condition (c) of D-47 on an entry with more than one rule: every rule must block, and not every rule may be
// "unaffected". Each case makes the row inert: the gate entry (no product), the stale issue, no copies.
async function inertOn2120(rec: Json, what: string): Promise<void> {
  const o = await parse(rec, kevCatalog());
  const entries = cnaEntries(o, what);
  eq(entries.length, 1, `${what}: one entry, not one per attributed product`);
  eq([entries[0].vendor_id, entries[0].product_id], [VID.get("cisco"), null], `${what}: vendor from the gate, no product`);
  ok(o.issues.some((x) => x.kind === "unmapped_product" && x.raw_value === `${STALE}: rules parse`), `${what}: stale issue "rules parse"`);
}

Deno.test("Q2-N8 attribution inert when one of two CNA versions parses (prose n/a + 9.1.1 on CVE-2014-2120)", async () => {
  const rec = recordOf("CVE-2014-2120");
  rec.containers.cna.affected[0].versions.push({ status: "affected", version: "9.1.1" });
  await inertOn2120(rec, "prose + 9.1.1");
});

Deno.test("Q2-N8 attribution inert when the only CNA version is prose marked unaffected (CVE-2014-2120)", async () => {
  const rec = recordOf("CVE-2014-2120");
  rec.containers.cna.affected[0].versions = [{ status: "unaffected", version: "see the advisory" }];
  rec.containers.cna.affected[0].defaultStatus = "unaffected";
  // Precondition: the one rule is unparsed and unaffected, so only the "not all unaffected" condition blocks the row.
  const plain = cnaEntries(await parse(rec, kevCatalog({ attributions: [] })), "precondition");
  eq(plain[0].rules.map((r) => [r.kind, r.status]), [["unparsed", "unaffected"]], "precondition: rules");
  await inertOn2120(rec, "unaffected prose");
});

Deno.test("Q2-N9 the gate reads every NA spelling of the CNA vendor and org ids in any case", async () => {
  for (const vendor of ["N/A", "", " n/a ", "unknown", "Not Applicable"]) {
    const rec = recordOf("CVE-2017-12231");
    rec.containers.cna.affected[0].vendor = vendor;
    const e = cnaEntries(await parse(rec, kevCatalog()), `vendor ${JSON.stringify(vendor)}`);
    eq(e.map((x) => x.vendor_id), [VID.get("cisco")], `vendor ${JSON.stringify(vendor)}: Cisco by the gate`);
  }
  const up = recordOf("CVE-2017-12231");
  up.cveMetadata.assignerOrgId = ORG.cisco.toUpperCase();
  eq(slugsOf(cnaEntries(await parse(up, kevCatalog()), "upper-case org id (gate)")), ["cisco-ios-software"], "gate, upper-case org id");
  const row = recordOf("CVE-2014-2120");
  row.cveMetadata.assignerOrgId = ORG.cisco.toUpperCase();
  eq(
    slugsOf(cnaEntries(await parse(row, kevCatalog()), "upper-case org id (row)")),
    ["cisco-secure-firewall-adaptive-security-appliance-asa-software"],
    "attribution row, upper-case org id",
  );
});

Deno.test("Q2-N10 attribution inert when only the CNA vendor changes (CVE-2017-6739 IntelliShield re-filed as Cisco)", async () => {
  const rec = recordOf("CVE-2017-6739");
  rec.containers.cna.affected[0].vendor = "Cisco";
  const o = await parse(rec, kevCatalog());
  const entries = cnaEntries(o, "6739 as Cisco");
  eq([entries.length, entries[0].product_id], [1, null], "one entry, no product");
  ok(o.issues.some((x) => x.kind === "unmapped_product" && x.raw_value === `${STALE}: cna_vendor`), "stale issue names cna_vendor");
});

Deno.test("Q2-N11 a row with cna_vendor \"\" matches a CNA entry with no vendor key (as the database's vendor_raw does)", async () => {
  const rec = recordOf("CVE-2010-5330");
  delete rec.containers.cna.affected[0].vendor;
  const rows = attributionRows().map((r) => (r.cveId === "CVE-2010-5330" ? { ...r, cnaVendor: "" } : r));
  const o = await parse(rec, kevCatalog({ attributions: rows }));
  eq(slugsOf(cnaEntries(o, "5330 no vendor key")), ["airmax-m", "airmax-ac"], "attributed products");
  ok(!o.issues.some((x) => x.raw_value.startsWith(STALE)), "no stale issue");
});

Deno.test("Q2-N4 attribution inert when the CNA product string changes: gate + unmapped_product, stale issue", async () => {
  const rec = recordOf("CVE-2018-0151");
  rec.containers.cna.affected[0].product = "Cisco IOS and IOS XE Software (rev)";
  const o = await parse(rec, kevCatalog());
  const entries = cnaEntries(o, "0151 renamed");
  eq(entries.length, 1, "one entry");
  eq([entries[0].vendor_id, entries[0].product_id], [VID.get("cisco"), null], "vendor from the gate, product unmapped");
  ok(o.issues.some((x) => x.kind === "unmapped_product"), "unmapped_product issue");
  ok(o.issues.some((x) => x.raw_value.startsWith(STALE)), "stale-attribution issue row");
});

Deno.test("Q2-N4 the CNA pins match exactly: an upper-cased CNA product makes the row inert with a cna_product stale issue", async () => {
  const rec = recordOf("CVE-2018-0151");
  rec.containers.cna.affected[0].product = String(rec.containers.cna.affected[0].product).toUpperCase();
  const o = await parse(rec, kevCatalog());
  const entries = cnaEntries(o, "0151 upper-cased");
  eq(entries.length, 1, "one entry, not one per attributed product");
  eq(entries[0].product_id, null, "no attributed product");
  ok(o.issues.some((x) => x.kind === "unmapped_product" && x.raw_value === `${STALE}: cna_product`), "stale issue \"cna_product\"");
});

// A record with more than one CNA entry: the row binds only the entry it pins, by its own index. An aliased entry
// beside it keeps its own rules, and an n/a entry with another product goes through the gate, unmapped.
for (const extraFirst of [true, false]) {
  Deno.test(`Q2-P8 CVE-2014-2120 with an aliased ASA entry and a second n/a entry, the aliased one ${extraFirst ? "first" : "last"}: each entry keeps its own place and rules`, async () => {
    const plain = cnaEntries(await parse(recordOf("CVE-2014-2120"), kevCatalog()), "2120 as filed");
    const asa = plain[0].product_id;
    ok(asa !== null, "the row puts 2120 on a product");
    const rec = recordOf("CVE-2014-2120");
    const pinned = rec.containers.cna.affected[0];
    const aliased = { vendor: "Cisco", product: "Cisco Adaptive Security Appliance (ASA) Software", versions: [{ status: "affected", version: "9.1.1" }] };
    const other = { ...structuredClone(pinned), product: "Some Other Product" };
    rec.containers.cna.affected = extraFirst ? [aliased, pinned, other] : [pinned, other, aliased];
    const o = await parse(rec, kevCatalog());
    const entries = cnaEntries(o, "2120 with three entries");
    const got = entries.map((e) => [e.product_raw, e.product_id === asa ? "asa" : e.product_id]);
    const want = [[aliased.product, "asa"], [pinned.product, "asa"], [other.product, null]];
    eq(got, extraFirst ? want : [want[1], want[2], want[0]], "entries in record order, the pinned one attributed once");
    const byProduct = (p: string) => entries.find((e) => e.product_raw === p) as EntryRow;
    eq(verdicts(byProduct(aliased.product), ["9.1.1"]), ["affected"], "the aliased entry keeps its exact rule");
    allUnverified([byProduct(pinned.product)], "the attributed entry");
    eq(o.issues.filter((x) => x.raw_value.startsWith(STALE)).length, 0, "no stale issue");
    ok(o.issues.some((x) => x.kind === "unmapped_product" && x.product_raw === other.product), "the other n/a entry is unmapped");
  });
}

// A row pins one CNA entry. On a record the gate does not take (MITRE, or the IntelliShield vendor string), another
// entry with an NA vendor or the row's own vendor string matches no catalog vendor. It must not be stored with no
// vendor and no issue: it raises a stale-attribution unmapped_product issue under the row's vendor string, so
// publish_unmapped lists it beside the attributed entries (vendor-wide unverified) and a person sees it.
for (const [cve, extra] of [
  ["CVE-2010-5330", { vendor: "n/a", product: "AirOS 8 / IOS XR", versions: [{ status: "affected", version: "n/a" }] }],
  ["CVE-2010-5330", { product: "Another Product", versions: [{ status: "affected", version: "n/a" }] }],
  ["CVE-2017-6739", { vendor: "IntelliShield", product: "Other Product", versions: [{ version: "N/A", status: "affected" }] }],
  // NA spellings are folded (trim, lower case), and the row's own vendor string is compared the same way.
  ["CVE-2010-5330", { vendor: " N/A ", product: "Third Product", versions: [{ status: "affected", version: "n/a" }] }],
  ["CVE-2017-6739", { vendor: " intellishield ", product: "Other Product", versions: [{ version: "N/A", status: "affected" }] }],
] as const) {
  Deno.test(`Q2-P9 ${cve} with a second CNA entry the row does not pin (vendor ${JSON.stringify(extra.vendor ?? null)}): the attributed entries stay, the other raises a stale issue`, async () => {
    const plain = cnaEntries(await parse(recordOf(cve), kevCatalog()), `${cve} as filed`);
    const rec = recordOf(cve);
    rec.containers.cna.affected = [...rec.containers.cna.affected, structuredClone(extra)];
    const o = await parse(rec, kevCatalog());
    const entries = cnaEntries(o, `${cve} with two entries`);
    eq(slugsOf(entries), [...slugsOf(plain), null], "the attributed entries, then the other one with no product");
    const stale = o.issues.filter((x) => x.raw_value.startsWith(STALE));
    eq(stale.length, 1, "one stale issue");
    eq(
      [stale[0].kind, stale[0].product_raw, stale[0].raw_value],
      ["unmapped_product", extra.product, `${STALE}: a CNA entry the row does not pin`],
      "it names the unpinned entry's product",
    );
    ok(
      plain.some((e) => e.vendor_raw.toLowerCase() === stale[0].vendor_raw.toLowerCase()),
      "its vendor string is an attributed entry's, so publish_unmapped lists it under that vendor",
    );
  });
}

Deno.test("Q2-P9 a second CNA entry from an unrelated vendor beside an attributed one raises no stale issue", async () => {
  const rec = recordOf("CVE-2010-5330");
  rec.containers.cna.affected = [...rec.containers.cna.affected, { vendor: "Acme", product: "Widget", versions: [{ status: "affected", version: "1.0" }] }];
  const o = await parse(rec, kevCatalog());
  eq(slugsOf(cnaEntries(o, "5330 + Acme")), ["airmax-m", "airmax-ac", null], "entries");
  eq(o.issues.filter((x) => x.raw_value.startsWith(STALE)).length, 0, "no stale issue");
});

// A row that never applied pins nothing, so it raises only its own reason: no "does not pin" issue for the record's
// own entry. Both cases are on the MITRE-filed CVE-2010-5330, which the gate does not take.
Deno.test("Q2-P10 a row that does not apply raises exactly its own stale issue, not one per unpinned entry", async () => {
  const staleOf = (o: { issues: { raw_value: string }[] }) => o.issues.map((x) => x.raw_value).filter((v) => v.startsWith(STALE));
  const moved = recordOf("CVE-2010-5330");
  moved.cveMetadata.assignerOrgId = "00000000-0000-4000-8000-000000000000";
  eq(staleOf(await parse(moved, kevCatalog())), [`${STALE}: assigner org id`], "re-filed by another org");
  const parses = recordOf("CVE-2010-5330");
  parses.containers.cna.affected[0].versions = [{ status: "affected", version: "1.0" }];
  eq(staleOf(await parse(parses, kevCatalog())), [`${STALE}: rules parse`], "the pinned entry's version parses");
});

Deno.test("Q2-N4 attribution inert when the assignerOrgId changes: no attributed entries, stale issue row", async () => {
  // Re-filed by MITRE: not an own filer, so the gate does not apply either; the record is out of scope with a visible row.
  const rec = recordOf("CVE-2016-6366");
  rec.cveMetadata.assignerOrgId = ORG.mitre;
  rec.cveMetadata.assignerShortName = "mitre";
  const o = await parse(rec, kevCatalog());
  eq(o.kind, "out_of_scope", "kind");
  ok(o.issues.some((x) => x.cve_id === "CVE-2016-6366" && x.raw_value.startsWith(STALE)), "stale-attribution issue row");
  // A MITRE row re-filed by Cisco: the gate now applies, product n/a has no alias.
  const wg = recordOf("CVE-2008-4128");
  wg.cveMetadata.assignerOrgId = ORG.cisco;
  const o2 = await parse(wg, kevCatalog());
  const e2 = cnaEntries(o2, "4128 re-filed");
  eq([e2.length, e2[0]?.product_id], [1, null], "gate entry with no product");
  ok(o2.issues.some((x) => x.raw_value.startsWith(STALE)), "stale-attribution issue row (4128)");
});

Deno.test("Q2-N5 a non-KEV QNAP record with product \"QNAP NAS devices\" stays unmapped_product (no global alias)", async () => {
  // The record's vendor is QNAP's own vendor string here, so it is in scope by vendor, not by the gate.
  const rec = recordOf("CVE-2019-7193");
  rec.containers.cna.affected[0].vendor = "QNAP Systems Inc.";
  const o = await parse(rec, kevCatalog({ kevIds: new Set() }));
  const entries = cnaEntries(o, "7193 non-KEV");
  eq([entries.length, entries[0].product_id], [1, null], "one entry, no product");
  ok(o.issues.some((x) => x.kind === "unmapped_product" && x.product_raw === "QNAP NAS devices"), "unmapped_product issue");
  // The control: on KEV, its attribution row maps it to QTS.
  eq(slugsOf(cnaEntries(await parse(recordOf("CVE-2019-7193"), kevCatalog()), "7193")), ["qts"], "control: KEV + row");
});

Deno.test("Q2-N6 no automatic split: an unaliased \"X and Y\" string with no row stays unmapped_product", async () => {
  const rows = attributionRows().filter((r) => r.cveId !== "CVE-2017-12237");
  const o = await parse(recordOf("CVE-2017-12237"), kevCatalog({ attributions: rows }));
  const entries = cnaEntries(o, "12237 without its row");
  eq([entries.length, entries[0].product_id], [1, null], "one entry, no product");
  ok(o.issues.some((x) => x.kind === "unmapped_product" && x.product_raw === "Cisco IOS and IOS XE"), "unmapped_product issue");
});

Deno.test("Q2-N7 an attribution row for a CVE not on KEV is inert and raises no stale issue", async () => {
  const kevIds = new Set([...KEV_IDS].filter((id) => id !== "CVE-2015-0666"));
  const o = await parse(recordOf("CVE-2015-0666"), kevCatalog({ kevIds }));
  eq(o.kind, "out_of_scope", "kind");
  ok(!o.issues.some((x) => x.raw_value.startsWith(STALE)), "no stale issue: KEV removal is not a CNA change");
  eq((await parse(recordOf("CVE-2015-0666"), kevCatalog())).kind, "record", "control: on KEV");
});
