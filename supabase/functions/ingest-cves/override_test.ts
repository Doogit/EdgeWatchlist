// U2.16 (D-47, 2026-12-16): a catalog unverified_overrides row reaches ingest. catalog_kev() (0026) returns the rows
// as "overrides" ({cve_id, product_ids}); kevCatalogFrom maps them to Catalog.overrides, and every CNA entry row whose
// product the row lists for the record's CVE is normalised with the matcher's override option, attributed copies
// included. The override rule is no CNA statement: it opens no unparsed_version issue, does not set has_unparsed,
// does not change exact_only, and the attribution gate ignores it. Expected behaviour, written before the build.
// The new Catalog field is passed through loosely typed objects, so this file type-checks against the old code.
//   deno test supabase/functions/ingest-cves/
import fortinetCat from "../../../catalog/vendors/fortinet.json" with { type: "json" };
import u216 from "../../../packages/matcher/fixtures/u2-16-cves.json" with { type: "json" };
import { evaluate } from "../../../packages/matcher/src/evaluate.ts";
import type { NormalizedEntry } from "../../../packages/matcher/src/types.ts";
import { NORMALIZER_VERSION } from "../../../packages/matcher/src/version.ts";
import { type Json, kevCatalog, PID, recordOf, VID } from "./fixtures/kev-na-groups.ts";
import { type Catalog, canonicalJson, catalogFromRows, type EntryRow, kevCatalogFrom, type ParseOutcome, parseRecord } from "./parse.ts";

const OVERRIDE = "u2-16:override"; // OVERRIDE_PARSER in packages/matcher/src/types.ts
const CISCO = VID.get("cisco") as number; // kevCatalog's Cisco vendor id
const STALE = "attribution no longer matches CNA data";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}
function throws(f: () => unknown, what: string, reason: string): void {
  try {
    f();
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (!msg.includes(reason)) throw new Error(`${what}: expected a throw naming "${reason}", got "${msg}"`);
    return;
  }
  throw new Error(`${what}: expected a throw`);
}

// ------------------------------------------------------------------ the Fortinet catalog as seeded

interface CatFile {
  vendor: { slug: string; name: string; own_filers: string[]; own_filer_org_ids: string[] };
  products: { slug: string; aliases: { source: string; vendor: string; product: string }[] }[];
}
const FORTINET = fortinetCat as unknown as CatFile;
const FID = 2;
const FPID = new Map<string, number>(); // product slug -> id
const BASE: Catalog = { vendors: [], aliases: [], partialListProductIds: [] };
{
  let pid = 2000;
  const strings = new Set<string>();
  for (const p of FORTINET.products) {
    const id = pid++;
    FPID.set(p.slug, id);
    for (const a of p.aliases) {
      if (a.source !== "cna") continue;
      strings.add(a.vendor);
      BASE.aliases.push({ vendorId: FID, vendorString: a.vendor, productString: a.product, productId: id, outOfScope: false });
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
const fpid = (slug: string): number => FPID.get(slug) ?? -1;

/**
 * The catalog with Catalog.overrides set from catalog_kev()-shaped rows through kevCatalogFrom, so the map has
 * whatever shape the build gives it. A row is [cve id, product ids, vendor id (default Fortinet)].
 */
function withOverrides(base: unknown, rows: [string, number[], number?][]): Catalog {
  const overrides = rows.map(([c, p, v]) => ({ cve_id: c, vendor_id: v ?? FID, product_ids: p }));
  return { ...(base as object), overrides: kevCatalogFrom({ kev_ids: [], attributions: [], overrides, rev: "r" }).overrides } as unknown as Catalog;
}

/** A whole CVE record around a u2-16 fixture's verbatim CNA affected list. */
function recordFor(id: string): Json {
  const f = (u216 as Json[]).find((r) => r.id === id);
  if (!f) throw new Error(`no fixture ${id}`);
  return {
    dataType: "CVE_RECORD",
    dataVersion: "5.1",
    cveMetadata: {
      cveId: id,
      state: "PUBLISHED",
      assignerOrgId: FORTINET.vendor.own_filer_org_ids[0],
      assignerShortName: "fortinet",
      datePublished: "2025-06-10T00:00:00.000Z",
      dateUpdated: "2026-12-08T00:00:00.000Z",
    },
    containers: { cna: { descriptions: [{ lang: "en", value: "test record" }], affected: structuredClone(f.affected), references: [] } },
  };
}

async function parse(rec: Json, catalog: Catalog): Promise<ParseOutcome> {
  return await parseRecord(JSON.stringify(rec), { cveId: rec.cveMetadata.cveId, upstreamAt: rec.cveMetadata.dateUpdated }, catalog);
}
function recordOut(o: ParseOutcome, what: string): { entries: EntryRow[]; issues: ParseOutcome["issues"] } {
  if (o.kind !== "record") throw new Error(`${what}: expected kind record, got ${o.kind}`);
  return { entries: o.row.entries.filter((e) => e.container === "cna"), issues: o.issues };
}
const entryOf = (entries: EntryRow[], productId: number, what: string): EntryRow => {
  const e = entries.find((x) => x.product_id === productId);
  if (!e) throw new Error(`${what}: no entry on product ${productId}`);
  return e;
};
const hasOverride = (e: EntryRow): boolean => e.rules.some((r) => r.parser === OVERRIDE);
function verdict(e: EntryRow, version: string): string {
  const entry: NormalizedEntry = { vendor: e.vendor_raw, product: e.product_raw, defaultStatus: e.default_status, rules: e.rules, profile: "fortinet", platforms: e.platforms };
  return evaluate([entry], { version, versionPattern: "^.+$" }).status;
}

// ------------------------------------------------------------------ kevCatalogFrom / catalogFromRows

const KEV = { rev: "r", kev_ids: [], attributions: [], overrides: [{ cve_id: "CVE-2025-25249", vendor_id: 2, product_ids: [11, 12] }] };

// Item 15 (0031): each row also carries its vendor id, so the map value is { vendorId, productIds }.
Deno.test("U2.16-K1 kevCatalogFrom maps catalog_kev()'s overrides to a Map of CVE id to the row's vendor id and a Set of product ids", () => {
  const k = kevCatalogFrom(KEV) as unknown as Record<string, unknown>;
  const m = k.overrides as Map<string, { vendorId: number; productIds: Set<number> }>;
  ok(m instanceof Map, "overrides is a Map");
  eq([...m.keys()], ["CVE-2025-25249"], "keys");
  const v = m.get("CVE-2025-25249");
  eq(v?.vendorId, 2, "the row's vendor id");
  ok(v?.productIds instanceof Set, "a Set of product ids");
  eq([...(v?.productIds ?? [])], [11, 12], "product ids");
  const empty = (kevCatalogFrom({ ...KEV, overrides: [] }) as unknown as Record<string, unknown>).overrides as Map<string, unknown>;
  eq(empty instanceof Map && empty.size, 0, "an empty list gives an empty Map");
  const cat = catalogFromRows({ vendors: [], aliases: [], partial: [], kev: KEV }) as unknown as Record<string, unknown>;
  ok(cat.overrides instanceof Map && (cat.overrides as Map<string, unknown>).has("CVE-2025-25249"), "catalogFromRows carries overrides");
});

Deno.test("U2.16-K2 kevCatalogFrom throws on missing or malformed overrides, so a bad read fails the run", () => {
  const row = KEV.overrides[0];
  const list = "no overrides list";
  const malformed = "a malformed override row";
  const bad: [string, unknown, string][] = [
    ["no overrides", { ...KEV, overrides: undefined }, list],
    ["overrides null", { ...KEV, overrides: null }, list],
    ["overrides not a list", { ...KEV, overrides: {} }, list],
    ["a row that is not an object", { ...KEV, overrides: [null] }, malformed],
    ["a row missing cve_id", { ...KEV, overrides: [{ ...row, cve_id: undefined }] }, malformed],
    ["a numeric cve_id", { ...KEV, overrides: [{ ...row, cve_id: 5 }] }, malformed],
    ["product_ids not a list", { ...KEV, overrides: [{ ...row, product_ids: 11 }] }, malformed],
    ["a text product id", { ...KEV, overrides: [{ ...row, product_ids: [11, "12"] }] }, malformed],
  ];
  for (const [what, v, reason] of bad) throws(() => kevCatalogFrom(v), what, reason);
});

// Item 15: an old database (before 0031) returns rows with no vendor_id. Reading them would drop the override's reach
// with no error, so the run fails instead.
Deno.test("U15-K2 kevCatalogFrom throws on an override row with a missing or non-numeric vendor_id", () => {
  const row = KEV.overrides[0];
  const malformed = "a malformed override row";
  const bad: [string, unknown][] = [
    ["a row missing vendor_id", { ...KEV, overrides: [{ cve_id: row.cve_id, product_ids: row.product_ids }] }],
    ["a null vendor_id", { ...KEV, overrides: [{ ...row, vendor_id: null }] }],
    ["a text vendor_id", { ...KEV, overrides: [{ ...row, vendor_id: "2" }] }],
  ];
  for (const [what, v] of bad) throws(() => kevCatalogFrom(v), what, malformed);
});

// ------------------------------------------------------------------ parse

Deno.test("U2.16-P1 CVE-2025-25249: the listed FortiOS entry carries the override rule, the unlisted FortiSwitchManager entry does not", async () => {
  const rec = recordFor("CVE-2025-25249");
  const plain = recordOut(await parse(rec, withOverrides(BASE, [])), "no override");
  const o = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-25249", [fpid("fortios")]]])), "fortios listed");
  const os = entryOf(o.entries, fpid("fortios"), "fortios");
  const fsm = entryOf(o.entries, fpid("fortiswitchmanager"), "fortiswitchmanager");
  ok(hasOverride(os), "the FortiOS entry carries the override rule");
  eq(os.rules[os.rules.length - 1], { kind: "unparsed", status: "unknown", parser: OVERRIDE, raw: {} }, "the override rule, appended last");
  eq(os.rules.slice(0, -1), entryOf(plain.entries, fpid("fortios"), "plain fortios").rules, "the CNA rules are unchanged");
  ok(!hasOverride(fsm), "the FortiSwitchManager entry (same CVE, not listed) has no override rule");
  eq(fsm.rules, entryOf(plain.entries, fpid("fortiswitchmanager"), "plain fsm").rules, "the unlisted entry is as without the row");
  // The rule is no CNA statement.
  eq(o.issues.filter((x) => x.kind === "unparsed_version"), [], "no unparsed_version issue from the override rule");
  eq([os.has_unparsed, os.exact_only], [false, entryOf(plain.entries, fpid("fortios"), "plain").exact_only], "has_unparsed and exact_only ignore it");
  // Verdicts: clear ones become unverified, affected stands.
  eq(verdict(entryOf(plain.entries, fpid("fortios"), "plain"), "7.6.3"), "not_affected", "precondition: 7.6.3 reads not_affected without the row");
  eq(["7.6.3", "7.2.0", "6.4.0"].map((v) => verdict(os, v)), ["unverified", "unverified", "unverified"], "clear verdicts are unverified");
  eq(verdict(os, "7.6.0"), "affected", "an affected version stays affected");
  eq(verdict(fsm, "7.2.0"), verdict(entryOf(plain.entries, fpid("fortiswitchmanager"), "plain"), "7.2.0"), "the unlisted product's verdict is unchanged");
});

Deno.test("U2.16-P2 a row listing both products overrides both; a row for another CVE overrides nothing here", async () => {
  const rec = recordFor("CVE-2025-25249");
  const both = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-25249", [fpid("fortios"), fpid("fortiswitchmanager")]]])), "both");
  ok(both.entries.every(hasOverride), "both listed entries carry the override rule");
  const other = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-49784", [fpid("fortios"), fpid("fortiswitchmanager")]]])), "other CVE");
  ok(!other.entries.some(hasOverride), "a row for another CVE puts no override rule on this record");
});

Deno.test("U2.16-P3 CVE-2025-64155 FortiSIEM single points: the override keeps exact_only and has_unparsed, and 7.1.0 is unverified", async () => {
  const rec = recordFor("CVE-2025-64155");
  const plain = entryOf(recordOut(await parse(rec, withOverrides(BASE, [])), "plain").entries, fpid("fortisiem"), "plain");
  const o = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-64155", [fpid("fortisiem")]]])), "listed");
  const e = entryOf(o.entries, fpid("fortisiem"), "fortisiem");
  ok(hasOverride(e), "the override rule is there");
  eq([e.exact_only, e.has_unparsed], [plain.exact_only, plain.has_unparsed], "exact_only and has_unparsed as without the row");
  eq(o.issues.filter((x) => x.kind === "unparsed_version"), [], "no unparsed_version issue");
  eq(verdict(plain, "7.1.0"), "not_affected", "precondition: 7.1.0 reads not_affected without the row");
  eq(verdict(e, "7.1.0"), "unverified", "7.1.0 is unverified with the row");
  eq(verdict(e, "7.1.8"), "affected", "a listed point stays affected");
});

Deno.test("U2.16-P4 attributed copies: only the copy on a listed product carries the override rule; issues unchanged", async () => {
  // CVE-2018-0151: one n/a CNA entry attributed to IOS and IOS XE (kev-na-groups C1).
  const ios = PID.get("cisco/cisco-ios-software") as number;
  const xe = PID.get("cisco/cisco-ios-xe-software") as number;
  const rec = recordOf("CVE-2018-0151");
  const plain = recordOut(await parse(rec, kevCatalog()), "plain");
  const o = recordOut(await parse(rec, withOverrides(kevCatalog(), [["CVE-2018-0151", [xe], CISCO]])), "XE listed");
  eq(o.entries.map((e) => e.product_id), [ios, xe], "still attributed to both products");
  ok(hasOverride(entryOf(o.entries, xe, "xe")), "the IOS XE copy carries the override rule");
  ok(!hasOverride(entryOf(o.entries, ios, "ios")), "the IOS copy does not");
  eq(o.issues, plain.issues, "the issues are those without the row");
  eq(entryOf(o.entries, xe, "xe").has_unparsed, entryOf(plain.entries, xe, "plain xe").has_unparsed, "has_unparsed as without the row");
});

Deno.test("U2.16-P5 the attribution gate ignores the override rule: an all-unaffected entry stays inert", async () => {
  // CVE-2014-2120 (kev-na-groups D2, ASA): the only CNA version is prose marked unaffected, so the row is inert ("rules
  // parse"). The override rule is unparsed with status unknown; counted, it would let the row apply.
  const asa = PID.get("cisco/cisco-secure-firewall-adaptive-security-appliance-asa-software") as number;
  const rec = recordOf("CVE-2014-2120");
  rec.containers.cna.affected[0].versions = [{ status: "unaffected", version: "see the advisory" }];
  rec.containers.cna.affected[0].defaultStatus = "unaffected";
  const o = await parse(rec, withOverrides(kevCatalog(), [["CVE-2014-2120", [asa], CISCO]]));
  const { entries, issues } = recordOut(o, "2120");
  const asaEntries = entries.filter((e) => e.product_id === asa);
  eq(asaEntries.filter((e) => e.product_raw !== "").length, 0, "no attributed ASA entry");
  // Item 15: the gated Cisco CNA entry is a vendor match, so the listed ASA gets only its override-only entry.
  eq(asaEntries.map((e) => e.rules), [[{ kind: "unparsed", status: "unknown", parser: OVERRIDE, raw: {} }]], "ASA's only entry is override-only");
  ok(issues.some((x) => x.kind === "unmapped_product" && x.raw_value === `${STALE}: rules parse`), "stale issue \"rules parse\"");
});

// ------------------------------------------------------------------ item 15: override reach (rule 6, D-47 2026-12-21)
// A listed product with no CNA entry on the CVE gets one override-only entry, built directly (never through
// normalize), provided some CNA entry of the record already carries the row's vendor id. Records are built in code.

const PROXY_PATTERN = "^[vV]?\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}$"; // fortiproxy's version_pattern in catalog/vendors/fortinet.json

/** A CNA affected entry: one affected range [lo, hi). */
const cnaEntry = (product: string, lo = "7.0.0", hi = "7.0.5"): Json => ({
  vendor: "Fortinet",
  product,
  defaultStatus: "unaffected",
  versions: [{ version: lo, lessThan: hi, status: "affected", versionType: "semver" }],
});
/** A Fortinet-filed CVE record built in code around the given CNA affected list. */
function built(cveId: string, affected: Json[]): Json {
  return {
    dataType: "CVE_RECORD",
    dataVersion: "5.1",
    cveMetadata: {
      cveId,
      state: "PUBLISHED",
      assignerOrgId: FORTINET.vendor.own_filer_org_ids[0],
      assignerShortName: "fortinet",
      datePublished: "2025-06-10T00:00:00.000Z",
      dateUpdated: "2026-12-08T00:00:00.000Z",
    },
    containers: { cna: { descriptions: [{ lang: "en", value: "test record" }], affected, references: [] } },
  };
}
async function sha256Hex(text: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
/** The §1 shape of the override-only entry for a product of a vendor. */
async function overrideOnly(vendorId: number, productId: number): Promise<EntryRow> {
  return {
    container: "cna",
    vendor_raw: "",
    product_raw: "",
    vendor_id: vendorId,
    product_id: productId,
    default_status: "unknown",
    platforms: [],
    rules: [{ kind: "unparsed", status: "unknown", parser: OVERRIDE, raw: {} }],
    has_unparsed: false,
    exact_only: false,
    normalizer_version: NORMALIZER_VERSION,
    entry_sha256: await sha256Hex(canonicalJson({ parser: OVERRIDE, product_id: productId })),
  };
}
const same = (got: unknown, want: unknown, what: string): void => eq(canonicalJson(got), canonicalJson(want), what);
const onProduct = (entries: EntryRow[], productId: number): EntryRow[] => entries.filter((e) => e.product_id === productId);
function verdictIn(e: EntryRow, version: string, versionPattern: string): string {
  const entry: NormalizedEntry = { vendor: e.vendor_raw, product: e.product_raw, defaultStatus: e.default_status, rules: e.rules, profile: "generic", platforms: e.platforms };
  return evaluate([entry], { version, versionPattern }).status;
}

Deno.test("U15-1 a listed product with no CNA entry gets exactly one override-only entry of the stored shape, after the CNA entries", async () => {
  const rec = built("CVE-2025-70001", [cnaEntry("FortiOS")]);
  const plain = recordOut(await parse(rec, withOverrides(BASE, [])), "no row");
  const o = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-70001", [fpid("fortiproxy")]]])), "fortiproxy listed");
  const proxy = onProduct(o.entries, fpid("fortiproxy"));
  eq(proxy.length, 1, "exactly one fortiproxy entry");
  same(proxy[0], await overrideOnly(FID, fpid("fortiproxy")), "the override-only entry");
  eq(o.entries.indexOf(proxy[0]), o.entries.length - 1, "pushed after the record's CNA entries");
  same(o.entries.slice(0, -1), plain.entries, "the CNA entries are as without the row");
  same(o.issues, plain.issues, "no issue is added");
  // Every version is unverified, inside and outside the product's pattern.
  for (const v of ["7.0.2", "7.0.5", "7.4.9", "1.0.0", "7.0", "not-a-version"]) eq(verdictIn(proxy[0], v, PROXY_PATTERN), "unverified", `fortiproxy ${v}`);
});

Deno.test("U15-2 without the row, or with a row for another CVE, the product gets no entry", async () => {
  const rec = built("CVE-2025-70002", [cnaEntry("FortiOS")]);
  const none = recordOut(await parse(rec, withOverrides(BASE, [])), "no row");
  const other = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-70099", [fpid("fortiproxy")]]])), "other CVE");
  const listed = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-70002", [fpid("fortiproxy")]]])), "listed");
  eq(onProduct(listed.entries, fpid("fortiproxy")).length, 1, "precondition: the row on this CVE gives an entry");
  eq(onProduct(none.entries, fpid("fortiproxy")).length, 0, "no row: no fortiproxy entry");
  eq(onProduct(other.entries, fpid("fortiproxy")).length, 0, "a row for another CVE: no fortiproxy entry");
});

Deno.test("U15-3 no CNA entry of the row's vendor: no override-only entry", async () => {
  const rec = built("CVE-2025-70003", [cnaEntry("FortiOS")]);
  const plain = recordOut(await parse(rec, withOverrides(BASE, [])), "no row");
  const match = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-70003", [fpid("fortiproxy")], FID]])), "vendor matches");
  eq(onProduct(match.entries, fpid("fortiproxy")).length, 1, "precondition: the row with the record's vendor gives an entry");
  const miss = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-70003", [fpid("fortiproxy")], FID + 97]])), "other vendor");
  same(miss.entries, plain.entries, "a row of another vendor adds no entry");
  // A Cisco record and a row of the Fortinet vendor (kevCatalog ids): no entry either.
  const xeRec = recordOf("CVE-2017-12319");
  const fortios = PID.get("fortinet/fortios") as number;
  const cisco = recordOut(await parse(xeRec, withOverrides(kevCatalog(), [["CVE-2017-12319", [fortios], VID.get("fortinet")]])), "fortinet row on a cisco record");
  eq(onProduct(cisco.entries, fortios).length, 0, "no fortios entry on a Cisco-only record");
});

Deno.test("U15-4 a gate-matched and a KEV-attributed CNA entry each count as a vendor match", async () => {
  const ios = PID.get("cisco/cisco-ios-software") as number;
  const xr = PID.get("cisco/cisco-ios-xr-software") as number;
  // CVE-2017-12319 (kev-na-groups B2): an n/a CNA vendor taken by the own-filer gate (IOS XE).
  const gate = recordOut(await parse(recordOf("CVE-2017-12319"), withOverrides(kevCatalog(), [["CVE-2017-12319", [ios], CISCO]])), "gate");
  same(onProduct(gate.entries, ios), [await overrideOnly(CISCO, ios)], "IOS gets the override-only entry beside the gated IOS XE entry");
  // CVE-2018-0151 (C1): one n/a CNA entry attributed to IOS and IOS XE.
  const attr = recordOut(await parse(recordOf("CVE-2018-0151"), withOverrides(kevCatalog(), [["CVE-2018-0151", [xr], CISCO]])), "attributed");
  same(onProduct(attr.entries, xr), [await overrideOnly(CISCO, xr)], "IOS XR gets the override-only entry beside the attributed copies");
});

Deno.test("U15-5 a product with a CNA entry gets the override on that entry and no override-only entry (exactly one entry)", async () => {
  const proxy = fpid("fortiproxy");
  const row: [string, number[]][] = [["CVE-2025-70005", [proxy]]];
  const without = recordOut(await parse(built("CVE-2025-70005", [cnaEntry("FortiOS")]), withOverrides(BASE, row)), "no CNA entry");
  same(onProduct(without.entries, proxy), [await overrideOnly(FID, proxy)], "precondition: override-only while the CNA has no entry");
  // The CNA later adds an entry for the product.
  const added = recordOut(await parse(built("CVE-2025-70005", [cnaEntry("FortiOS"), cnaEntry("FortiProxy")]), withOverrides(BASE, row)), "CNA entry added");
  const e = onProduct(added.entries, proxy);
  eq(e.length, 1, "exactly one fortiproxy entry");
  eq(e[0].product_raw, "FortiProxy", "it is the CNA entry");
  eq(e[0].rules[e[0].rules.length - 1], { kind: "unparsed", status: "unknown", parser: OVERRIDE, raw: {} }, "carrying the override rule last");
  // Attributed copies count as entries: CVE-2018-0151's IOS XE copy carries the override, no second IOS XE entry.
  const xe = PID.get("cisco/cisco-ios-xe-software") as number;
  const xr = PID.get("cisco/cisco-ios-xr-software") as number;
  const attr = recordOut(await parse(recordOf("CVE-2018-0151"), withOverrides(kevCatalog(), [["CVE-2018-0151", [xe, xr], CISCO]])), "attributed");
  eq(onProduct(attr.entries, xr).length, 1, "precondition: the unlisted-by-CNA IOS XR gets its entry");
  eq(onProduct(attr.entries, xe).length, 1, "IOS XE keeps exactly its attributed copy");
  ok(onProduct(attr.entries, xe)[0].product_raw !== "", "and it is the attributed copy");
});

Deno.test("U15-6 an affected entry of another product stays affected and unchanged", async () => {
  const rec = built("CVE-2025-70006", [cnaEntry("FortiOS")]);
  const plain = recordOut(await parse(rec, withOverrides(BASE, [])), "no row");
  const o = recordOut(await parse(rec, withOverrides(BASE, [["CVE-2025-70006", [fpid("fortiproxy")]]])), "fortiproxy listed");
  eq(onProduct(o.entries, fpid("fortiproxy")).length, 1, "precondition: fortiproxy gets the override-only entry");
  const os = onProduct(o.entries, fpid("fortios"));
  same(os, onProduct(plain.entries, fpid("fortios")), "the FortiOS entry is as without the row");
  eq(verdictIn(os[0], "7.0.2", PROXY_PATTERN), "affected", "FortiOS 7.0.2 stays affected");
});

Deno.test("U15-8 a CNA string mapped by an out_of_scope alias (product_id null) gives the listed product its override-only entry", async () => {
  const cat: Catalog = { ...BASE, aliases: [...BASE.aliases, { vendorId: FID, vendorString: "Fortinet", productString: "FortiLegacy", productId: null, outOfScope: true }] };
  const proxy = fpid("fortiproxy");
  const rec = built("CVE-2025-70008", [cnaEntry("FortiLegacy")]);
  const plain = recordOut(await parse(rec, withOverrides(cat, [])), "no row");
  eq(plain.entries.map((e) => e.product_id), [null], "precondition: the out-of-scope alias stores an entry with no product");
  const o = recordOut(await parse(rec, withOverrides(cat, [["CVE-2025-70008", [proxy]]])), "listed");
  same(onProduct(o.entries, proxy), [await overrideOnly(FID, proxy)], "exactly one override-only entry, from the vendor match");
  same(o.entries.slice(0, -1), plain.entries, "the out-of-scope entry is unchanged");
});

Deno.test("U15-9 a withdrawn record and an out-of-scope record with an override row give no entry and do not throw", async () => {
  const row: [string, number[]][] = [["CVE-2025-70009", [fpid("fortiproxy")]]];
  const withdrawn = built("CVE-2025-70009", []);
  withdrawn.cveMetadata.state = "REJECTED";
  withdrawn.cveMetadata.dateRejected = "2026-12-09T00:00:00.000Z";
  withdrawn.containers.cna.rejectedReasons = [{ lang: "en", value: "duplicate" }];
  const w = await parse(withdrawn, withOverrides(BASE, row));
  if (w.kind !== "record") throw new Error(`withdrawn: expected record, got ${w.kind}`);
  eq(w.row.state, "withdrawn", "withdrawn state");
  eq(w.row.entries, [], "a withdrawn record has no entries");
  const other = built("CVE-2025-70009", [{ vendor: "Acme", product: "Widget", defaultStatus: "unaffected", versions: [] }]);
  const o = await parse(other, withOverrides(BASE, row));
  eq(o.kind, "out_of_scope", "a record with no catalog vendor stays out of scope");
});

Deno.test("U15-7 parsing twice gives identical rows; each product's entry hash is its own and hashes no CNA text", async () => {
  const rows: [string, number[]][] = [["CVE-2025-70007", [fpid("fortiproxy"), fpid("fortiweb")]]];
  const a = recordOut(await parse(built("CVE-2025-70007", [cnaEntry("FortiOS")]), withOverrides(BASE, rows)), "first");
  const b = recordOut(await parse(built("CVE-2025-70007", [cnaEntry("FortiOS", "6.0.0", "6.0.9")]), withOverrides(BASE, rows)), "other CNA text");
  const c = recordOut(await parse(built("CVE-2025-70007", [cnaEntry("FortiOS")]), withOverrides(BASE, rows)), "second");
  same(c, a, "identical rows on a second parse");
  const only = (x: { entries: EntryRow[] }) => x.entries.filter((e) => e.product_raw === "");
  eq(only(a).map((e) => e.product_id), [fpid("fortiproxy"), fpid("fortiweb")], "one entry per listed product, in row order");
  eq(only(b).map((e) => e.entry_sha256), only(a).map((e) => e.entry_sha256), "the hash does not depend on the CNA text");
  ok(only(a)[0].entry_sha256 !== only(a)[1].entry_sha256, "the two products' hashes differ");
});
