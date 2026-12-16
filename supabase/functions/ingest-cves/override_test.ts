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
import { type Json, kevCatalog, PID, recordOf } from "./fixtures/kev-na-groups.ts";
import { type Catalog, catalogFromRows, type EntryRow, kevCatalogFrom, type ParseOutcome, parseRecord } from "./parse.ts";

const OVERRIDE = "u2-16:override"; // OVERRIDE_PARSER in packages/matcher/src/types.ts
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

/** The catalog with Catalog.overrides set (loosely typed: the field is new). */
function withOverrides(base: unknown, rows: [string, number[]][]): Catalog {
  return { ...(base as object), overrides: new Map(rows.map(([c, p]) => [c, new Set(p)])) } as unknown as Catalog;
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

const KEV = { rev: "r", kev_ids: [], attributions: [], overrides: [{ cve_id: "CVE-2025-25249", product_ids: [11, 12] }] };

Deno.test("U2.16-K1 kevCatalogFrom maps catalog_kev()'s overrides to a Map of CVE id to a Set of product ids", () => {
  const k = kevCatalogFrom(KEV) as unknown as Record<string, unknown>;
  const m = k.overrides as Map<string, Set<number>>;
  ok(m instanceof Map, "overrides is a Map");
  eq([...m.keys()], ["CVE-2025-25249"], "keys");
  const s = m.get("CVE-2025-25249");
  ok(s instanceof Set, "a Set of product ids");
  eq([...(s ?? [])], [11, 12], "product ids");
  const empty = (kevCatalogFrom({ ...KEV, overrides: [] }) as unknown as Record<string, unknown>).overrides as Map<string, Set<number>>;
  eq(empty instanceof Map && empty.size, 0, "an empty list gives an empty Map");
  const cat = catalogFromRows({ vendors: [], aliases: [], partial: [], kev: KEV }) as unknown as Record<string, unknown>;
  ok(cat.overrides instanceof Map && (cat.overrides as Map<string, Set<number>>).has("CVE-2025-25249"), "catalogFromRows carries overrides");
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
  const o = recordOut(await parse(rec, withOverrides(kevCatalog(), [["CVE-2018-0151", [xe]]])), "XE listed");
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
  const o = await parse(rec, withOverrides(kevCatalog(), [["CVE-2014-2120", [asa]]]));
  const { entries, issues } = recordOut(o, "2120");
  eq(entries.filter((e) => e.product_id === asa).length, 0, "no attributed ASA entry");
  ok(issues.some((x) => x.kind === "unmapped_product" && x.raw_value === `${STALE}: rules parse`), "stale issue \"rules parse\"");
});
