// Multi-product aliases (#225; D-13, D-47, D-48; 2026-12-21 panel conditions 3, 4, 7;
// 2026-12-29 panel mixed-CVE regression). Pure logic tests with builders (D-72).

import { deepStrictEqual as assertEquals, throws as assertThrows } from "node:assert/strict";
import { evaluate, evaluateEntry } from "../../../packages/matcher/src/evaluate.ts";
import { buildSafeVersionTable } from "../../../packages/matcher/src/safe-versions.ts";
import { OVERRIDE_PARSER } from "../../../packages/matcher/src/types.ts";
import { makeRenormalizeHandler } from "../worker/renormalize.ts";
import {
  type Catalog,
  type EntryRow,
  INERT_MULTI_ALIAS,
  kevCatalogFrom,
  parseRecord,
} from "./parse.ts";

const BASE_CATALOG: Catalog = {
  vendors: [
    {
      id: 1,
      slug: "fortinet",
      name: "Fortinet",
      vendorStrings: ["Fortinet"],
      ownFilers: ["fortinet"],
      ownFilerOrgIds: ["6abe59d8-c742-4dff-8ce8-9b0ca1073da8"],
    },
  ],
  aliases: [
    { vendorId: 1, vendorString: "Fortinet", productString: "FortiOS", productId: 10, outOfScope: false },
    { vendorId: 1, vendorString: "Fortinet", productString: "FortiProxy", productId: 11, outOfScope: false },
    { vendorId: 1, vendorString: "Fortinet", productString: "FortiOS-6K7K", productId: 12, outOfScope: false },
  ],
  partialListProductIds: [],
  kevIds: new Set(),
  kevAttributions: [],
  kevRev: "rev-multi-1",
  overrides: new Map(),
  multiProductAliases: [
    {
      vendorId: 1,
      cnaVendor: "Fortinet",
      cnaProduct: "Fortinet FortiOS, FortiProxy",
      productIds: [10, 11, 12],
    },
  ],
};

interface Affected {
  product: string;
  versions: { version: string; status: string; lessThan?: string }[];
  defaultStatus?: string;
}

function cveJson(cveId: string, product: string, versions: Affected["versions"]): string {
  return cveOf(cveId, [{ product, versions }]);
}

function cveOf(cveId: string, affected: Affected[]): string {
  return JSON.stringify({
    dataType: "CVE_RECORD",
    dataVersion: "5.1",
    cveMetadata: {
      cveId,
      state: "PUBLISHED",
      assignerOrgId: "6abe59d8-c742-4dff-8ce8-9b0ca1073da8",
      assignerShortName: "fortinet",
      datePublished: "2024-05-01T00:00:00Z",
      dateUpdated: "2024-05-02T00:00:00Z",
    },
    containers: {
      cna: {
        affected: affected.map((a) => ({ vendor: "Fortinet", ...a })),
      },
    },
  });
}

// FortiOS's catalog pattern. A pattern the matcher refuses (unbounded "\d+") makes every verdict unverified, which
// would hide what the rules say.
const PATTERN = "^[vV]?\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}$";

const MIXED_FORTINET_TEXT =
  "FortiOS 6.0.0 to 6.0.4, 5.6.3 to 5.6.7 and 5.4.6 to 5.4.12, FortiProxy 2.0.0, 1.2.0 to 1.2.8, 1.1.0 to 1.1.6, 1.0.0 to 1.0.7";
const LONG_EXACT_TEXT =
  "FortiOS 7.2.1, 7.2.0, 7.0.6, 7.0.5, 7.0.4, 7.0.3, 7.0.2, 7.0.1, 7.0.0; FortiProxy 7.2.0, 7.0.6, 7.0.5, 7.0.4, 7.0.3, 7.0.2, 7.0.1, 7.0.0";

Deno.test("MPA-K1 kevCatalogFrom parses multi_product_aliases and defaults to [] when absent", () => {
  const k = kevCatalogFrom({
    kev_ids: [],
    attributions: [],
    overrides: [],
    multi_product_aliases: [
      { vendor_id: 1, cna_vendor: "Fortinet", cna_product: "Fortinet FortiOS, FortiProxy", product_ids: [10, 11, 12] },
    ],
    rev: "r1",
  });
  assertEquals(k.multiProductAliases, [
    { vendorId: 1, cnaVendor: "Fortinet", cnaProduct: "Fortinet FortiOS, FortiProxy", productIds: [10, 11, 12] },
  ]);
  const legacy = kevCatalogFrom({ kev_ids: [], attributions: [], overrides: [], rev: "r0" });
  assertEquals(legacy.multiProductAliases, []);
});

Deno.test("MPA-K2 kevCatalogFrom throws on malformed multi_product_aliases", () => {
  const base = { kev_ids: [], attributions: [], overrides: [], rev: "r1" };
  assertThrows(() => kevCatalogFrom({ ...base, multi_product_aliases: "bad" }));
  assertThrows(() => kevCatalogFrom({ ...base, multi_product_aliases: [{ vendor_id: "1" }] }));
  assertThrows(() =>
    kevCatalogFrom({
      ...base,
      multi_product_aliases: [{ vendor_id: 1, cna_vendor: "F", cna_product: "P", product_ids: [10] }],
    }),
  );
});

Deno.test("MPA-M1 mixed Fortinet prose & long unread exact map to every listed product (non-KEV, Condition 7)", async () => {
  for (const [cveId, ver] of [
    ["CVE-2024-90001", MIXED_FORTINET_TEXT],
    ["CVE-2024-90002", LONG_EXACT_TEXT],
  ] as const) {
    const out = await parseRecord(
      cveJson(cveId, "  fortinet fortios, fortiproxy  ", [{ version: ver, status: "affected" }]),
      { cveId, upstreamAt: "2024-05-02T00:00:00Z" },
      BASE_CATALOG,
    );
    assertEquals(out.kind, "record");
    if (out.kind !== "record") throw new Error("unreachable");
    assertEquals(
      out.row.entries.map((e) => e.product_id),
      [10, 11, 12],
      `${cveId}: one copy per listed product`,
    );
    assertEquals(
      out.issues.filter((i) => i.kind === "unmapped_product"),
      [],
      `${cveId}: no unmapped_product issue when gate passes`,
    );
    // Every copy evaluates to unverified for a valid FortiOS version and gives no safe version (M4).
    for (const copy of out.row.entries) {
      const normalized = {
        vendor: "Fortinet",
        product: copy.product_raw,
        profile: "fortinet",
        defaultStatus: copy.default_status,
        platforms: copy.platforms,
        rules: copy.rules,
      };
      const v = evaluateEntry(normalized, { version: "7.4.4", versionPattern: PATTERN });
      assertEquals(v.status, "unverified", `${cveId}: copy on product ${copy.product_id} must stay unverified`);
      assertEquals(v.rule, copy.rules[0], `${cveId}: the copy's own rule must be what blocks the verdict`);
      const sv = buildSafeVersionTable({
        product: { id: `p-${copy.product_id}`, vendor: "Fortinet", versionPattern: PATTERN },
        cves: [{ id: cveId, entries: [normalized] }],
        unmappedCount: 0,
        knownTrains: ["7.4"],
        asOf: "2026-12-29",
        coverage: { since: "2024-01-01", plus_kev: true },
      });
      assertEquals(sv.every((r) => r.status === "unparsed"), true, `${cveId}: safe versions must be unparsed`);
    }
  }
});

Deno.test("MPA-M2 Condition 3 conservative gate: readable range, readable exact, and <=64-char unread exact stay inert", async () => {
  const cases = [
    ["CVE-2024-90010", [{ version: "6.0.0", lessThan: "6.0.5", status: "affected" }]],
    ["CVE-2024-90011", [{ version: "10.5(2)SU10", status: "affected" }]],
    // Condition 3: BOTH > MAX_VERSION (64) AND unreadExact must hold for an exact rule.
    ["CVE-2024-90012", [{ version: "FortiOS 7.2.1, 7.2.0", status: "affected" }]],
    // All-unaffected entry must also stay inert (D-13/D-47).
    ["CVE-2024-90013", [{ version: "N/A", status: "unaffected" }]],
  ] as const;

  for (const [cveId, versions] of cases) {
    const out = await parseRecord(
      cveJson(cveId, "Fortinet FortiOS, FortiProxy", [...versions]),
      { cveId, upstreamAt: "2024-05-02T00:00:00Z" },
      BASE_CATALOG,
    );
    assertEquals(out.kind, "record");
    if (out.kind !== "record") throw new Error("unreachable");
    assertEquals(out.row.entries.length, 1, `${cveId}: inert row produces single unmapped entry`);
    assertEquals(out.row.entries[0].product_id, null, `${cveId}: product_id remains null`);
    const unmapped = out.issues.filter((i) => i.kind === "unmapped_product");
    assertEquals(unmapped.length, 1, `${cveId}: exactly one unmapped_product issue`);
    assertEquals(unmapped[0].raw_value.startsWith(INERT_MULTI_ALIAS), true, `${cveId}: inert issue reason`);
  }
});

Deno.test("MPA-M3 negative control: without multi_product_aliases row, entry stays unmapped with blank issue", async () => {
  const noMulti: Catalog = { ...BASE_CATALOG, multiProductAliases: [] };
  const out = await parseRecord(
    cveJson("CVE-2024-90020", "Fortinet FortiOS, FortiProxy", [{ version: MIXED_FORTINET_TEXT, status: "affected" }]),
    { cveId: "CVE-2024-90020", upstreamAt: "2024-05-02T00:00:00Z" },
    noMulti,
  );
  assertEquals(out.kind, "record");
  if (out.kind !== "record") throw new Error("unreachable");
  assertEquals(out.row.entries.length, 1);
  assertEquals(out.row.entries[0].product_id, null);
  const unmapped = out.issues.filter((i) => i.kind === "unmapped_product");
  assertEquals(unmapped.length, 1);
  assertEquals(unmapped[0].raw_value, "");
});

Deno.test("MPA-MIXED (2026-12-29 panel): same string binds on N/A CVE and stays inert on readable-exact CVE", async () => {
  const passing = await parseRecord(
    cveJson("CVE-2024-90030", "Fortinet FortiOS, FortiProxy", [{ version: "N/A", status: "affected" }]),
    { cveId: "CVE-2024-90030", upstreamAt: "2024-05-02T00:00:00Z" },
    BASE_CATALOG,
  );
  const failing = await parseRecord(
    cveJson("CVE-2024-90031", "Fortinet FortiOS, FortiProxy", [{ version: "7.0.1", status: "affected" }]),
    { cveId: "CVE-2024-90031", upstreamAt: "2024-05-02T00:00:00Z" },
    BASE_CATALOG,
  );
  assertEquals(passing.kind, "record");
  assertEquals(failing.kind, "record");
  if (passing.kind !== "record" || failing.kind !== "record") throw new Error("unreachable");
  assertEquals(passing.row.entries.map((e) => e.product_id), [10, 11, 12]);
  assertEquals(passing.issues.filter((i) => i.kind === "unmapped_product"), []);
  assertEquals(failing.row.entries.map((e) => e.product_id), [null]);
  const failIssues = failing.issues.filter((i) => i.kind === "unmapped_product");
  assertEquals(failIssues.length, 1);
  assertEquals(failIssues[0].raw_value.startsWith(INERT_MULTI_ALIAS), true);
});

const STRING = "Fortinet FortiOS, FortiProxy";
const PROSE = { version: MIXED_FORTINET_TEXT, status: "affected" };
const RANGE = { version: "7.0.0", lessThan: "7.0.5", status: "affected" };
const INERT = [`${INERT_MULTI_ALIAS}: gate not met`];

async function parsed(cveId: string, affected: Affected[], catalog: Catalog = BASE_CATALOG) {
  const out = await parseRecord(cveOf(cveId, affected), { cveId, upstreamAt: "2024-05-02T00:00:00Z" }, catalog);
  if (out.kind !== "record") throw new Error(`${cveId}: ${out.kind}`);
  return {
    entries: out.row.entries,
    products: out.row.entries.map((e) => e.product_id),
    unmapped: out.issues.filter((i) => i.kind === "unmapped_product").map((i) => i.raw_value),
    unparsed: out.issues.filter((i) => i.kind === "unparsed_version").map((i) => i.raw_value),
  };
}

// The verdict a device gets for one product: every entry on that product, evaluated together.
function verdict(entries: EntryRow[], productId: number, version: string): string {
  const own = entries
    .filter((e) => e.product_id === productId)
    .map((e) => ({
      vendor: "Fortinet",
      product: e.product_raw,
      profile: "fortinet",
      defaultStatus: e.default_status,
      platforms: e.platforms,
      rules: e.rules,
    }));
  return evaluate(own, { version, versionPattern: PATTERN }).status;
}

Deno.test("MPA-G1 one readable rule beside unreadable ones keeps the row inert, in either order", async () => {
  for (const versions of [
    [PROSE, RANGE],
    [RANGE, PROSE],
    [PROSE, { version: "7.0.1", status: "affected" }],
    [PROSE, { version: "7.0.1", status: "unaffected" }],
    [{ version: "N/A", status: "affected" }, RANGE],
    [PROSE, { version: "FortiOS 7.2.1, 7.2.0", status: "affected" }],
  ]) {
    const r = await parsed("CVE-2024-90050", [{ product: STRING, versions }]);
    assertEquals(r.products, [null], JSON.stringify(versions));
    assertEquals(r.unmapped, INERT, JSON.stringify(versions));
  }
});

Deno.test("MPA-G2 every default status leaves the copies unverified", async () => {
  for (const defaultStatus of [undefined, "unknown", "affected", "unaffected"]) {
    for (const version of [MIXED_FORTINET_TEXT, LONG_EXACT_TEXT, "N/A"]) {
      const r = await parsed("CVE-2024-90051", [
        { product: STRING, defaultStatus, versions: [{ version, status: "affected" }] },
      ]);
      const what = `default ${defaultStatus}, ${version.slice(0, 20)}`;
      assertEquals(r.products, [10, 11, 12], what);
      for (const p of [10, 11, 12]) {
        for (const v of ["6.0.2", "7.4.4"]) assertEquals(verdict(r.entries, p, v), "unverified", `${what}: ${p} ${v}`);
      }
    }
  }
});

Deno.test("MPA-G3 two entries with one string: each is gated alone, and the readable one keeps its issue", async () => {
  const pass = { product: STRING, versions: [PROSE] };
  const fail = { product: STRING, versions: [RANGE] };
  const a = await parsed("CVE-2024-90052", [pass, fail]);
  assertEquals(a.products, [10, 11, 12, null]);
  assertEquals(a.unmapped, INERT);
  const b = await parsed("CVE-2024-90053", [fail, pass]);
  assertEquals(b.products, [null, 10, 11, 12]);
  assertEquals(b.unmapped, INERT);
});

Deno.test("MPA-G4 a listed product with its own CNA entry keeps it: affected stands, a clear verdict is unverified", async () => {
  const own = { product: "FortiOS", defaultStatus: "unaffected", versions: [RANGE] };
  const combined = { product: STRING, versions: [PROSE] };
  for (const affected of [
    [own, combined],
    [combined, own],
  ]) {
    const r = await parsed("CVE-2024-90054", affected);
    assertEquals([...r.products].sort(), [10, 10, 11, 12]);
    assertEquals(r.unmapped, []);
    assertEquals(verdict(r.entries, 10, "7.0.3"), "affected");
    assertEquals(verdict(r.entries, 10, "7.0.5"), "unverified");
  }
  // Without the combined string the same version is clear, so the copy is what makes it unverified.
  const alone = await parsed("CVE-2024-90054", [own]);
  assertEquals(verdict(alone.entries, 10, "7.0.5"), "not_affected");
});

Deno.test("MPA-G5 an override row on the same CVE marks only its own products, and adds no second entry for a copy", async () => {
  const cve = "CVE-2024-90055";
  const withOverride = (...ids: number[]): Catalog => ({
    ...BASE_CATALOG,
    overrides: new Map([[cve, { vendorId: 1, productIds: new Set(ids) }]]),
  });
  const marked = (es: EntryRow[]) =>
    es.filter((e) => e.rules.some((r) => r.parser === OVERRIDE_PARSER)).map((e) => e.product_id);

  // 11 is a copy; 13 has no CNA entry, so it gets the override-only one.
  const pass = await parsed(cve, [{ product: STRING, versions: [PROSE] }], withOverride(11, 13));
  assertEquals(pass.products, [10, 11, 12, 13]);
  assertEquals(marked(pass.entries), [11, 13]);
  assertEquals(pass.unmapped, []);

  const fail = await parsed(cve, [{ product: STRING, versions: [RANGE] }], withOverride(11));
  assertEquals(fail.products, [null, 11]);
  assertEquals(marked(fail.entries), [11]);
  assertEquals(fail.unmapped, INERT);
});

Deno.test("MPA-G6 a row applies only to its own vendor's entries", async () => {
  const other = { vendorId: 2, cnaVendor: "Acme", cnaProduct: STRING, productIds: [20, 21] };
  const vendors = [...BASE_CATALOG.vendors, { ...BASE_CATALOG.vendors[0], id: 2, slug: "acme", name: "Acme", vendorStrings: ["Acme"] }];
  const affected = [{ product: STRING, versions: [PROSE] }];

  const both = await parsed("CVE-2024-90056", affected, {
    ...BASE_CATALOG,
    vendors,
    multiProductAliases: [other, ...(BASE_CATALOG.multiProductAliases ?? [])],
  });
  assertEquals(both.products, [10, 11, 12]);

  const onlyOther = await parsed("CVE-2024-90056", affected, { ...BASE_CATALOG, vendors, multiProductAliases: [other] });
  assertEquals(onlyOther.products, [null]);
  assertEquals(onlyOther.unmapped, [""]);
});

Deno.test("MPA-G7 an unparsed value raises one issue per entry, not one per copy, whether or not the row applies", async () => {
  const pass = await parsed("CVE-2024-90057", [{ product: STRING, versions: [PROSE] }]);
  assertEquals(pass.products, [10, 11, 12]);
  assertEquals(pass.unparsed, [MIXED_FORTINET_TEXT]);
  const fail = await parsed("CVE-2024-90057", [{ product: STRING, versions: [PROSE, RANGE] }]);
  assertEquals(fail.products, [null]);
  assertEquals(fail.unparsed, [MIXED_FORTINET_TEXT]);
});

Deno.test("MPA-G8 the D-26 catch-all of a partial-list product or another filer keeps the row inert", async () => {
  const affected = [{ product: STRING, versions: [{ version: LONG_EXACT_TEXT, status: "affected" }] }];
  assertEquals((await parsed("CVE-2024-90058", affected)).products, [10, 11, 12]);

  const partial = await parsed("CVE-2024-90058", affected, { ...BASE_CATALOG, partialListProductIds: [11] });
  assertEquals(partial.products, [null]);
  assertEquals(partial.unmapped, INERT);

  const vendors = [{ ...BASE_CATALOG.vendors[0], ownFilerOrgIds: ["00000000-0000-4000-8000-000000000000"] }];
  const otherFiler = await parsed("CVE-2024-90058", affected, { ...BASE_CATALOG, vendors });
  assertEquals(otherFiler.products, [null]);
  assertEquals(otherFiler.unmapped, INERT);
});

Deno.test("MPA-WORKER renormalize_cve replays multi_product_aliases with kevRev", async () => {
  const raw = JSON.parse(
    cveJson("CVE-2024-90040", "Fortinet FortiOS, FortiProxy", [{ version: LONG_EXACT_TEXT, status: "affected" }]),
  );
  let appliedProducts: (number | null)[] = [];
  let appliedRev: string | null = null;
  const handler = makeRenormalizeHandler({
    version: "12",
    catalog: BASE_CATALOG,
    loadRecord: () => Promise.resolve({ raw, rawSha256: "a".repeat(64) }),
    apply: (args) => {
      appliedProducts = args.entries.map((e) => e.product_id);
      appliedRev = args.kevRev;
      return Promise.resolve(args.entries.length);
    },
    descope: () => Promise.resolve(0),
  });
  await handler({
    id: 1,
    attempts: 1,
    max_attempts: 5,
    kind: "renormalize_cve",
    dedup_key: "renormalize_cve:CVE-2024-90040",
    payload: { cve_id: "CVE-2024-90040", normalizer_version: "12" },
  });
  assertEquals(appliedProducts, [10, 11, 12]);
  assertEquals(appliedRev, "rev-multi-1");
});
