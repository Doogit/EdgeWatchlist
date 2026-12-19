// U4.4b: resolve the valid CSV rows against the synced catalog (docs/csv-spec.md section 4 and 9,
// ARCHITECTURE 4.1 and 7.1, D-47, D-48, D-66). Written before the code. The oracle is the published
// sample schemas/v1/fixtures/catalog.1.0.json, which the CLI did not write.
import { strict as assert } from "node:assert";
import { runCheck } from "../src/check.ts";
import type { ValidRow } from "../src/csv.ts";
import { type ResolveData, type RowOutcome, resolveRows } from "../src/resolve.ts";
import { MISSING_RECORDS, memoryStore } from "../src/sync.ts";
import { checkStore, csv, HEADER } from "./check-fixtures.ts";
import { syncedStore } from "./local-data.ts";
import { resolveFromStore } from "./store-helpers.ts";
import { baseIndex, encode, HOUR, INGEST_AT, type Json, sample } from "./sync-fixtures.ts";

const fresh = () => new Date(INGEST_AT + HOUR);

const row = (line: number, vendor: string, product: string, version: string): ValidRow => ({
  line,
  client: "Acme",
  device: `dev-${line}`,
  vendor,
  product,
  version,
});

const data = (change?: (catalog: Json, index: Json) => void, missing: Json[] = []): ResolveData => {
  const catalog = sample.catalog();
  const index = baseIndex();
  index.out_of_sync = [];
  change?.(catalog, index);
  return { ok: true, index, catalog, missing };
};

const one = (r: ValidRow, d: ResolveData = data()): RowOutcome => {
  const out = resolveRows({ rows: [r], unverified: [] }, d);
  assert.equal(out.devices.length, 1);
  return out.devices[0];
};

Deno.test("U4.4b (+): a pair that matches a catalog alias resolves to its product", () => {
  const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"));
  assert.equal(o.status, "resolved");
  if (o.status !== "resolved") return;
  assert.equal(o.vendor, "fortinet");
  assert.equal(o.product, "fortimanager");
  assert.equal(o.row.version, "7.4.1");
  assert.equal(o.row.client, "Acme");
  assert.equal(o.line, 2);
});

Deno.test("U4.4b (+): the key rule applies to slugs, names and alias strings", () => {
  for (const [v, p] of [["fortinet", "fortimanager"], ["FORTINET", "FORTIMANAGER"]]) {
    const o = one(row(2, v, p, "7.4.1"));
    assert.equal(o.status, "resolved", `${v} / ${p}`);
  }
  const d = data((c) => {
    c.vendors[0].products[0].aliases.push({ source: "cna", vendor: "Fortinet Inc", product: "FMG-VM" });
  });
  const o = one(row(2, "FORTINET INC", "fmg-vm", "7.4.1"), d);
  assert.equal(o.status, "resolved", "alias-only vendor and product strings");
});

Deno.test("U4.4b (-): a version over the matcher's 64-character limit is unverified even if the pattern matches", () => {
  const d = data((c) => {
    c.vendors[0].products[0].version_pattern = "^[\\d.]+$";
  });
  const long = `${"1.".repeat(40)}1`;
  assert.equal(long.length, 81);
  const o = one(row(2, "Fortinet", "FortiManager", long), d);
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "version_pattern_failed");
  assert.equal(one(row(2, "Fortinet", "FortiManager", "1.".repeat(32)), d).status, "resolved");
});

Deno.test("U4.20 E (-): every version of 65 to 100 characters (the CSV allows 100) is unverified, never resolved or dropped", async () => {
  const d = data((c) => {
    c.vendors[0].products[0].version_pattern = "^[\\d.]+$";
  });
  const band = Array.from({ length: 36 }, (_, i) => 65 + i);
  const out = resolveRows({ rows: band.map((n, i) => row(i + 2, "Fortinet", "FortiManager", "1".repeat(n))), unverified: [] }, d);
  assert.equal(out.devices.length, band.length);
  out.devices.forEach((o, i) => {
    assert.equal(o.line, i + 2);
    assert.deepEqual([o.status, o.status === "unverified" ? o.code : null], ["unverified", "version_pattern_failed"], `${band[i]} characters`);
  });
  assert.equal(one(row(2, "Fortinet", "FortiManager", "1".repeat(64)), d).status, "resolved");

  // The same band through the whole check (CSV parse, resolve, match): one unverified device per row.
  const store = await checkStore({ catalog: (c) => (c.vendors.find((v: Json) => v.slug === "fortinet").products.find((p: Json) => p.slug === "fortimanager").version_pattern = "^[\\d.]+$") });
  const checked = await runCheck({ csv: csv([HEADER, ...band.map((n, i) => `Acme,e-${i},Fortinet,FortiManager,${"1".repeat(n)},,,`)]), store, now: fresh });
  assert.ok(checked.ok, checked.ok ? "" : checked.message);
  assert.equal(checked.result.devices.length, band.length);
  assert.ok(checked.result.devices.every((dev) => dev.status === "unverified" && dev.code === "version_pattern_failed"));
  assert.equal(checked.result.counts.unverified, band.length);
});

// Each differs from "Fortinet" / "FortiManager" only by look-alike or invisible characters. Dotless ı is not
// here: csv-spec section 3 folds it to i on purpose, so "Fortınet" is the same key as "Fortinet".
const CONFUSABLE_PAIRS: Array<[string, string]> = [
  ["Fоrtinet", "FortiManager"], // Cyrillic о
  ["Fortinet", "FortiМanager"], // Cyrillic М
  ["Fοrtinet", "FortiManager"], // Greek ο
  ["Fortinet", "FоrtiMаnager"], // Cyrillic о and а
  ["Ｆｏｒｔｉｎｅｔ", "FortiManager"], // fullwidth Fortinet
  ["Fortinet", "Forti​Manager"], // zero-width space
  ["Forti­net", "FortiManager"], // soft hyphen
  ["Fortinet", "FortiManager‍"], // zero-width joiner at the end
];

Deno.test("U4.20 E (-): confusable vendor and product names (other scripts, fullwidth, invisible marks) are vendor_product_unknown", () => {
  const pairs = CONFUSABLE_PAIRS;
  const out = resolveRows({ rows: pairs.map(([v, p], i) => row(i + 2, v, p, "7.4.1")), unverified: [] }, data());
  assert.equal(out.devices.length, pairs.length);
  out.devices.forEach((o, i) => {
    assert.deepEqual([o.status, o.status === "unverified" ? o.code : null], ["unverified", "vendor_product_unknown"], JSON.stringify(pairs[i]));
  });
  // The plain spelling still resolves, so the cases above fail only on the look-alike characters.
  assert.equal(one(row(2, "Fortinet", "FortiManager", "7.4.1")).status, "resolved");
});

// Review r1 N5: the same pairs through the whole check (CSV parse, resolve, match): one unverified device per row.
// The CSV parse may refuse an invisible mark first (csv.test.ts); either way the row is unverified, not dropped.
Deno.test("U4.20 E (-): confusable names through runCheck give one unverified device per row", async () => {
  const store = await checkStore();
  const lines = CONFUSABLE_PAIRS.map(([v, p], i) => `Acme,c-${i},"${v}","${p}",7.4.1,,,`);
  const checked = await runCheck({ csv: csv([HEADER, ...lines]), store, now: fresh });
  assert.ok(checked.ok, checked.ok ? "" : checked.message);
  assert.equal(checked.result.devices.length, CONFUSABLE_PAIRS.length);
  const notUnverified = checked.result.devices.filter((d) => d.status !== "unverified").map((d) => `line ${d.line}: ${d.status}`);
  assert.deepEqual(notUnverified, []);
  assert.equal(checked.result.counts.unverified, CONFUSABLE_PAIRS.length);
});

Deno.test("U4.4b (-): an unknown pair is unverified and stays in the output", () => {
  const out = resolveRows({ rows: [row(2, "Foo", "Bar", "1.0.0")], unverified: [] }, data());
  assert.equal(out.devices.length, 1);
  const o = out.devices[0];
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "vendor_product_unknown");
  assert.equal(out.counts.unverified, 1);
});

Deno.test("U4.4b (-): a product of another vendor is not matched under this vendor", () => {
  const o = one(row(2, "WatchGuard", "FortiManager", "7.4.1"));
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "vendor_product_unknown");
});

Deno.test("U4.4b (-): an out-of-scope alias is reported out of scope, not matched", () => {
  const o = one(row(2, "Fortinet", "FortiClientMac", "7.0.1"));
  assert.equal(o.status, "out_of_scope");
  const out = resolveRows({ rows: [row(2, "Fortinet", "FortiClientMac", "7.0.1")], unverified: [] }, data());
  assert.equal(out.counts.outOfScope, 1);
  assert.equal(out.counts.resolved, 0);
});

Deno.test("U4.4b (-): an ambiguous alias is unverified", () => {
  const d = data((c) => {
    c.vendors[0].products[1].aliases.push({ source: "cna", vendor: "Fortinet", product: "FortiManager" });
  });
  const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"), d);
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "vendor_product_ambiguous");
});

Deno.test("U4.4b (-): an alias that is both in scope and out of scope is ambiguous", () => {
  const d = data((c) => {
    c.vendors[0].out_of_scope.push({ source: "cna", vendor: "Fortinet", product: "FortiManager", reason: "x" });
  });
  const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"), d);
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "vendor_product_ambiguous");
});

Deno.test("U4.4b (-): a version that fails the product's pattern is unverified", () => {
  for (const v of ["7.4", "latest", "7.4.1-beta", "7.4.1\n"]) {
    const o = one(row(2, "Fortinet", "FortiManager", v));
    assert.equal(o.status, "unverified", v);
    if (o.status === "unverified") assert.equal(o.code, "version_pattern_failed", v);
  }
});

Deno.test("U4.4b (-): a product with no pattern is unverified", () => {
  const o = one(row(2, "Fortinet", "FortiManager Cloud", "7.4.1"));
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "version_pattern_missing");
});

Deno.test("U4.4b (-): a pattern that is not a valid or sane regex is unverified, never a throw", () => {
  for (const pattern of ["(", "a".repeat(500)]) {
    const d = data((c) => {
      c.vendors[0].products[0].version_pattern = pattern;
    });
    const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"), d);
    assert.equal(o.status, "unverified");
    if (o.status === "unverified") assert.equal(o.code, "version_pattern_invalid");
  }
});

Deno.test("U4.4b (-): a rules_format major above the CLI's makes every device unverified", () => {
  const d = data((_c, i) => {
    i.rules_format = "2.0.0";
  });
  const out = resolveRows(
    { rows: [row(2, "Fortinet", "FortiManager", "7.4.1"), row(3, "Foo", "Bar", "1")], unverified: [] },
    d,
  );
  assert.equal(out.devices.length, 2);
  for (const o of out.devices) {
    assert.equal(o.status, "unverified");
    if (o.status === "unverified") {
      assert.equal(o.code, "rules_format_newer");
      assert.match(o.reason, /update the CLI/);
    }
  }
  assert.equal(out.counts.resolved, 0);
});

Deno.test("U4.4b (-): a rules_format that cannot be read makes every device unverified", () => {
  const d = data((_c, i) => {
    i.rules_format = "banana";
  });
  const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"), d);
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "data_unreadable");
});

Deno.test("U4.4b (+): the same rules_format minor or lower major is read", () => {
  const d = data((_c, i) => {
    i.rules_format = "1.7.3";
  });
  assert.equal(one(row(2, "Fortinet", "FortiManager", "7.4.1"), d).status, "resolved");
  const lower = data((_c, i) => {
    i.rules_format = "0.9.0";
  });
  assert.equal(one(row(2, "Fortinet", "FortiManager", "7.4.1"), lower).status, "resolved");
});

Deno.test("U4.4b (-): a vendor in out_of_sync makes that vendor's devices unverified", () => {
  const d = data((_c, i) => {
    i.out_of_sync = ["fortinet"];
  });
  const out = resolveRows(
    { rows: [row(2, "Fortinet", "FortiManager", "7.4.1"), row(3, "WatchGuard", "Fireware OS", "12.11.9")], unverified: [] },
    d,
  );
  const [a, b] = out.devices;
  assert.equal(a.status, "unverified");
  if (a.status === "unverified") {
    assert.equal(a.code, "data_out_of_sync");
    assert.match(a.reason, /data out of sync/);
  }
  // WatchGuard has no pattern in the sample, so it is unverified for that reason, not for sync.
  assert.equal(b.status, "unverified");
  if (b.status === "unverified") assert.equal(b.code, "version_pattern_missing");
});

Deno.test("U4.4b (+): a CVE in missing-records is handed on with the vendor's devices", () => {
  const d = data(undefined, [{ vendor: "fortinet", cve: "CVE-2024-0001", reason: "record missing from published data" }]);
  const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"), d);
  assert.equal(o.status, "resolved");
  if (o.status === "resolved") assert.deepEqual(o.missingRecords, ["CVE-2024-0001"]);
  const w = one(row(3, "WatchGuard", "Fireware OS", "12.11.9"), d);
  assert.equal(w.status, "unverified");
});

Deno.test("U4.4b: the CSV's own unverified rows pass through unchanged and are counted", () => {
  const bad = { line: 5, code: "required_blank" as const, reason: "Line 5: \"vendor\" is required and is blank.", column: "vendor" as const };
  const out = resolveRows({ rows: [row(2, "Fortinet", "FortiManager", "7.4.1")], unverified: [bad] }, data());
  assert.deepEqual(out.csvUnverified, [bad]);
  assert.equal(out.counts.csvUnverified, 1);
  assert.equal(out.counts.resolved, 1);
});

Deno.test("U4.4b: no row is dropped and the counts add up, in file order", () => {
  const rows = [
    row(2, "Fortinet", "FortiManager", "7.4.1"),
    row(3, "Foo", "Bar", "1"),
    row(4, "Fortinet", "FortiClientMac", "7.0.1"),
    row(5, "Fortinet", "FortiManager", "x"),
  ];
  const out = resolveRows({ rows, unverified: [] }, data());
  assert.deepEqual(out.devices.map((o) => o.line), [2, 3, 4, 5]);
  assert.deepEqual(out.counts, { resolved: 1, unverified: 2, outOfScope: 1, csvUnverified: 0 });
});

Deno.test("U4.4b (-): a malformed catalog makes every row unverified, never resolved", () => {
  const broken: Array<(c: Json) => void> = [
    (c) => {
      c.vendors = "nope";
    },
    (c) => {
      c.vendors[0].products = null;
    },
    (c) => {
      c.vendors[0].products[0].aliases = [{ vendor: 1, product: "FortiManager" }];
    },
    (c) => {
      c.vendors[0].products[0].version_pattern = 5;
    },
    (c) => {
      c.vendors[0].slug = "Bad Slug!";
    },
    (c) => {
      c.vendors[0].out_of_scope = [{ vendor: "Fortinet", product: "x" }];
    },
  ];
  for (const [i, change] of broken.entries()) {
    const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"), data((c) => change(c)));
    assert.equal(o.status, "unverified", `case ${i}`);
    if (o.status === "unverified") assert.equal(o.code, "data_unreadable", `case ${i}`);
  }
});

Deno.test("U4.4b (-): a catalog over the item limits is refused", () => {
  const d = data((c) => {
    c.vendors[0].products[0].aliases = Array.from({ length: 5001 }, (_, k) => ({ source: "cna", vendor: "Fortinet", product: `p${k}` }));
  });
  const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"), d);
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "data_unreadable");
});

Deno.test("U4.4b: no message quotes fetched text (D-66)", () => {
  const hostile = "\u001b[2JOWNED\n";
  const d = data((c) => {
    c.vendors[0].out_of_scope[0].reason = hostile;
    c.vendors[0].products[0].version_pattern = "^$";
  });
  const out = resolveRows(
    {
      rows: [row(2, "Fortinet", "FortiManager", "7.4.1"), row(3, "Fortinet", "FortiClientMac", "1")],
      unverified: [],
    },
    d,
  );
  for (const o of out.devices) {
    if (o.status === "unverified") assert.ok(!o.reason.includes("OWNED"));
  }
});

Deno.test("U4.4b: resolveFromStore reads the synced copy through the shared loader", async () => {
  const out = await resolveFromStore(
    await syncedStore(),
    { rows: [row(2, "Fortinet", "FortiManager", "7.4.1")], unverified: [] },
    fresh,
  );
  assert.equal(out.counts.resolved, 1);
});

Deno.test("U4.4b (-): no synced data or stale data makes every device unverified", async () => {
  const parsed = { rows: [row(2, "Fortinet", "FortiManager", "7.4.1")], unverified: [] };
  const none = await resolveFromStore(memoryStore(), parsed, fresh);
  const stale = await resolveFromStore(await syncedStore(), parsed, () => new Date(INGEST_AT + 30 * HOUR));
  for (const out of [none, stale]) {
    assert.equal(out.devices.length, 1);
    const o = out.devices[0];
    assert.equal(o.status, "unverified");
    if (o.status === "unverified") assert.equal(o.code, "data_unavailable");
  }
});

Deno.test("U4.4b: resolveFromStore hands on missing-records.json and treats an unreadable one as unreadable", async () => {
  const parsed = { rows: [row(2, "Fortinet", "FortiManager", "7.4.1")], unverified: [] };
  const store = await syncedStore();
  store.write(MISSING_RECORDS, encode([{ vendor: "fortinet", cve: "CVE-2024-0001", reason: "record missing from published data" }]));
  const ok = await resolveFromStore(store, parsed, fresh);
  const o = ok.devices[0];
  assert.equal(o.status, "resolved");
  if (o.status === "resolved") assert.deepEqual(o.missingRecords, ["CVE-2024-0001"]);

  store.write(MISSING_RECORDS, new TextEncoder().encode("{not json"));
  const bad = await resolveFromStore(store, parsed, fresh);
  const b = bad.devices[0];
  assert.equal(b.status, "unverified");
  if (b.status === "unverified") assert.equal(b.code, "data_unreadable");
});

Deno.test("U4.4b (-): a catalog pattern that can backtrack without bound is refused, not run (review r1 M1)", () => {
  const d = data((c) => {
    c.vendors[0].products[0].version_pattern = "^(\\d+)+$";
  });
  const t0 = performance.now();
  const o = one(row(2, "Fortinet", "FortiManager", `${"1".repeat(30)}x`), d);
  assert.ok(performance.now() - t0 < 1000);
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "version_pattern_invalid");
});

Deno.test("U4.4b (-): an empty catalog pattern means no pattern, so nothing resolves (review r1 M2)", () => {
  const d = data((c) => {
    c.vendors[0].products[0].version_pattern = "";
  });
  const o = one(row(2, "Fortinet", "FortiManager", "anything at all"), d);
  assert.equal(o.status, "unverified");
  if (o.status === "unverified") assert.equal(o.code, "version_pattern_missing");
});

Deno.test("U4.4b: a large catalog is indexed once, not scanned per row (review r1 M3)", () => {
  const d = data((c) => {
    c.vendors = Array.from({ length: 100 }, (_, v) => ({
      slug: `vendor-${v}`,
      name: `Vendor ${v}`,
      own_filer_org_ids: [],
      out_of_scope: [],
      products: Array.from({ length: 50 }, (_, p) => ({
        slug: `product-${p}`,
        name: `Product ${p}`,
        version_pattern: "^\\d+\\.\\d+$",
        aliases: Array.from({ length: 20 }, (_, a) => ({ source: "cna", vendor: `V${v}`, product: `P${v}-${p}-${a}` })),
      })),
    }));
  });
  const rows = Array.from({ length: 300 }, (_, i) => row(i + 2, "Nobody", `Nothing ${i}`, "1.0"));
  rows.push(row(400, "V7", "P7-3-5", "1.2"));
  const t0 = performance.now();
  const out = resolveRows({ rows, unverified: [] }, d);
  assert.ok(performance.now() - t0 < 3000, `took ${performance.now() - t0} ms`);
  assert.equal(out.counts.resolved, 1);
  assert.equal(out.counts.unverified, 300);
});

Deno.test("U4.4b (-): duplicate vendor or product slugs make the catalog unreadable (review r1 N1)", () => {
  const dupVendor = data((c) => {
    c.vendors.push(structuredClone(c.vendors[0]));
  });
  const dupProduct = data((c) => {
    c.vendors[0].products.push(structuredClone(c.vendors[0].products[0]));
  });
  for (const d of [dupVendor, dupProduct]) {
    const o = one(row(2, "Fortinet", "FortiManager", "7.4.1"), d);
    assert.equal(o.status, "unverified");
    if (o.status === "unverified") assert.equal(o.code, "data_unreadable");
  }
});

Deno.test("U4.4b: the missingRecords list cannot be changed and is shared per vendor (review r1 N3, r3 N2)", () => {
  const d = data(undefined, [{ vendor: "fortinet", cve: "CVE-2024-0001", reason: "record missing from published data" }]);
  const out = resolveRows({ rows: [row(2, "Fortinet", "FortiManager", "7.4.1"), row(3, "Fortinet", "FortiManager", "7.4.2")], unverified: [] }, d);
  const [a, b] = out.devices;
  assert.ok(a.status === "resolved" && b.status === "resolved");
  if (a.status === "resolved" && b.status === "resolved") {
    assert.throws(() => (a.missingRecords as string[]).push("CVE-2099-9999"), TypeError);
    assert.ok(Object.isFrozen(a.missingRecords));
    assert.equal(a.missingRecords, b.missingRecords);
    assert.deepEqual(b.missingRecords, ["CVE-2024-0001"]);
  }
});

Deno.test("U4.4b: many missing records for one vendor are collected in linear time (review r3 N1)", () => {
  const missing = Array.from({ length: 60000 }, (_, i) => ({ vendor: "fortinet", cve: `CVE-2024-${i}`, reason: "record missing from published data" }));
  const d = data(undefined, missing);
  const t = performance.now();
  const out = resolveRows({ rows: [row(2, "Fortinet", "FortiManager", "7.4.1")], unverified: [] }, d);
  assert.ok(performance.now() - t < 2000);
  const [a] = out.devices;
  assert.ok(a.status === "resolved");
  if (a.status === "resolved") assert.equal(a.missingRecords.length, 60000);
});
