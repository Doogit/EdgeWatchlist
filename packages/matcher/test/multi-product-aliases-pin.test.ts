import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { evaluateEntry, MAX_VERSION, unreadExact } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { profileFor } from "../src/profiles.ts";
import { buildSafeVersionTable } from "../src/safe-versions.ts";
import { MULTI_ALIAS_CASES, MULTI_ALIAS_PROBES } from "./multi-product-aliases-cases.ts";

// Condition 4 (D-13, 2026-12-21): every real value covered by a catalog multi_product_aliases row stays unread for
// every listed product. The rows and version patterns come from the catalog itself, so a row and its cases cannot
// drift apart.
interface Row {
  cna_product: string;
  products: string[];
}
interface VendorFile {
  products: { slug: string; version_pattern?: string | null }[];
  multi_product_aliases?: Row[];
}
const VENDORS = new URL("../../../catalog/vendors/", import.meta.url);
const FILES = readdirSync(VENDORS)
  .filter((f) => f.endsWith(".json"))
  .map((f) => JSON.parse(readFileSync(new URL(f, VENDORS), "utf8")) as VendorFile);
const ROWS = FILES.flatMap((file) => (file.multi_product_aliases ?? []).map((row) => ({ file, row })));

test("every catalog multi_product_aliases row has a pinned value, and every pinned value has a row", () => {
  assert.deepEqual([...new Set(MULTI_ALIAS_CASES.map((c) => c.cnaProduct))].sort(), ROWS.map(({ row }) => row.cna_product).sort());
});

test("Condition 2: each reviewed row lists exactly the products its string names, with fortios-6k7k beside fortios", () => {
  assert.deepEqual(Object.fromEntries(ROWS.map(({ row }) => [row.cna_product, row.products])), {
    "Fortinet FortiOS, fortiADC": ["fortios", "fortios-6k7k", "fortiadc"],
    "Fortinet FortiOS, FortiProxy": ["fortios", "fortios-6k7k", "fortiproxy"],
    "Fortinet FortiOS and FortiProxy": ["fortios", "fortios-6k7k", "fortiproxy"],
    "Fortinet FortiOS, FortiProxy, FortiSwitchManager": ["fortios", "fortios-6k7k", "fortiproxy", "fortiswitchmanager"],
  });
});

for (const tc of MULTI_ALIAS_CASES) {
  test(`Condition 4: ${tc.cveId}'s value stays unread for every listed product`, () => {
    const prof = profileFor("Fortinet");
    assert.ok(tc.version.length > MAX_VERSION, "length must exceed MAX_VERSION");
    assert.equal(unreadExact(tc.version, prof), true);

    const entry = normalizeEntry(
      { vendor: "Fortinet", product: tc.cnaProduct, versions: [{ version: tc.version, status: "affected" }] },
      { filedByVendor: true },
    );
    assert.equal(entry.rules.length, 1);
    const [rule] = entry.rules;
    assert.ok(rule.kind === "unparsed" || (rule.kind === "exact" && rule.value === tc.version), `rule ${JSON.stringify(rule)} is read`);

    const match = ROWS.find((x) => x.row.cna_product === tc.cnaProduct);
    assert.ok(match, `${tc.cveId}: missing catalog row for ${tc.cnaProduct}`);
    const { file, row } = match;
    for (const slug of row.products) {
      const product: VendorFile["products"][number] | undefined = file.products.find((p) => p.slug === slug);
      assert.ok(product, slug);
      const pattern: string | null = product.version_pattern ?? null;
      const probes = pattern === null ? [] : MULTI_ALIAS_PROBES.filter((v) => new RegExp(pattern).test(v));
      if (pattern !== null) assert.ok(probes.length > 0, `${slug}: no probe fits its version pattern`);
      for (const version of probes) {
        const v = evaluateEntry(entry, { version, versionPattern: pattern });
        assert.equal(v.status, "unverified", `${slug} ${version}`);
        // The value itself must be the reason: a refused pattern or version is also "unverified".
        assert.equal(v.rule, rule, `${slug} ${version}: ${v.reason}`);
      }

      const trains = [...new Set(probes.map((v) => v.split(".").slice(0, 2).join(".")))];
      const table = buildSafeVersionTable({
        product: { id: slug, vendor: "Fortinet", versionPattern: pattern },
        cves: [{ id: tc.cveId, entries: [entry] }],
        unmappedCount: 0,
        knownTrains: trains,
        asOf: "2026-12-29",
        coverage: { since: "2024-01-01", plus_kev: true },
      });
      assert.ok(table.length >= trains.length, `${slug}: a train has no row`);
      const want = pattern === null ? "pattern_not_set" : "unparsed";
      assert.deepEqual(table.filter((r) => r.status !== want), [], `${slug}: safe versions`);
    }
  });
}
