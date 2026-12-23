// U4.5 acceptance: the sample watchlist as a CSV gives the pilot verdict counts (plan U4.5). The oracle
// is packages/matcher/test/fixtures.test.ts, which pins the counts over the 402 real pilot records
// (design cohort); the numbers below are copied from there by hand. The vendor files are built from the
// raw records through the matcher's normaliser and the real catalog (catalog/vendors/*.json), then
// served to the CLI as a synced store, so the CLI's published-file reading (snake_case keys, product
// slugs, catalog pattern and profile) is checked against real rule shapes, not only the 4 sample CVEs.
//
// What this does NOT check: the built vendor files are not schema-complete (entries lack `has_unparsed`
// and `exact_only`; CVEs lack title, dates, references and ADP notes; the CLI reads none of them). Entries
// whose vendor and product string has no catalog alias are dropped, and `unmapped_products` is always
// empty, so D-13 data from real records is never exercised here: it is covered by the unmapped-product
// tests in check.test.ts. Putting those entries in `unmapped_products` would also turn every device
// `unverified` (D-13) and break the pinned counts, which are the matcher's verdicts for mapped entries.
import { strict as assert } from "node:assert";
import { normalizeEntry } from "../../matcher/src/normalize.ts";
import type { CnaAffected } from "../../matcher/src/types.ts";
import { runCheck } from "../src/check.ts";
import { LOCAL_INDEX, memoryStore } from "../src/sync.ts";
import { csv, fresh, HEADER } from "./check-fixtures.ts";
import { baseIndex, encode, entryFor, fixtureFiles, type Json } from "./sync-fixtures.ts";

type Fixture = { id: string; cohort: string; affected: CnaAffected[] };

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");
const key = (vendor: string, product: string) => `${norm(vendor)}\0${norm(product)}`;

async function goldenStore() {
  const root = new URL("../../../", import.meta.url);
  const fixtures: Fixture[] = JSON.parse(await Deno.readTextFile(new URL("packages/matcher/fixtures/pilot-cves.json", root)));
  const design = fixtures.filter((f) => f.cohort !== "jul");

  const catalog: Json = { schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, vendors: [] };
  const where = new Map<string, { vendor: string; product: string }>();
  const partial = new Set<string>(); // products flagged partial_exact_lists; their fixture records are all vendor-filed
  for await (const f of Deno.readDir(new URL("catalog/vendors/", root))) {
    if (!f.name.endsWith(".json")) continue;
    const file = JSON.parse(await Deno.readTextFile(new URL(`catalog/vendors/${f.name}`, root)));
    const products = file.products.map((p: Json) => ({
      slug: p.slug,
      name: p.name,
      kind: p.kind ?? null,
      version_pattern: p.version_pattern ?? null,
      platforms: p.platforms ?? [],
      aliases: p.aliases,
    }));
    for (const p of file.products) if (p.partial_exact_lists === true) partial.add(p.slug);
    for (const p of products) for (const a of p.aliases) where.set(key(a.vendor, a.product), { vendor: file.vendor.slug, product: p.slug });
    catalog.vendors.push({
      slug: file.vendor.slug,
      name: file.vendor.name,
      profile: file.vendor.profile,
      products,
      out_of_scope: file.out_of_scope,
    });
  }

  const vendorFiles = new Map<string, Json>();
  for (const f of design) {
    const byVendor = new Map<string, Json[]>();
    for (const a of f.affected) {
      const hit = where.get(key(a.vendor ?? "", a.product ?? ""));
      if (!hit) continue;
      const e = normalizeEntry(a, partial.has(hit.product) ? { filedByVendor: true, partialList: true } : undefined);
      const list = byVendor.get(hit.vendor) ?? [];
      byVendor.set(hit.vendor, list);
      list.push({
        product: hit.product,
        product_raw: a.product,
        default_status: e.defaultStatus,
        platforms: e.platforms ?? [],
        rules: e.rules,
      });
    }
    for (const [vendor, entries] of byVendor) {
      const file = vendorFiles.get(vendor) ?? {
        schema_version: "1.0",
        coverage: { since: "2024-01-01", plus_kev: true },
        vendor,
        cves: [],
        unmapped_products: [],
      };
      vendorFiles.set(vendor, file);
      file.cves.push({ id: f.id, state: "published", entries });
    }
  }

  const store = memoryStore();
  for (const [path, bytes] of await fixtureFiles()) store.write(path, bytes);
  const index = baseIndex();
  index.out_of_sync = [];
  index.files = index.files.filter((e: Json) => e.kind !== "catalog" && e.kind !== "vendor");
  const catBytes = encode(catalog);
  const catEntry = await entryFor("catalog", "catalog", catBytes);
  store.write(catEntry.path, catBytes);
  index.files.push(catEntry);
  for (const [vendor, file] of vendorFiles) {
    const bytes = encode(file);
    const entry = await entryFor("vendor", vendor, bytes);
    store.write(entry.path, bytes);
    index.files.push(entry);
  }
  store.write(LOCAL_INDEX, encode(index));
  return store;
}

// [vendor, product, version, [affected, not_affected, not_listed, unverified]] from fixtures.test.ts.
const PINS: Array<[string, string, string, number[]]> = [
  ["Fortinet", "FortiOS", "7.4.8", [7, 3, 0, 0]],
  ["Fortinet", "FortiOS", "7.6.8", [1, 9, 0, 0]],
  ["Cisco", "Cisco NX-OS Software", "9.3(7a)", [13, 0, 0, 0]],
  ["QNAP Systems Inc.", "File Station 5", "5.5.6.5243", [0, 3, 0, 0]],
  ["QNAP Systems Inc.", "File Station 5", "5.5.6.5242", [3, 0, 0, 0]],
  ["Netgate", "pfSense CE", "2.8.1", [17, 0, 0, 0]],
  ["Netgate", "pfSense Plus", "26.07.1", [0, 17, 0, 0]],
];

// The other 13 of the sample watchlist's 20 rows are not pinned to the pilot counts, for two reasons.
// Some have no catalog `version_pattern` (or the pattern fails on the version), so the CLI
// makes the device `unverified` as a whole, counted once, where the matcher-only pilot counts run per
// CVE under an any-version pattern. The others (FortiManager, SMA1000, FTD x2, Meraki MX, airMAX M, HBS) are checked,
// and the pilot test has no pin for them under the real catalog. Pinned here: the device status and code.
const OTHER_ROWS: Array<[string, string, string, string, string | null]> = [
  // vendor, product, version, status, code
  ["Fortinet", "FortiOS", "7.6", "unverified", "version_pattern_failed"],
  ["Fortinet", "FortiManager", "7.4.11", "checked", null],
  ["SonicWall", "SonicOS", "7.1.3-7015", "unverified", "version_pattern_missing"],
  ["SonicWall", "SonicOS", "7.3.4-7020", "unverified", "version_pattern_missing"],
  ["SonicWall", "SonicOS", "6.5.4.15-117n", "unverified", "version_pattern_missing"],
  ["SonicWall", "SMA1000", "12.5.0-03100", "checked", null],
  ["Cisco", "Cisco Secure Firewall Threat Defense (FTD) Software", "7.2.5", "checked", null],
  ["Cisco", "Cisco Secure Firewall Threat Defense (FTD) Software", "7.7.11", "checked", null],
  ["Cisco", "Cisco Meraki MX Firmware", "17.6", "checked", null],
  ["Ubiquiti Inc", "UniFi Access Application", "4.3.20", "unverified", "version_pattern_missing"],
  ["Ubiquiti Inc", "airMAX M", "6.3.26", "checked", null], // patterned since the catalog change in #178
  ["WatchGuard", "Fireware OS", "12.11.2", "unverified", "version_pattern_missing"],
  ["WatchGuard", "Fireware OS", "2026.4", "unverified", "version_pattern_missing"],
  ["QNAP Systems Inc.", "Hybrid Backup Sync", "26.4.0.500", "checked", null],
];

Deno.test("U4.5 acceptance: the sample watchlist's other rows are device-unverified with a code, or checked, never dropped", async () => {
  const store = await goldenStore();
  const rows = [HEADER, ...OTHER_ROWS.map(([vendor, product, version], i) => `Acme,dev-${i},${vendor},"${product}",${version},,,`)];
  const out = await runCheck({ csv: csv(rows), store, now: fresh });
  assert.ok(out.ok, out.ok ? "" : out.message);
  assert.equal(out.result.devices.length, OTHER_ROWS.length);
  OTHER_ROWS.forEach(([, product, version, status, code], i) => {
    const d = out.result.devices.find((x) => x.line === i + 2);
    assert.ok(d, `${product} ${version}`);
    assert.deepEqual([d.status, d.code], [status, code], `${product} ${version}`);
    if (status === "unverified") assert.equal(d.counts.unverified, 1, `${product} ${version}`);
  });
});

Deno.test("U4.5 acceptance: sample watchlist rows as a CSV give the pilot verdict counts over the real records", async () => {
  const store = await goldenStore();
  const rows = [HEADER, ...PINS.map(([vendor, product, version], i) => `Acme,dev-${i},${vendor},"${product}",${version},,,`)];
  const out = await runCheck({ csv: csv(rows), store, now: fresh });
  assert.ok(out.ok, out.ok ? "" : out.message);
  PINS.forEach(([, product, version, want], i) => {
    const d = out.result.devices.find((x) => x.line === i + 2);
    assert.ok(d, `${product} ${version}`);
    assert.equal(d.status, "checked", `${product} ${version}: ${d.code}`);
    assert.deepEqual(
      [d.counts.affected, d.counts.not_affected, d.counts.not_listed, d.counts.unverified],
      want,
      `${product} ${version}`,
    );
  });
});
