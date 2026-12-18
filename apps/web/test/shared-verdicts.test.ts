// U6.3 acceptance (execution plan): the page gives the same verdicts as the CLI for the sample list
// (packages/matcher/scripts/sample-watchlist.json). One data set is built, as the CLI's golden test
// builds it (packages/cli/test/check-golden.test.ts): the 402 real pilot records (design cohort) through
// the matcher's normaliser and the real catalog (catalog/vendors/*.json). The CLI's own pipeline
// (packages/cli/src/check.ts runCheck, unedited) reads it from a synced store; the page's check reads the
// same parsed files as its sync would hand them over. The oracle is the CLI, not this test: each device's
// status and code, and each item's CVE, verdict, code and fix, must be equal.
// The CLI modules are loaded by a computed path: they are Deno code (run here under Node, which works
// because nothing on this path calls Deno), and the page's typecheck must not follow them.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { normalizeEntry } from "../../../packages/matcher/src/normalize.ts";
import type { CnaAffected } from "../../../packages/matcher/src/types.ts";
import { checkDevices, type DeviceRow, newItemCache } from "../src/check.ts";
import type { SyncResult } from "../src/sync.ts";

// biome-ignore lint/suspicious/noExplicitAny: loose JSON built and mutated by the test
type Json = any;
const root = new URL("../../../", import.meta.url);
const readJson = (rel: string): Json => JSON.parse(readFileSync(new URL(rel, root), "utf8"));
const INGEST_AT = "2026-12-02T12:00:00Z";
const NOW = () => new Date(Date.parse(INGEST_AT) + 3600_000);

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");
const key = (vendor: string, product: string) => `${norm(vendor)}\0${norm(product)}`;

type Data = { catalog: Json; vendors: Map<string, Json[]>; signals: Json; safeVersions: Json };

/** The catalog and one vendor file per vendor, from the pilot records (as check-golden.test.ts). */
function buildData(extra: Array<{ id: string; affected: CnaAffected[] }> = []): Data {
  const design = [
    ...(readJson("packages/matcher/fixtures/pilot-cves.json") as Array<{ id: string; cohort: string; affected: CnaAffected[] }>).filter((f) => f.cohort !== "jul"),
    ...extra,
  ];
  const catalog: Json = { schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, vendors: [] };
  const where = new Map<string, { vendor: string; product: string }>();
  for (const name of readdirSync(new URL("catalog/vendors/", root)).filter((n) => n.endsWith(".json")).sort()) {
    const file = readJson(`catalog/vendors/${name}`);
    const products = file.products.map((p: Json) => ({
      slug: p.slug,
      name: p.name,
      kind: p.kind ?? null,
      version_pattern: p.version_pattern ?? null,
      platforms: p.platforms ?? [],
      aliases: p.aliases,
    }));
    for (const p of products) for (const a of p.aliases) where.set(key(a.vendor, a.product), { vendor: file.vendor.slug, product: p.slug });
    catalog.vendors.push({ slug: file.vendor.slug, name: file.vendor.name, profile: file.vendor.profile, products, out_of_scope: file.out_of_scope });
  }
  const files = new Map<string, Json>();
  for (const f of design) {
    for (const a of f.affected) {
      const hit = where.get(key(a.vendor ?? "", a.product ?? ""));
      if (!hit) continue;
      const e = normalizeEntry(a);
      const file = files.get(hit.vendor) ?? { schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, vendor: hit.vendor, cves: [], unmapped_products: [] };
      files.set(hit.vendor, file);
      let cve = file.cves.find((c: Json) => c.id === f.id);
      if (!cve) {
        cve = { id: f.id, state: "published", entries: [] };
        file.cves.push(cve);
      }
      cve.entries.push({ product: hit.product, product_raw: a.product, default_status: e.defaultStatus, platforms: e.platforms ?? [], rules: e.rules });
    }
  }
  const vendors = new Map<string, Json[]>([...files].map(([slug, file]) => [slug, [file]]));
  return { catalog, vendors, signals: readJson("schemas/v1/fixtures/signals.1.0.json"), safeVersions: readJson("schemas/v1/fixtures/safe-versions.1.0.json") };
}

/** Split one vendor's file into a `vendor-part` set of `parts` files, as the publisher does (U3.12). */
function splitVendor(data: Data, slug: string, parts: number): void {
  const [whole] = data.vendors.get(slug) ?? [];
  assert.ok(whole, `${slug} has a vendor file`);
  const size = Math.ceil(whole.cves.length / parts);
  const out: Json[] = [];
  for (let n = 1; n <= parts; n++) {
    out.push({
      schema_version: whole.schema_version,
      coverage: whole.coverage,
      vendor: slug,
      part: { n, of: parts },
      cves: whole.cves.slice((n - 1) * size, n * size),
      unmapped_products: n === 1 ? whole.unmapped_products : [],
    });
  }
  data.vendors.set(slug, out);
}

const encode = (v: unknown) => new TextEncoder().encode(`${JSON.stringify(v, null, 2)}\n`);
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

/** The CLI's verdicts: runCheck over a synced store holding the same files. */
async function cliCheck(data: Data, rows: DeviceRow[]): Promise<Json[]> {
  const cli = new URL("packages/cli/src/", root).href;
  const { runCheck } = await import(`${cli}check.ts`);
  const { LOCAL_INDEX, memoryStore } = await import(`${cli}sync.ts`);
  const store = memoryStore();
  const index = readJson("schemas/v1/fixtures/index.1.0.json");
  index.status.last_ingest_at = INGEST_AT;
  index.out_of_sync = [];
  index.files = [];
  const put = (entry: Json, value: unknown) => {
    const bytes = encode(value);
    const e = { ...entry, sha256: sha(bytes), bytes: bytes.byteLength };
    e.path = `v1/${entry.stem}.${e.sha256.slice(0, 16)}.json`;
    delete e.stem;
    store.write(e.path, bytes);
    index.files.push(e);
  };
  put({ kind: "catalog", name: "catalog", stem: "catalog" }, data.catalog);
  put({ kind: "signals", name: "signals", stem: "signals" }, data.signals);
  put({ kind: "safe-versions", name: "safe-versions", stem: "safe-versions" }, data.safeVersions);
  for (const [slug, files] of data.vendors) {
    if (files.length === 1 && files[0].part === undefined) put({ kind: "vendor", name: slug, stem: `vendors/${slug}` }, files[0]);
    else for (const f of files) put({ kind: "vendor-part", name: `${slug}.p${f.part.n}`, vendor: slug, part: f.part.n, parts: f.part.of, stem: `vendor-parts/${slug}.p${f.part.n}` }, f);
  }
  store.write(LOCAL_INDEX, encode(index));
  const q = (s: string) => `"${s.replaceAll('"', '""')}"`;
  const csv = ["client,device,vendor,product,version,model,internet_facing,criticality", ...rows.map((r, i) => `Acme,dev-${i},${q(r.vendor)},${q(r.product)},${q(r.version)},,,`)].join("\n");
  const out = await runCheck({ csv: new TextEncoder().encode(`${csv}\n`), store, now: NOW });
  assert.equal(out.ok, true, out.ok ? "" : out.message);
  return out.result.devices;
}

function webCheck(data: Data, rows: DeviceRow[]) {
  return checkDevices(syncOf(data), rows, NOW).devices;
}

function syncOf(data: Data): SyncResult {
  return {
    ok: true,
    index: {
      schema_version: "1.0",
      generated_at: INGEST_AT,
      seq: 1,
      rules_format: "1.0.0",
      status: { last_ingest_at: INGEST_AT, ingest_lag_minutes: 0 },
      files: [],
    },
    catalog: data.catalog,
    signals: data.signals,
    safeVersions: data.safeVersions,
    vendors: data.vendors,
    unverifiedVendors: new Map(),
    allUnverified: null,
    warnings: [],
  };
}

type Device = { status: string; code: string | null; items: Array<{ cve: string; verdict: string; code: string | null; fix: unknown }> };
const view = (d: Device) => ({
  status: d.status,
  code: d.code,
  items: d.items.map((i) => ({ cve: i.cve, verdict: i.verdict, code: i.code, fix: i.fix })).sort((a, b) => (a.cve < b.cve ? -1 : a.cve > b.cve ? 1 : 0)),
});

const SAMPLE: DeviceRow[] = readJson("packages/matcher/scripts/sample-watchlist.json");

async function assertSame(data: Data, rows: DeviceRow[]) {
  const cli = await cliCheck(data, rows);
  const web = webCheck(data, rows);
  assert.equal(web.length, rows.length, "one web result per device");
  assert.equal(cli.length, rows.length, "one CLI result per device");
  for (let i = 0; i < rows.length; i++) assert.deepEqual(view(web[i] as Device), view(cli[i]), `row ${i}: ${JSON.stringify(rows[i])}`);
  return cli;
}

test("the sample list gives the same verdicts in the page as in the CLI", async () => {
  assert.equal(SAMPLE.length, 20);
  const cli = await assertSame(buildData(), SAMPLE);
  // The comparison reaches the matcher: some devices are checked and hold every verdict kind the data gives.
  const verdicts = new Set(cli.flatMap((d: Json) => d.items.map((i: Json) => i.verdict)));
  assert.ok(cli.filter((d: Json) => d.status === "checked").length >= 7);
  for (const v of ["affected", "not_affected"]) assert.ok(verdicts.has(v), v);
});

test("a fix hint is given only when the version past the bound is not_affected, in the page as in the CLI", async () => {
  // Real records with no unaffected default (D-21): SMA1000 CVE-2026-15409 (default unknown, affected
  // 12.4.3-03245 .. <= 12.4.3-03434; pilot jul cohort) and ASA CVE-2020-3452 (no default, "< 9.14.1.10" among
  // others; u2-10d-cves.json). The probed versions (past SMA1000's inclusive bound, at ASA's exclusive bound) are
  // not_listed, so neither gives a hint.
  const pilot = readJson("packages/matcher/fixtures/pilot-cves.json") as Array<{ id: string; affected: CnaAffected[] }>;
  const u210d = readJson("packages/matcher/fixtures/u2-10d-cves.json") as Array<{ id: string; affected: CnaAffected[] }>;
  const sma = pilot.find((r) => r.id === "CVE-2026-15409");
  const asa = u210d.find((r) => r.id === "CVE-2020-3452");
  assert.ok(sma && asa);
  const asaProduct = asa.affected[0]?.product ?? "";
  const rows: DeviceRow[] = [
    { vendor: "SonicWall", product: "SMA1000", version: "12.4.3-03300" },
    { vendor: "SonicWall", product: "SMA1000", version: "12.4.3-03435" },
    { vendor: "Cisco", product: asaProduct, version: "9.14.1.5" },
    { vendor: "Cisco", product: asaProduct, version: "9.14.1.10" },
    SAMPLE[0] as DeviceRow,
  ];
  const cli = await assertSame(buildData([sma, asa]), rows);
  const item = (d: number, cve: string) => cli[d].items.find((i: Json) => i.cve === cve);
  assert.deepEqual([item(0, sma.id).verdict, item(0, sma.id).fix], ["affected", null]);
  assert.equal(item(1, sma.id).verdict, "not_listed");
  assert.deepEqual([item(2, asa.id).verdict, item(2, asa.id).fix], ["affected", null]);
  assert.equal(item(3, asa.id).verdict, "not_listed");
  // A default-unaffected FortiOS record still gives its hint (the page and the CLI agree through assertSame).
  assert.ok(
    cli[4].items.some((i: Json) => i.verdict === "affected" && i.fix !== null),
    "FortiOS 7.4.8 keeps a hint from a not_affected probe",
  );
});

test("a vendor published as a part set gives the same verdicts as the CLI", async () => {
  const data = buildData();
  splitVendor(data, "cisco", 3);
  await assertSame(data, SAMPLE);
});

test("unmapped product strings (D-13) give the same unverified items and devices as the CLI", async () => {
  const data = buildData();
  const [forti] = data.vendors.get("fortinet") ?? [];
  const [cisco] = data.vendors.get("cisco") ?? [];
  assert.ok(forti && cisco);
  forti.unmapped_products = [{ product_raw: "FortiSomething", cves: [forti.cves[0].id, "CVE-2099-0001"] }];
  cisco.unmapped_products = [{ product_raw: "Cisco Something" }];
  await assertSame(data, SAMPLE);
});

test("a withdrawn CVE, also named in an unmapped list, gives the same items as the CLI", async () => {
  const data = buildData();
  const [forti] = data.vendors.get("fortinet") ?? [];
  assert.ok(forti);
  const gone = forti.cves.find((c: Json) => c.entries.some((e: Json) => e.product === "fortios"));
  assert.ok(gone, "a FortiOS CVE to withdraw");
  gone.state = "withdrawn";
  gone.withdrawn_at = INGEST_AT;
  gone.entries = [];
  forti.unmapped_products = [{ product_raw: "FortiSomething", cves: [gone.id] }];
  const cli = await assertSame(data, SAMPLE);
  assert.ok(!cli.some((d: Json) => d.items.some((i: Json) => i.cve === gone.id)), "the withdrawn CVE is in no device's items");
});

test("an out-of-scope row gives the same result as the CLI", async () => {
  const data = buildData();
  const forti = data.catalog.vendors.find((v: Json) => v.slug === "fortinet");
  assert.ok(forti.out_of_scope.length > 0, "the real catalog has an out-of-scope product");
  const o = forti.out_of_scope[0];
  const cli = await assertSame(data, [...SAMPLE, { vendor: o.vendor, product: o.product, version: "7.0.1" }]);
  assert.equal(cli.at(-1).status, "out_of_scope");
});

test("a vendor file that is not in the expected form gives the same unverified devices as the CLI", async () => {
  const data = buildData();
  const [forti] = data.vendors.get("fortinet") ?? [];
  forti.cves.push({ id: "not-a-cve-id", state: "published", entries: [] });
  const cli = await assertSame(data, SAMPLE);
  assert.ok(cli.some((d: Json) => d.code === "vendor_file_invalid"));
});

test("unmapped lists across parts merge as in the CLI (D-13), a part with no list included", async () => {
  const data = buildData();
  splitVendor(data, "cisco", 3);
  const parts = data.vendors.get("cisco") ?? [];
  const id = parts[0].cves[0].id;
  parts[0].unmapped_products = [{ product_raw: "Cisco Thing", cves: [id] }];
  parts[1].unmapped_products = [{ product_raw: "Cisco Thing" }];
  parts[2].unmapped_products = [{ product_raw: "Cisco Other", cves: ["CVE-2099-0002"] }];
  const cli = await assertSame(data, SAMPLE);
  assert.ok(cli.some((d: Json) => d.code === "unmapped_product"), "the no-list string reaches the devices");
});

test("repeated devices (same product and version, other spellings) give the same results as the CLI", async () => {
  const data = buildData();
  const [cisco] = data.vendors.get("cisco") ?? [];
  cisco.unmapped_products = [{ product_raw: "Cisco Something" }];
  const forti = SAMPLE[0];
  const nx = SAMPLE.find((r) => /NX-OS/.test(r.product)) as DeviceRow;
  const rows: DeviceRow[] = [
    forti,
    { ...forti, vendor: forti.vendor.toUpperCase(), product: ` ${forti.product.toLowerCase()} ` },
    forti,
    nx,
    { ...nx, vendor: `${nx.vendor} ` },
  ];
  const cli = await assertSame(data, rows);
  assert.equal(cli[3].code, "unmapped_product", "a vendor whose unmapped string has no CVE list is reached");
});

test("an item cache kept between checks of one sync result gives the same results as a fresh check", () => {
  const data = buildData();
  const sync = syncOf(data);
  const cache = newItemCache();
  const edited = SAMPLE.map((r, i) => (i % 3 === 0 ? { ...r, version: `${r.version}1` } : r));
  for (const rows of [SAMPLE, edited, SAMPLE, [...edited].reverse()]) {
    const warm = checkDevices(sync, rows, NOW, cache);
    const cold = checkDevices(sync, rows, NOW);
    assert.deepEqual(warm.devices, cold.devices);
    assert.deepEqual(warm.counts, cold.counts);
  }
  assert.ok(cache.items.size > 0, "the cache was used");
});

test("rows with blanks around or inside their fields give the same results as the CLI", async () => {
  const rows: DeviceRow[] = [
    { vendor: "Fortinet ", product: "\tFortiOS", version: " 7.4.8 " },
    { vendor: "Fortinet", product: "FortiOS", version: "7.4.8　" },
    { vendor: "Fortinet", product: "FortiOS", version: "﻿7.4.8" },
    { vendor: "Fortinet", product: "FortiOS", version: "7.4.8 " },
  ];
  const cli = await assertSame(buildData(), rows);
  assert.equal(cli[0].status, "checked", "space, tab and NBSP are trimmed");
  for (const d of cli.slice(1)) assert.equal(d.code, "version_pattern_failed", "other blanks are not trimmed");
});
