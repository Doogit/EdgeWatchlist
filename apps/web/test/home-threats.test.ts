// Expected behaviour for the home page's Active Edge Threats feed, 7-vendor snapshot, and KEV/EPSS checker sorting.
// Pure over the downloaded public files (rule 3); reuses buildCveIndex, readSignalsTable, and readCatalog.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { SyncResult } from "../src/sync.ts";

type Ok = Extract<SyncResult, { ok: true }>;

const AS_OF = "2026-12-29T12:00:00Z";

function sampleSync(): Ok {
  return {
    ok: true,
    index: {
      schema_version: "1.1",
      generated_at: AS_OF,
      seq: 10,
      rules_format: "1.0.0",
      coverage: { since: "2024-01-01", plus_kev: true },
      status: { last_ingest_at: AS_OF, ingest_lag_minutes: 0 },
      files: [],
    },
    catalog: {
      schema_version: "1.0",
      vendors: [
        {
          slug: "fortinet",
          name: "Fortinet",
          profile: "fortinet",
          products: [
            { slug: "fortios", name: "FortiOS", version_pattern: "^\\d+\\.\\d+\\.\\d+$", platforms: [], aliases: [], trains: [] },
            { slug: "fortiweb", name: "FortiWeb", version_pattern: null, platforms: [], aliases: [], trains: [] },
          ],
          out_of_scope: [],
        },
        {
          slug: "sonicwall",
          name: "SonicWall",
          profile: "sonicwall",
          products: [{ slug: "sma1000", name: "SMA 1000", version_pattern: "^\\d+\\.\\d+$", platforms: [], aliases: [], trains: [] }],
          out_of_scope: [],
        },
      ],
    },
    signals: {
      schema_version: "1.0",
      cves: [
        { id: "CVE-2026-10001", kev: { date_added: "2026-12-28", due_date: "2027-01-18", ransomware: true }, epss: { score: 0.25, percentile: 0.9, date: "2026-12-29" }, ssvc: { exploitation: "active" } },
        { id: "CVE-2026-10002", kev: null, epss: { score: 0.78, percentile: 0.99, date: "2026-12-29" }, ssvc: { exploitation: "poc" } },
        { id: "CVE-2026-10003", kev: { date_added: "2026-12-10", due_date: "2026-12-31", ransomware: false }, epss: { score: 0.61, percentile: 0.97, date: "2026-12-29" }, ssvc: { exploitation: "active" } },
      ],
    },
    safeVersions: { schema_version: "1.1", rows: [] },
    vendors: new Map([
      [
        "fortinet",
        [
          {
            schema_version: "1.0",
            vendor: "fortinet",
            cves: [
              { id: "CVE-2026-10002", state: "published", published_at: "2026-12-20T00:00:00Z", entries: [{ product: "fortiweb", default_status: "unknown", platforms: [], rules: [] }] },
              { id: "CVE-2026-10003", state: "published", published_at: "2026-12-09T00:00:00Z", entries: [{ product: "fortios", default_status: "unknown", platforms: [], rules: [] }] },
              { id: "CVE-2026-10004", state: "withdrawn", published_at: "2026-12-22T00:00:00Z", entries: [{ product: "fortios", default_status: "unknown", platforms: [], rules: [] }] },
            ],
            unmapped_products: [],
          },
        ],
      ],
      [
        "sonicwall",
        [
          {
            schema_version: "1.0",
            vendor: "sonicwall",
            cves: [
              { id: "CVE-2026-10001", state: "published", published_at: "2026-12-17T00:00:00Z", entries: [{ product: "sma1000", default_status: "unknown", platforms: [], rules: [] }] },
            ],
            unmapped_products: [],
          },
        ],
      ],
    ]),
    unverifiedVendors: new Map(),
    allUnverified: null,
    warnings: [],
  };
}

async function loadMod() {
  try {
    return await import("../src/home-threats.ts");
  } catch {
    assert.fail("apps/web/src/home-threats.ts does not exist");
  }
}

test("T1 (+) builds published threats with friendly product names, KEV/EPSS counts, and vendor snapshot", async () => {
  const { buildHomeDataView } = await loadMod();
  const view = buildHomeDataView(sampleSync());

  // Withdrawn CVE-2026-10004 is excluded from active threats.
  assert.equal(view.threats.length, 3);
  assert.equal(view.kevCount, 2);
  assert.equal(view.highEpssCount, 2);

  const sma = view.threats.find((t) => t.id === "CVE-2026-10001");
  assert.equal(sma?.vendorName, "SonicWall");
  assert.deepEqual(sma?.products, ["SMA 1000"]);
  assert.equal(sma?.signal.ransomware, true);

  assert.deepEqual(view.vendors, [
    { slug: "fortinet", name: "Fortinet", products: 2, withPattern: 1, cves: 2, kev: 1, unreadable: false },
    { slug: "sonicwall", name: "SonicWall", products: 1, withPattern: 1, cves: 1, kev: 1, unreadable: false },
  ]);
  assert.equal(view.signalsUnavailable, false);
  assert.deepEqual(view.unreadableVendors, []);
});

test("T2 (+) filterThreats orders KEV by date_added desc, Recent by publishedAt desc, High EPSS by score desc", async () => {
  const { buildHomeDataView, filterThreats } = await loadMod();
  const view = buildHomeDataView(sampleSync());

  assert.deepEqual(
    filterThreats(view.threats, "kev", "all", "").map((t) => t.id),
    ["CVE-2026-10001", "CVE-2026-10003"],
  );
  assert.deepEqual(
    filterThreats(view.threats, "recent", "all", "").map((t) => t.id),
    ["CVE-2026-10002", "CVE-2026-10001", "CVE-2026-10003"],
  );
  assert.deepEqual(
    filterThreats(view.threats, "high_epss", "all", "").map((t) => t.id),
    ["CVE-2026-10002", "CVE-2026-10003"],
  );
  assert.deepEqual(
    filterThreats(view.threats, "kev", "fortinet", "fortios").map((t) => t.id),
    ["CVE-2026-10003"],
  );
});

test("T3 (+) sortAffectedBySignal puts KEV first, then EPSS descending, then CVE ID ascending", async () => {
  const { buildHomeDataView, sortAffectedBySignal } = await loadMod();
  const view = buildHomeDataView(sampleSync());
  const items = [{ cve: "CVE-2026-99999" }, { cve: "CVE-2026-10002" }, { cve: "CVE-2026-10003" }, { cve: "CVE-2026-10001" }];
  assert.deepEqual(
    sortAffectedBySignal(items, view.signalsById).map((i) => i.cve),
    ["CVE-2026-10001", "CVE-2026-10003", "CVE-2026-10002", "CVE-2026-99999"],
  );
});

test("T4 (-) flags unreadable signals/vendors, rejects malformed dates & out-of-range EPSS, and escapes bidi text", async () => {
  const { buildHomeDataView, filterThreats } = await loadMod();
  const s = sampleSync();
  s.signals = {
    schema_version: "1.0",
    cves: [
      { id: "CVE-2026-10001", kev: { date_added: "" }, epss: { score: 50 } },
      { id: "CVE-2026-10002", kev: { date_added: "2026-12-01" }, epss: { score: 0.5 } },
      { id: "CVE-2026-10002", kev: { date_added: "2026-12-02" }, epss: { score: 0.6 } },
    ],
  };
  s.unverifiedVendors = new Map([["fortinet", "sha mismatch"]]);
  s.vendors.set("sonicwall", [
    {
      schema_version: "1.0",
      vendor: "sonicwall",
      cves: [
        { id: "CVE-2026-10001", state: "published", published_at: "not-a-date", entries: [{ product: "evil\u202Eprod", default_status: "unknown", platforms: [], rules: [] }] },
      ],
      unmapped_products: [],
    },
  ]);
  const view = buildHomeDataView(s);
  assert.equal(view.signalsUnavailable, true);
  assert.deepEqual(view.unreadableVendors, ["Fortinet"]);
  assert.equal(view.vendors.find((v) => v.slug === "fortinet")?.unreadable, true);
  const row = view.threats.find((t) => t.id === "CVE-2026-10001");
  assert.equal(row?.signal.kevAdded, null);
  assert.equal(row?.signal.epss, null);
  assert.equal(row?.publishedAt, "");
  assert.doesNotMatch(row?.products[0] ?? "", /\u202E/);
  assert.equal(filterThreats(view.threats, "kev", "all", "").length, 0);
});
