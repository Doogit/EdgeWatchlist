// U2.16 step 2 expected behaviour (red first): the weekly check of CNA descriptions against CNA `affected` data.
// Build spec: the U2.16 step 2 plan, "Build spec" and "Decided by panel 2" (Tests section).
//
// Oracle: the 2026-12-15 description-mismatch scan's NVD-checked per-CVE table (a gitignored review record). Its
// "Points not covered by data" values are copied below as literals, each with the NVD range quoted. They are not
// computed by the code under test. Records are real cvelistV5 JSON (fixtures/desc-check/README.md); published files
// are hand-trimmed copies of the live vendor files (real entry shape, schema-checked below).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { validate } from "../check-schemas.ts";
import {
  type CatalogVendor,
  checkOverrides,
  cvelistUrl,
  DESC_ACKS,
  DESC_MAX_CHARS,
  type DescAck,
  evaluateRecord,
  FETCH_CAP,
  FETCH_CONCURRENCY,
  findNames,
  gitLogArgs,
  INDEX_URL,
  MAX_CNA_CHARS,
  MAX_FETCH_FAILURES,
  MAX_PUBLISHED_BYTES,
  MAX_RECORD_BYTES,
  type PairResult,
  PUBLISHED_BASE,
  type PublishedCve,
  type PublishedVendorFile,
  parseDescription,
  RUN_DEADLINE_MS,
  type RunDeps,
  runDescCheck,
  readRecord,
  validateDescAcks,
} from "../desc-check.ts";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const FIX = join(ROOT, "scripts/test/fixtures/desc-check");
const text = (p: string): string => readFileSync(p, "utf8");
// A fetch that never answers and rejects only on abort. AbortSignal.timeout timers are unref'd, so a ref'd
// interval keeps the event loop alive until the abort, or Node cancels the test as "still pending".
const neverAnswers = (init: RequestInit): Promise<Response> =>
  new Promise<Response>((_, reject) => {
    const hold = setInterval(() => {}, 1000);
    init.signal?.addEventListener("abort", () => {
      clearInterval(hold);
      reject(init.signal?.reason);
    });
  });

interface CnaAffected {
  vendor: string;
  product: string;
  defaultStatus?: string;
  versions?: Array<Record<string, unknown>>;
}
interface Rec {
  cveMetadata: { cveId: string; state: string; dateUpdated?: string };
  containers: {
    cna?: {
      providerMetadata: { dateUpdated: string };
      descriptions: Array<{ lang: string; value: string }>;
      affected: CnaAffected[];
    };
  };
}
const RECORD_IDS = readdirSync(FIX)
  .filter((f) => /^CVE-\d{4}-\d+\.json$/.test(f))
  .map((f) => f.slice(0, -5));
const recordText = (id: string): string => text(join(FIX, `${id}.json`));
const record = (id: string): Rec => JSON.parse(recordText(id)) as Rec;
const cna = (r: Rec) => {
  const c = r.containers.cna;
  if (!c) throw new Error("fixture has no CNA container");
  return c;
};
const enDesc = (r: Rec): string => cna(r).descriptions.find((d) => /^en/i.test(d.lang))?.value ?? "";

const CATALOG_DIR = join(FIX, "catalog"); // pinned snapshot, see the fixtures README
const catalogs = (): CatalogVendor[] =>
  readdirSync(CATALOG_DIR)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => JSON.parse(text(join(CATALOG_DIR, f))) as CatalogVendor);
const fortinetCatalog = (): CatalogVendor => JSON.parse(text(join(CATALOG_DIR, "fortinet.json"))) as CatalogVendor;
const qnapCatalog = (): CatalogVendor => JSON.parse(text(join(CATALOG_DIR, "qnap.json"))) as CatalogVendor;
const withoutOverrides = (c: CatalogVendor): CatalogVendor => ({ ...c, unverified_overrides: [] });

const PUB_VENDORS = ["fortinet", "qnap", "pfsense"] as const;
const publishedText = (v: string): string => text(join(FIX, "published", `${v}.json`));
const published = (v: string): PublishedVendorFile => JSON.parse(publishedText(v)) as PublishedVendorFile;
const pubCve = (v: string, id: string): PublishedCve => {
  const c = published(v).cves.find((x) => x.id === id);
  if (!c) throw new Error(`${id} not in the ${v} fixture`);
  return c;
};

const pairOf = (rs: PairResult[], product: string): PairResult => {
  const hits = rs.filter((r) => r.product === product);
  assert.equal(hits.length, 1, `exactly one result for ${product}: ${JSON.stringify(rs.map((r) => r.product))}`);
  return hits[0];
};
const sorted = (a: readonly string[]): string[] => [...a].sort();

// ---------------------------------------------------------------------------------------------------------------
// Oracle: the 18 NVD-checked override CVEs (the 20 `unverified_overrides` rows minus CVE-2025-46773 and
// CVE-2026-23707, which NVD has not analysed). One row per (CVE, patterned product listed in the override row),
// "Points not covered by data" from the scan table.
//
// Provenance. `scan` holds the scan table's "Points not covered by data" column (docs/reviews/
// 2026-12-15-desc-mismatch/tables.md), quoted as written: these are the independent oracle, set before this check
// was written. `trainStart` holds the extra train-start points the check also reports (panel 2: every type-A point
// flags; the scan's candidates.js selection is not applied). None of them is in the scan's points column, and the
// 2026-12-17 triage (docs/reviews/2026-12-17-u2-16-step2-triage.md) has no row for them, because these CVEs were
// already override rows in that live run; the nearest triage text is its "Patterns" section (FortiSandbox 4.2.0,
// Cloud x.y.0). Their NVD +/- below is read from the scan table's NVD-range column. The test compares the union.
interface OracleRow {
  cve: string;
  product: string;
  points: string[];
}
interface OracleSplit {
  cve: string;
  product: string;
  scan: string[];
  trainStart: string[];
}
const ORACLE_SPLIT: OracleSplit[] = [
  // NVD [6.0.0,<6.0.7] [6.2.0,<6.2.2]; scan "6.0.0, 6.0.6"
  { cve: "CVE-2019-6697", product: "fortios", scan: ["6.0.0", "6.0.6"], trainStart: [] },
  // NVD [7.0.0,<7.0.14] [7.2.0,<7.2.8] [7.4.0,<7.4.4]; scan "7.4.3"
  { cve: "CVE-2024-23111", product: "fortios", scan: ["7.4.3"], trainStart: [] },
  // NVD [6.4.0,<7.0.16] [7.2.0,<7.2.9] [7.4.0,<7.4.5]; scan "7.4.4, 7.2.8, 7.0.15"
  { cve: "CVE-2024-26013", product: "fortios", scan: ["7.4.4", "7.2.8", "7.0.15"], trainStart: [] },
  // NVD [6.4.0,<7.2.6] [7.4.0,<7.4.4]; scan "7.4.3"
  { cve: "CVE-2024-45331", product: "fortimanager", scan: ["7.4.3"], trainStart: [] },
  // NVD [7.2.2,<7.2.8] [7.4.0,<7.4.5] [7.6.0,<7.6.2]; scan "7.6.0, 7.6.1, 7.4.0"
  { cve: "CVE-2024-50566", product: "fortimanager-cloud", scan: ["7.6.0", "7.6.1", "7.4.0"], trainStart: [] },
  // NVD [7.0.0,<7.0.6] [7.2.0,<7.2.7]; scan "7.2.0, 7.2.6, 7.0.0, 7.0.5"
  { cve: "CVE-2025-25249", product: "fortiswitchmanager", scan: ["7.2.0", "7.2.6", "7.0.0", "7.0.5"], trainStart: [] },
  // NVD [6.4.0,<7.0.18] [7.2.0,<7.2.12] [7.4.0,<7.4.9] [7.6.0,<7.6.4]; scan "7.6.3, 7.4.8, 7.2.0, 7.0.0, 7.0.17, 6.4.0"
  { cve: "CVE-2025-25249", product: "fortios", scan: ["7.6.3", "7.4.8", "7.2.0", "7.0.0", "7.0.17", "6.4.0"], trainStart: [] },
  // NVD [6.4.0,<7.4.9] [7.6.0,<7.6.4]; scan "7.6.3, 7.4.8"
  { cve: "CVE-2025-31366", product: "fortios", scan: ["7.6.3", "7.4.8"], trainStart: [] },
  // NVD [6.4.0,<7.6.4]; scan "7.6.3"
  { cve: "CVE-2025-31514", product: "fortios", scan: ["7.6.3"], trainStart: [] },
  // NVD [6.4.0,<7.4.9] [7.6.0,<7.6.4]; scan "7.6.3"
  { cve: "CVE-2025-47890", product: "fortios", scan: ["7.6.3"], trainStart: [] },
  // NVD [6.2.1,<7.4.5] 7.6.0; scan "7.4.4". Train starts: 7.4.0, 7.2.0, 7.0.0, 6.4.0 (NVD +) and 6.2.0 (NVD -, but the
  // description says "6.2 all versions" and the data has only 7.6.0).
  { cve: "CVE-2025-49784", product: "fortianalyzer-bigdata", scan: ["7.4.4"], trainStart: ["6.2.0", "6.4.0", "7.0.0", "7.2.0", "7.4.0"] },
  // NVD [6.4.0,<7.4.8] [7.6.0,<7.6.5]; scan "7.6.4, 7.4.0, 7.4.7, 7.2.0, 7.0.0, 6.4.0"
  { cve: "CVE-2025-49784", product: "fortianalyzer", scan: ["7.6.4", "7.4.0", "7.4.7", "7.2.0", "7.0.0", "6.4.0"], trainStart: [] },
  // NVD [4.0.0,<=4.0.6] [4.2.0,<=4.2.8] [4.4.0,<=4.4.7] [5.0.0,<=5.0.2]; scan "4.0.0".
  // Train start 4.2.0: description "4.2 all versions", data starts 4.2.1 (NVD +).
  { cve: "CVE-2025-53949", product: "fortisandbox", scan: ["4.0.0"], trainStart: ["4.2.0"] },
  // NVD [6.3.0,<=6.6.4]; scan "6.3.0"
  { cve: "CVE-2025-59923", product: "fortiauthenticator", scan: ["6.3.0"], trainStart: [] },
  // NVD [7.0.0,<7.4.9] [7.6.0,<7.6.5]; scan "7.6.4, 7.4.0, 7.4.8, 7.2.0, 7.0.0"
  { cve: "CVE-2025-61848", product: "fortimanager", scan: ["7.6.4", "7.4.0", "7.4.8", "7.2.0", "7.0.0"], trainStart: [] },
  // NVD [7.0.0,<7.4.9] [7.6.0,<7.6.5]; scan "7.6.4, 7.4.0, 7.4.8, 7.2.0, 7.0.0"
  { cve: "CVE-2025-61848", product: "fortianalyzer", scan: ["7.6.4", "7.4.0", "7.4.8", "7.2.0", "7.0.0"], trainStart: [] },
  // fortianalyzer-bigdata is left out: NVD has not analysed it (scan row "unclear"), so it has no oracle.
  // NVD [7.2.0,<7.6.5]; scan "7.6.4"
  { cve: "CVE-2025-62826", product: "fortios", scan: ["7.6.4"], trainStart: [] },
  // NVD [6.7.0,<7.1.9] [7.2.0,<7.2.7] [7.3.0,<7.3.5] 7.4.0; scan "7.1.0, 7.0.0, 6.7.0"
  { cve: "CVE-2025-64155", product: "fortisiem", scan: ["7.1.0", "7.0.0", "6.7.0"], trainStart: [] },
  // NVD [6.4.0,<=6.4.16] [7.0.0,<=7.0.16] [7.2.0,<7.2.11] [7.4.0,<7.4.8] [7.6.0,<7.6.3]; scan "7.6.2, 7.4.7"
  { cve: "CVE-2025-67862", product: "fortios", scan: ["7.6.2", "7.4.7"], trainStart: [] },
  // NVD [7.0.0,<7.4.8] [7.6.0,<7.6.5]; scan "7.6.0, 7.4.0".
  // Train starts 7.0.0 and 7.2.0: description "7.2/7.0 all versions", data starts 7.2.1 and 7.0.1 (NVD +).
  { cve: "CVE-2025-68649", product: "fortimanager-cloud", scan: ["7.6.0", "7.4.0"], trainStart: ["7.0.0", "7.2.0"] },
  // NVD [7.0.0,<7.4.8] [7.6.0,<7.6.5]; scan "7.6.0, 7.6.4, 7.4.0".
  // Train starts 7.0.0 and 7.2.0: as fortimanager-cloud above (data starts 7.2.1 and 7.0.1; NVD +).
  { cve: "CVE-2025-68649", product: "fortianalyzer-cloud", scan: ["7.6.0", "7.6.4", "7.4.0"], trainStart: ["7.0.0", "7.2.0"] },
  // NVD [4.2.0,<=4.2.8] [4.4.0,<4.4.9] [5.0.0,<5.0.6]; scan "5.0.5".
  // Train start 4.2.0: description "4.2 all versions", data starts 4.2.1 (NVD +).
  { cve: "CVE-2026-39812", product: "fortisandbox", scan: ["5.0.5"], trainStart: ["4.2.0"] },
];
const ORACLE: OracleRow[] = ORACLE_SPLIT.map((o) => ({ cve: o.cve, product: o.product, points: [...o.scan, ...o.trainStart] }));
const NO_NVD_ORACLE = ["CVE-2025-46773", "CVE-2026-23707"];

// Non-override flags from the same table (each later acked or used for ack tests):
const OTHER_FLAGS: Array<OracleRow & { vendor: string }> = [
  // FortiPortal "7.2.4 through 7.2.0" (reversed); NVD [7.0.0,<7.0.9] [7.2.0,<7.2.5] -> description typo
  { vendor: "fortinet", cve: "CVE-2024-35278", product: "fortiportal", points: ["7.2.8"] },
  // QTS implied train starts; NVD lists 4.3.6.x builds only -> parser noise
  { vendor: "qnap", cve: "CVE-2023-39300", product: "qts", points: ["4.3.0", "4.2.0"] },
  // FortiOS "7.0 all versions"; NVD [7.0.4,<=7.0.17] [7.2.0,<7.2.8] [7.4.0,<7.4.4] -> wider wording
  { vendor: "fortinet", cve: "CVE-2024-47570", product: "fortios", points: ["7.0.0"] },
  // "before 7.2.5"; NVD [6.2.0,<=6.2.12] [6.4.0,<=6.4.14] [7.0.0,<=7.0.11] [7.2.0,<=7.2.3] 7.4.0 7.4.1 -> wider wording
  { vendor: "fortinet", cve: "CVE-2023-44253", product: "fortimanager", points: ["7.2.4"] },
  { vendor: "fortinet", cve: "CVE-2023-44253", product: "fortianalyzer", points: ["7.2.4"] },
];

const GREEN_ACKS: DescAck[] = [
  { cve: "CVE-2024-35278", product: "fortiportal", reason: "description typo", cna_date: "2025-01-14T14:09:45.115Z", note: "NVD agrees with the data" },
  { cve: "CVE-2023-39300", product: "qts", reason: "parser noise", cna_date: "2024-09-06T16:27:04.275Z", note: "implied train starts; NVD lists sub-train builds only" },
  { cve: "CVE-2024-47570", product: "fortios", reason: "wider wording", cna_date: "2026-01-14T09:18:59.532Z", note: "NVD agrees with the data" },
  { cve: "CVE-2023-44253", product: "fortimanager", reason: "wider wording", cna_date: "2024-03-11T21:46:18.584Z", note: "NVD agrees with the data" },
  { cve: "CVE-2023-44253", product: "fortianalyzer", reason: "wider wording", cna_date: "2024-03-11T21:46:18.584Z", note: "NVD agrees with the data" },
];

const overrideRows = () => fortinetCatalog().unverified_overrides ?? [];

// ---------------------------------------------------------------------------------------------------------------
// Fixtures

test("fixtures: every override row's CVE, the typo, parser-noise, QNAP and no-version records are present", () => {
  for (const row of overrideRows()) assert.ok(RECORD_IDS.includes(row.cve_id), `${row.cve_id} record fixture`);
  assert.equal(overrideRows().length, 20);
  for (const id of ["CVE-2024-35278", "CVE-2023-39300", "CVE-2024-47570", "CVE-2023-44253", "CVE-2019-5591"]) {
    assert.ok(RECORD_IDS.includes(id), `${id} record fixture`);
  }
  assert.doesNotMatch(enDesc(record("CVE-2019-5591")), /\d+\.\d+/, "CVE-2019-5591's description names no version");
  const readme = text(join(FIX, "README.md"));
  for (const id of RECORD_IDS) assert.ok(readme.includes(id), `README lists ${id}`);
});

test("fixtures: the published vendor files validate against every vendor 1.x schema", () => {
  const schemas = readdirSync(join(ROOT, "schemas/v1")).filter((f) => /^vendor\.1\.\d+\.schema\.json$/.test(f));
  assert.ok(schemas.includes("vendor.1.1.schema.json"));
  for (const v of PUB_VENDORS) {
    for (const s of schemas) assert.deepEqual(validate(join(ROOT, "schemas/v1", s), published(v)), [], `${v} vs ${s}`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Small pure helpers

test("cvelistUrl: the raw cvelistV5 path on main", () => {
  assert.equal(
    cvelistUrl("CVE-2019-6697"),
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2019/6xxx/CVE-2019-6697.json",
  );
  assert.equal(
    cvelistUrl("CVE-2024-35278"),
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/35xxx/CVE-2024-35278.json",
  );
  assert.equal(
    cvelistUrl("CVE-2026-107154"),
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/107xxx/CVE-2026-107154.json",
  );
  for (const bad of ["CVE-24-1", "../CVE-2024-1234", "CVE-2024-1234/../x"]) {
    assert.throws(() => cvelistUrl(bad), (e: unknown) => e instanceof Error && !/not implemented/.test(e.message), bad);
  }
});

test("gitLogArgs: first-parent pickaxe on the CVE id, committer date, one catalog file", () => {
  assert.deepEqual(gitLogArgs("fortinet", "CVE-2019-6697"), [
    "log",
    "-1",
    "--first-parent",
    "-SCVE-2019-6697",
    "--format=%cI",
    "--",
    "catalog/vendors/fortinet.json",
  ]);
  for (const [v, id] of [
    ["../fortinet", "CVE-2019-6697"],
    ["fortinet", "CVE-2019-6697'; rm"],
    ["Forti net", "CVE-2019-6697"],
  ]) {
    assert.throws(() => gitLogArgs(v, id), (e: unknown) => e instanceof Error && !/not implemented/.test(e.message), `${v} ${id}`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// (+) The 18 NVD-checked override CVEs flag on their listed products with the override row removed.

for (const cve of [...new Set(ORACLE.map((o) => o.cve))]) {
  test(`(+) ${cve}: with its override row removed, each listed product flags the scan's NVD-checked points`, () => {
    const rs = evaluateRecord({
      vendor: "fortinet",
      record: record(cve),
      catalog: withoutOverrides(fortinetCatalog()),
      published: pubCve("fortinet", cve),
      acks: [],
    });
    for (const o of ORACLE.filter((x) => x.cve === cve)) {
      const r = pairOf(rs, o.product);
      assert.equal(r.result, "flag", `${cve} ${o.product}`);
      assert.deepEqual(sorted(r.points), sorted(o.points), `${cve} ${o.product} points`);
      assert.equal(r.cnaDate, cna(record(cve)).providerMetadata.dateUpdated);
      assert.equal(r.publishedUpdatedAt, pubCve("fortinet", cve).updated_at);
    }
  });
}

test("(+) with the row present, every one of the 20 override rows gives `override` on each listed product", () => {
  for (const row of overrideRows()) {
    const rs = evaluateRecord({
      vendor: "fortinet",
      record: record(row.cve_id),
      catalog: fortinetCatalog(),
      published: pubCve("fortinet", row.cve_id),
      acks: [],
    });
    for (const p of row.products) assert.equal(pairOf(rs, p).result, "override", `${row.cve_id} ${p}`);
  }
  for (const id of NO_NVD_ORACLE) assert.ok(overrideRows().some((r) => r.cve_id === id), `${id} keeps its row`);
});

test("(+) non-override scan flags: typo, parser noise (QNAP) and wider wording flag the scan's points", () => {
  for (const o of OTHER_FLAGS) {
    const cat = o.vendor === "qnap" ? qnapCatalog() : fortinetCatalog();
    const rs = evaluateRecord({ vendor: o.vendor, record: record(o.cve), catalog: cat, published: pubCve(o.vendor, o.cve), acks: [] });
    const r = pairOf(rs, o.product); // CVE-2023-39300 has two published qts entries: still one result
    assert.equal(r.result, "flag", `${o.cve} ${o.product}`);
    assert.deepEqual(sorted(r.points), sorted(o.points), `${o.cve} ${o.product} points`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// CNA bounds the matcher reads: a wildcard upper bound is the whole train (normalize.ts, "7.0.0 .. <= 7.0.*"), and a
// "QuTS cloud" prefix is a QNAP product prefix. Expected values are read by hand from each record.

// Each description's versions all fall inside the data's ranges and trains: no type-A point.
const WILDCARD_CLEAN: Array<[string, string[]]> = [
  ["CVE-2026-59839", ["fortios", "fortipam", "fortiproxy"]], // "7.2/7.0/6.4 all versions", "FortiPAM 1.6 .. 1.0 all versions"
  ["CVE-2026-106175", ["fortios", "fortiproxy", "fortiswitch"]], // "7.4/7.2 all versions"
  ["CVE-2026-126255", ["fortios", "fortipam"]], // "FortiPAM 1.6 .. 1.0 all versions"
  ["CVE-2026-142391", ["fortios"]], // "7.4/7.2 all versions"
  ["CVE-2026-142392", ["fortios"]], // "7.2 all versions"
  ["CVE-2026-144390", ["fortios"]], // "7.4/7.2 all versions"
];

for (const [cve, products] of WILDCARD_CLEAN) {
  test(`(+) ${cve}: a "x.y.0 .. < x.y.*" bound covers the whole train, so each product is clean`, () => {
    const rs = evaluateRecord({ vendor: "fortinet", record: record(cve), catalog: fortinetCatalog(), published: pubCve("fortinet", cve), acks: [] });
    assert.deepEqual(sorted(rs.map((r) => r.product)), sorted(products));
    for (const p of products) {
      const r = pairOf(rs, p);
      assert.deepEqual([r.result, r.points], ["clean", []], `${cve} ${p}`);
    }
  });
}

// CVE-2026-142392 FortiOS ("7.2 all versions") with its CNA data replaced in memory.
const fortios142392 = (versions: Array<Record<string, unknown>>): PairResult => {
  const rec = record("CVE-2026-142392");
  const os = cna(rec).affected.find((a) => a.product === "FortiOS");
  assert.ok(os);
  os.versions = versions;
  return pairOf(
    evaluateRecord({ vendor: "fortinet", record: rec, catalog: fortinetCatalog(), published: pubCve("fortinet", "CVE-2026-142392"), acks: [] }),
    "fortios",
  );
};
const ALL_OTHER_142392 = [
  { version: "8.0.0", status: "affected" },
  { versionType: "semver", version: "7.6.0", lessThanOrEqual: "7.6.7", status: "affected" },
  { versionType: "semver", version: "7.4.0", lessThanOrEqual: "7.4.12", status: "affected" },
];

test("(+) a wildcard upper bound in either form (<, <=; * or x) is the train: CVE-2026-142392 stays clean", () => {
  for (const bound of [{ lessThan: "7.2.*" }, { lessThanOrEqual: "7.2.*" }, { lessThan: "7.2.x" }, { lessThanOrEqual: "7.2.X" }]) {
    const r = fortios142392([...ALL_OTHER_142392, { versionType: "semver", version: "7.2.0", ...bound, status: "affected" }]);
    assert.deepEqual([r.result, r.points], ["clean", []], JSON.stringify(bound));
  }
});

test("(-) an unreadable or ambiguous wildcard bound stays unparsed, never read as covering the train", () => {
  const only = (item: Record<string, unknown>) => fortios142392([{ versionType: "semver", ...item }]);
  for (const item of [
    { version: "7.2.0", lessThan: "7.2.*foo", status: "affected" }, // a wildcard that is not the last part
    { version: "7.2.0", lessThan: "7.*.5", status: "affected" },
    { version: "7.0.0", lessThan: "7.2.*", status: "affected" }, // lower bound outside the train
    { version: "0", lessThan: "7.2.*", status: "affected" }, // no lower bound
    { version: "7.2.0", lessThan: "7.2.*", status: "unaffected" }, // unaffected strict: ambiguous (normalize.ts)
  ]) {
    const r = only(item);
    assert.deepEqual([r.result, r.reason], ["not_covered", "data_unparsed"], JSON.stringify(item));
  }
  // Next to readable items, the unreadable one covers nothing: "7.2 all versions" flags its train start.
  const r = fortios142392([...ALL_OTHER_142392, { versionType: "semver", version: "7.2.0", lessThan: "7.2.*foo", status: "affected" }]);
  assert.deepEqual([r.result, r.points], ["flag", ["7.2.0"]]);
});

const nvs22896 = (rec: Rec): PairResult =>
  pairOf(
    evaluateRecord({ vendor: "qnap", record: rec, catalog: qnapCatalog(), published: pubCve("qnap", "CVE-2026-22896"), acks: [] }),
    "network-virtual-switch",
  );

test("(+) CVE-2026-22896: the `QuTS cloud c5.2.x .. < QuTS cloud c5.2.4.3041 build 20250211` item is read, so the pair is clean", () => {
  // Fixed builds: QTS 5.1.8.2823 / 5.2.1.2930, QuTS cloud c5.2.4.3041, QuTS hero h5.1.8.2823 / h5.2.1.2929. Each one's
  // train start and the build before it lie inside the data's ranges; c5.2.4.3041 build 20250210 only in the cloud one.
  const r = nvs22896(record("CVE-2026-22896"));
  assert.deepEqual([r.result, r.points], ["clean", []]);
});

test("(+) CVE-2026-22896: with only the QuTS cloud item left, the data still parses (not data_unparsed)", () => {
  const rec = record("CVE-2026-22896");
  const a = cna(rec).affected[0];
  a.versions = (a.versions ?? []).filter((v) => String(v.version).startsWith("QuTS cloud"));
  assert.equal(a.versions.length, 1);
  const r = nvs22896(rec);
  // The cloud range [5.2.0, < 5.2.4.3041.20250211) covers the 5.2 points; the QTS / hero 5.1 fix leaves 5.1.0 and
  // the build before 5.1.8.2823 build 20240712 uncovered.
  assert.deepEqual([r.result, r.points], ["flag", ["5.1.0", "5.1.8.2823.20240711"]]);
});

test("(+) QuTS hero and QuTScloud prefixes keep parsing (QuTS\\s+hero, QuTS\\s*cloud)", () => {
  for (const [lo, hi] of [
    ["QuTScloud c5.2.x", "QuTScloud c5.2.4.3041 build 20250211"],
    ["QuTS  cloud c5.2.x", "QuTS  cloud c5.2.4.3041 build 20250211"],
    ["QuTS hero h5.2.x", "QuTS hero h5.2.4.3041 build 20250211"],
  ]) {
    const rec = record("CVE-2026-22896");
    cna(rec).affected[0].versions = [{ status: "affected", version: lo, lessThan: hi, versionType: "custom" }];
    assert.notEqual(nvs22896(rec).reason, "data_unparsed", lo);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// C2: override rows against the published files

const GENERATED_AT = "2026-12-16T23:07:01.954Z";
const NOW = new Date("2026-12-17T01:00:00Z");
const pubMap = (fortinet: PublishedCve[] = published("fortinet").cves) =>
  new Map<string, readonly PublishedCve[]>([
    ["fortinet", fortinet],
    ["qnap", published("qnap").cves],
    ["pfsense", published("pfsense").cves],
  ]);
const withoutOverrideRule = (cves: PublishedCve[], id: string, product: string): PublishedCve[] =>
  cves.map((c) =>
    c.id !== id
      ? c
      : { ...c, entries: c.entries.map((e) => (e.product !== product ? e : { ...e, rules: e.rules.filter((r) => r.parser !== "u2-16:override") })) },
  );

test("(+) C2 over all 20 override rows: every listed product carries a u2-16:override rule", () => {
  const out = checkOverrides({ catalogs: catalogs(), published: pubMap(), indexGeneratedAt: GENERATED_AT, gitLastChange: () => null, now: NOW });
  const expected = overrideRows().flatMap((r) => r.products.map((p) => `${r.cve_id} ${p}`));
  assert.equal(expected.length, 28); // 20 rows list 28 products (catalog/vendors/fortinet.json at origin/main)
  assert.deepEqual(sorted(out.map((o) => `${o.cve} ${o.product}`)), sorted(expected));
  for (const o of out) assert.equal(o.status, "ok", `${o.cve} ${o.product}`);
});

test("(-) C2: an override row with no published u2-16:override rule fails, naming the CVE and product", () => {
  const calls: string[] = [];
  const out = checkOverrides({
    catalogs: catalogs(),
    published: pubMap(withoutOverrideRule(published("fortinet").cves, "CVE-2019-6697", "fortios")),
    indexGeneratedAt: GENERATED_AT,
    gitLastChange: (v, id) => {
      calls.push(`${v} ${id}`);
      return null;
    },
    now: NOW,
  });
  const bad = out.filter((o) => o.status !== "ok");
  assert.deepEqual(
    bad.map((o) => [o.vendor, o.cve, o.product, o.status]),
    [["fortinet", "CVE-2019-6697", "fortios", "fail"]],
  );
  assert.deepEqual(calls, ["fortinet CVE-2019-6697"]);
});

test("(-) C2: a catalog commit newer than the index (as instants) and within 7 days is `pending publish`", () => {
  const run = (commit: string, generatedAt = GENERATED_AT, now = NOW) =>
    checkOverrides({
      catalogs: catalogs(),
      published: pubMap(withoutOverrideRule(published("fortinet").cves, "CVE-2019-6697", "fortios")),
      indexGeneratedAt: generatedAt,
      gitLastChange: () => commit,
      now,
    }).find((o) => o.cve === "CVE-2019-6697" && o.product === "fortios")?.status;
  assert.equal(run("2026-12-17T00:10:00+01:00"), "pending"); // 23:10Z, after 23:07:01.954Z
  assert.equal(run("2026-12-17T00:05:00+01:00"), "fail"); // 23:05Z, before; a string compare would say later
  assert.equal(run("2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z", new Date("2026-12-08T00:00:00Z")), "pending");
  assert.equal(run("2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z", new Date("2026-12-10T00:00:01Z")), "fail"); // > 7 days old
});

test("(-) C2: a row on a CVE missing from the published files, or withdrawn with no entry, fails", () => {
  const missing = published("fortinet").cves.filter((c) => c.id !== "CVE-2019-6697");
  const out1 = checkOverrides({ catalogs: catalogs(), published: pubMap(missing), indexGeneratedAt: GENERATED_AT, gitLastChange: () => "2026-11-01T00:00:00Z", now: NOW });
  const m = out1.find((o) => o.cve === "CVE-2019-6697");
  assert.equal(m?.status, "fail");
  assert.equal(typeof m?.reason, "string");

  const withdrawn = published("fortinet").cves.map((c) => (c.id === "CVE-2019-6697" ? { ...c, state: "withdrawn", entries: [] } : c));
  const out2 = checkOverrides({ catalogs: catalogs(), published: pubMap(withdrawn), indexGeneratedAt: GENERATED_AT, gitLastChange: () => null, now: NOW });
  assert.equal(out2.find((o) => o.cve === "CVE-2019-6697")?.status, "fail");
});

// ---------------------------------------------------------------------------------------------------------------
// (-) Never `clean`

test("(-) a description that names no version is not_covered: no_version_in_description", () => {
  const rs = evaluateRecord({ vendor: "fortinet", record: record("CVE-2019-5591"), catalog: fortinetCatalog(), published: pubCve("fortinet", "CVE-2019-5591"), acks: [] });
  const r = pairOf(rs, "fortios");
  assert.equal(r.result, "not_covered");
  assert.equal(r.reason, "no_version_in_description");
});

test("(-) all-unparsed CNA data is not_covered: data_unparsed", () => {
  const rec = record("CVE-2019-6697");
  cna(rec).affected[0].versions = [{ version: "see advisory", status: "affected", versionType: "custom" }];
  const rs = evaluateRecord({ vendor: "fortinet", record: rec, catalog: withoutOverrides(fortinetCatalog()), published: pubCve("fortinet", "CVE-2019-6697"), acks: [] });
  const r = pairOf(rs, "fortios");
  assert.equal(r.result, "not_covered");
  assert.equal(r.reason, "data_unparsed");
});

test("(-) a published product that no CNA item maps to is not_covered: mapping", () => {
  const rec = record("CVE-2024-23111");
  const os = cna(rec).affected.find((a) => a.product === "FortiOS");
  assert.ok(os);
  os.product = "FortiOS Next";
  const rs = evaluateRecord({ vendor: "fortinet", record: rec, catalog: withoutOverrides(fortinetCatalog()), published: pubCve("fortinet", "CVE-2024-23111"), acks: [] });
  const r = pairOf(rs, "fortios");
  assert.equal(r.result, "not_covered");
  assert.equal(r.reason, "mapping");
});

test("(+) mapping trims and lower-cases the CNA product string, as hosted alias resolution does", () => {
  const rec = record("CVE-2024-23111");
  const os = cna(rec).affected.find((a) => a.product === "FortiOS");
  assert.ok(os);
  os.product = "  FORTIOS ";
  const rs = evaluateRecord({ vendor: "fortinet", record: rec, catalog: withoutOverrides(fortinetCatalog()), published: pubCve("fortinet", "CVE-2024-23111"), acks: [] });
  const r = pairOf(rs, "fortios");
  assert.equal(r.result, "flag");
  assert.deepEqual(r.points, ["7.4.3"]); // the oracle row for CVE-2024-23111
});

// Truncation (panel 2, item 1): the cut is on the raw CNA value, at DESC_MAX_CHARS.
const PAD = "The quick brown fox jumps over the lazy dog. ".repeat(120); // 5,400 characters, no version
const setDesc = (rec: Rec, value: string): Rec => {
  cna(rec).descriptions = cna(rec).descriptions.map((d) => (/^en/i.test(d.lang) ? { ...d, value } : d));
  return rec;
};
const portalCovered = (): Rec => {
  // FortiPortal data widened to 7.2.0 <= 7.2.8: the description's points (7.2.0, 7.2.4, 7.0.0, 7.2.8) are all covered.
  const rec = record("CVE-2024-35278");
  cna(rec).affected[0].versions?.push({ version: "7.2.0", lessThanOrEqual: "7.2.8", status: "affected", versionType: "semver" });
  return rec;
};
const evalPortal = (rec: Rec): PairResult =>
  pairOf(evaluateRecord({ vendor: "fortinet", record: rec, catalog: fortinetCatalog(), published: pubCve("fortinet", "CVE-2024-35278"), acks: [] }), "fortiportal");

test("(-) truncation: a cut description that flags still flags, marked truncated", () => {
  assert.ok(PAD.length > DESC_MAX_CHARS);
  const rec = record("CVE-2024-35278");
  setDesc(rec, `${enDesc(rec)} ${PAD}`);
  const r = evalPortal(rec);
  assert.equal(r.result, "flag");
  assert.deepEqual(r.points, ["7.2.8"]);
  assert.equal(r.truncated, true);
});

test("(-) truncation: a cut description with no type-A point is not_covered: truncated, never clean", () => {
  const short = evalPortal(portalCovered());
  assert.equal(short.result, "clean");
  assert.equal(short.truncated, false);

  const rec = portalCovered();
  setDesc(rec, `${enDesc(rec)} ${PAD}`);
  const cut = evalPortal(rec);
  assert.equal(cut.result, "not_covered");
  assert.equal(cut.reason, "truncated");
});

test("(-) truncation: versions only after the cut give not_covered: truncated", () => {
  const rec = record("CVE-2024-35278");
  setDesc(rec, `${PAD}${enDesc(rec)}`);
  const r = evalPortal(rec);
  assert.equal(r.result, "not_covered");
  assert.equal(r.reason, "truncated");
});

// ---------------------------------------------------------------------------------------------------------------
// (-) Regex safety

test("parseDescription: reads a plain range and reports no cut on a short text", () => {
  const p = parseDescription("An issue in Fortinet FortiOS version 7.4.0 through 7.4.2 allows a crash.", "fortinet");
  assert.equal(p.truncated, false);
  assert.ok(
    p.items.some((i) => i.kind === "range" && JSON.stringify(i.lo) === "[7,4,0]" && JSON.stringify(i.hi) === "[7,4,2]" && i.hiInclusive),
    JSON.stringify(p.items),
  );
  assert.equal(parseDescription("x".repeat(DESC_MAX_CHARS + 1), "fortinet").truncated, true);
  assert.equal(parseDescription("x".repeat(DESC_MAX_CHARS), "fortinet").truncated, false);
});

test("(-) regex safety: the whole parse of each worst shape finishes under 1 s at and beyond the cut length", () => {
  const n = DESC_MAX_CHARS;
  const shapes: Record<string, string> = {
    "long dotted run": `${"1.".repeat(n / 2 - 1)}1(`.slice(0, n),
    "long digit run": "1".repeat(n),
    "1. repeated": "1. ".repeat(Math.floor(n / 3)),
    "1.1-a-a...": `1.1${"-a".repeat(n / 2 - 2)}`,
  };
  for (const [name, s] of Object.entries(shapes)) {
    for (const input of [s, s.repeat(25)]) {
      const t0 = performance.now();
      parseDescription(input, "fortinet");
      parseDescription(input, "qnap");
      const ms = performance.now() - t0;
      assert.ok(ms < 1000, `${name} (${input.length} chars) took ${ms.toFixed(0)} ms`);
    }
  }
});

test("(-) regex safety: a product name full of regex metacharacters is matched literally", () => {
  const name = "Forti(OS)+ [beta]*?|$^\\";
  const desc = `A flaw in Fortinet ${name} version 1.2.3 and in FortiOS 7.0.0 allows access.`;
  const hits = findNames(desc, [name]);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].start, desc.indexOf(name));
  assert.equal(hits[0].end, desc.indexOf(name) + name.length);
  assert.deepEqual(findNames("FortiOS 7.2.0 is affected.", ["F.rtiOS"]), []);
  assert.deepEqual(findNames("FortiOS 7.2.0 is affected.", ["Forti(OS"]), []);
  assert.equal(findNames("fortios 7.2.0 and FORTI OS 7.4.0", ["FortiOS", "Forti OS"]).length >= 2, true);
});

// Fetched `affected` strings (review r1 fetched-data-1): a record may be 4 MiB, so a version or product name may hold
// a long whitespace run. Each one is capped before any regex: an over-cap version is unparsed, an over-cap product
// name is skipped (it maps to nothing). Neither is ever `clean`.
const RUN = " ".repeat(100_000);
const fortios6697 = (mutate: (os: CnaAffected) => void, extraProduct?: string): PairResult => {
  const rec = record("CVE-2019-6697");
  const os = cna(rec).affected.find((a) => a.product === "FortiOS");
  assert.ok(os);
  mutate(os);
  if (extraProduct !== undefined) cna(rec).affected.push({ vendor: "Fortinet", product: extraProduct, versions: [] });
  return pairOf(
    evaluateRecord({ vendor: "fortinet", record: rec, catalog: withoutOverrides(fortinetCatalog()), published: pubCve("fortinet", "CVE-2019-6697"), acks: [] }),
    "fortios",
  );
};
const timed = <T>(fn: () => T): [T, number] => {
  const t0 = performance.now();
  const out = fn();
  return [out, performance.now() - t0];
};

test("(-) regex safety: a long whitespace run in a CNA version, lessThan or lessThanOrEqual is unparsed, under 1 s", () => {
  for (const item of [
    { version: `6.0.0${RUN}x`, status: "affected", versionType: "custom" },
    { version: `6.0.0${RUN}and`, status: "affected", versionType: "custom" },
    { version: "6.0.0", lessThan: `6.0.7${RUN}x`, status: "affected", versionType: "semver" },
    { version: "6.0.0", lessThanOrEqual: `6.0.6${RUN}x`, status: "affected", versionType: "semver" },
  ]) {
    const [r, ms] = timed(() => fortios6697((os) => (os.versions = [item])));
    assert.ok(ms < 1000, `took ${ms.toFixed(0)} ms`);
    assert.deepEqual([r.result, r.reason], ["not_covered", "data_unparsed"], JSON.stringify(item).slice(0, 80));
  }
  // The cap is on the raw string: an over-cap bound that would trim to a version is still unparsed.
  const r = fortios6697((os) => {
    os.versions = [{ version: "6.0.0", lessThan: `6.0.7${" ".repeat(200)}`, status: "affected", versionType: "semver" }];
  });
  assert.equal(r.reason, "data_unparsed", "a 205-character bound is over the cap even when it trims to a version");
});

test("(-) regex safety: a long whitespace run in a CNA product name is skipped (mapping), under 1 s", () => {
  for (const name of [`FortiOS${RUN}x`, `FortiOS${RUN}Firmwarex`, `FortiOS${" ".repeat(200)}`]) {
    const [r, ms] = timed(() => fortios6697((os) => (os.product = name)));
    assert.ok(ms < 1000, `took ${ms.toFixed(0)} ms`);
    assert.deepEqual([r.result, r.reason], ["not_covered", "mapping"], `${name.length} chars`);
  }
});

test("(-) review r2: an over-cap product name on another item makes every pair of the record not_covered: mapping", () => {
  // The over-cap name can no longer bound description segments, so no pair is evaluated with a shifted segmentation.
  for (const name of [`FortiGate${" ".repeat(200)}`, `FortiGate${RUN}x`]) {
    const [r, ms] = timed(() => fortios6697(() => {}, name));
    assert.ok(ms < 1000, `took ${ms.toFixed(0)} ms`);
    assert.deepEqual([r.result, r.reason], ["not_covered", "mapping"], `${name.length} chars`);
  }
  // Control: a 128-character name is not over the cap, and FortiOS still flags the oracle's points.
  const r = fortios6697(() => {}, "x".repeat(128));
  assert.deepEqual([r.result, r.points], ["flag", ["6.0.0", "6.0.6"]]);
});

test("(-) a description whose only versions are skipped (`and later`) is not_covered: no_version_in_description, never clean", () => {
  const rec = record("CVE-2019-6697");
  setDesc(rec, "A cross-site scripting flaw in Fortinet FortiGate version 6.0.7 and later may allow an attacker to run script.");
  const r = pairOf(
    evaluateRecord({ vendor: "fortinet", record: rec, catalog: withoutOverrides(fortinetCatalog()), published: pubCve("fortinet", "CVE-2019-6697"), acks: [] }),
    "fortios",
  );
  assert.deepEqual([r.result, r.reason], ["not_covered", "no_version_in_description"]);

  setDesc(rec, `A cross-site scripting flaw in Fortinet FortiGate version 6.0.7 and later may allow an attacker. ${PAD}`);
  const cut = pairOf(
    evaluateRecord({ vendor: "fortinet", record: rec, catalog: withoutOverrides(fortinetCatalog()), published: pubCve("fortinet", "CVE-2019-6697"), acks: [] }),
    "fortios",
  );
  assert.deepEqual([cut.result, cut.reason], ["not_covered", "truncated"]);
});

// ---------------------------------------------------------------------------------------------------------------
// Acks

test("acks: DESC_ACKS and a well-formed list are valid", () => {
  assert.deepEqual(validateDescAcks(DESC_ACKS), []);
  assert.deepEqual(validateDescAcks(GREEN_ACKS), []);
});

test("(-) acks: a malformed ack list is rejected, one case at a time", () => {
  const good = GREEN_ACKS[0];
  const cases: Record<string, unknown[]> = {
    "not an object": [null],
    array: [[good.cve]],
    "bad cve": [{ ...good, cve: "CVE-24-1" }],
    "bad product": [{ ...good, product: "Forti Portal" }],
    "dropped reason": [{ ...good, reason: "override row" }],
    "unknown reason": [{ ...good, reason: "looks fine" }],
    "date only": [{ ...good, cna_date: "2025-01-14" }],
    "not a date": [{ ...good, cna_date: "yesterday" }],
    "empty note": [{ ...good, note: "" }],
    "two-line note": [{ ...good, note: "NVD agrees\nwith the data" }],
    "long note": [{ ...good, note: "x".repeat(201) }],
    "missing field": [{ cve: good.cve, product: good.product, reason: good.reason, note: good.note }],
    duplicate: [good, { ...good, note: "again" }],
  };
  for (const [name, list] of Object.entries(cases)) assert.ok(validateDescAcks(list).length > 0, name);
});

test("(+) acks: a valid ack with the record's CNA date makes the pair `acked`", () => {
  const rs = evaluateRecord({ vendor: "fortinet", record: record("CVE-2024-35278"), catalog: fortinetCatalog(), published: pubCve("fortinet", "CVE-2024-35278"), acks: GREEN_ACKS });
  const r = pairOf(rs, "fortiportal");
  assert.equal(r.result, "acked");
  assert.equal(r.ack, "used");
  assert.deepEqual(r.points, ["7.2.8"]);
});

test("(-) acks: an ack with a different cna_date (C12: CNA providerMetadata) is void and the pair flags", () => {
  const rec = record("CVE-2024-35278");
  const cveMetaDate = "2025-01-14T14:09:45.115Z";
  const acks = [{ ...GREEN_ACKS[0], cna_date: "2025-01-01T00:00:00.000Z" }];
  const r = pairOf(evaluateRecord({ vendor: "fortinet", record: rec, catalog: fortinetCatalog(), published: pubCve("fortinet", "CVE-2024-35278"), acks }), "fortiportal");
  assert.equal(r.result, "flag");
  assert.equal(r.ack, "void");
  // An ADP update moves cveMetadata.dateUpdated, not the CNA date: the ack still holds.
  rec.cveMetadata.dateUpdated ="2026-12-01T00:00:00.000Z";
  const held = pairOf(
    evaluateRecord({ vendor: "fortinet", record: rec, catalog: fortinetCatalog(), published: pubCve("fortinet", "CVE-2024-35278"), acks: [{ ...GREEN_ACKS[0], cna_date: cveMetaDate }] }),
    "fortiportal",
  );
  assert.equal(held.result, "acked");
});

test("(-) acks: an ack for another product does not cover the pair", () => {
  const acks = [{ ...GREEN_ACKS[0], product: "fortios" }];
  const r = pairOf(evaluateRecord({ vendor: "fortinet", record: record("CVE-2024-35278"), catalog: fortinetCatalog(), published: pubCve("fortinet", "CVE-2024-35278"), acks }), "fortiportal");
  assert.equal(r.result, "flag");
});

// ---------------------------------------------------------------------------------------------------------------
// Whole run, offline: fake fetch over the fixtures

type Serve = number | string | ((attempt: number) => Response);
interface WorldOpts {
  files?: Partial<Record<string, string>>; // vendor -> body served (defaults to the fixture text)
  indexed?: Partial<Record<string, string>>; // vendor -> body hashed into the index (defaults to the served body)
  extraVendors?: Record<string, string>;
  // vendor -> its vendor-part set (replaces the vendor's whole file in the index); `indexed` is the body hashed
  parts?: Record<string, Array<{ body: string; indexed?: string }>>;
  editIndex?: (files: Array<Record<string, unknown>>) => Array<Record<string, unknown>>; // rewrites index.json's files list
  maxPublishedTotalBytes?: number;
  indexStatus?: number;
  vendorStatus?: Partial<Record<string, number>>;
  records?: Record<string, Serve>;
  defaultRecord?: Serve;
  acks?: readonly unknown[];
  catalogs?: CatalogVendor[];
  gitLastChange?: RunDeps["gitLastChange"];
}
interface World {
  deps: RunDeps;
  calls: string[];
  cvelistIds: () => string[];
}
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");
const CVELIST_RE = /\/cvelistV5\/.*\/(CVE-\d{4}-\d+)\.json$/;

function buildIndex(bodies: Record<string, string>, parts: Record<string, string[]> = {}): string {
  const files: Array<Record<string, unknown>> = Object.entries(bodies).map(([v, b]) => ({
    kind: "vendor",
    name: v,
    path: `v1/vendors/${v}.${sha(b).slice(0, 16)}.json`,
    sha256: sha(b),
    bytes: Buffer.byteLength(b),
  }));
  for (const [v, list] of Object.entries(parts)) {
    list.forEach((b, i) => {
      files.push({
        kind: "vendor-part",
        name: `${v}.p${i + 1}`,
        vendor: v,
        part: i + 1,
        parts: list.length,
        path: `v1/vendor-parts/${v}.p${i + 1}.${sha(b).slice(0, 16)}.json`,
        sha256: sha(b),
        bytes: Buffer.byteLength(b),
      });
    });
  }
  return JSON.stringify({
    schema_version: "1.1",
    generated_at: GENERATED_AT,
    seq: 319,
    rules_format: "1.0.0",
    latest_cli_version: "0.1.0",
    coverage: { since: "2024-01-01", plus_kev: true },
    status: { last_ingest_at: "2026-12-16T23:00:04.473Z", ingest_lag_minutes: 0 },
    attribution: "CVE data from the CVE Program (cve.org).",
    files,
  });
}

function makeWorld(o: WorldOpts = {}): World {
  const served: Record<string, string> = {};
  for (const v of PUB_VENDORS) served[v] = o.files?.[v] ?? publishedText(v);
  Object.assign(served, o.extraVendors ?? {});
  for (const v of Object.keys(o.parts ?? {})) delete served[v];
  const hashed: Record<string, string> = {};
  for (const v of Object.keys(served)) hashed[v] = o.indexed?.[v] ?? served[v];
  const partsHashed = Object.fromEntries(Object.entries(o.parts ?? {}).map(([v, l]) => [v, l.map((p) => p.indexed ?? p.body)]));
  const built = buildIndex(hashed, partsHashed);
  const edited = JSON.parse(built) as { files: Array<Record<string, unknown>> };
  const index = o.editIndex ? JSON.stringify({ ...edited, files: o.editIndex(edited.files) }) : built;
  const byPath = new Map<string, string>(); // path -> the name of the index entry
  const bodyOf = new Map<string, string>(); // index entry name -> body served
  for (const v of Object.keys(served)) bodyOf.set(v, served[v]);
  for (const [v, l] of Object.entries(o.parts ?? {})) l.forEach((p, i) => {
      bodyOf.set(`${v}.p${i + 1}`, p.body);
    });
  for (const f of (JSON.parse(index) as { files: Array<{ name: string; path: string }> }).files) byPath.set(f.path, f.name);
  const calls: string[] = [];
  const attempts = new Map<string, number>();
  const respond = (s: Serve, attempt: number): Response =>
    typeof s === "number" ? new Response("not found", { status: s }) : typeof s === "string" ? new Response(s, { status: 200 }) : s(attempt);
  const fetch = async (url: string): Promise<Response> => {
    calls.push(url);
    if (url === INDEX_URL) return o.indexStatus ? new Response("err", { status: o.indexStatus }) : new Response(index, { status: 200 });
    const m = CVELIST_RE.exec(url);
    if (m) {
      const id = m[1];
      const n = (attempts.get(id) ?? 0) + 1;
      attempts.set(id, n);
      const s = o.records?.[id] ?? (RECORD_IDS.includes(id) ? recordText(id) : (o.defaultRecord ?? 404));
      return respond(s, n);
    }
    if (url.startsWith(PUBLISHED_BASE)) {
      const v = byPath.get(url.slice(PUBLISHED_BASE.length));
      if (v === undefined) return new Response("not found", { status: 404 });
      const st = o.vendorStatus?.[v];
      return st ? new Response("err", { status: st }) : new Response(bodyOf.get(v) ?? "", { status: 200 });
    }
    return new Response("unexpected url", { status: 599 });
  };
  return {
    deps: {
      fetch,
      gitLastChange: o.gitLastChange ?? (() => null),
      now: () => NOW,
      catalogs: o.catalogs ?? catalogs(),
      acks: o.acks ?? GREEN_ACKS,
      ...(o.maxPublishedTotalBytes === undefined ? {} : { maxPublishedTotalBytes: o.maxPublishedTotalBytes }),
    },
    calls,
    cvelistIds: () => [...new Set(calls.flatMap((u) => CVELIST_RE.exec(u)?.[1] ?? []))],
  };
}
const outputText = (r: { lines: string[]; summary: string }): string => `${r.lines.join("\n")}\n${r.summary}`;
const results = (r: { results: PairResult[] }, cve: string) => r.results.filter((x) => x.cve === cve);

test("fixtures: the fake index validates against every index 1.x schema", () => {
  const index = JSON.parse(buildIndex(Object.fromEntries(PUB_VENDORS.map((v) => [v, publishedText(v)]))));
  for (const s of readdirSync(join(ROOT, "schemas/v1")).filter((f) => /^index\.1\.\d+\.schema\.json$/.test(f))) {
    assert.deepEqual(validate(join(ROOT, "schemas/v1", s), index), [], s);
  }
});

test("(+) run: all overrides published and every scan flag acked -> exit 0 with every pair accounted for", async () => {
  const w = makeWorld();
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 0, outputText(r));
  assert.deepEqual(r.failures, []);
  const count = (res: string, reason?: string) => r.results.filter((x) => x.result === res && (reason === undefined || x.reason === reason)).length;
  assert.equal(count("override"), 28);
  assert.equal(count("acked"), 5);
  assert.equal(count("not_covered", "no_version_in_description"), 1);
  assert.equal(count("not_covered", "no_parser"), 1);
  assert.equal(count("flag"), 0);
  assert.equal(count("clean"), 12); // the 7 wildcard-bound and QuTS cloud records: 11 Fortinet pairs + 1 QNAP pair
  assert.equal(r.results.length, 47);
  assert.equal(r.overrides.length, 28);
  for (const v of ["fortinet", "qnap", "pfsense"]) assert.ok(r.summary.includes(v), `summary names ${v}`);
});

test("(-) run: a patterned product of a vendor with no parser is not_covered: no_parser, fetches nothing, and passes", async () => {
  const w = makeWorld();
  const r = await runDescCheck(w.deps);
  const pf = results(r, "CVE-2025-34172");
  assert.equal(pf.length, 1);
  assert.equal(pf[0].vendor, "pfsense");
  assert.equal(pf[0].product, "pfsense-ce");
  assert.equal(pf[0].result, "not_covered");
  assert.equal(pf[0].reason, "no_parser");
  assert.ok(!w.cvelistIds().includes("CVE-2025-34172"));
  assert.equal(r.exitCode, 0);
});

test("(-) run: with no acks the scan flags fail the run, and each flag line has the fixed format", async () => {
  const r = await runDescCheck(makeWorld({ acks: [] }).deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("flag"));
  assert.ok(r.summary.includes("flag"), "the step summary names the failing class");
  assert.ok(
    r.lines.includes("flag CVE-2024-35278 fortinet/fortiportal 7.2.8 src=cvelistV5@2025-01-14T14:09:45.115Z published@2025-01-14T16:51:29.678Z"),
    r.lines.join("\n"),
  );
  assert.ok(r.lines.some((l) => /^not_covered:no_version_in_description CVE-2019-5591 fortinet\/fortios - src=cvelistV5@2021-04-07T20:38:12\.000Z published@/.test(l)));
  assert.equal(r.results.filter((x) => x.result === "flag").length, 5);
});

test("(-) run: a void ack is printed and the pair fails; an unused ack only warns", async () => {
  const voided = await runDescCheck(makeWorld({ acks: [{ ...GREEN_ACKS[0], cna_date: "2025-01-01T00:00:00.000Z" }, ...GREEN_ACKS.slice(1)] }).deps);
  assert.equal(voided.exitCode, 1);
  assert.ok(voided.lines.some((l) => l.includes("ack void (record changed)") && l.includes("CVE-2024-35278")), voided.lines.join("\n"));

  const unusedAck: DescAck = { cve: "CVE-2019-6697", product: "fortios", reason: "wider wording", cna_date: "2025-03-17T13:40:57.520Z", note: "not flagged: override row" };
  const unused = await runDescCheck(makeWorld({ acks: [...GREEN_ACKS, unusedAck] }).deps);
  assert.equal(unused.exitCode, 0, outputText(unused));
  assert.ok(unused.lines.some((l) => l.includes("ack unused") && l.includes("CVE-2019-6697")), unused.lines.join("\n"));
});

test("(-) run: a malformed ack list fails the run", async () => {
  const r = await runDescCheck(makeWorld({ acks: [...GREEN_ACKS, { cve: "CVE-2024-35278", product: "fortiportal", reason: "override row" }] }).deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("ack-list"));
});

test("(-) run: C2 failure fails the run; a recent catalog commit is `pending publish` and passes", async () => {
  const stripped = JSON.stringify({ ...published("fortinet"), cves: withoutOverrideRule(published("fortinet").cves, "CVE-2019-6697", "fortios") });
  const fail = await runDescCheck(makeWorld({ files: { fortinet: stripped } }).deps);
  assert.equal(fail.exitCode, 1);
  assert.ok(fail.failures.includes("override"));
  assert.ok(fail.lines.some((l) => l.includes("override fail") && l.includes("CVE-2019-6697") && l.includes("fortios")), fail.lines.join("\n"));

  const pending = await runDescCheck(makeWorld({ files: { fortinet: stripped }, gitLastChange: () => "2026-12-16T23:30:00Z" }).deps);
  assert.equal(pending.exitCode, 0, outputText(pending));
  assert.ok(pending.lines.some((l) => l.includes("pending publish") && l.includes("CVE-2019-6697")), pending.lines.join("\n"));
});

// (-) Fetch failures
test("(-) run: one cvelistV5 404 is not_covered: fetch, listed by name, and the run passes", async () => {
  const r = await runDescCheck(makeWorld({ records: { "CVE-2019-5591": 404 } }).deps);
  assert.equal(r.exitCode, 0, outputText(r));
  const p = results(r, "CVE-2019-5591");
  assert.equal(p.length, 1);
  assert.equal(p[0].result, "not_covered");
  assert.equal(p[0].reason, "fetch");
  assert.ok(r.lines.some((l) => l.startsWith("not_covered:fetch CVE-2019-5591 fortinet/fortios")), r.lines.join("\n"));
});

test("(-) run: a failed fetch is retried once", async () => {
  const r = await runDescCheck(
    makeWorld({ records: { "CVE-2024-35278": (n) => (n === 1 ? new Response("busy", { status: 503 }) : new Response(recordText("CVE-2024-35278"), { status: 200 })) } }).deps,
  );
  assert.equal(r.exitCode, 0, outputText(r));
  assert.equal(results(r, "CVE-2024-35278")[0].result, "acked");
});

const rejected = (): string => {
  const rec = record("CVE-2024-47570");
  rec.cveMetadata.state = "REJECTED";
  return JSON.stringify(rec);
};
const noCna = (): string => {
  const rec = record("CVE-2023-39300");
  delete rec.containers.cna;
  return JSON.stringify(rec);
};
const oversized = (): string => JSON.stringify({ ...record("CVE-2024-35278"), pad: "a".repeat(4 * 1024 * 1024) });
const FIVE_BAD: Record<string, Serve> = {
  "CVE-2019-5591": 404,
  "CVE-2024-35278": oversized(),
  "CVE-2023-44253": "{ not json",
  "CVE-2024-47570": rejected(),
  "CVE-2023-39300": noCna(),
};

test("(-) run: oversized, unparseable, REJECTED and CNA-less records are not_covered: fetch; five failures still pass", async () => {
  const r = await runDescCheck(makeWorld({ records: FIVE_BAD }).deps);
  assert.equal(r.exitCode, 0, outputText(r));
  for (const id of Object.keys(FIVE_BAD)) {
    const ps = results(r, id);
    assert.ok(ps.length > 0, id);
    for (const p of ps) assert.deepEqual([p.result, p.reason], ["not_covered", "fetch"], `${id} ${p.product}`);
  }
});

test("(-) run: six cvelistV5 failures fail the run", async () => {
  const r = await runDescCheck(makeWorld({ records: { ...FIVE_BAD, "CVE-2019-6697": 404 } }).deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("cvelist-fetch"));
  assert.ok(r.summary.includes("cvelist-fetch"));
});

test("(-) run: fetching stops on the sixth failure", async () => {
  const w = makeWorld({ records: Object.fromEntries(RECORD_IDS.map((id) => [id, 404])) });
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("cvelist-fetch"));
  const asked = w.cvelistIds().length;
  assert.ok(asked <= MAX_FETCH_FAILURES + FETCH_CONCURRENCY, `asked for ${asked} records`);
  assert.ok(asked < RECORD_IDS.length - 1, `asked for ${asked} of ${RECORD_IDS.length - 1} records`);
});

test("(-) run: an index.json fetch failure fails the run", async () => {
  const w = makeWorld({ indexStatus: 500 });
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("published"));
  assert.deepEqual(w.cvelistIds(), []);
});

test("(-) run: a vendor file fetch failure fails the run", async () => {
  const r = await runDescCheck(makeWorld({ vendorStatus: { qnap: 404 } }).deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("published"));
});

test("(-) run: a sha256 mismatch fails the run", async () => {
  const body = publishedText("fortinet");
  const r = await runDescCheck(makeWorld({ files: { fortinet: `${body} ` }, indexed: { fortinet: body } }).deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("published"));
});

const syntheticQnap = (n: number): string => {
  const base = published("qnap");
  const proto = base.cves[0];
  const cves = Array.from({ length: n }, (_, i) => ({ ...proto, id: `CVE-2099-${String(10000 + i)}` }));
  return JSON.stringify({ ...base, cves });
};

test("(-) run: more than FETCH_CAP records to fetch fails closed before any fetch", async () => {
  assert.equal(FETCH_CAP, 3000);
  const w = makeWorld({ files: { qnap: syntheticQnap(FETCH_CAP) } }); // + 30 Fortinet CVEs
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("fetch-cap"));
  assert.deepEqual(w.cvelistIds(), []);
});

test("(+) run: exactly FETCH_CAP records to fetch is not over the cap", async () => {
  const w = makeWorld({ files: { qnap: syntheticQnap(FETCH_CAP - 30) } }); // + 30 Fortinet CVEs
  const r = await runDescCheck(w.deps);
  assert.ok(!r.failures.includes("fetch-cap"), r.failures.join(","));
});

// (-) Output
test("(-) output: no line or summary contains any fixture's description text", async () => {
  const outs = [await runDescCheck(makeWorld().deps), await runDescCheck(makeWorld({ acks: [] }).deps)];
  for (const id of RECORD_IDS) {
    const d = enDesc(record(id));
    const mid = Math.floor(d.length / 2);
    for (const o of outs) {
      const all = outputText(o);
      assert.ok(!all.includes(d), `${id}: whole description`);
      assert.ok(!all.includes(d.slice(0, 40)), `${id}: description start`);
      assert.ok(!all.includes(d.slice(mid, mid + 40)), `${id}: description middle`);
    }
  }
});

test("(-) output: control characters in fetched fields are stripped", async () => {
  const rec = record("CVE-2024-35278");
  cna(rec).providerMetadata.dateUpdated = "2025-01-14T14:09:45.115Z\u001b[31m\u0007\u009b";
  const pub = published("fortinet");
  const cves = pub.cves.map((c) => (c.id === "CVE-2024-35278" ? { ...c, updated_at: "2025-01-14T16:51:29.678Z\r\n::error::x" } : c));
  const r = await runDescCheck(makeWorld({ acks: [], records: { "CVE-2024-35278": JSON.stringify(rec) }, files: { fortinet: JSON.stringify({ ...pub, cves }) } }).deps);
  // Review r2: a date that is not an ISO-8601 timestamp is never printed, only `invalid-date`.
  assert.ok(r.lines.includes("flag CVE-2024-35278 fortinet/fortiportal 7.2.8 src=cvelistV5@invalid-date published@invalid-date"), r.lines.join("\n"));
  for (const l of [...r.lines, ...r.summary.split("\n")]) {
    // biome-ignore lint/suspicious/noControlCharactersInRegex: the test looks for control characters
    assert.doesNotMatch(l, /[\u0000-\u001f\u007f-\u009f]/, JSON.stringify(l));
  }
});

test("(-) output: a point with letters from the description prints as `non-numeric`, never the letters", async () => {
  const rec = record("CVE-2024-35278");
  setDesc(rec, enDesc(rec).replace("7.0.0 through 7.2.8", "7.0.0 through 7.2.8-secretword"));
  const r = await runDescCheck(makeWorld({ acks: [], records: { "CVE-2024-35278": JSON.stringify(rec) } }).deps);
  const p = results(r, "CVE-2024-35278")[0];
  assert.equal(p.result, "flag");
  assert.ok(p.points.some((x) => /secretword/.test(x)), JSON.stringify(p.points)); // the point exists in the result
  assert.ok(r.lines.some((l) => l.startsWith("flag CVE-2024-35278 fortinet/fortiportal ") && l.includes("non-numeric")), r.lines.join("\n"));
  assert.ok(!outputText(r).includes("secretword"), "no letters from the description are printed");
});

// ---------------------------------------------------------------------------------------------------------------
// Review r1: bounded fetches and merges

test("(-) run: a cvelistV5 body with no Content-Length is read only up to the size cap, then not_covered: fetch", async () => {
  const CHUNK = 64 * 1024;
  let pulled = 0;
  const endless = () =>
    new Response(
      new ReadableStream<Uint8Array>({
        pull(c) {
          pulled += CHUNK;
          if (pulled > 64 * 1024 * 1024) c.close();
          else c.enqueue(new Uint8Array(CHUNK).fill(0x20));
        },
      }),
      { status: 200 },
    );
  const r = await runDescCheck(makeWorld({ records: { "CVE-2019-5591": () => endless() } }).deps);
  assert.equal(r.exitCode, 0, outputText(r));
  assert.deepEqual(results(r, "CVE-2019-5591").map((p) => [p.result, p.reason]), [["not_covered", "fetch"]]);
  assert.ok(pulled <= MAX_RECORD_BYTES + 4 * CHUNK, `read ${pulled} bytes of a body capped at ${MAX_RECORD_BYTES}`);
});

test("(-) run: a cvelistV5 fetch that never answers times out (twice) and is not_covered: fetch", { timeout: 5000 }, async () => {
  const w = makeWorld();
  const inner = w.deps.fetch;
  let hung = 0;
  const deps = {
    ...w.deps,
    fetchTimeoutMs: 50,
    fetch: (url: string, init: RequestInit): Promise<Response> => {
      if (url !== cvelistUrl("CVE-2019-5591")) return inner(url, init);
      hung++;
      return neverAnswers(init);
    },
  } as RunDeps;
  const r = await runDescCheck(deps);
  assert.equal(hung, 2, "the hung fetch is retried once");
  assert.equal(r.exitCode, 0, outputText(r));
  assert.deepEqual(results(r, "CVE-2019-5591").map((p) => [p.result, p.reason]), [["not_covered", "fetch"]]);
});

test("(-) run: a large published vendor file (50,000 CVEs) is merged in well under 2 s", async () => {
  const cves = Array.from({ length: 50_000 }, (_, i) => ({ id: `CVE-2099-${100000 + i}`, state: "published", updated_at: null, entries: [] }));
  const big = JSON.stringify({ schema_version: "1.1", vendor: "zz-synthetic", generated_at: GENERATED_AT, cves });
  const w = makeWorld({ extraVendors: { "zz-synthetic": big } });
  const t0 = performance.now();
  const r = await runDescCheck(w.deps);
  const ms = performance.now() - t0;
  assert.equal(r.exitCode, 0, outputText(r));
  assert.ok(ms < 2000, `took ${ms.toFixed(0)} ms`);
});

test("(-) run: the step summary names each failing class", async () => {
  const stripped = JSON.stringify({ ...published("fortinet"), cves: withoutOverrideRule(published("fortinet").cves, "CVE-2019-6697", "fortios") });
  const worlds: Array<[string, WorldOpts]> = [
    ["flag", { acks: [] }],
    ["override", { files: { fortinet: stripped } }],
    ["ack-list", { acks: [...GREEN_ACKS, { cve: "CVE-2024-35278" }] }],
    ["published", { indexStatus: 500 }],
    ["cvelist-fetch", { records: { ...FIVE_BAD, "CVE-2019-6697": 404 } }],
    ["fetch-cap", { files: { qnap: syntheticQnap(FETCH_CAP) } }],
  ];
  for (const [cls, opts] of worlds) {
    const r = await runDescCheck(makeWorld(opts).deps);
    assert.ok(r.failures.includes(cls as never), `${cls}: ${r.failures.join(",")}`);
    assert.ok(r.summary.includes("**Failed:**"), cls);
    assert.ok(r.summary.includes(`- \`${cls}\`: `), `${cls} named in the summary:\n${r.summary}`);
  }
  assert.ok(!(await runDescCheck(makeWorld().deps)).summary.includes("**Failed:**"));
});

test("weekly.yml: job desc-check has a 20-minute limit, contents: read, no environment, and notify needs it", () => {
  const wf = parseYaml(text(join(ROOT, ".github/workflows/weekly.yml"))) as {
    jobs: Record<string, { "timeout-minutes"?: number; permissions?: unknown; environment?: unknown; needs?: string | string[] }>;
  };
  const job = wf.jobs["desc-check"];
  assert.ok(job, "job desc-check");
  assert.equal(job["timeout-minutes"], 20);
  assert.deepEqual(job.permissions, { contents: "read" });
  assert.equal(job.environment, undefined);
  const needs = wf.jobs.notify?.needs;
  assert.ok((Array.isArray(needs) ? needs : [needs]).includes("desc-check"), JSON.stringify(needs));
});

// ---------------------------------------------------------------------------------------------------------------
// Review r2

test("weekly.yml: the notify issue body names the description-data check and the seed and publish", () => {
  const wf = parseYaml(text(join(ROOT, ".github/workflows/weekly.yml"))) as { jobs: Record<string, { steps?: Array<{ run?: string }> }> };
  const body = (wf.jobs.notify?.steps ?? []).map((s) => s.run ?? "").join("\n");
  assert.match(body, /gh issue create/);
  assert.match(body, /the description-data check/);
  assert.match(body, /seed and publish/);
});

// must-fix 1: merging a duplicate CVE id appends entries one by one (a spread push throws past ~125k arguments).
test("(-) run: a duplicate CVE id whose second copy holds 200,000 entries is merged, with no RangeError", async () => {
  const id = "CVE-2099-100000";
  const entry = (product: string) => ({ product, rules: [] });
  const cves = [
    { id, state: "published", updated_at: null, entries: [entry("a")] },
    { id, state: "published", updated_at: null, entries: Array.from({ length: 200_000 }, () => entry("b")) },
  ];
  const body = JSON.stringify({ schema_version: "1.1", vendor: "zz-synthetic", cves });
  const cat: CatalogVendor = { vendor: { slug: "zz-synthetic" }, products: [{ slug: "a", version_pattern: "^x$" }, { slug: "b", version_pattern: "^x$" }] };
  const r = await runDescCheck(makeWorld({ extraVendors: { "zz-synthetic": body }, catalogs: [...catalogs(), cat] }).deps);
  assert.equal(r.exitCode, 0, r.lines.filter((l) => !l.startsWith("not_covered:no_parser")).join("\n"));
  // Both copies' products are on the one merged CVE (b is only in the second copy).
  assert.deepEqual(
    results(r, id).map((p) => [p.product, p.result, p.reason]),
    [
      ["a", "not_covered", "no_parser"],
      ["b", "not_covered", "no_parser"],
    ],
  );
});

// must-fix 2: many affected items whose names compile to one pattern (reviewer probe r2probe.mts, same shape).
const probeRecord = (items: number): unknown => {
  const affected: Array<Record<string, unknown>> = [
    { vendor: "Fortinet", product: "FortiOS", versions: [{ version: "7.0.0", lessThan: "7.0.5", status: "affected", versionType: "semver" }] },
  ];
  for (let i = 0; i < items - 1; i++) {
    // "aaa" + spaces + hyphens + "aaa": a distinct product string, the same regex as "aaa aaa"
    affected.push({ vendor: "x", product: `aaa${" ".repeat(1 + (i % 100))}${"-".repeat(Math.floor(i / 100))}aaa`.slice(0, 120), versions: [] });
  }
  const desc = `FortiOS 7.2.8 and below. ${"aaa aaa ".repeat(480)}`.slice(0, DESC_MAX_CHARS);
  return {
    cveMetadata: { state: "PUBLISHED", cveId: "CVE-2024-0001" },
    containers: { cna: { providerMetadata: { dateUpdated: "2024-01-01T00:00:00Z" }, descriptions: [{ lang: "en", value: desc }], affected } },
  };
};
const PROBE_PUB: PublishedCve = { id: "CVE-2024-0001", state: "published", updated_at: null, entries: [{ product: "fortios", rules: [] }] };

test("(-) regex safety: 1,000 affected items whose names share one pattern evaluate in under 1 s", () => {
  const rec = probeRecord(1000);
  const [rs, ms] = timed(() => evaluateRecord({ vendor: "fortinet", record: rec, catalog: fortinetCatalog(), published: PROBE_PUB, acks: [] }));
  assert.ok(ms < 1000, `took ${ms.toFixed(0)} ms`);
  // "FortiOS 7.2.8 and below": 7.2.8 and its train start 7.2.0, neither in [7.0.0, 7.0.5).
  const r = pairOf(rs, "fortios");
  assert.deepEqual([r.result, r.points], ["flag", ["7.2.0", "7.2.8"]]);
});

// Ingest's limit: supabase/functions/ingest-cves/parse.ts LIMITS.maxAffectedEntries (1000); a CNA list over it is
// invalid_record there. Here a record over it is not_covered: fetch and counts as a fetch failure.
const ingestMaxAffected = 1000;
const withItems = (id: string, items: number): string => {
  const rec = record(id);
  const list = cna(rec).affected;
  for (let i = list.length; i < items; i++) list.push({ vendor: "Other", product: `Other ${i}`, versions: [] });
  assert.equal(list.length, items);
  return JSON.stringify(rec);
};

test("(-) run: a record with more CNA affected items than ingest allows is not_covered: fetch, and counted", async () => {
  const over = await runDescCheck(makeWorld({ records: { "CVE-2024-35278": withItems("CVE-2024-35278", ingestMaxAffected + 1) } }).deps);
  assert.equal(over.exitCode, 0, outputText(over));
  assert.deepEqual(results(over, "CVE-2024-35278").map((p) => [p.result, p.reason]), [["not_covered", "fetch"]]);

  const at = await runDescCheck(makeWorld({ records: { "CVE-2024-35278": withItems("CVE-2024-35278", ingestMaxAffected) } }).deps);
  assert.deepEqual(results(at, "CVE-2024-35278").map((p) => p.result), ["acked"], "exactly the limit is read");

  // Five other failures plus this one: six, over MAX_FETCH_FAILURES.
  const six = await runDescCheck(makeWorld({ records: { ...FIVE_BAD, "CVE-2019-6697": withItems("CVE-2019-6697", ingestMaxAffected + 1) } }).deps);
  assert.equal(six.exitCode, 1);
  assert.ok(six.failures.includes("cvelist-fetch"), six.failures.join(","));
});

// must-fix 3: the run keeps, per CVE id, only the trimmed read of the record, never the parsed JSON.
test("(-) readRecord keeps only the trimmed read: no large unrelated field, description cut, versions read", () => {
  const big = "z".repeat(1_000_000);
  // Inside the CNA container, six 150,000-character strings: the container stays under MAX_CNA_CHARS (review r3).
  const mid = "z".repeat(150_000);
  const raw = JSON.parse(recordText("CVE-2024-35278"));
  raw.pad = big;
  raw.containers.adp = [{ title: big }];
  const c = raw.containers.cna;
  c.extra = mid;
  c.descriptions = c.descriptions.map((d: { lang: string; value: string }) => (/^en/i.test(d.lang) ? { ...d, value: `${d.value} ${mid}` } : d));
  c.affected[0].vendor = mid;
  c.affected[0].extra = mid;
  c.affected[0].versions[0].extra = mid;
  c.affected[0].versions.push({ version: mid, status: "affected", versionType: "custom" });
  assert.ok(JSON.stringify(c).length <= MAX_CNA_CHARS);
  const read = readRecord(raw);
  assert.ok(read !== null && typeof read === "object");
  const size = JSON.stringify(read).length;
  assert.ok(size < 64 * 1024, `the read holds ${size} characters`);
  const walk = (x: unknown): void => {
    if (typeof x === "string") assert.ok(x.length <= DESC_MAX_CHARS + 1, `a ${x.length}-character string is kept`);
    else if (Array.isArray(x)) x.forEach(walk);
    else if (x && typeof x === "object") Object.values(x).forEach(walk);
  };
  walk(read);
  // The cut description still reports the cut: the pair flags 7.2.8, marked truncated.
  const r = pairOf(evaluateRecord({ vendor: "fortinet", record: raw, catalog: fortinetCatalog(), published: pubCve("fortinet", "CVE-2024-35278"), acks: [] }), "fortiportal");
  assert.deepEqual([r.result, r.points, r.truncated], ["flag", ["7.2.8"], true]);
});

// nit r2-correctness-3: items that survive the filter but give no tested point are never `clean`.
test("(-) a description whose items give no tested point is not_covered: no_version_in_description (or truncated)", () => {
  const evalFortios = (rec: Rec): PairResult =>
    pairOf(
      evaluateRecord({ vendor: "fortinet", record: rec, catalog: withoutOverrides(fortinetCatalog()), published: pubCve("fortinet", "CVE-2019-6697"), acks: [] }),
      "fortios",
    );
  // A lone "fixed in 7.2.0": no predecessor of x.y.0, and the train start is the fixed version itself.
  const lone = setDesc(record("CVE-2019-6697"), "A cross-site scripting flaw in Fortinet FortiOS is fixed in version 7.2.0.");
  assert.deepEqual([evalFortios(lone).result, evalFortios(lone).reason], ["not_covered", "no_version_in_description"]);
  const loneCut = setDesc(record("CVE-2019-6697"), `A cross-site scripting flaw in Fortinet FortiOS is fixed in version 7.2.0. ${PAD}`);
  assert.deepEqual([evalFortios(loneCut).result, evalFortios(loneCut).reason], ["not_covered", "truncated"]);
  // An exact version skipped because the data has a longer version with that prefix (6.0.0 vs 6.0.0.5).
  const pre = setDesc(record("CVE-2019-6697"), "A cross-site scripting flaw in Fortinet FortiOS version 6.0.0 lets a user store script.");
  cna(pre).affected[0].versions = [{ versionType: "custom", version: "6.0.0.5", lessThan: "6.0.7", status: "affected" }];
  assert.deepEqual([evalFortios(pre).result, evalFortios(pre).reason], ["not_covered", "no_version_in_description"]);
  // Control: a covered tested point is still clean.
  const covered = setDesc(record("CVE-2019-6697"), "A cross-site scripting flaw in Fortinet FortiOS version 6.2.1 lets a user store script.");
  assert.deepEqual([evalFortios(covered).result, evalFortios(covered).points], ["clean", []]);
});

// nit r2-fetched-data-4: fetched dates print only in an ISO-8601 timestamp shape.
test("(-) output: a fetched date that is not an ISO-8601 timestamp prints as `invalid-date`; ack matching is unchanged", async () => {
  const run = async (cnaDate: string, updatedAt: string) => {
    const rec = record("CVE-2024-35278");
    cna(rec).providerMetadata.dateUpdated = cnaDate;
    const pub = published("fortinet");
    const cves = pub.cves.map((c) => (c.id === "CVE-2024-35278" ? { ...c, updated_at: updatedAt } : c));
    return runDescCheck(makeWorld({ records: { "CVE-2024-35278": JSON.stringify(rec) }, files: { fortinet: JSON.stringify({ ...pub, cves }) } }).deps);
  };
  const bad = await run("next tuesday", "<b>soon</b>");
  assert.ok(bad.lines.includes("flag CVE-2024-35278 fortinet/fortiportal 7.2.8 src=cvelistV5@invalid-date published@invalid-date"), bad.lines.join("\n"));
  assert.ok(bad.lines.includes("ack void (record changed) CVE-2024-35278 fortinet/fortiportal src=cvelistV5@invalid-date"), bad.lines.join("\n"));
  assert.ok(!/tuesday|soon/.test(outputText(bad)));
  // An ISO timestamp with an offset prints as it is; the ack (same instant, written in Z) is still void: raw compare.
  const offset = await run("2025-01-14T15:09:45.115+01:00", "2025-01-14T16:51:29Z");
  assert.ok(offset.lines.includes("flag CVE-2024-35278 fortinet/fortiportal 7.2.8 src=cvelistV5@2025-01-14T15:09:45.115+01:00 published@2025-01-14T16:51:29Z"), offset.lines.join("\n"));
  assert.ok(offset.lines.some((l) => l.startsWith("ack void (record changed) CVE-2024-35278")));
});

// nit r2-spec-tests-1: vendor-part sets.
const fortinetParts = (): string[] => {
  const pub = published("fortinet");
  // Part 1: every CVE but CVE-2019-6697, with CVE-2024-35278's entries emptied; part 2: CVE-2019-6697 (an override
  // CVE) and CVE-2024-35278's entries, so the run must read part 2 and merge it into part 1's CVE.
  const p1 = pub.cves.filter((c) => c.id !== "CVE-2019-6697").map((c) => (c.id === "CVE-2024-35278" ? { ...c, entries: [] } : c));
  const p2 = pub.cves.filter((c) => c.id === "CVE-2019-6697" || c.id === "CVE-2024-35278");
  return [p1, p2].map((cves, i) => JSON.stringify({ ...pub, part: { n: i + 1, of: 2 }, cves }));
};

test("(+) run: a vendor-part set is read and merged; its override CVE passes the override check", async () => {
  const parts = fortinetParts();
  for (const p of parts) assert.deepEqual(validate(join(ROOT, "schemas/v1/vendor-part.1.0.schema.json"), JSON.parse(p)), []);
  const w = makeWorld({ parts: { fortinet: parts.map((body) => ({ body })) } });
  assert.ok(!w.calls.length);
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 0, outputText(r));
  assert.equal(w.calls.filter((u) => u.includes("/v1/vendor-parts/fortinet.p")).length, 2);
  assert.ok(!w.calls.some((u) => u.includes("/v1/vendors/fortinet.")), "no whole fortinet file is listed");
  assert.equal(r.results.length, 47); // as with the whole file
  assert.deepEqual(results(r, "CVE-2019-6697").map((p) => [p.product, p.result]), [["fortios", "override"]]);
  assert.deepEqual(results(r, "CVE-2024-35278").map((p) => [p.product, p.result]), [["fortiportal", "acked"]]);
  assert.deepEqual(r.overrides.find((o) => o.cve === "CVE-2019-6697")?.status, "ok");
  assert.equal(r.overrides.length, 28);
  for (const o of r.overrides) assert.equal(o.status, "ok", `${o.cve} ${o.product}`);
});

test("(-) run: a sha256 mismatch on a vendor part fails the run", async () => {
  const [p1, p2] = fortinetParts();
  const r = await runDescCheck(makeWorld({ parts: { fortinet: [{ body: p1 }, { body: `${p2} `, indexed: p2 }] } }).deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("published"));
  assert.ok(r.lines.some((l) => l.includes("vendor-part fortinet.p2: sha256 does not match the index")), r.lines.join("\n"));
});

// ---------------------------------------------------------------------------------------------------------------
// Review r3

const r3Raw = (desc: string, versionsJson: string): string =>
  `{"cveMetadata":{"state":"PUBLISHED","cveId":"CVE-2024-0001"},"containers":{"cna":{"providerMetadata":{"dateUpdated":"2024-01-01T00:00:00Z"},` +
  `"descriptions":[{"lang":"en","value":${JSON.stringify(desc)}}],"affected":[{"vendor":"Fortinet","product":"FortiOS","versions":[${versionsJson}]}]}}}`;
const evalProbe = (rec: unknown, catalog: CatalogVendor = fortinetCatalog()): PairResult[] =>
  evaluateRecord({ vendor: "fortinet", record: rec, catalog, published: PROBE_PUB, acks: [] });

// must-fix 1: a fetched version field that is not a string or a finite number is never converted (String() on
// {"toString":1} throws); that version item is unparsed.
const BAD_VERSION_ITEMS = [
  '{"version":{"toString":1},"status":"affected"}',
  '{"version":"7.0.0","lessThan":{"toString":1},"status":"affected"}',
  '{"version":"7.0.0","lessThanOrEqual":{"toString":{}},"status":"affected"}',
  '{"version":{"toString":1,"valueOf":1},"lessThan":"7.0.5","status":"affected"}',
  '{"version":["7.0.0"],"status":"affected"}',
  '{"version":true,"status":"affected"}',
  '{"version":"7.0.0","lessThan":{"a":1},"status":"affected"}',
];

test("(-) review r3: a version, lessThan or lessThanOrEqual that is not a string or number is unparsed, never a throw", () => {
  for (const item of BAD_VERSION_ITEMS) {
    const rec = JSON.parse(r3Raw("FortiOS 7.2.8 and below.", item));
    assert.doesNotThrow(() => readRecord(rec), item);
    const r = pairOf(evalProbe(rec), "fortios");
    assert.deepEqual([r.result, r.reason], ["not_covered", "data_unparsed"], item);
  }
  // Control: a finite number is still read as a version (7 < 7.0.5 is covered; 7.2.8 and 7.2.0 are not).
  const num = pairOf(evalProbe(JSON.parse(r3Raw("FortiOS 7.2.8 and below.", '{"version":7,"lessThan":"7.0.5","status":"affected"}'))), "fortios");
  assert.deepEqual([num.result, num.points], ["flag", ["7.2.0", "7.2.8"]]);
});

test("(-) review r3: a record with {\"toString\":1} as a version or lessThan does not crash the run; the summary is written", async () => {
  for (const field of ["version", "lessThan"] as const) {
    const rec = record("CVE-2024-35278");
    cna(rec).affected[0].versions = [{ ...(cna(rec).affected[0].versions ?? [])[0], [field]: { toString: 1 } }, ...(cna(rec).affected[0].versions ?? []).slice(1)];
    const r = await runDescCheck(makeWorld({ records: { "CVE-2024-35278": JSON.stringify(rec) } }).deps);
    assert.ok(r.summary.startsWith("## Description-data check"), field);
    assert.equal(results(r, "CVE-2024-35278").length, 1, field);
    assert.equal(r.results.length, 47, field);
  }
});

// must-fix 1 (b): any throw while reading or evaluating one record makes that CVE's pairs not_covered: fetch, and
// counts toward MAX_FETCH_FAILURES. A CNA container nested 50,000 deep cannot be measured (JSON.stringify overflows the
// stack): it is a fetch failure, never a crash and never evaluated.
const deepCna = (id: string): string => {
  const rec = record(id) as Rec & { containers: { cna: Record<string, unknown> } };
  rec.containers.cna.deep = "__DEEP__";
  return JSON.stringify(rec).replace('"__DEEP__"', `${"[".repeat(50_000)}${"]".repeat(50_000)}`);
};

test("(-) review r3: a record that throws while read is not_covered: fetch and counts as a fetch failure", async () => {
  const one = await runDescCheck(makeWorld({ records: { "CVE-2019-6697": deepCna("CVE-2019-6697") } }).deps);
  assert.equal(one.exitCode, 0, outputText(one));
  assert.deepEqual(results(one, "CVE-2019-6697").map((p) => [p.result, p.reason]), [["not_covered", "fetch"]]);
  const six = await runDescCheck(makeWorld({ records: { ...FIVE_BAD, "CVE-2019-6697": deepCna("CVE-2019-6697") } }).deps);
  assert.equal(six.exitCode, 1);
  assert.ok(six.failures.includes("cvelist-fetch"), six.failures.join(","));
  assert.ok(six.summary.includes("- `cvelist-fetch`: "));
});

// must-fix 2: ingest's CNA container cap (supabase/functions/ingest-cves/parse.ts LIMITS.maxCnaChars: "a CNA container
// longer than this, minified, is invalid_record"). Read from the ingest source as the oracle, not from desc-check.
const ingestMaxCna = (): number => {
  const m = /maxCnaChars:\s*([\d_]+)/.exec(text(join(ROOT, "supabase/functions/ingest-cves/parse.ts")));
  assert.ok(m, "ingest's maxCnaChars");
  return Number(m[1].replace(/_/g, ""));
};
const withCnaChars = (id: string, chars: number): string => {
  const rec = record(id) as Rec & { containers: { cna: Record<string, unknown> } };
  const base = JSON.stringify(rec.containers.cna).length;
  rec.containers.cna.pad = "a".repeat(chars - base - ',"pad":""'.length);
  assert.equal(JSON.stringify(rec.containers.cna).length, chars);
  return JSON.stringify(rec);
};

test("(-) review r3: a CNA container longer than ingest's maxCnaChars, minified, is not_covered: fetch, and counted", async () => {
  assert.equal(MAX_CNA_CHARS, ingestMaxCna());
  const over = await runDescCheck(makeWorld({ records: { "CVE-2024-35278": withCnaChars("CVE-2024-35278", MAX_CNA_CHARS + 1) } }).deps);
  assert.equal(over.exitCode, 0, outputText(over));
  assert.deepEqual(results(over, "CVE-2024-35278").map((p) => [p.result, p.reason]), [["not_covered", "fetch"]]);
  const at = await runDescCheck(makeWorld({ records: { "CVE-2024-35278": withCnaChars("CVE-2024-35278", MAX_CNA_CHARS) } }).deps);
  assert.deepEqual(results(at, "CVE-2024-35278").map((p) => p.result), ["acked"], "exactly the cap is read");
  const six = await runDescCheck(makeWorld({ records: { ...FIVE_BAD, "CVE-2019-6697": withCnaChars("CVE-2019-6697", MAX_CNA_CHARS + 1) } }).deps);
  assert.ok(six.failures.includes("cvelist-fetch"), six.failures.join(","));
});

// must-fix 2: the run keeps only PairResults; nothing read from a record outlives its evaluation.
const PAIR_KEYS = new Set(["cve", "vendor", "product", "result", "reason", "points", "truncated", "ack", "cnaDate", "publishedUpdatedAt"]);
test("(-) review r3: the run result holds only PairResult fields (no per-record parsed data is kept)", async () => {
  const r = await runDescCheck(makeWorld({ acks: [] }).deps);
  assert.deepEqual(Object.keys(r).sort(), ["exitCode", "failures", "lines", "overrides", "results", "summary"]);
  for (const p of r.results) {
    for (const [k, v] of Object.entries(p)) {
      assert.ok(PAIR_KEYS.has(k), `unexpected field ${k}`);
      if (k === "points") assert.ok(Array.isArray(v) && v.every((x) => typeof x === "string"), k);
      else assert.ok(v === null || ["string", "boolean"].includes(typeof v), `${k} is ${typeof v}`);
    }
  }
});

// must-fix 3: per-record work at the caps (MAX_CNA_CHARS, 1,000 affected items, DESC_MAX_CHARS) stays under 1 s.
const fillVersions = (desc: string, item: (i: number) => string): string => {
  const head = r3Raw(desc, "");
  const cnaLen = JSON.stringify((JSON.parse(head) as Rec).containers.cna).length;
  const out: string[] = [];
  let len = cnaLen;
  for (let i = 0; ; i++) {
    const s = item(i);
    if (len + s.length + 1 > MAX_CNA_CHARS) break;
    out.push(s);
    len += s.length + 1;
  }
  return r3Raw(desc, out.join(","));
};

test("(-) review r3: 1,000 multi-word similar names over a 4,000-character description evaluate in under 1 s", () => {
  const words = Array.from({ length: 60 }, () => "a");
  const merged: string[] = []; // the same letters, one or two separators dropped: distinct names, no match on "a a a"
  for (let i = 0; i < 59 && merged.length < 998; i++) {
    for (let j = i; j < 59 && merged.length < 998; j++) {
      merged.push(words.map((w, k) => (k === 0 ? w : k - 1 === i || k - 1 === j ? w : ` ${w}`)).join(""));
    }
  }
  const nameSets: Array<[string, string[]]> = [
    ["r3fd 1b", Array.from({ length: 999 }, (_, i) => `${"a ".repeat(60)}z${i}`)],
    ["merged separators", merged],
  ];
  for (const desc of ["a ".repeat(2000), "a".repeat(4000), "a-".repeat(2000)]) {
    for (const [label, names] of nameSets) {
      const rec = JSON.parse(r3Raw(desc, '{"version":"7.0.0","status":"affected"}')) as Rec;
      for (const n of names) cna(rec).affected.push({ vendor: "x", product: n, versions: [] });
      assert.ok(JSON.stringify(cna(rec)).length <= MAX_CNA_CHARS);
      const [, ms] = timed(() => evalProbe(rec));
      assert.ok(ms < 1000, `${label} over ${JSON.stringify(desc.slice(0, 4))}: took ${ms.toFixed(0)} ms`);
    }
  }
});

// The reference: findNames as it was through review r2 (one case-insensitive regex per name), kept here as the oracle
// for the linear matcher.
const canonRef = (ch: string): string => {
  const u = ch.toUpperCase();
  return u.length !== 1 || (ch.charCodeAt(0) >= 128 && u.charCodeAt(0) < 128) ? ch : u;
};
function findNamesRef(desc: string, names: readonly string[]): Array<{ name: string; start: number; end: number }> {
  const occ: Array<{ name: string; start: number; end: number }> = [];
  const seen = new Set<string>();
  for (const name of names) {
    const words = name
      .trim()
      .split(/[\s-]+/)
      .filter((w) => w !== "");
    if (!words.length) continue;
    const key = words.map((w) => Array.from({ length: w.length }, (_, i) => canonRef(w[i])).join("")).join(" ");
    if (seen.has(key)) continue;
    seen.add(key);
    const pat = words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[\\s-]*");
    for (const m of desc.matchAll(new RegExp(`(?<![A-Za-z0-9])${pat}(?![A-Za-z0-9-])`, "gi"))) {
      occ.push({ name, start: m.index ?? 0, end: (m.index ?? 0) + m[0].length });
    }
  }
  return occ;
}

test("(+) review r3: findNames gives exactly the per-name regex's matches on random descriptions and names", () => {
  let seed = 12345;
  const rnd = (n: number): number => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed % n;
  };
  const ALPHA = ["a", "A", "b", "1", " ", "-", ".", "\u00a0", "ſ", "K", "\u212a", "("];
  const str = (n: number): string => Array.from({ length: n }, () => ALPHA[rnd(ALPHA.length)]).join("");
  for (let t = 0; t < 3000; t++) {
    const desc = str(rnd(40));
    const names = Array.from({ length: 1 + rnd(4) }, () => str(1 + rnd(6)));
    // Names that do occur, with separators changed, so matches are common.
    if (desc.length > 4) names.push(desc.slice(rnd(4), 4 + rnd(desc.length - 3)).replace(/ /g, "-"));
    assert.deepEqual(findNames(desc, names), findNamesRef(desc, names), JSON.stringify({ desc, names }));
  }
  for (const [desc, names] of [
    ["FortiOS 7.2.0, Forti OS 7.4.0 and forti-os 7.6.0", ["FortiOS", "Forti OS", "FORTI-OS"]],
    ["A flaw in Fortinet FortiOS-6K7 and FortiOS", ["FortiOS", "FortiOS 6K7", "Fortinet FortiOS"]],
    ["xFortiOS FortiOSx FortiOS-x FortiOS.", ["FortiOS"]],
  ] as Array<[string, string[]]>) {
    assert.deepEqual(findNames(desc, names), findNamesRef(desc, names), desc);
  }
});

test("(-) review r3: many description points against every version item that fits the CNA cap evaluate in under 1 s", () => {
  const pts: string[] = [];
  let desc = "FortiOS versions";
  for (let i = 1; ; i++) {
    const v = `7.${Math.floor(i / 9) + 1}.${(i % 9) + 1}`;
    if (desc.length + v.length + 2 > DESC_MAX_CHARS - 20) break;
    desc += ` ${v},`;
    pts.push(v);
  }
  desc += " are vulnerable.";
  // Four-part lower bounds longer than each three-part point: the exact-prefix rule compares every one.
  const raw = fillVersions(desc, (i) => `{"version":"1.${i}.0.0","status":"affected"}`);
  const rec = JSON.parse(raw);
  assert.ok(JSON.stringify((rec as Rec).containers.cna).length <= MAX_CNA_CHARS);
  const [rs, ms] = timed(() => evalProbe(rec));
  assert.ok(ms < 1000, `${pts.length} points: took ${ms.toFixed(0)} ms`);
  const r = pairOf(rs, "fortios");
  assert.equal(r.result, "flag");
  assert.equal(r.points.length, new Set(pts).size);
});

test("(-) review r3: whitespace-heavy and wildcard version items that fill the CNA cap evaluate in under 1 s", () => {
  for (const [label, item] of [
    ["earlier", () => `{"version":"1${" ".repeat(110)}1 and earlier","status":"affected"}`],
    ["build", () => `{"version":"7.0.0","lessThan":"${"(build".repeat(20)}1","status":"affected"}`],
    ["wildcard", () => `{"version":"7.0.0","lessThan":"${"1".repeat(120)}a","status":"affected"}`],
  ] as Array<[string, (i: number) => string]>) {
    const rec = JSON.parse(fillVersions("FortiOS 7.2.8 and below.", item));
    const [rs, ms] = timed(() => evalProbe(rec));
    assert.ok(ms < 1000, `${label}: took ${ms.toFixed(0)} ms`);
    assert.equal(rs.length, 1, label);
  }
});

// must-fix 4: a run deadline. Past it, no new fetch or evaluation starts, every unprocessed pair is not_covered: fetch,
// and the run fails with the class `deadline`.
test("(-) review r3: RUN_DEADLINE_MS is 15 minutes, inside the job's 20-minute limit", () => {
  assert.equal(RUN_DEADLINE_MS, 15 * 60_000);
  const wf = parseYaml(text(join(ROOT, ".github/workflows/weekly.yml"))) as { jobs: Record<string, { "timeout-minutes"?: number }> };
  assert.ok(RUN_DEADLINE_MS < (wf.jobs["desc-check"]["timeout-minutes"] ?? 0) * 60_000);
});

const slowWorld = (delayMs: number, deadlineMs: number, slow: (url: string) => boolean) => {
  const w = makeWorld();
  const inner = w.deps.fetch;
  const deps = {
    ...w.deps,
    runDeadlineMs: deadlineMs,
    fetch: async (url: string, init: RequestInit): Promise<Response> => {
      if (slow(url)) await new Promise((res) => setTimeout(res, delayMs));
      return inner(url, init);
    },
  } as RunDeps;
  return { w, deps };
};

test("(-) review r3: past the run deadline the run stops, lists unprocessed pairs as not_covered: fetch and names `deadline`", { timeout: 10_000 }, async () => {
  const { w, deps } = slowWorld(60, 100, (u) => CVELIST_RE.test(u));
  const r = await runDescCheck(deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("deadline"), r.failures.join(","));
  assert.ok(!r.failures.includes("cvelist-fetch"), "deadline pairs are not fetch failures");
  assert.ok(r.summary.includes("- `deadline`: "), r.summary);
  assert.equal(r.results.length, 47, "every pair is accounted for");
  const fetchPairs = r.results.filter((p) => p.result === "not_covered" && p.reason === "fetch");
  assert.ok(fetchPairs.length > 0, "some pairs were not processed");
  assert.ok(r.results.some((p) => p.result === "override" || p.result === "acked"), "pairs read before the deadline are evaluated");
  for (const p of fetchPairs) assert.ok(r.lines.includes(`not_covered:fetch ${p.cve} ${p.vendor}/${p.product} - src=cvelistV5@- published@${p.publishedUpdatedAt ?? "-"}`), p.cve);
  assert.ok(w.cvelistIds().length < RECORD_IDS.length - 1, `asked for ${w.cvelistIds().length} records`);
});

test("(-) review r3: a cvelistV5 fetch that never answers ends at the run deadline, not after the fetch timeout", { timeout: 5000 }, async () => {
  const w = makeWorld();
  const inner = w.deps.fetch;
  const deps = {
    ...w.deps,
    runDeadlineMs: 200,
    fetch: (url: string, init: RequestInit): Promise<Response> =>
      CVELIST_RE.test(url) ? neverAnswers(init) : inner(url, init),
  } as RunDeps;
  const t0 = performance.now();
  const r = await runDescCheck(deps);
  const ms = performance.now() - t0;
  assert.ok(ms < 3000, `took ${ms.toFixed(0)} ms`);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("deadline"), r.failures.join(","));
  assert.ok(!r.failures.includes("cvelist-fetch"), r.failures.join(","));
  assert.equal(r.results.length, 47);
});

test("(-) review r3: a run deadline that passes while reading the published files fails the run as `deadline`", { timeout: 10_000 }, async () => {
  const { deps } = slowWorld(60, 30, (u) => u.startsWith(PUBLISHED_BASE));
  const r = await runDescCheck(deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("deadline"), r.failures.join(","));
  assert.ok(r.summary.includes("- `deadline`: "), r.summary);
});

// ---------------------------------------------------------------------------------------------------------------
// Review r4

const publishedCalls = (w: World): string[] => w.calls.filter((u) => u.startsWith(PUBLISHED_BASE) && u !== INDEX_URL);

test("(-) review r4: an index listing one valid entry many times fails as `published`, and the file is fetched once", async () => {
  const w = makeWorld({
    editIndex: (files) => {
      const qnap = files.find((f) => f.name === "qnap");
      assert.ok(qnap);
      return [...files, ...Array.from({ length: 200 }, () => ({ ...qnap }))];
    },
  });
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 1);
  assert.deepEqual(r.failures, ["published"]);
  assert.equal(publishedCalls(w).filter((u) => u.includes("/v1/vendors/qnap.")).length, 1);
  assert.ok(r.lines.some((l) => l.includes("listed more than once")), r.lines.join("\n"));
  assert.ok(r.summary.includes("- `published`: "), r.summary);
});

test("(-) review r4: index sizes past the total cap fail as `published` before every file is fetched", async () => {
  const w0 = makeWorld();
  const idx = JSON.parse(await (await w0.deps.fetch(INDEX_URL, {})).text()) as { files: Array<{ bytes: number }> };
  const w = makeWorld({ maxPublishedTotalBytes: idx.files[0].bytes });
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 1);
  assert.deepEqual(r.failures, ["published"]);
  assert.equal(publishedCalls(w).length, 1, publishedCalls(w).join("\n"));
  assert.ok(r.lines.some((l) => l.includes("total size cap")), r.lines.join("\n"));
  assert.deepEqual(w.cvelistIds(), []);
});

test("(-) review r4: fetched bytes past the total cap fail as `published` when the index gives no sizes", async () => {
  const w = makeWorld({ maxPublishedTotalBytes: 10, editIndex: (files) => files.map(({ bytes: _b, ...f }) => f) });
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 1);
  assert.deepEqual(r.failures, ["published"]);
  assert.equal(publishedCalls(w).length, 1, publishedCalls(w).join("\n"));
  assert.ok(r.lines.some((l) => l.includes("total size cap")), r.lines.join("\n"));
});

test("(+) review r4: the fixtures pass under the default total cap", async () => {
  const r = await runDescCheck(makeWorld().deps);
  assert.equal(r.exitCode, 0, outputText(r));
});

// ---------------------------------------------------------------------------------------------------------------
// Review r5

test("(-) review r5: a vendor file over the per-file published cap fails as `published`", async () => {
  const w = makeWorld({ files: { qnap: "x".repeat(MAX_PUBLISHED_BYTES + 1) } });
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 1);
  assert.ok(r.failures.includes("published"), r.failures.join(","));
  assert.ok(r.lines.some((l) => l.includes("qnap") && l.includes("too large")), r.lines.join("\n"));
});

test("(+) review r5: a vendor file at exactly the per-file published cap is read, not refused as too large", async () => {
  const w = makeWorld({ files: { qnap: "x".repeat(MAX_PUBLISHED_BYTES) } });
  const r = await runDescCheck(w.deps);
  assert.ok(!r.lines.some((l) => l.includes("too large")), r.lines.join("\n"));
});

test("(+) review r5: record fetches overlap, never more than FETCH_CONCURRENCY at once, and reach that bound", async () => {
  assert.ok(RECORD_IDS.length > FETCH_CONCURRENCY, `${RECORD_IDS.length} records`);
  const w = makeWorld();
  let active = 0;
  let peak = 0;
  const inner = w.deps.fetch;
  const deps = {
    ...w.deps,
    fetch: async (url: string, init: RequestInit): Promise<Response> => {
      if (!CVELIST_RE.test(url)) return inner(url, init);
      active++;
      peak = Math.max(peak, active);
      try {
        await new Promise((res) => setTimeout(res, 5));
        return await inner(url, init);
      } finally {
        active--;
      }
    },
  } as RunDeps;
  const r = await runDescCheck(deps);
  assert.equal(r.exitCode, 0, outputText(r));
  assert.equal(peak, FETCH_CONCURRENCY);
});

test("(-) review r4: no output line or step summary contains any ack note, with void and unused acks printed", async () => {
  const unusedAck: DescAck = { cve: "CVE-2019-6697", product: "fortios", reason: "wider wording", cna_date: "2025-03-17T13:40:57.520Z", note: "r4 unused ack note text" };
  const withWarnings: DescAck[] = [{ ...GREEN_ACKS[0], cna_date: "2025-01-01T00:00:00.000Z", note: "r4 void ack note text" }, ...GREEN_ACKS.slice(1), unusedAck];
  for (const acks of [withWarnings, [...DESC_ACKS]]) {
    const r = await runDescCheck(makeWorld({ acks }).deps);
    const all = outputText(r);
    if (acks === withWarnings) {
      assert.ok(r.lines.some((l) => l.startsWith("ack void")), all);
      assert.ok(r.lines.some((l) => l.startsWith("ack unused")), all);
    }
    for (const a of acks) assert.ok(!all.includes(a.note), `note printed: ${a.note}`);
  }
});
