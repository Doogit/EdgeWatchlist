// U2.13b: the labelled-set runner (D-45 rates and property check, D-63 regression gate).
// Tests written before scripts/labelled-set.ts exists. The module is loaded with a guarded dynamic import,
// so before the build every test fails on its first assertion (ERR_ASSERTION), not on a load error.
// Oracles not taken from the runner: D-45's own interval ("29 of 33 gives a 72% to 97% interval"), the
// closed-form Clopper-Pearson edges, docs/labels/README.md's published skip count (28), the catalog files,
// and the golden file's row count.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { evaluate, type Installed } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, NormalizedEntry } from "../src/types.ts";
import { NORMALIZER_VERSION } from "../src/version.ts";

// ---- The API the build stage implements (scripts/labelled-set.ts) ----
type Expected = "affected" | "not_affected";
type Status = "affected" | "not_affected" | "not_listed" | "unverified";
interface Label {
  cve_id: string;
  vendor: string; // catalog vendor slug
  product: string; // catalog product slug
  version: string;
  expected: Expected;
  [k: string]: unknown;
}
interface LabelRecord {
  id: string;
  cohort: string;
  filedBy?: string;
  assignerOrgId?: string; // cveMetadata.assignerOrgId; D-26 compares it with the vendor's own_filer_org_ids
  affected: CnaAffected[];
}
interface CatalogFile {
  vendor: { slug: string; vendor_strings?: string[]; own_filer_org_ids?: string[]; [k: string]: unknown };
  products: { slug: string; version_pattern?: string | null; aliases?: { vendor: string; product: string; [k: string]: unknown }[]; [k: string]: unknown }[];
  out_of_scope?: { vendor: string; product: string; [k: string]: unknown }[];
  [k: string]: unknown;
}
interface Row {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  expected: Expected;
  status: Status;
  reason: string;
}
interface Exception {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  reason: string;
  approved_on: string;
  approval: string;
  expires: string;
  normalizer_version: string;
}
interface Move {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  from: Status;
  to: Status;
  exception?: Exception;
}
interface VendorStats {
  vendor: string;
  labels: number;
  affected_labels: number;
  misses: number;
  fn_rate: number | null;
  fn_interval: [number, number] | null;
  unverified: number;
  agreed: number;
  agreement: number | null;
  unvalidated: boolean;
  skips: number;
}
interface VendorAccuracy extends VendorStats {
  affected_unverified: number;
  verdict_coverage: { definite: number; labels: number; rate: number | null };
  catalog_coverage: { with_pattern: number; products: number; rate: number | null };
}
interface Accuracy {
  schema_version: string;
  normalizer_version: string;
  labels_sha256: string;
  skips_total: number;
  notes: Record<string, string>;
  vendors: VendorAccuracy[];
}
interface PropertyCase {
  id: string;
  device: string;
  entries: NormalizedEntry[];
  installed: Installed;
}
interface GateOptions {
  today: string;
  base?: string;
  labels?: Label[];
  records?: LabelRecord[];
  catalog?: CatalogFile[];
  baselineText?: string; // replaces the working-tree baseline
  baseText?: string | null; // the baseline as it is at the base ref (null: absent there); replaces `git show`
  exceptionsText?: string | null; // null: the file is missing
  skipsText?: string | null; // null: docs/labels/SKIPS.md is missing
  readAt?: (ref: string, path: string) => string | null; // replaces reading a file at the base ref (null: absent there)
}
interface LabelledSetApi {
  evaluateLabels(labels: Label[], records: LabelRecord[], catalog: CatalogFile[]): Row[];
  clopperPearson(k: number, n: number): [number, number];
  parseSkips(markdown: string): Record<string, number>;
  vendorReport(rows: Row[], skipsByVendor: Record<string, number>): VendorStats[];
  regressions(base: Row[], current: Row[], exceptions: Exception[]): { failures: Move[]; reported: Move[]; covered: Move[] };
  checkExceptions(text: string | undefined, opts: { today: string; normalizerVersion: string }): { errors: string[]; active: Exception[] };
  propertyViolations(cases: PropertyCase[]): { id: string; device: string; status: Status }[];
  labelCases(labels: Label[], records: LabelRecord[], catalog: CatalogFile[]): PropertyCase[];
  pilotCases(): PropertyCase[];
  formatBaseline(rows: Row[]): string;
  parseBaseline(text: string): Row[];
  baselineAt(ref: string, path: string): string | null;
  accuracyFigures(labelsText: string, records: LabelRecord[], catalog: CatalogFile[], skipsText: string | undefined): Accuracy;
  formatAccuracy(figures: Accuracy, previousText: string | undefined, today: string): string;
  runGate(opts: GateOptions): { ok: boolean; errors: string[]; lines: string[] };
}

const MODULE_URL = new URL("../scripts/labelled-set.ts", import.meta.url);
let mod: LabelledSetApi | undefined;
try {
  mod = (await import(MODULE_URL.href)) as unknown as LabelledSetApi;
} catch (e) {
  // Before the build the module does not exist; any other load error is printed so it is not hidden.
  if ((e as { code?: string }).code !== "ERR_MODULE_NOT_FOUND") console.error(e);
}
const api = (): LabelledSetApi => {
  assert.ok(mod, "scripts/labelled-set.ts is not loadable");
  return mod;
};

// ---- Real data, read here independently of the runner ----
const read = (rel: string) => readFileSync(new URL(rel, import.meta.url), "utf8");
const labels: Label[] = JSON.parse(read("../../../docs/labels/labelled-set.json")).labels;
const records: LabelRecord[] = JSON.parse(read("../fixtures/labelled-cves.json"));
const catalogDir = new URL("../../../catalog/vendors/", import.meta.url);
const catalog: CatalogFile[] = readdirSync(catalogDir)
  .filter((n) => n.endsWith(".json"))
  .sort()
  .map((n) => JSON.parse(readFileSync(new URL(n, catalogDir), "utf8")));
const TODAY = "2026-12-08";

// ---- Synthetic inputs ----
const ACME_OS = String.raw`^\d{1,3}\.\d{1,3}\.\d{1,3}$`;
const synthCatalog: CatalogFile[] = [
  {
    vendor: { slug: "acme", vendor_strings: ["Acme"], own_filer_org_ids: ["org-acme"] },
    products: [
      { slug: "acme-os", version_pattern: ACME_OS, aliases: [{ source: "cna", vendor: "Acme", product: "Acme OS" }] },
      { slug: "acme-box", version_pattern: null, aliases: [{ source: "cna", vendor: "Acme", product: "Acme Box" }] },
    ],
    out_of_scope: [{ source: "cna", vendor: "Acme", product: "Acme Agent", reason: "endpoint agent" }],
  },
];
const lbl = (cve_id: string, product: string, version: string, expected: Expected = "affected"): Label => ({ cve_id, vendor: "acme", product, version, expected });
const rec = (id: string, affected: CnaAffected[], assignerOrgId = "org-acme"): LabelRecord => ({ id, cohort: "labelled", assignerOrgId, affected });
const rangeEntry = (vendor: string, product: string): CnaAffected => ({ vendor, product, versions: [{ version: "1.0.0", lessThan: "2.0.0", status: "affected" }] });
const one = (l: Label, r: LabelRecord): Row => {
  const rows = api().evaluateLabels([l], [r], synthCatalog);
  assert.equal(rows.length, 1);
  return rows[0];
};
const row = (cve_id: string, expected: Expected, status: Status, version = "1.0.0"): Row => ({
  cve_id,
  vendor: "acme",
  product: "acme-os",
  version,
  expected,
  status,
  reason: "r",
});

// ---- Clopper-Pearson (D-45) ----
const r3 = (x: number) => Math.round(x * 1000) / 1000;

test("clopperPearson: 29 of 33 gives D-45's interval 0.718 to 0.966", () => {
  const [lo, hi] = api().clopperPearson(29, 33);
  assert.equal(r3(lo), 0.718);
  assert.equal(r3(hi), 0.966);
});

test("clopperPearson: k = 0 and k = n match the closed form (0, 1 - 0.025^(1/n)) and (0.025^(1/n), 1)", () => {
  const { clopperPearson } = api();
  const [lo0, hi0] = clopperPearson(0, 10);
  assert.equal(lo0, 0);
  assert.equal(r3(hi0), r3(1 - 0.025 ** (1 / 10))); // 0.308
  const [loN, hiN] = clopperPearson(10, 10);
  assert.equal(r3(loN), r3(0.025 ** (1 / 10))); // 0.692
  assert.equal(hiN, 1);
});

// ---- Verdicts use the real catalog patterns, never the golden any-version pattern ----
test("runner uses the catalog pattern: a product with no version_pattern is unverified 'version pattern not set', never ^.+$", () => {
  const r = one(lbl("CVE-2099-0001", "acme-box", "1.5.0"), rec("CVE-2099-0001", [rangeEntry("Acme", "Acme Box")]));
  // Under the golden any-version pattern this would be affected (1.5.0 is inside 1.0.0 .. < 2.0.0).
  assert.equal(r.status, "unverified");
  assert.equal(r.reason, "version pattern not set");
  // The runner's source never names the test-only pattern.
  assert.ok(existsSync(MODULE_URL), "scripts/labelled-set.ts exists");
  const src = readFileSync(MODULE_URL, "utf8");
  assert.equal(src.includes("GOLDEN_ANY_VERSION"), false);
  assert.equal(src.includes("^.+$"), false);
});

test("runner applies the product's real pattern: accepted versions get a rule verdict, a rejected one is unverified", () => {
  const r = rec("CVE-2099-0002", [rangeEntry("Acme", "Acme OS")]);
  assert.equal(one(lbl("CVE-2099-0002", "acme-os", "1.5.0"), r).status, "affected");
  assert.equal(one(lbl("CVE-2099-0002", "acme-os", "2.5.0", "not_affected"), r).status, "not_listed");
  // "1.5" is inside the range, so ^.+$ would say affected; the catalog pattern needs three parts.
  const short = one(lbl("CVE-2099-0002", "acme-os", "1.5"), r);
  assert.equal(short.status, "unverified");
  assert.equal(short.reason, "version format not recognised");
});

test("alias gap: no CNA entry names the product -> unverified with a reason naming the gap; alias match ignores case and spacing", () => {
  // Another vendor's entry and an out-of-scope string: no entry names acme-os, and D-13 does not apply.
  const gap = one(lbl("CVE-2099-0003", "acme-os", "1.5.0"), rec("CVE-2099-0003", [rangeEntry("Other", "Acme OS"), rangeEntry("Acme", "Acme Agent")]));
  assert.equal(gap.status, "unverified");
  assert.match(gap.reason, /alias/i);
  assert.ok(gap.reason.includes("acme-os"), `reason names the product: ${gap.reason}`);
  // Same normalisation as scripts/catalog-pattern.ts: trim, lower case, runs of spaces as one.
  const hit = one(lbl("CVE-2099-0003", "acme-os", "1.5.0"), rec("CVE-2099-0003", [rangeEntry(" ACME ", "acme   os")]));
  assert.equal(hit.status, "affected");
});

test("D-13: a catalog-vendor entry whose product string is neither an alias nor out of scope makes every label of that vendor in the record unverified", () => {
  const { evaluateLabels } = api();
  const r = rec("CVE-2099-0006", [rangeEntry("Acme", "Acme OS"), rangeEntry(" Acme ", "Acme Widget")]);
  const rows = evaluateLabels([lbl("CVE-2099-0006", "acme-os", "1.5.0"), lbl("CVE-2099-0006", "acme-box", "1.5.0")], [r], synthCatalog);
  assert.equal(rows.length, 2);
  for (const x of rows) {
    assert.equal(x.status, "unverified");
    assert.equal(x.reason, "product name not yet mapped: Acme Widget");
  }
  // D-13 wins over an alias gap: the record names acme-box nowhere, yet the reason is the unmapped string.
  const gapToo = one(lbl("CVE-2099-0006", "acme-box", "1.5.0"), rec("CVE-2099-0006", [rangeEntry("Acme", "Acme Widget")]));
  assert.equal(gapToo.reason, "product name not yet mapped: Acme Widget");
});

test("D-13 negative: an out-of-scope string, or another vendor's unmapped string, does not make the label unverified", () => {
  const oos = one(lbl("CVE-2099-0007", "acme-os", "1.5.0"), rec("CVE-2099-0007", [rangeEntry("Acme", "Acme OS"), rangeEntry("acme", "ACME agent")]));
  assert.equal(oos.status, "affected");
  const other = one(lbl("CVE-2099-0007", "acme-os", "1.5.0"), rec("CVE-2099-0007", [rangeEntry("Acme", "Acme OS"), rangeEntry("Other", "Thing")]));
  assert.equal(other.status, "affected");
});

test("D-26: an exact-only record filed by someone other than the vendor is unverified; the vendor's own is not_listed", () => {
  const exact: CnaAffected = { vendor: "Acme", product: "Acme OS", versions: [{ version: "1.5.0", status: "affected" }] };
  const other = one(lbl("CVE-2099-0004", "acme-os", "1.6.0", "not_affected"), rec("CVE-2099-0004", [exact], "org-other"));
  assert.equal(other.status, "unverified");
  assert.match(other.reason, /filed by someone other than the vendor/);
  const own = one(lbl("CVE-2099-0004", "acme-os", "1.6.0", "not_affected"), rec("CVE-2099-0004", [exact], "org-acme"));
  assert.equal(own.status, "not_listed");
});

test("missing record: the label's row is unverified and the gate fails naming the CVE", () => {
  const { evaluateLabels, runGate } = api();
  const rows = evaluateLabels([lbl("CVE-2099-0005", "acme-os", "1.5.0")], [], synthCatalog);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].status, "unverified");
  assert.match(rows[0].reason, /missing/i);
  const dropped = records[0].id;
  const res = runGate({ today: TODAY, records: records.slice(1) });
  assert.equal(res.ok, false);
  assert.ok(
    res.errors.some((e) => e.includes(dropped) && /missing/i.test(e)),
    `an error names ${dropped} as missing:\n${res.errors.join("\n")}`,
  );
});

// ---- D-63 regressions ----
test("regressions: base affected -> now not_listed fails", () => {
  const { failures, reported } = api().regressions([row("CVE-1", "affected", "affected")], [row("CVE-1", "affected", "not_listed")], []);
  assert.equal(failures.length, 1);
  assert.equal(failures[0].cve_id, "CVE-1");
  assert.equal(failures[0].from, "affected");
  assert.equal(failures[0].to, "not_listed");
  assert.equal(reported.length, 0);
});

test("regressions: base unverified -> now not_affected fails", () => {
  const { failures } = api().regressions([row("CVE-1", "affected", "unverified")], [row("CVE-1", "affected", "not_affected")], []);
  assert.equal(failures.length, 1);
  assert.equal(failures[0].from, "unverified");
  assert.equal(failures[0].to, "not_affected");
});

test("regressions: affected -> unverified is reported, not failed", () => {
  const { failures, reported } = api().regressions([row("CVE-1", "affected", "affected")], [row("CVE-1", "affected", "unverified")], []);
  assert.equal(failures.length, 0);
  assert.equal(reported.length, 1);
  assert.equal(reported[0].from, "affected");
  assert.equal(reported[0].to, "unverified");
});

test("regressions: a not_affected label never fails", () => {
  const { failures } = api().regressions(
    [row("CVE-1", "not_affected", "affected"), row("CVE-2", "not_affected", "unverified")],
    [row("CVE-1", "not_affected", "not_listed"), row("CVE-2", "not_affected", "not_affected")],
    [],
  );
  assert.equal(failures.length, 0);
});

test("regressions: base not_listed -> not_listed (already wrong on main) and a label new since base do not fail", () => {
  const { failures } = api().regressions(
    [row("CVE-1", "affected", "not_listed"), row("CVE-2", "affected", "not_affected")],
    [row("CVE-1", "affected", "not_listed"), row("CVE-2", "affected", "not_listed"), row("CVE-3", "affected", "not_listed")],
    [],
  );
  assert.equal(failures.length, 0);
});

const exceptionFor = (r: { cve_id: string; vendor: string; product: string; version: string }, over: Partial<Exception> = {}): Exception => ({
  cve_id: r.cve_id,
  vendor: r.vendor,
  product: r.product,
  version: r.version,
  reason: "advisory revised; label under review",
  approved_on: "2026-12-01",
  approval: "owner, PR comment 2026-12-01",
  expires: "2027-02-01",
  normalizer_version: NORMALIZER_VERSION,
  ...over,
});

test("regressions: an active exception covers its failure, and the gate prints every active exception", () => {
  const { regressions, evaluateLabels, formatBaseline, runGate } = api();
  const ex = exceptionFor(row("CVE-1", "affected", "affected"));
  const res = regressions([row("CVE-1", "affected", "affected")], [row("CVE-1", "affected", "not_listed")], [ex]);
  assert.equal(res.failures.length, 0);
  assert.equal(res.covered.length, 1);
  assert.deepEqual(res.covered[0].exception, ex);
  // An exception for another version does not cover it.
  const other = regressions([row("CVE-1", "affected", "affected")], [row("CVE-1", "affected", "not_listed")], [{ ...ex, version: "9.9.9" }]);
  assert.equal(other.failures.length, 1);

  // The gate prints active exceptions (or "none") on every run.
  const baselineText = formatBaseline(evaluateLabels(labels, records, catalog));
  const none = runGate({ today: TODAY, baselineText });
  assert.equal(none.ok, true, none.errors.join("\n"));
  assert.ok(none.lines.some((l) => /exception/i.test(l) && /none/i.test(l)), "prints that no exception is active");
  const real = exceptionFor(labels[0]);
  const printed = runGate({ today: TODAY, baselineText, exceptionsText: JSON.stringify({ schema_version: "1.0", exceptions: [real] }) });
  assert.equal(printed.ok, true, printed.errors.join("\n"));
  assert.ok(printed.lines.some((l) => l.includes(real.cve_id) && l.includes(real.reason)), "prints the active exception");
});

// ---- Exceptions file (D-63) ----
const exFile = (exceptions: unknown[]) => JSON.stringify({ schema_version: "1.0", exceptions });
const check = (text: string | undefined) => api().checkExceptions(text, { today: TODAY, normalizerVersion: NORMALIZER_VERSION });
const base = exceptionFor(row("CVE-1", "affected", "affected"));

test("exceptions: an empty list is fine; a valid entry is active (expiry exactly 90 days out, or today, is allowed)", () => {
  const empty = check(exFile([]));
  assert.equal(empty.errors.length, 0);
  assert.equal(empty.active.length, 0);
  const valid = check(exFile([base]));
  assert.deepEqual(valid.errors, []);
  assert.equal(valid.active.length, 1);
  assert.deepEqual(check(exFile([{ ...base, approved_on: "2026-12-01", expires: "2027-03-01" }])).errors, []); // 90 days
  assert.deepEqual(check(exFile([{ ...base, approved_on: "2026-11-01", expires: TODAY }])).errors, []);
  // The checked-in file ships empty and passes.
  const shipped = check(read("./labelled-exceptions.json"));
  assert.deepEqual(shipped, { errors: [], active: [] });
});

test("exceptions: missing file, bad JSON, expired, expiry over 90 days, stale normalizer_version and a missing field each give an error", () => {
  assert.equal(check(undefined).errors.length, 1);
  assert.equal(check("{not json").errors.length, 1);
  assert.ok(check(exFile([{ ...base, approved_on: "2026-10-01", expires: "2026-12-07" }])).errors.length >= 1, "expired");
  assert.ok(check(exFile([{ ...base, approved_on: "2026-12-01", expires: "2027-03-02" }])).errors.length >= 1, "91 days");
  assert.ok(check(exFile([{ ...base, normalizer_version: `${NORMALIZER_VERSION}0` }])).errors.length >= 1, "stale normalizer_version");
  const { reason: _r, ...noReason } = base;
  assert.ok(check(exFile([noReason])).errors.length >= 1, "missing reason");
  assert.ok(check(JSON.stringify({ schema_version: "1.0" })).errors.length >= 1, "no exceptions list");
  // The gate fails on a bad file.
  const res = api().runGate({ today: TODAY, exceptionsText: null });
  assert.equal(res.ok, false);
});

// ---- Vendor report (D-45) ----
test("vendor report: FN rate with its interval, unverified and agreement counts; under 20 affected labels is unvalidated", () => {
  const rows: Row[] = [];
  const add = (vendor: string, n: number, expected: Expected, status: Status) => {
    for (let i = 0; i < n; i++) rows.push({ ...row(`CVE-${vendor}-${expected}-${status}-${i}`, expected, status), vendor });
  };
  // acme: 33 affected labels: 26 affected, 3 unverified, 2 not_listed, 2 not_affected (4 misses); 2 negatives agree.
  add("acme", 26, "affected", "affected");
  add("acme", 3, "affected", "unverified");
  add("acme", 2, "affected", "not_listed");
  add("acme", 2, "affected", "not_affected");
  add("acme", 2, "not_affected", "not_listed");
  add("beta", 19, "affected", "affected");
  add("gamma", 20, "affected", "affected");
  const report = api().vendorReport(rows, { acme: 3 });
  const acme = report.find((v) => v.vendor === "acme");
  assert.ok(acme, "acme in the report");
  assert.equal(acme.affected_labels, 33);
  assert.equal(acme.misses, 4);
  assert.equal(acme.unverified, 3);
  assert.equal(acme.labels, 35);
  assert.equal(acme.agreed, 28);
  assert.equal(acme.skips, 3);
  assert.equal(acme.unvalidated, false);
  assert.equal(acme.fn_rate, 4 / 33);
  assert.ok(acme.fn_interval, "acme has an interval");
  // The FN interval for 4 of 33 is D-45's 29-of-33 interval mirrored: 1 - 0.966 to 1 - 0.718.
  assert.deepEqual(acme.fn_interval.map(r3), [0.034, 0.282]);
  assert.equal(r3(acme.agreement ?? -1), r3(28 / 35));
  assert.equal(report.find((v) => v.vendor === "beta")?.unvalidated, true);
  assert.equal(report.find((v) => v.vendor === "beta")?.skips, 0);
  assert.equal(report.find((v) => v.vendor === "gamma")?.unvalidated, false);
});

test("skips: counted per vendor from SKIPS.md; not-reached rows are not skips; the total is the README's published 28", () => {
  const { parseSkips } = api();
  const skips = parseSkips(read("../../../docs/labels/SKIPS.md"));
  const total = Object.values(skips).reduce((a, b) => a + b, 0);
  // U2.13a 13 + U2.13c 15 (cisco 10, pfsense 2, qnap 3), 2026-12-16.
  assert.equal(total, 28);
  assert.equal(skips.cisco, 12);
  assert.equal(skips.pfsense, 7);
  assert.equal(skips.qnap, 8);
  assert.equal(skips.sonicwall, 1);
  assert.equal(skips.ubiquiti ?? 0, 0);
  const synth = parseSkips("| CVE | Vendor | Reason |\n|---|---|---|\n| CVE-1 | cisco | no range |\n| CVE-2 | cisco | no advisory |\n| CVE-3 | qnap | Not reached: quota full |\n");
  assert.equal(synth.cisco, 2);
  assert.equal(synth.qnap ?? 0, 0);
});

// ---- Property check (D-45) ----
test("property check: an entry with unparsed data gives unverified under NV8, so nothing is flagged; a clean not_listed is not flagged", () => {
  const { propertyViolations } = api();
  const entry = (versions: CnaAffected["versions"]) => normalizeEntry({ vendor: "Acme", product: "Acme OS", versions });
  const installed = { version: "2.5.0", versionPattern: ACME_OS };
  // A statement we cannot read, marked unaffected: under NV8 it blocks the clear verdict, so the entry gives unverified.
  const dirty = entry([
    { version: "1.0.0", lessThan: "2.0.0", status: "affected" },
    { version: "see advisory", status: "unaffected" },
  ]);
  assert.ok(dirty.rules.some((r) => r.kind === "unparsed"), "synthetic entry has an unparsed rule");
  const clean = entry([{ version: "1.0.0", lessThan: "2.0.0", status: "affected" }]);
  const found = propertyViolations([
    { id: "CVE-DIRTY", device: "acme|acme-os|2.5.0", entries: [dirty], installed },
    { id: "CVE-CLEAN", device: "acme|acme-os|2.5.0", entries: [clean], installed },
  ]);
  // U2.10e r11 re-pin: NV8's central rule (no clear verdict while a rule cannot be read for the version) turns
  // the dirty case unverified, so the matcher can no longer give a negative from an entry with unparsed data and
  // the check finds nothing. Was: 1 violation, CVE-DIRTY not_listed.
  assert.equal(found.length, 0);
  assert.equal(evaluate([dirty], installed).status, "unverified");
  assert.equal(evaluate([clean], installed).status, "not_listed");
});

test("property check flags a negative verdict from a case that holds unparsed data", () => {
  const { propertyViolations } = api();
  const entry = (versions: CnaAffected["versions"]) => normalizeEntry({ vendor: "Acme", product: "Acme OS", versions });
  // Hand-made: the unparsed statement sits in another model's entry, so the device's own entry decides (not_listed),
  // while the case still holds unparsed data. The check must flag it.
  const other = { ...entry([{ version: "see advisory", status: "affected" }]), platforms: ["Model B"] };
  const own = { ...entry([{ version: "1.0.0", lessThan: "2.0.0", status: "affected" }]), platforms: ["Model A"] };
  assert.ok(other.rules.some((r) => r.kind === "unparsed"), "hand-made entry has an unparsed rule");
  const installed = { version: "2.5.0", versionPattern: ACME_OS, platform: "Model A" };
  assert.equal(evaluate([own, other], installed).status, "not_listed");
  assert.deepEqual(propertyViolations([{ id: "CVE-HAND", device: "acme|acme-os|2.5.0|Model A", entries: [own, other], installed }]), [
    { id: "CVE-HAND", device: "acme|acme-os|2.5.0|Model A", status: "not_listed" },
  ]);
});

test("property check passes the real corpus: every labelled pair and every pilot (record, sample device) pair", () => {
  const { propertyViolations, labelCases, pilotCases } = api();
  const golden = read("./golden-verdicts.tsv").split("\n").filter(Boolean).length - 1; // minus the header
  const pilot = pilotCases();
  assert.equal(pilot.length, golden);
  const lab = labelCases(labels, records, catalog);
  // Labels with a record, no D-13 unmapped string and at least one entry naming the product.
  assert.equal(lab.length, labels.filter((l) => !unmapped(l).length && named(l)).length);
  assert.deepEqual(propertyViolations([...lab, ...pilot]), []);
});

// ---- Baseline file and the real corpus ----
test("baseline: header, one line per row sorted by code point, tabs and newlines in reasons flattened, round trip", () => {
  const { formatBaseline, parseBaseline } = api();
  const rows: Row[] = [row("CVE-2", "affected", "affected"), { ...row("CVE-1", "affected", "unverified"), reason: "a\tb\nc" }];
  const text = formatBaseline(rows);
  const lines = text.split("\n");
  assert.equal(lines[0], "cve_id\tvendor\tproduct\tversion\texpected\tstatus\treason");
  assert.equal(lines.pop(), "", "ends with a newline");
  assert.equal(lines.length, 3);
  assert.deepEqual(lines.slice(1), [...lines.slice(1)].sort());
  assert.ok(lines[1].startsWith("CVE-1\t"));
  assert.ok(lines[1].endsWith("\ta b c"));
  assert.deepEqual(parseBaseline(text), [{ ...rows[1], reason: "a b c" }, rows[0]]);
});

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");
const productOf = (l: Label) => catalog.find((c) => c.vendor.slug === l.vendor)?.products.find((p) => p.slug === l.product);
const named = (l: Label) => {
  const r = records.find((x) => x.id === l.cve_id);
  const aliases = productOf(l)?.aliases ?? [];
  return (r?.affected ?? []).some((e) => aliases.some((a) => norm(a.vendor) === norm(e.vendor ?? "") && norm(a.product) === norm(e.product ?? "")));
};
// D-13: the record's entries for the label's vendor (vendor string in vendor_strings) whose product string is
// neither an alias of any of that vendor's products nor out of scope.
const unmapped = (l: Label): string[] => {
  const c = catalog.find((x) => x.vendor.slug === l.vendor);
  const r = records.find((x) => x.id === l.cve_id);
  if (!c || !r) return [];
  const strings = new Set((c.vendor.vendor_strings ?? []).map(norm));
  const known = new Set([...c.products.flatMap((p) => p.aliases ?? []), ...(c.out_of_scope ?? [])].map((a) => `${norm(a.vendor)}\0${norm(a.product)}`));
  return r.affected
    .filter((e) => strings.has(norm(e.vendor ?? "")) && !known.has(`${norm(e.vendor ?? "")}\0${norm(e.product ?? "")}`))
    .map((e) => (e.product ?? "").trim());
};
const aliasGaps = () => labels.filter((l) => !unmapped(l).length && !named(l));
const key = (x: { cve_id: string; product: string; version: string }) => `${x.cve_id}|${x.product}|${x.version}`;

test("real corpus: one row per label; D-13, alias-gap and 'version pattern not set' rows match the catalog", () => {
  const rows = api().evaluateLabels(labels, records, catalog);
  assert.equal(rows.length, labels.length);
  for (const l of labels) assert.ok(records.some((r) => r.id === l.cve_id), `${l.cve_id} is in fixtures/labelled-cves.json`);
  const d13 = rows.filter((r) => r.status === "unverified" && r.reason.startsWith("product name not yet mapped: "));
  assert.deepEqual(d13.map(key).sort(), labels.filter((l) => unmapped(l).length).map(key).sort());
  for (const r of d13) {
    const l = labels.find((x) => key(x) === key(r));
    for (const s of l ? unmapped(l) : []) assert.ok(r.reason.includes(s), `${r.cve_id} reason names ${s}`);
  }
  const notSet = rows.filter((r) => r.reason === "version pattern not set").length;
  const expectNotSet = labels.filter((l) => !unmapped(l).length && named(l) && !productOf(l)?.version_pattern).length;
  assert.equal(notSet, expectNotSet);
  const gapRows = rows.filter((r) => /alias/i.test(r.reason) && r.status === "unverified").map(key);
  assert.deepEqual(gapRows.sort(), aliasGaps().map(key).sort());
});

// ---- D-63 base: the regression base is the baseline as it is at the base ref, never the PR's own copy ----
test("baselineAt: reads a file at a git ref from this repo's history; null when absent there; throws on a bad ref", () => {
  const { baselineAt } = api();
  assert.equal(baselineAt("fcbd285", "packages/matcher/test/labelled-baseline.tsv"), null);
  const golden = baselineAt("fcbd285", "packages/matcher/test/golden-verdicts.tsv");
  assert.equal(typeof golden, "string");
  assert.ok(golden?.startsWith("cve\tdevice\tstatus\treason\tnote\n"), "golden file at fcbd285 starts with its header");
  assert.throws(() => baselineAt("no-such-ref-u2-13b", "packages/matcher/test/labelled-baseline.tsv"));
});

test("runGate compares current verdicts with the BASE baseline, not the working-tree copy", () => {
  const { evaluateLabels, formatBaseline, runGate } = api();
  // Current verdict: 2.5.0 is outside 1.0.0 .. < 2.0.0, so not_listed, for a label the advisory calls affected.
  const gl = [lbl("CVE-2099-0008", "acme-os", "2.5.0")];
  const gr = [rec("CVE-2099-0008", [rangeEntry("Acme", "Acme OS")])];
  const current = evaluateLabels(gl, gr, synthCatalog);
  assert.equal(current[0].status, "not_listed");
  const working = formatBaseline(current); // the PR's own, refreshed baseline: not stale
  const onMain = formatBaseline([{ ...current[0], status: "affected", reason: "inside 1.0.0 .. < 3.0.0" }]);
  const opts = { today: TODAY, labels: gl, records: gr, catalog: synthCatalog, baselineText: working };
  // Base says affected, now not_listed: a D-63 failure even though the working-tree baseline agrees with the code.
  const moved = runGate({ ...opts, baseText: onMain });
  assert.equal(moved.ok, false);
  assert.ok(moved.errors.some((e) => e.includes("CVE-2099-0008")), moved.errors.join("\n"));
  // Base already not_listed: nothing regressed.
  assert.equal(runGate({ ...opts, baseText: working }).ok, true);
  // No baseline at the base (the first PR): say so and skip only the comparison.
  const first = runGate({ ...opts, baseText: null });
  assert.equal(first.ok, true, first.errors.join("\n"));
  assert.ok(first.lines.some((l) => /no baseline/i.test(l)), "prints that the base has no baseline");
});

test("stale baseline: a baseline that differs from current verdicts fails the gate; a matching one passes", () => {
  const { evaluateLabels, formatBaseline, runGate } = api();
  const text = formatBaseline(evaluateLabels(labels, records, catalog));
  assert.equal(runGate({ today: TODAY, baselineText: text }).ok, true);
  const lines = text.split("\n");
  const cells = lines[1].split("\t");
  cells[6] = `${cells[6]} (edited)`;
  lines[1] = cells.join("\t");
  const res = runGate({ today: TODAY, baselineText: lines.join("\n") });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => /stale|differ/i.test(e)), res.errors.join("\n"));
});

// ---- docs/labels/accuracy.json (U7.1) ----
const labelsText = read("../../../docs/labels/labelled-set.json");
const skipsText = read("../../../docs/labels/SKIPS.md");
const accuracyApi = (): LabelledSetApi => {
  assert.equal(typeof api().accuracyFigures, "function", "the runner has no accuracyFigures yet");
  return api();
};

test("accuracy figures: verdict and catalog coverage carry counts and a rate; a wrong definite answer still counts as definite", () => {
  // Three affected labels: found, missed (3.0.0 is outside the record's range), and a product with no pattern.
  const synthLabels = [lbl("CVE-1", "acme-os", "1.5.0"), lbl("CVE-2", "acme-os", "3.0.0"), lbl("CVE-3", "acme-box", "1.5.0")];
  const synthRecords = [rec("CVE-1", [rangeEntry("Acme", "Acme OS")]), rec("CVE-2", [rangeEntry("Acme", "Acme OS")]), rec("CVE-3", [rangeEntry("Acme", "Acme Box")])];
  const text = JSON.stringify({ labels: synthLabels }, null, 2);
  const skips = "| CVE | Vendor | Reason |\n|---|---|---|\n| CVE-9 | acme | no range |\n";
  const { accuracyFigures } = accuracyApi();
  const figures = accuracyFigures(text, synthRecords, synthCatalog, skips);
  assert.equal(figures.schema_version, "1.0");
  assert.equal(figures.normalizer_version, NORMALIZER_VERSION);
  assert.equal(figures.skips_total, 1);
  assert.equal(figures.labels_sha256, createHash("sha256").update(text).digest("hex"));
  assert.equal(figures.vendors.length, 1);
  const [acme] = figures.vendors;
  assert.deepEqual(acme.verdict_coverage, { definite: 2, labels: 3, rate: 0.6667 });
  assert.deepEqual(acme.catalog_coverage, { with_pattern: 1, products: 2, rate: 0.5 });
  assert.equal(acme.unverified, 1);
  assert.equal(acme.affected_unverified, 1);
  assert.equal(acme.misses, 1);
  assert.equal(acme.fn_rate, 0.3333);
  assert.equal(acme.skips, 1);
  // No affected label: there is no rate, which is not the same as a rate of 0.
  const negative = JSON.stringify({ labels: [lbl("CVE-1", "acme-os", "3.0.0", "not_affected")] });
  const [noRate] = accuracyFigures(negative, synthRecords, synthCatalog, skips).vendors;
  assert.equal(noRate.fn_rate, null);
  assert.equal(noRate.fn_interval, null);
  // The hash does not depend on the checkout's line endings.
  assert.equal(accuracyFigures(text.replace(/\n/g, "\r\n"), synthRecords, synthCatalog, skips).labels_sha256, figures.labels_sha256);
  // D-45: a rate is never written without its skip count.
  assert.throws(() => accuracyFigures(text, synthRecords, synthCatalog, undefined), /SKIPS\.md/);
});

test("accuracy file: a rerun with the same figures keeps the date; a changed figure, or an invalid or future date, takes today's", () => {
  const { accuracyFigures, formatAccuracy } = accuracyApi();
  const figures = accuracyFigures(labelsText, records, catalog, skipsText);
  const first = formatAccuracy(figures, undefined, "2026-01-02");
  assert.equal(JSON.parse(first).generated_on, "2026-01-02");
  assert.equal(formatAccuracy(figures, first, "2026-03-04"), first);
  assert.equal(JSON.parse(formatAccuracy({ ...figures, skips_total: figures.skips_total + 1 }, first, "2026-03-04")).generated_on, "2026-03-04");
  assert.equal(JSON.parse(formatAccuracy(figures, first.replace("2026-01-02", "2026-02-31"), "2026-03-04")).generated_on, "2026-03-04");
  assert.equal(JSON.parse(formatAccuracy(figures, first.replace("2026-01-02", "2099-01-01"), "2026-03-04")).generated_on, "2026-03-04");
  assert.throws(() => formatAccuracy(figures, undefined, "yesterday"), /YYYY-MM-DD/);
});

test("accuracy file: the committed docs/labels/accuracy.json matches the current figures; a changed label makes it stale", () => {
  const { accuracyFigures, formatAccuracy } = accuracyApi();
  const url = new URL("../../../docs/labels/accuracy.json", import.meta.url);
  const command = "from the repo root, run: npx tsx packages/matcher/scripts/labelled-set.ts --accuracy";
  assert.ok(existsSync(url), `docs/labels/accuracy.json is missing; ${command}`);
  const committed = readFileSync(url, "utf8").replace(/\r\n/g, "\n");
  // formatAccuracy keeps the committed date only when it is a real, past date and everything else matches, so
  // equal text means the file is fresh.
  const today = new Date().toISOString().slice(0, 10);
  const fresh = (text: string) => formatAccuracy(accuracyFigures(text, records, catalog, skipsText), committed, today);
  assert.equal(committed, fresh(labelsText), `docs/labels/accuracy.json is stale; ${command}`);
  const doc = JSON.parse(labelsText) as { labels: Label[] };
  doc.labels[0].expected = doc.labels[0].expected === "affected" ? "not_affected" : "affected";
  const before = JSON.parse(committed).vendors;
  const after = JSON.parse(fresh(JSON.stringify(doc))).vendors;
  assert.notDeepEqual(after, before, "a changed label changes a vendor's figures, not only the hash");
});

test("report line: a vendor under 20 affected labels is printed UNVALIDATED; one at 20 or more is not", () => {
  const { runGate, formatBaseline, evaluateLabels } = api();
  const wg = labels.filter((l) => l.vendor === "watchguard");
  const under = [...wg.filter((l) => l.expected === "affected").slice(0, 19), ...labels.filter((l) => l.vendor === "pfsense")];
  const res = runGate({ today: TODAY, labels: under, baselineText: formatBaseline(evaluateLabels(under, records, catalog)) });
  const line = (v: string) => res.lines.find((l) => l.trimStart().startsWith(`${v}:`)) ?? "";
  assert.match(line("watchguard"), /UNVALIDATED/);
  assert.doesNotMatch(line("pfsense"), /UNVALIDATED/);
});

test("whole corpus: the gate passes on the current tree and prints the report", () => {
  const res = api().runGate({ today: TODAY });
  assert.equal(res.ok, true, res.errors.join("\n"));
  assert.deepEqual(res.errors, []);
  for (const v of new Set(labels.map((l) => l.vendor))) assert.ok(res.lines.some((l) => l.includes(v)), `vendor table names ${v}`);
  assert.ok(res.lines.some((l) => l.includes("version pattern not set")), "prints the 'version pattern not set' count");
  for (const g of aliasGaps()) assert.ok(res.lines.some((l) => l.includes(g.cve_id)), `lists alias-gap row ${g.cve_id}`);
  for (const g of labels.filter((l) => unmapped(l).length)) assert.ok(res.lines.some((l) => l.includes(g.cve_id)), `lists D-13 row ${g.cve_id}`);
  // U2.13c (2026-12-16): every vendor reaches D-45's 20 affected labels, so none is unvalidated.
  // Marking a vendor under the minimum stays covered by the synthetic report test ("beta").
  assert.ok(!res.lines.some((l) => /unvalidated/i.test(l)), "no vendor is under 20 affected labels");
  for (const v of new Set(labels.map((l) => l.vendor))) {
    const n = labels.filter((l) => l.vendor === v && l.expected === "affected").length;
    assert.ok(n >= 20, `${v} has ${n} affected labels, under D-45's 20`);
  }
  assert.ok(res.lines.some((l) => /published skips[^0-9]*28 total/i.test(l)), "prints the skip count 28");
  assert.ok(res.lines.some((l) => /exception/i.test(l) && /none/i.test(l)), "prints that no exception is active");
});

// ---- Round-1 and round-2 review pins: the gate never passes on a base it cannot fully read ----
const BASELINE_FILE = "packages/matcher/test/labelled-baseline.tsv";
const LABELS_FILE = "docs/labels/labelled-set.json";
const RUNNER_FILE = "packages/matcher/scripts/labelled-set.ts";
const realBaseline = read("./labelled-baseline.tsv").replace(/\r\n/g, "\n");
const realLabelsText = read("../../../docs/labels/labelled-set.json");
// A base ref whose files are given here (null or unnamed: absent at the base).
const filesAt =
  (files: Record<string, string | null>) =>
  (_ref: string, path: string): string | null =>
    files[path] ?? null;
const fullBase = filesAt({ [BASELINE_FILE]: realBaseline, [LABELS_FILE]: realLabelsText, [RUNNER_FILE]: "// runner" });
const COVER = "base baseline does not cover the base labels";

test("base labels: a base with the baseline and runner but no labels file fails, never a pass (r3 N4)", () => {
  const res = api().runGate({ today: TODAY, base: "HEAD", readAt: filesAt({ [BASELINE_FILE]: realBaseline, [RUNNER_FILE]: "// runner" }) });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("cannot read the labels at base HEAD")), res.errors.join("\n"));
});

test("an empty --base ref fails, never a run with no comparison (r3 N5)", () => {
  const res = api().runGate({ today: TODAY, base: "" });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => /--base needs a git ref/.test(e)), res.errors.join("\n"));
});

test("a missing SKIPS.md prints a warning, not a silent 0 total (r1)", () => {
  const res = api().runGate({ today: TODAY, skipsText: null });
  assert.ok(res.lines.some((l) => l.startsWith("WARNING docs/labels/SKIPS.md missing")), res.lines.join("\n"));
  // Negative: with the real file there is no warning.
  assert.ok(!api().runGate({ today: TODAY }).lines.some((l) => l.startsWith("WARNING docs/labels/SKIPS.md missing")));
});

test("D-63 pins: a dropped, re-keyed or flipped affected label fails 'D-63 dropped label' unless an exception covers it", () => {
  const { evaluateLabels, formatBaseline, runGate } = api();
  const aa = labels.find((l) => l.expected === "affected" && evaluateLabels([l], records, catalog)[0].status === "affected");
  assert.ok(aa, "the corpus has an affected label with an affected verdict");
  const others = labels.filter((l) => l !== aa);
  const gate = (ls: Label[], exceptionsText?: string) =>
    runGate({ today: TODAY, labels: ls, baselineText: formatBaseline(evaluateLabels(ls, records, catalog)), base: "HEAD", readAt: fullBase, exceptionsText });
  const variants: [string, Label[]][] = [
    ["dropped", others],
    ["re-keyed (version changed)", [...others, { ...aa, version: `${aa.version}.9` }]],
    ["flipped to not_affected", [...others, { ...aa, expected: "not_affected" }]],
  ];
  for (const [name, ls] of variants) {
    const res = gate(ls);
    assert.equal(res.ok, false, name);
    assert.ok(
      res.errors.some((e) => e.startsWith("D-63 dropped label") && e.includes(aa.cve_id)),
      `${name}: a D-63 dropped label error names ${aa.cve_id}:\n${res.errors.join("\n")}`,
    );
  }
  const covered = gate(others, exFile([exceptionFor(aa)]));
  assert.equal(covered.ok, true, covered.errors.join("\n"));
});

test("exceptions pins: approved_on in the future is an error; an unparseable today is an error and no exception is active", () => {
  const future = check(exFile([{ ...base, approved_on: "2026-12-20", expires: "2027-01-10" }]));
  assert.ok(future.errors.some((e) => /future/.test(e)), future.errors.join("\n"));
  assert.deepEqual(future.active, []);
  for (const today of ["2026-02-30", ""]) {
    const res = api().checkExceptions(exFile([base]), { today, normalizerVersion: NORMALIZER_VERSION });
    assert.ok(
      res.errors.some((e) => /today/.test(e)),
      `today ${JSON.stringify(today)}: ${res.errors.join("\n")}`,
    );
    assert.deepEqual(res.active, []);
  }
});

test("base baseline pins: empty, bad header, a short row or an unknown status fails runGate", () => {
  const header = realBaseline.split("\n")[0];
  const firstRow = realBaseline.split("\n")[1].split("\t");
  const cases: [string, string][] = [
    ["empty", ""],
    ["bad header", "cve\tvendor\n"],
    ["short row", `${header}\n${firstRow.slice(0, 5).join("\t")}\n`],
    ["unknown status", `${header}\n${[...firstRow.slice(0, 5), "bogus", ...firstRow.slice(6)].join("\t")}\n`],
  ];
  for (const [name, baseText] of cases) {
    const res = api().runGate({ today: TODAY, baseText });
    assert.equal(res.ok, false, name);
    assert.ok(
      res.errors.some((e) => /cannot use the base baseline/.test(e)),
      `${name}: ${res.errors.join("\n")}`,
    );
  }
});

test("S1: a base baseline with the right header but missing rows fails: it does not cover the base labels", () => {
  const { runGate } = api();
  const lines = realBaseline.split("\n").filter(Boolean);
  // Mid-column cut: keep 10 rows and cut the last one inside its reason column, so it still has 7 columns.
  const cut = lines.slice(0, 11);
  const last = cut[10].split("\t");
  last[6] = last[6].slice(0, Math.max(1, Math.floor(last[6].length / 2)));
  cut[10] = last.join("\t");
  const cases: [string, string][] = [
    ["header only", `${lines[0]}\n`],
    ["truncated at a row boundary", `${lines.slice(0, 11).join("\n")}\n`],
    ["truncated inside the last column", cut.join("\n")],
  ];
  for (const [name, baseText] of cases) {
    const res = runGate({
      today: TODAY,
      base: "HEAD",
      readAt: filesAt({ [BASELINE_FILE]: baseText, [LABELS_FILE]: realLabelsText, [RUNNER_FILE]: "// runner" }),
    });
    assert.equal(res.ok, false, name);
    assert.ok(
      res.errors.some((e) => e.includes(COVER)),
      `${name}: an error says "${COVER}":\n${res.errors.join("\n")}`,
    );
  }
  // The full base baseline covers the base labels.
  const full = runGate({ today: TODAY, base: "HEAD", readAt: fullBase });
  assert.equal(full.ok, true, full.errors.join("\n"));
});

test("S2: a base with the runner but no baseline fails; a base with neither (the pre-gate bootstrap) skips the comparison", () => {
  const { runGate } = api();
  const noBaseline = runGate({ today: TODAY, base: "HEAD", readAt: filesAt({ [LABELS_FILE]: realLabelsText, [RUNNER_FILE]: "// runner" }) });
  assert.equal(noBaseline.ok, false);
  assert.ok(
    noBaseline.errors.some((e) => /runner/.test(e) && /no baseline/i.test(e)),
    `an error says the base has the runner but no baseline:\n${noBaseline.errors.join("\n")}`,
  );
  const skip = /regression comparison skipped/;
  const bootstrap = runGate({ today: TODAY, base: "HEAD", readAt: filesAt({ [LABELS_FILE]: realLabelsText }) });
  assert.equal(bootstrap.ok, true, bootstrap.errors.join("\n"));
  assert.ok(bootstrap.lines.some((l) => skip.test(l)), "prints that the comparison is skipped");
  // A real pre-gate ref from this repo's history.
  const real = runGate({ today: TODAY, base: "fcbd285" });
  assert.equal(real.ok, true, real.errors.join("\n"));
  assert.ok(real.lines.some((l) => skip.test(l)), "prints that the comparison is skipped at fcbd285");
});

test("report lines: no base says the D-63 gate is not applied; the property check prints how many unparsed cases reached rule evaluation", () => {
  const res = api().runGate({ today: TODAY });
  assert.ok(res.lines.some((l) => l.includes("D-63 regression gate NOT applied (no base)")), res.lines.join("\n"));
  assert.ok(
    res.lines.some((l) => /^property check: \d+ cases with unparsed data reached rule evaluation$/.test(l)),
    res.lines.join("\n"),
  );
});
