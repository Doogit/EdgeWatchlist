// Safe-version table rule cap: expected behaviour, written before the change.
//   buildSafeVersionTable does a pass over every rule of the product for every train, and trains grow with rules, so
//   its work is about rules squared: a few hundred statements in distinct trains pass the worker's 2 s CPU limit.
//   Over 300 rules for one product (over all its CVEs; decided by a panel), the table is not built: `unmapped` and
//   `pattern_not_set` keep their precedence, every other row is `unparsed` with no version, `cves` counts every CVE of
//   the input and `not_listed` is 0. At 300 or fewer, rows are as before.
//   Also: a range rule whose `prefix` or `softPrefix` is not a string gives `unparsed`, not a thrown error.
// Labels: (+) asserts new behaviour and fails before the change.
// Data: built here with small builders; no fixture.
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeEntry } from "../src/normalize.ts";
import { profileFor } from "../src/profiles.ts";
import { buildSafeVersionTable, checkWorkCount, MAX_SAFE_VERSION_WORK, overBudgetBuildCount, ruleCauseCallCount } from "../src/safe-versions.ts";
import type { SafeVersionInput, SafeVersionRow } from "../src/safe-versions.ts";
import type { CnaVersion, NormalizedEntry, Rule } from "../src/types.ts";

const CAP = 300;
const FORTI = String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`; // the catalog's FortiOS pattern
const COV = { since: "2024-01-01", plus_kev: true };

const entry = (rules: Rule[]): NormalizedEntry => ({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", rules, profile: profileFor("Fortinet").id });
const ex = (value: string): Rule => ({ kind: "exact", status: "affected", value, parser: "generic:exact", raw: { version: value } });
const lt = (lo: string, hi: string, extra: Partial<Rule> = {}): Rule => ({
  kind: "range",
  status: "affected",
  lo,
  hi,
  hiInclusive: false,
  parser: "generic:range",
  raw: { version: lo, upper: hi },
  ...extra,
});
// One CVE with a fix in train 7.2 (7.2.0 to before 7.2.5), and one CVE of `pad` affected exacts in trains 6.0 to 6.3.
const fortios = (pad: number, over: Partial<SafeVersionInput> = {}): SafeVersionInput => ({
  product: { id: "fortios", vendor: "Fortinet", versionPattern: FORTI },
  cves: [
    { id: "CVE-2026-0001", entries: [entry([lt("7.2.0", "7.2.5")])] },
    { id: "CVE-2026-0002", entries: [entry(Array.from({ length: pad }, (_, i) => ex(`6.${Math.floor(i / 90)}.${i % 90}`)))] },
  ],
  unmappedCount: 0,
  asOf: "2026-12-21",
  coverage: COV,
  ...over,
});
const row = (rows: SafeVersionRow[], train: string): SafeVersionRow => {
  const r = rows.find((x) => x.train === train);
  assert.ok(r, `no row for train ${train}`);
  return r;
};

test(`(+) cap boundary: ${CAP} rules give the 7.2 row clear_from 7.2.5; ${CAP + 1} rules give it unparsed with no version, every CVE counted`, () => {
  const at = buildSafeVersionTable(fortios(CAP - 1));
  assert.equal(row(at, "7.2").status, "clear_from");
  assert.equal(row(at, "7.2").lowest_clear, "7.2.5");
  const over = buildSafeVersionTable(fortios(CAP));
  assert.deepEqual(
    over.map((r) => r.train),
    at.map((r) => r.train),
    "the same trains get rows",
  );
  const r72 = row(over, "7.2");
  assert.deepEqual([r72.status, r72.lowest_clear, r72.lowest_clear_kind, r72.cves, r72.not_listed], ["unparsed", null, null, 2, 0]);
});

test(`(+) over ${CAP} rules: every row unparsed (no_data_in_window and enumerated_only included), cves every CVE, not_listed 0`, () => {
  const rows = buildSafeVersionTable(fortios(CAP, { knownTrains: ["9.9"] }));
  assert.deepEqual(row(rows, "9.9").status, "unparsed");
  for (const r of rows) {
    assert.deepEqual([r.train, r.status, r.lowest_clear, r.lowest_clear_kind, r.cves, r.not_listed], [r.train, "unparsed", null, null, 2, 0]);
  }
});

test(`(+) over ${CAP} rules: unmapped and pattern_not_set keep their precedence, with every CVE counted`, () => {
  const unmapped = buildSafeVersionTable(fortios(CAP, { unmappedCount: 1 }));
  const noPattern = buildSafeVersionTable(fortios(CAP, { product: { id: "fortios", vendor: "Fortinet", versionPattern: null } }));
  for (const [rows, status] of [
    [unmapped, "unmapped"],
    [noPattern, "pattern_not_set"],
  ] as const) {
    assert.ok(rows.length > 1);
    for (const r of rows) assert.deepEqual([r.status, r.lowest_clear, r.cves, r.not_listed], [status, null, 2, 0], `train ${r.train}`);
  }
});

test(`(+) over ${CAP} rules no rule is examined per train: no ruleCause call, also for 1,500 statements in distinct trains`, () => {
  const before = ruleCauseCallCount();
  buildSafeVersionTable(fortios(CAP));
  assert.equal(ruleCauseCallCount() - before, 0);
  // The shape that passed the CPU limit: SonicWall "0 .. <= X" statements, one train each. Work is bounded by the
  // ruleCause count, not a timer.
  const versions: CnaVersion[] = Array.from({ length: 1500 }, (_, i) => ({ version: "0", lessThanOrEqual: `${i + 1}.0.1.${i + 5}`, status: "affected", versionType: "custom" }));
  const sonic = normalizeEntry({ vendor: "SonicWall", product: "SonicOS", defaultStatus: "unaffected", versions }, { filedByVendor: true });
  const sonicBefore = ruleCauseCallCount();
  const rows = buildSafeVersionTable({
    product: { id: "sonicos", vendor: "SonicWall", versionPattern: String.raw`^\d+\.\d+\.\d+(\.\d+)?(-\d+)?$` },
    cves: [{ id: "CVE-2026-0003", entries: [sonic] }],
    unmappedCount: 0,
    asOf: "2026-12-21",
    coverage: COV,
  });
  assert.equal(ruleCauseCallCount() - sonicBefore, 0);
  assert.equal(rows.length, 1500);
  assert.ok(rows.every((r) => r.status === "unparsed" && r.lowest_clear === null));
});

// Work budget (panel, 2026-12-21; C4 of the review): rules alone do not bound check(), which runs evaluate() per
// probe x CVE x 2 platforms x qualifier probes, and a record can give each rule its own qualifier (SonicWall prose).
// Over 20,000 units (probes x 2 x qualifier probes x rules, summed over the build's trains) the product takes the
// rule cap's rows, whatever the train order.
// k CVEs in train t, each "t.0 to before t.5" (optionally with qualifier Q<i % q>) and an unaffected t.<6 + i % 90>
// (two digits, so the FortiOS pattern admits it).
const inTrain = (t: string, k: number, q = 0): SafeVersionInput["cves"] =>
  Array.from({ length: k }, (_, i) => ({
    id: `CVE-2026-${t.replace(".", "")}${String(i).padStart(3, "0")}`,
    entries: [entry([lt(`${t}.0`, `${t}.5`, q ? { qualifier: `Q${i % q}` } : {}), { ...ex(`${t}.${6 + (i % 90)}`), status: "unaffected" }])],
  }));

test("(+) work budget: 300 rules in one train, with 0 or 3 qualifiers, give the rule cap's rows (unparsed, every CVE, not_listed 0)", () => {
  for (const q of [0, 3]) {
    const rows = buildSafeVersionTable(fortios(0, { cves: inTrain("7.2", 150, q) }));
    assert.deepEqual(
      rows.map((r) => [r.train, r.status, r.lowest_clear, r.lowest_clear_kind, r.cves, r.not_listed]),
      [["7.2", "unparsed", null, null, 150, 0]],
      `q=${q}`,
    );
  }
});

test("(+) work budget: qualifiers alone push a build over it (C4 shape); under it the work is counted and the row keeps its version", () => {
  // 35 CVEs (70 rules) in one train: without qualifiers the check is under the budget; with 3 qualifiers the
  // qualifier probes (3 + 2) multiply the same check past it. Dropping that factor from the cost would fail this.
  const work0 = checkWorkCount();
  const over0 = overBudgetBuildCount();
  const plain = buildSafeVersionTable(fortios(0, { cves: inTrain("7.2", 35) }));
  const plainWork = checkWorkCount() - work0;
  assert.deepEqual([row(plain, "7.2").status, row(plain, "7.2").lowest_clear], ["clear_from", "7.2.5"]);
  assert.ok(plainWork > 0 && plainWork <= MAX_SAFE_VERSION_WORK, `work ${plainWork}`);
  assert.equal(overBudgetBuildCount() - over0, 0);
  const work1 = checkWorkCount();
  const qualified = buildSafeVersionTable(fortios(0, { cves: inTrain("7.2", 35, 3) }));
  assert.equal(overBudgetBuildCount() - over0, 1);
  assert.equal(checkWorkCount() - work1, 0, "the over-budget check runs no evaluate loop");
  assert.deepEqual(
    qualified.map((r) => [r.train, r.status, r.lowest_clear, r.lowest_clear_kind, r.cves, r.not_listed]),
    [["7.2", "unparsed", null, null, 35, 0]],
  );
});

test("(+) work budget: a train checked before the budget runs out is capped too, so rows do not depend on train order", () => {
  // Each train alone is under the budget and gets its version; together they pass it.
  assert.equal(row(buildSafeVersionTable(fortios(0, { cves: inTrain("7.0", 35) })), "7.0").status, "clear_from");
  assert.equal(row(buildSafeVersionTable(fortios(0, { cves: inTrain("7.2", 35) })), "7.2").status, "clear_from");
  const both = buildSafeVersionTable(fortios(0, { cves: [...inTrain("7.0", 35), ...inTrain("7.2", 35)] }));
  assert.deepEqual(
    both.map((r) => [r.train, r.status, r.lowest_clear, r.cves, r.not_listed]),
    [
      ["7.0", "unparsed", null, 70, 0],
      ["7.2", "unparsed", null, 70, 0],
    ],
  );
});

// The cap counts a CVE whose `entries` is not an array, and an entry whose `rules` is not an array, as one rule each.
test("(+) cap count: a malformed entries or rules value counts as 1 rule (299 + 1 = 300 builds; 299 + 2 = 301 is capped)", () => {
  const pad = (n: number): SafeVersionInput["cves"][number] => ({ id: "CVE-2026-0002", entries: [entry(Array.from({ length: n }, (_, i) => ex(`6.${Math.floor(i / 90)}.${i % 90}`)))] });
  const badRules = { id: "CVE-2026-0004", entries: [{ ...entry([]), rules: "x" as unknown as Rule[] }] };
  const badEntries = { id: "CVE-2026-0005", entries: "x" as unknown as NormalizedEntry[] };
  const fix = { id: "CVE-2026-0001", entries: [entry([lt("7.2.0", "7.2.5")])] };
  // 1 (fix) + 298 + 1 (bad rules) = 300: not capped. The bad entry makes every row unparsed, but only the two CVEs that
  // name a train count in `cves` (the capped shape would count all 3, with not_listed 0).
  const at = buildSafeVersionTable(fortios(0, { cves: [fix, pad(298), badRules] }));
  for (const r of at) assert.deepEqual([r.status, r.cves, r.not_listed], ["unparsed", 2, 1], `train ${r.train}`);
  // 1 + 298 + 1 + 1 (bad entries) = 301: capped.
  const over = buildSafeVersionTable(fortios(0, { cves: [fix, pad(298), badRules, badEntries] }));
  assert.ok(over.length > 1);
  for (const r of over) assert.deepEqual([r.status, r.lowest_clear, r.cves, r.not_listed], ["unparsed", null, 4, 0], `train ${r.train}`);
});

test("(+) a range rule whose prefix or softPrefix is not a string makes the train unparsed, not a thrown error", () => {
  const malformed: Rule[] = [
    { kind: "range", status: "affected", hi: "7.2.5", hiInclusive: false, prefix: 7 as unknown as string, parser: "generic:range", raw: {} },
    lt("7.2.0", "7.2.5", { softPrefix: 7 as unknown as string }),
    lt("7.2.0", "7.2.5", { prefix: ["7", "2"] as unknown as string }),
  ];
  for (const bad of malformed) {
    const inp: SafeVersionInput = { ...fortios(0), cves: [{ id: "CVE-2026-0001", entries: [entry([lt("7.2.0", "7.2.3"), bad])] }] };
    let rows: SafeVersionRow[] = [];
    assert.doesNotThrow(() => {
      rows = buildSafeVersionTable(inp);
    }, JSON.stringify(bad));
    assert.equal(row(rows, "7.2").status, "unparsed", JSON.stringify(bad));
    assert.equal(row(rows, "7.2").lowest_clear, null);
  }
});
