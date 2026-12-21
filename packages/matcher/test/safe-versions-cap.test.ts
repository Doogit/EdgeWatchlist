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
import { buildSafeVersionTable, ruleCauseCallCount } from "../src/safe-versions.ts";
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

test(`(+) over ${CAP} rules no rule is examined per train: no ruleCause call, and 1,500 statements in distinct trains build in under 1 s`, () => {
  const before = ruleCauseCallCount();
  buildSafeVersionTable(fortios(CAP));
  assert.equal(ruleCauseCallCount() - before, 0);
  // The shape that passed the CPU limit: SonicWall "0 .. <= X" statements, one train each (about 5 s before the cap).
  const versions: CnaVersion[] = Array.from({ length: 1500 }, (_, i) => ({ version: "0", lessThanOrEqual: `${i + 1}.0.1.${i + 5}`, status: "affected", versionType: "custom" }));
  const sonic = normalizeEntry({ vendor: "SonicWall", product: "SonicOS", defaultStatus: "unaffected", versions }, { filedByVendor: true });
  const start = performance.now();
  const rows = buildSafeVersionTable({
    product: { id: "sonicos", vendor: "SonicWall", versionPattern: String.raw`^\d+\.\d+\.\d+(\.\d+)?(-\d+)?$` },
    cves: [{ id: "CVE-2026-0003", entries: [sonic] }],
    unmappedCount: 0,
    asOf: "2026-12-21",
    coverage: COV,
  });
  const ms = performance.now() - start;
  assert.equal(rows.length, 1500);
  assert.ok(rows.every((r) => r.status === "unparsed" && r.lowest_clear === null));
  assert.ok(ms < 1000, `buildSafeVersionTable took ${Math.round(ms)} ms`);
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
