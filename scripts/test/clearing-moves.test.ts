// U7.3g PR 2: clearing-move diff module (spec §3 "Clearing move", shared with U7.3b).
// Written against the spec, not the code: builders cover every move kind and every "not a move" case.
// Zero vendored fixtures (D-72).
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type CatalogProductMeta,
  type DiffCve,
  type DiffEntry,
  type DiffRule,
  type DiffState,
  diffStates,
  hashMoves,
  type SafeVersionRow,
  type VersionExamples,
} from "../clearing-moves.ts";

// A catalog-style pattern the matcher compiles (three `\d+` exceed its backtracking cap and read as unverified).
const PAT = "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}$";
const CVE = "CVE-2026-10001";
const VENDOR = "acme";
const PRODUCT = "acme-gw";

function rule(over: Partial<DiffRule> = {}): DiffRule {
  return {
    kind: "range",
    status: "affected",
    lo: "7.0.0",
    hi: "7.0.5",
    hiInclusive: false,
    parser: "generic:range",
    raw: { version: "7.0.0", upper: "7.0.5" },
    ...over,
  };
}

function entry(over: Partial<DiffEntry> = {}): DiffEntry {
  return {
    product: PRODUCT,
    default_status: "unaffected",
    platforms: [],
    rules: [rule()],
    has_unparsed: false,
    exact_only: false,
    ...over,
  };
}

function cve(over: Partial<DiffCve> = {}): DiffCve {
  return {
    id: CVE,
    state: "published",
    entries: [entry()],
    ...over,
  };
}

function meta(over: Partial<CatalogProductMeta> = {}): CatalogProductMeta {
  return {
    vendor: VENDOR,
    slug: PRODUCT,
    profile: "generic",
    version_pattern: PAT,
    version_hint: "e.g. 7.0.1",
    ...over,
  };
}

function state(over: { cves?: DiffCve[]; safeVersions?: SafeVersionRow[]; catalog?: CatalogProductMeta[] } = {}): DiffState {
  return {
    vendors: { [VENDOR]: { vendor: VENDOR, cves: over.cves ?? [cve()] } },
    safeVersions: over.safeVersions ?? [],
    catalog: over.catalog ?? [meta()],
  };
}

const EXAMPLES: VersionExamples = { [PRODUCT]: ["7.0.0", "7.0.2", "7.0.5", "7.0.9"] };

function mustOk(r: ReturnType<typeof diffStates>) {
  assert.equal(r.ok, true, r.ok ? "" : `expected ok, got: ${r.reason}`);
  return r;
}

test("CM1 verdict-clear: affected -> not_affected on a boundary version", () => {
  const oldS = state({ cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.0.5", hiInclusive: true })] })] })] });
  const newS = state({ cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.0.5", hiInclusive: false })] })] })] });
  const r = mustOk(diffStates(oldS, newS, {}));
  assert.equal(r.moves.length, 1);
  assert.equal(r.moves[0].kind, "verdict-clear");
  assert.equal(r.moves[0].cve, CVE);
  assert.equal(r.moves[0].product, PRODUCT);
  assert.equal(r.moves[0].version, "7.0.5");
  assert.equal(r.moves[0].from, "affected");
  assert.equal(r.moves[0].to, "not_affected");
});

test("CM2 verdict-clear: unverified -> not_listed when has_unparsed is cleared", () => {
  const oldS = state({
    cves: [cve({ entries: [entry({ default_status: "unknown", has_unparsed: true, rules: [rule({ kind: "unparsed", status: "unknown" })] })] })],
  });
  const newS = state({
    cves: [cve({ entries: [entry({ default_status: "unknown", has_unparsed: false, rules: [rule({ lo: "8.0.0", hi: "8.0.2" })] })] })],
  });
  const r = mustOk(diffStates(oldS, newS, { [PRODUCT]: ["7.0.2"] }));
  assert.equal(r.moves.length, 1);
  assert.equal(r.moves[0].kind, "verdict-clear");
  assert.equal(r.moves[0].from, "unverified");
  assert.equal(r.moves[0].to, "not_listed");
});

test("CM3 verdict-clear: affected -> not_listed on a version_examples spelling", () => {
  const oldS = state({ cves: [cve({ entries: [entry({ default_status: "unknown", rules: [rule({ lo: "7.0.0", hi: "7.1.0" })] })] })] });
  const newS = state({ cves: [cve({ entries: [entry({ default_status: "unknown", rules: [rule({ lo: "8.0.0", hi: "8.1.0" })] })] })] });
  const r = mustOk(diffStates(oldS, newS, EXAMPLES));
  assert.equal(r.moves.length, 1);
  assert.equal(r.moves[0].kind, "verdict-clear");
  assert.equal(r.moves[0].from, "affected");
  assert.equal(r.moves[0].to, "not_listed");
});

test("CM4 pattern-clear: widened version_pattern newly admits example to a clear verdict (no double count)", () => {
  const oldS = state({
    catalog: [meta({ version_pattern: "^7\\.0\\.\\d+$" })],
    cves: [cve({ entries: [entry({ default_status: "unknown", rules: [rule({ lo: "7.0.0", hi: "7.0.5" })] })] })],
  });
  const newS = state({
    catalog: [meta({ version_pattern: "^7\\.\\d+\\.\\d+$" })],
    cves: [cve({ entries: [entry({ default_status: "unknown", rules: [rule({ lo: "7.0.0", hi: "7.0.5" })] })] })],
  });
  const r = mustOk(diffStates(oldS, newS, { [PRODUCT]: ["7.1.0"] }));
  assert.equal(r.moves.length, 1);
  assert.equal(r.moves[0].kind, "pattern-clear");
  assert.equal(r.moves[0].version, "7.1.0");
  assert.equal(r.moves[0].to, "not_listed");
});

test("CM5 pattern-clear: pattern or hint change with no testable examples counts one move per entry of that product", () => {
  const cves = [cve({ id: "CVE-2026-10001" }), cve({ id: "CVE-2026-10002" })];
  const oldS = state({ cves, catalog: [meta({ version_hint: "old hint" })] });
  const newS = state({ cves, catalog: [meta({ version_hint: "new hint" })] });
  const r = mustOk(diffStates(oldS, newS, {}));
  assert.equal(r.moves.length, 2);
  assert.deepEqual(
    r.moves.map((m) => m.kind),
    ["pattern-clear", "pattern-clear"],
  );
  assert.deepEqual(
    r.moves.map((m) => m.cve),
    ["CVE-2026-10001", "CVE-2026-10002"],
  );
});

test("CM6 pattern-clear: widened pattern admitting only an affected spelling is not a clearing move", () => {
  const oldS = state({
    catalog: [meta({ version_pattern: "^7\\.0\\.\\d+$" })],
    cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.2.0" })] })] })],
  });
  const newS = state({
    catalog: [meta({ version_pattern: "^7\\.\\d+\\.\\d+$" })],
    cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.2.0" })] })] })],
  });
  const r = mustOk(diffStates(oldS, newS, { [PRODUCT]: ["7.1.0"] }));
  assert.equal(r.moves.length, 0);
});

test("CM7 entry-removed: entry dropped or CVE deleted without withdrawn state", () => {
  const oldS = state({ cves: [cve({ id: "CVE-2026-10001" }), cve({ id: "CVE-2026-10002" })] });
  const newS = state({ cves: [cve({ id: "CVE-2026-10001", entries: [] })] });
  const r = mustOk(diffStates(oldS, newS, {}));
  assert.equal(r.moves.length, 2);
  assert.deepEqual(
    r.moves.map((m) => [m.kind, m.cve]),
    [
      ["entry-removed", "CVE-2026-10001"],
      ["entry-removed", "CVE-2026-10002"],
    ],
  );
});

test("CM8 not a move: CVE marked withdrawn with entries removed", () => {
  const oldS = state({ cves: [cve({ state: "published" })] });
  const newS = state({ cves: [cve({ state: "withdrawn", entries: [] })] });
  const r = mustOk(diffStates(oldS, newS, EXAMPLES));
  assert.equal(r.moves.length, 0);
});

test("CM9 lowest-clear-added: null or absent row gains a lowest_clear", () => {
  const oldS = state({ safeVersions: [{ product: PRODUCT, train: "7.0", lowest_clear: null }] });
  const newS = state({
    safeVersions: [
      { product: PRODUCT, train: "7.0", lowest_clear: "7.0.5" },
      { product: PRODUCT, train: "7.2", lowest_clear: "7.2.1" },
    ],
  });
  const r = mustOk(diffStates(oldS, newS, {}));
  assert.equal(r.moves.length, 2);
  assert.deepEqual(
    r.moves.map((m) => [m.kind, m.train, m.to]),
    [
      ["lowest-clear-added", "7.0", "7.0.5"],
      ["lowest-clear-added", "7.2", "7.2.1"],
    ],
  );
});

test("CM10 lowest-clear-lowered: decreased or unorderable change flags; raised or removed does not", () => {
  const oldS = state({
    safeVersions: [
      { product: PRODUCT, train: "7.0", lowest_clear: "7.0.5" },
      { product: PRODUCT, train: "7.2", lowest_clear: "7.2.1" },
      { product: PRODUCT, train: "7.4", lowest_clear: "7.4.3" },
      { product: PRODUCT, train: "7.6", lowest_clear: "7.6R2" },
    ],
  });
  const newS = state({
    safeVersions: [
      { product: PRODUCT, train: "7.0", lowest_clear: "7.0.3" }, // lowered -> move
      { product: PRODUCT, train: "7.2", lowest_clear: "7.2.5" }, // raised -> not a move
      { product: PRODUCT, train: "7.4", lowest_clear: null }, // removed -> not a move
      { product: PRODUCT, train: "7.6", lowest_clear: "7.6R1" }, // unorderable changed -> fail closed move
    ],
  });
  const r = mustOk(diffStates(oldS, newS, {}));
  assert.deepEqual(
    r.moves.map((m) => [m.kind, m.train, m.from, m.to]),
    [
      ["lowest-clear-lowered", "7.0", "7.0.5", "7.0.3"],
      ["lowest-clear-lowered", "7.6", "7.6R2", "7.6R1"],
    ],
  );
});

test("CM11 untestable-entry-cleared: entry with no testable version newly yields a non-unverified outcome", () => {
  const oldS = state({
    cves: [cve({ entries: [entry({ rules: [{ kind: "unspecified", status: "unknown", parser: "generic", raw: {} }] })] })],
  });
  const newS = state({
    cves: [cve({ entries: [entry({ rules: [{ kind: "all", status: "unaffected", parser: "generic", raw: {} }] })] })],
  });
  const r = mustOk(diffStates(oldS, newS, {}));
  assert.equal(r.moves.length, 1);
  assert.equal(r.moves[0].kind, "untestable-entry-cleared");
  // affected -> clear with no testable version is also a clearing move (spec bullet 1, no version to run it on)
  const oldAll = state({ cves: [cve({ entries: [entry({ rules: [{ kind: "all", status: "affected", parser: "generic", raw: {} }] })] })] });
  const r2 = mustOk(diffStates(oldAll, newS, {}));
  assert.deepEqual(
    r2.moves.map((m) => [m.kind, m.from, m.to]),
    [["untestable-entry-cleared", "affected", "not_affected"]],
  );
});

test("CM12 not a move: NV re-normalisation byte change with identical verdicts", () => {
  const oldS = state({
    cves: [cve({ entries: [entry({ rules: [rule({ parser: "nv9:range", raw: { version: "7.0.0", upper: "7.0.5" } })] })] })],
  });
  const newS = state({
    cves: [cve({ entries: [entry({ rules: [rule({ parser: "nv10:range", raw: { version: " 7.0.0 ", upper: "7.0.5 " } })] })] })],
  });
  const r = mustOk(diffStates(oldS, newS, EXAMPLES));
  assert.equal(r.moves.length, 0);
  assert.equal(r.hash, hashMoves([]));
});

test("CM13 not a move: unverified -> unverified (testable and untestable)", () => {
  const oldTest = state({ cves: [cve({ entries: [entry({ has_unparsed: true, rules: [rule({ kind: "unparsed", status: "unknown" })] })] })] });
  const newTest = state({
    cves: [cve({ entries: [entry({ has_unparsed: true, rules: [rule({ kind: "unspecified", status: "unknown" })] })] })],
  });
  assert.equal(mustOk(diffStates(oldTest, newTest, EXAMPLES)).moves.length, 0);
  assert.equal(mustOk(diffStates(oldTest, newTest, {})).moves.length, 0);
});

test("CM14 not a move: moves toward affected or unverified", () => {
  const oldS = state({ cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.0.2" })] })] })] });
  const newS = state({ cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.0.9" })] })] })] });
  assert.equal(mustOk(diffStates(oldS, newS, EXAMPLES)).moves.length, 0);
  const newUnv = state({ cves: [cve({ entries: [entry({ has_unparsed: true, rules: [rule({ kind: "unparsed", status: "unknown" })] })] })] });
  assert.equal(mustOk(diffStates(oldS, newUnv, EXAMPLES)).moves.length, 0);
});

test("CM15 hashMoves is deterministic across input orderings and changes when a move changes", () => {
  const c1 = cve({ id: "CVE-2026-10001" });
  const c2 = cve({ id: "CVE-2026-10002" });
  const a = mustOk(diffStates(state({ cves: [c1, c2] }), state({ cves: [] }), {}));
  const b = mustOk(diffStates(state({ cves: [c2, c1] }), state({ cves: [] }), {}));
  assert.equal(a.moves.length, 2);
  assert.equal(a.hash, b.hash);
  assert.match(a.hash, /^[0-9a-f]{64}$/);
  assert.notEqual(a.hash, hashMoves(a.moves.slice(0, 1)));
});

test("CM16 limits cap: exceeding maxMs or maxRssBytes fails instead of passing", () => {
  const rRss = diffStates(state(), state(), EXAMPLES, { maxRssBytes: 1 });
  assert.equal(rRss.ok, false);
  if (!rRss.ok) assert.match(rRss.reason, /memory/i);
  const rMs = diffStates(state(), state(), EXAMPLES, { maxMs: -1 });
  assert.equal(rMs.ok, false);
  if (!rMs.ok) assert.match(rMs.reason, /time/i);
});
