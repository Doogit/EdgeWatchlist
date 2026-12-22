// U7.3g PR 2: clearing-move diff module (spec §3 "Clearing move", shared with U7.3b).
// Written against the spec, not the code: builders cover every move kind and every "not a move" case.
// Zero vendored fixtures (D-72).
import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeEntry } from "../../packages/matcher/src/normalize.ts";
import {
  type CatalogProductMeta,
  type DiffCve,
  type DiffEntry,
  type DiffLimits,
  type DiffRule,
  type DiffState,
  type DiffVendor,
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

function state(
  over: { cves?: DiffCve[]; unmapped?: DiffVendor["unmapped_products"]; vendors?: Record<string, DiffVendor>; safeVersions?: SafeVersionRow[]; catalog?: CatalogProductMeta[] } = {},
): DiffState {
  return {
    vendors: over.vendors ?? { [VENDOR]: { vendor: VENDOR, cves: over.cves ?? [cve()], unmapped_products: over.unmapped ?? [] } },
    safeVersions: over.safeVersions ?? [],
    catalog: over.catalog ?? [meta()],
  };
}

const K = `${VENDOR}/${PRODUCT}`;
const EXAMPLES: VersionExamples = { [K]: ["7.0.0", "7.0.2", "7.0.5", "7.0.9"] };
const LIMITS: DiffLimits = { maxMs: 60_000, maxRssBytes: 8 * 1024 ** 3 };
const run = (o: DiffState, n: DiffState, ex: VersionExamples = {}, limits: DiffLimits = LIMITS) => diffStates(o, n, ex, limits);
const sv = (train: string, lowest_clear: string | null, lowest_clear_kind: string | null = lowest_clear === null ? null : "first_fixed"): SafeVersionRow => ({
  product: PRODUCT,
  train,
  lowest_clear,
  lowest_clear_kind,
});

function mustOk(r: ReturnType<typeof diffStates>) {
  assert.equal(r.ok, true, r.ok ? "" : `expected ok, got: ${r.reason}`);
  return r;
}

test("CM1 verdict-clear: affected -> not_affected on a boundary version", () => {
  const oldS = state({ cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.0.5", hiInclusive: true })] })] })] });
  const newS = state({ cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.0.5", hiInclusive: false })] })] })] });
  const r = mustOk(run(oldS, newS, {}));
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
  const r = mustOk(run(oldS, newS, { [K]: ["7.0.2"] }));
  assert.equal(r.moves.length, 1);
  assert.equal(r.moves[0].kind, "verdict-clear");
  assert.equal(r.moves[0].from, "unverified");
  assert.equal(r.moves[0].to, "not_listed");
});

test("CM3 verdict-clear: affected -> not_listed on a version_examples spelling", () => {
  const oldS = state({ cves: [cve({ entries: [entry({ default_status: "unknown", rules: [rule({ lo: "7.0.0", hi: "7.1.0" })] })] })] });
  const newS = state({ cves: [cve({ entries: [entry({ default_status: "unknown", rules: [rule({ lo: "8.0.0", hi: "8.1.0" })] })] })] });
  const r = mustOk(run(oldS, newS, EXAMPLES));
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
  const r = mustOk(run(oldS, newS, { [K]: ["7.1.0"] }));
  assert.equal(r.moves.length, 1);
  assert.equal(r.moves[0].kind, "pattern-clear");
  assert.equal(r.moves[0].version, "7.1.0");
  assert.equal(r.moves[0].to, "not_listed");
});

test("CM5 pattern-clear: pattern or hint change with no testable examples counts one move per entry of that product", () => {
  const cves = [cve({ id: "CVE-2026-10001" }), cve({ id: "CVE-2026-10002" })];
  const oldS = state({ cves, catalog: [meta({ version_hint: "old hint" })] });
  const newS = state({ cves, catalog: [meta({ version_hint: "new hint" })] });
  const r = mustOk(run(oldS, newS, {}));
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

test("CM6 pattern-clear: a newly admitted spelling that is affected (7.1.0) is not a move; a newly admitted clear bound (7.2.0) is", () => {
  const oldS = state({
    catalog: [meta({ version_pattern: "^7\\.0\\.\\d+$" })],
    cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.2.0" })] })] })],
  });
  const newS = state({
    catalog: [meta({ version_pattern: "^7\\.\\d+\\.\\d+$" })],
    cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.2.0" })] })] })],
  });
  const r = mustOk(run(oldS, newS, { [K]: ["7.1.0"] }));
  // 7.2.1, just above the bound, is also newly admitted and clear (R2-S1).
  assert.deepEqual(r.moves.map((m) => [m.kind, m.version]), [["pattern-clear", "7.2.0"], ["pattern-clear", "7.2.1"]]);
});

test("CM7 entry-removed: entry dropped or CVE deleted without withdrawn state", () => {
  const oldS = state({ cves: [cve({ id: "CVE-2026-10001" }), cve({ id: "CVE-2026-10002" })] });
  const newS = state({ cves: [cve({ id: "CVE-2026-10001", entries: [] })] });
  const r = mustOk(run(oldS, newS, {}));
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
  const r = mustOk(run(oldS, newS, EXAMPLES));
  assert.equal(r.moves.length, 0);
});

test("CM9 lowest-clear-added: null or absent row gains a lowest_clear", () => {
  const oldS = state({ safeVersions: [sv("7.0", null)] });
  const newS = state({ safeVersions: [sv("7.0", "7.0.5"), sv("7.2", "7.2.1")] });
  const r = mustOk(run(oldS, newS, {}));
  assert.equal(r.moves.length, 2);
  assert.deepEqual(
    r.moves.map((m) => [m.kind, m.train, m.to]),
    [
      ["lowest-clear-added", "7.0", "first_fixed 7.0.5"],
      ["lowest-clear-added", "7.2", "first_fixed 7.2.1"],
    ],
  );
});

test("CM10 lowest-clear-lowered: decreased or unorderable change flags; raised or removed does not", () => {
  const oldS = state({
    safeVersions: [sv("7.0", "7.0.5"), sv("7.2", "7.2.1"), sv("7.4", "7.4.3"), sv("7.6", "7.6R2"), sv("7.8", "7.8.5", "later_than"), sv("7.9", "7.9.1")],
  });
  const newS = state({
    safeVersions: [
      sv("7.0", "7.0.3"), // lowered -> move
      sv("7.2", "7.2.5"), // raised -> not a move
      sv("7.4", null), // removed -> not a move
      sv("7.6", "7.6R1"), // unorderable changed -> fail closed move
      sv("7.8", "7.8.5", "first_fixed"), // later_than X -> first_fixed X newly calls X safe -> move
      sv("7.9", "7.9.1", "later_than"), // first_fixed X -> later_than X raises -> not a move
    ],
  });
  const r = mustOk(run(oldS, newS, {}));
  assert.deepEqual(
    r.moves.map((m) => [m.kind, m.train, m.from, m.to]),
    [
      ["lowest-clear-lowered", "7.0", "first_fixed 7.0.5", "first_fixed 7.0.3"],
      ["lowest-clear-lowered", "7.6", "first_fixed 7.6R2", "first_fixed 7.6R1"],
      ["lowest-clear-lowered", "7.8", "later_than 7.8.5", "first_fixed 7.8.5"],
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
  const r = mustOk(run(oldS, newS, {}));
  assert.equal(r.moves.length, 1);
  assert.equal(r.moves[0].kind, "untestable-entry-cleared");
  // affected -> clear with no testable version is also a clearing move (spec bullet 1, no version to run it on)
  const oldAll = state({ cves: [cve({ entries: [entry({ rules: [{ kind: "all", status: "affected", parser: "generic", raw: {} }] })] })] });
  const r2 = mustOk(run(oldAll, newS, {}));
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
  const r = mustOk(run(oldS, newS, EXAMPLES));
  assert.equal(r.moves.length, 0);
  assert.equal(r.hash, hashMoves([]));
});

test("CM13 not a move: unverified -> unverified (testable and untestable)", () => {
  const oldTest = state({ cves: [cve({ entries: [entry({ has_unparsed: true, rules: [rule({ kind: "unparsed", status: "unknown" })] })] })] });
  const newTest = state({
    cves: [cve({ entries: [entry({ has_unparsed: true, rules: [rule({ kind: "unspecified", status: "unknown" })] })] })],
  });
  assert.equal(mustOk(run(oldTest, newTest, EXAMPLES)).moves.length, 0);
  assert.equal(mustOk(run(oldTest, newTest, {})).moves.length, 0);
});

test("CM14 not a move: moves toward affected or unverified", () => {
  const oldS = state({ cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.0.2" })] })] })] });
  const newS = state({ cves: [cve({ entries: [entry({ rules: [rule({ lo: "7.0.0", hi: "7.0.9" })] })] })] });
  assert.equal(mustOk(run(oldS, newS, EXAMPLES)).moves.length, 0);
  const newUnv = state({ cves: [cve({ entries: [entry({ has_unparsed: true, rules: [rule({ kind: "unparsed", status: "unknown" })] })] })] });
  assert.equal(mustOk(run(oldS, newUnv, EXAMPLES)).moves.length, 0);
});

test("CM15 hashMoves is deterministic across input orderings and changes when a move changes", () => {
  const c1 = cve({ id: "CVE-2026-10001" });
  const c2 = cve({ id: "CVE-2026-10002" });
  const a = mustOk(run(state({ cves: [c1, c2] }), state({ cves: [] }), {}));
  const b = mustOk(run(state({ cves: [c2, c1] }), state({ cves: [] }), {}));
  assert.equal(a.moves.length, 2);
  assert.equal(a.hash, b.hash);
  assert.match(a.hash, /^[0-9a-f]{64}$/);
  assert.notEqual(a.hash, hashMoves(a.moves.slice(0, 1)));
});

test("CM16 limits cap: exceeding maxMs or maxRssBytes fails instead of passing", () => {
  const rRss = run(state(), state(), EXAMPLES, { ...LIMITS, maxRssBytes: 1 });
  assert.equal(rRss.ok, false);
  if (!rRss.ok) assert.match(rRss.reason, /memory/i);
  const rMs = run(state(), state(), EXAMPLES, { ...LIMITS, maxMs: 1e-9 });
  assert.equal(rMs.ok, false);
  if (!rMs.ok) assert.match(rMs.reason, /time/i);
});

test("CM17 a missing or non-finite limit fails the run (the cap is not optional)", () => {
  for (const limits of [{ maxMs: Number.NaN, maxRssBytes: 1e12 }, { maxMs: 1e6, maxRssBytes: Number.POSITIVE_INFINITY }, { maxMs: 0, maxRssBytes: 1e12 }, {}]) {
    const r = run(state(), state(), EXAMPLES, limits as DiffLimits);
    assert.equal(r.ok, false, JSON.stringify(limits));
    if (!r.ok) assert.match(r.reason, /limit/i);
  }
});

test("CM18 input not in the published shape fails the run instead of throwing", () => {
  const bad = (vendor: unknown) => ({ vendors: { [VENDOR]: vendor }, safeVersions: [], catalog: [meta()] }) as unknown as DiffState;
  const v = (cves: unknown, extra: object = {}) => bad({ vendor: VENDOR, cves, unmapped_products: [], ...extra });
  const cases: Array<[string, DiffState]> = [
    ["rules null", v([{ ...cve(), entries: [{ ...entry(), rules: null }] }])],
    ["rule null", v([{ ...cve(), entries: [{ ...entry(), rules: [null] }] }])],
    ["entries null", v([{ ...cve(), entries: null }])],
    ["entry null", v([{ ...cve(), entries: [null] }])],
    ["no cves", bad({ vendor: VENDOR, unmapped_products: [] })],
    ["no unmapped_products", bad({ vendor: VENDOR, cves: [] })],
    ["vendor field differs from its key", bad({ vendor: "other", cves: [], unmapped_products: [] })],
    ["catalog row null", { ...state(), catalog: [null] } as unknown as DiffState],
    ["lowest_clear a number", { ...state(), safeVersions: [{ ...sv("7.0", "7.0.5"), lowest_clear: 7 }] } as unknown as DiffState],
  ];
  for (const [name, s] of cases) {
    for (const r of [run(state(), s, EXAMPLES), run(s, state(), EXAMPLES)]) {
      assert.equal(r.ok, false, name);
      if (!r.ok) assert.match(r.reason, /form/i, name);
    }
  }
});

test("CM19 an unmapped CVE mapped to a product: its unverified items clear (D-13)", () => {
  const other = meta({ slug: "acme-ap" });
  const oldS = state({ cves: [cve({ entries: [] })], unmapped: [{ product_raw: "Acme GW", cves: [CVE] }], catalog: [meta(), other] });
  const newS = state({ catalog: [meta(), other] });
  const r = mustOk(run(oldS, newS, EXAMPLES));
  assert.deepEqual(
    r.moves.map((m) => [m.kind, m.product, m.from, m.to]),
    [
      ["verdict-clear", "acme-ap", "unverified", "not_shown"],
      ["verdict-clear", PRODUCT, "unverified", "not_affected"],
    ],
  );
  // Still unmapped in the new state: the clear verdict stays unverified, so nothing moves.
  const stillUnmapped = state({ unmapped: [{ product_raw: "Acme GW", cves: [CVE] }], catalog: [meta(), other] });
  assert.equal(mustOk(run(oldS, stillUnmapped, EXAMPLES)).moves.length, 0);
  // An unmapped string with no CVE list leaves every device of the vendor unverified; dropping it clears them.
  const unlisted = state({ unmapped: [{ product_raw: "Acme Box" }], catalog: [meta(), other] });
  assert.deepEqual(
    mustOk(run(unlisted, newS, EXAMPLES)).moves.map((m) => [m.kind, m.product]),
    [
      ["vendor-cleared", "acme-ap"],
      ["vendor-cleared", PRODUCT],
      ["verdict-clear", PRODUCT],
    ],
  );
});

test("CM20 a vendor file missing in the old state: its first publish clears; a new CVE in a present file does not", () => {
  const r = mustOk(run(state({ vendors: {} }), state(), EXAMPLES));
  assert.deepEqual(
    r.moves.map((m) => [m.kind, m.from]),
    [
      ["vendor-cleared", undefined],
      ["verdict-clear", "unverified"],
    ],
  );
  assert.equal(mustOk(run(state({ cves: [] }), state(), EXAMPLES)).moves.length, 0);
});

test("CM21 clears between or beyond the bounds are found (default status, range rewritten as exacts)", () => {
  const unaff = rule({ status: "unaffected", hiInclusive: true });
  const exact = (value: string, status = "affected"): DiffRule => ({ kind: "exact", status, value, parser: "generic", raw: { version: value } });
  const one = (e: Partial<DiffEntry>) => state({ cves: [cve({ entries: [entry(e)] })] });
  const a = mustOk(run(one({ default_status: "affected", rules: [unaff] }), one({ default_status: "unaffected", rules: [unaff] })));
  assert.deepEqual(a.moves.map((m) => [m.kind, m.from]), [["verdict-clear", "affected"]]);
  const a2 = mustOk(run(one({ default_status: "affected", rules: [exact("7.0.5", "unaffected")] }), one({ default_status: "unknown", rules: [exact("7.0.5", "unaffected")] })));
  assert.deepEqual(a2.moves.map((m) => [m.kind, m.from]), [["verdict-clear", "affected"]]);
  const a3 = mustOk(run(one({ rules: [rule({ hiInclusive: true })] }), one({ rules: [exact("7.0.0"), exact("7.0.5")] })));
  assert.deepEqual(a3.moves.map((m) => [m.kind, m.from, m.to]), [["verdict-clear", "affected", "not_affected"]]);
});

test("CM22 pattern change: no admitted example counts per entry; a newly admitted bound counts", () => {
  const narrow = [meta({ version_pattern: "^7\\.0\\.[0-4]$" })];
  const none = mustOk(run(state({ catalog: narrow }), state(), { [K]: ["v7"] }));
  assert.deepEqual(none.moves.map((m) => [m.kind, m.version]), [["pattern-clear", undefined]]);
  const bound = mustOk(run(state({ catalog: narrow }), state(), { [K]: ["7.0.1"] }));
  // Below the lowest bound (0.0.0) and just above the top one (7.0.6) are newly admitted and clear too (R2-S1, R2-S2).
  assert.deepEqual(
    bound.moves.map((m) => [m.kind, m.version, m.from, m.to]),
    ["0.0.0", "7.0.5", "7.0.6"].map((v) => ["pattern-clear", v, "unverified", "not_affected"]),
  );
});

test("CM23 not a move: CVE moved to another vendor's new entry, untestable entry with no new pattern, one platform's entry cleared", () => {
  const beta: DiffVendor = { vendor: "beta", cves: [], unmapped_products: [] };
  const betaMeta = meta({ vendor: "beta", slug: "beta-x" });
  const oldS = state({ vendors: { [VENDOR]: { vendor: VENDOR, cves: [cve()], unmapped_products: [] }, beta }, catalog: [meta(), betaMeta] });
  const moved = { ...beta, cves: [cve({ entries: [entry({ product: "beta-x" })] })] };
  const newS = state({ vendors: { [VENDOR]: { vendor: VENDOR, cves: [], unmapped_products: [] }, beta: moved }, catalog: [meta(), betaMeta] });
  assert.deepEqual(mustOk(run(oldS, newS, EXAMPLES)).moves.map((m) => [m.kind, m.vendor]), [["entry-removed", VENDOR]]);
  const unspec: DiffRule = { kind: "unspecified", status: "unknown", parser: "generic", raw: {} };
  const all: DiffRule = { kind: "all", status: "unaffected", parser: "generic", raw: {} };
  const untested = mustOk(
    run(state({ cves: [cve({ entries: [entry({ rules: [unspec] })] })] }), state({ cves: [cve({ entries: [entry({ rules: [all] })] })], catalog: [meta({ version_pattern: null })] })),
  );
  // A null new pattern makes every answer unverified: nothing clears, so neither kind counts.
  assert.deepEqual(untested.moves, []);
  // The CLI and the web page pass no platform, so the most serious entry decides: one platform's clear is not seen.
  const split = (bStatus: string) =>
    state({ cves: [cve({ entries: [entry({ platforms: ["A"] }), entry({ platforms: ["B"], rules: [rule({ status: bStatus })] })] })] });
  assert.equal(mustOk(run(split("affected"), split("unaffected"), EXAMPLES)).moves.length, 0);
});

// Review round 2 (R2-*). Inputs from the reviewer's probes, built with the builders above.
const one = (e: Partial<DiffEntry>, catalog: CatalogProductMeta[] = [meta()]) => state({ cves: [cve({ entries: [entry(e)] })], catalog });
const moveRows = (r: ReturnType<typeof diffStates>) => mustOk(r).moves.map((m) => [m.kind, m.version, m.from, m.to]);

test("CM24 R2-S1 a widened pattern that clears just above an inclusive upper bound counts", () => {
  const inclusive = { rules: [rule({ hiInclusive: true })] };
  const r = run(one(inclusive, [meta({ version_pattern: "^7\\.0\\.[0-5]$" })]), one(inclusive), { [K]: ["7.0.1"] });
  assert.deepEqual(
    moveRows(r).filter((m) => m[1] === "7.0.6"),
    [["pattern-clear", "7.0.6", "unverified", "not_affected"]],
  );
});

test("CM25 R2-S2 a new lower bound that clears versions below it counts (with and without examples)", () => {
  const oldS = one({ rules: [rule({ lo: undefined })] });
  const newS = one({ rules: [rule()] });
  for (const ex of [{}, { [K]: ["7.0.1"] }] as VersionExamples[]) {
    assert.deepEqual(
      moveRows(run(oldS, newS, ex)).map((m) => [m[0], m[2], m[3]]),
      [["verdict-clear", "affected", "not_affected"]],
      JSON.stringify(ex),
    );
  }
});

test("CM26 R2-S3 an all/unspecified entry whose examples the pattern does not admit is still tested", () => {
  const QTS = "^QTS 5\\.2\\.(?:0\\.(?:28[5-9]|29\\d)\\d|[1-9]\\d?\\.\\d{4})(?: build \\d{8})?$";
  const all = (status: string): DiffRule => ({ kind: "all", status, parser: "generic", raw: {} });
  const unspec: DiffRule = { kind: "unspecified", status: "unknown", parser: "generic", raw: {} };
  const qts = (r: DiffRule) => one({ default_status: "unknown", rules: [r] }, [meta({ version_pattern: QTS })]);
  const ex = { [K]: ["5.2.0", "4.3.4"] };
  assert.deepEqual(moveRows(run(qts(all("affected")), qts(all("unaffected")), ex)), [["untestable-entry-cleared", undefined, "affected", "not_affected"]]);
  assert.deepEqual(moveRows(run(qts(unspec), qts(all("unaffected")), ex)), [["untestable-entry-cleared", undefined, "unverified", "not_affected"]]);
});

test("CM27 R2-N1 an unknown lowest_clear_kind on a changed version counts", () => {
  const r = mustOk(run(state({ safeVersions: [sv("7.0", "7.0.5")] }), state({ safeVersions: [sv("7.0", "7.0.6", "weird")] })));
  assert.deepEqual(r.moves.map((m) => [m.kind, m.train]), [["lowest-clear-lowered", "7.0"]]);
});

test("CM28 R2-N3 a default that leaves affected names the verdict it shows, not the entry default", () => {
  const exact: DiffRule = { kind: "exact", status: "unaffected", value: "7.0.5", parser: "generic", raw: { version: "7.0.5" } };
  const only = [meta({ version_pattern: "^7\\.0\\.5$" })];
  const r = run(one({ default_status: "affected", rules: [exact] }, only), one({ default_status: "unknown", rules: [exact] }, only));
  assert.deepEqual(moveRows(r), [["verdict-clear", undefined, "affected", "not_listed"]]);
});

test("CM29 R2-N2 a vendor file the CLI reads as invalid (duplicate or malformed CVE id) fails the run", () => {
  const vendorWith = (cves: DiffCve[], unmapped: DiffVendor["unmapped_products"] = []) => state({ cves, unmapped });
  const cases: Array<[string, DiffState]> = [
    ["duplicate CVE id", vendorWith([cve(), cve()])],
    ["CVE id not in CVE form", vendorWith([cve({ id: "CVE-26-1" })])],
    ["unmapped CVE id not in CVE form", vendorWith([cve()], [{ product_raw: "X", cves: ["not-a-cve"] }])],
  ];
  for (const [name, s] of cases) {
    for (const r of [run(state(), s, EXAMPLES), run(s, state(), EXAMPLES)]) {
      assert.equal(r.ok, false, name);
      if (!r.ok) assert.match(r.reason, /form/i, name);
    }
  }
});

test("CM30 R2-M1 the time cap holds inside one key (thousands of rules, small cap)", () => {
  const many = Array.from({ length: 1000 }, (_, i): DiffRule => ({ kind: "exact", status: "affected", value: `${(i % 90) + 1}.${Math.floor(i / 90) % 90}.0`, parser: "generic", raw: {} }));
  const s = one({ default_status: "unknown", rules: many });
  const t = performance.now();
  const r = run(s, s, {}, { ...LIMITS, maxMs: 200 });
  const wall = performance.now() - t;
  assert.equal(r.ok, false);
  if (!r.ok) assert.match(r.reason, /time/i);
  assert.ok(wall < 2000, `stopped after ${Math.round(wall)} ms, more than 10x the 200 ms cap`);
});

// Review round 3 (R3-*). Inputs from the reviewer's probes.
const kindFromTo = (r: ReturnType<typeof diffStates>) => moveRows(r).map((m) => [m[0], m[2], m[3]]);

test("CM32 R3-S1 a rule change is seen when the pattern admits none of the bound spellings (QTS, real qnap rules)", () => {
  const QTS = "^QTS 5\\.2\\.(?:0\\.(?:28[5-9]|29\\d)\\d|[1-9]\\d?\\.\\d{4})(?: build \\d{8})?$";
  const qts = (lessThan: string) => {
    const e = normalizeEntry({ vendor: "QNAP Systems Inc.", product: "QTS", defaultStatus: "unaffected", versions: [{ version: "5.2.0", lessThan, status: "affected", versionType: "custom" }] });
    return one({ rules: e.rules as unknown as DiffRule[] }, [meta({ profile: "qnap", version_pattern: QTS })]);
  };
  for (const ex of [{}, { [K]: ["5.2.0", "4.3.4"] }] as VersionExamples[])
    assert.deepEqual(kindFromTo(run(qts("5.2.4.3079 build 20250321"), qts("5.2.1.2930 build 20241025"), ex)), [["verdict-clear", "affected", "not_affected"]], JSON.stringify(ex));
});

test("CM33 R3-S2 a new lower bound clears versions below it under a pattern that rejects 0.0.0 (FortiPortal, ASA)", () => {
  const FORTI = "^[vV]?(?:7\\.0\\.(?:\\d|1[0-4])|7\\.[24]\\.(?:\\d|[1-9]\\d))$";
  const ASA = "^9\\.\\d{1,2}\\.\\d{1,2}(\\.\\d{1,3})?$";
  const cases: Array<[string, string, string, VersionExamples]> = [
    [FORTI, "7.2.0", "7.2.5", {}],
    [FORTI, "7.2.0", "7.2.5", { [K]: ["7.2.1"] }],
    [ASA, "9.18.0", "9.18.4", {}],
  ];
  for (const [pattern, lo, hi, ex] of cases) {
    const at = (r: DiffRule) => one({ rules: [r] }, [meta({ version_pattern: pattern })]);
    const r = run(at(rule({ lo: undefined, hi })), at(rule({ lo, hi })), ex);
    assert.deepEqual(kindFromTo(r), [["verdict-clear", "affected", "not_affected"]], `${lo} ${JSON.stringify(ex)}`);
  }
});

test("CM34 R3-N1 a default that leaves affected is not a move when the new entry is unreadable", () => {
  const ok = rule({ status: "unaffected" });
  const unparsed: DiffRule = { kind: "unparsed", status: "unknown", parser: "generic", raw: {} };
  const r = run(one({ default_status: "affected", rules: [ok] }), one({ default_status: "unknown", rules: [ok, unparsed], has_unparsed: true }));
  assert.deepEqual(moveRows(r), []);
});

// Review round 4 (R4-*). Inputs from the reviewer's probes.
test("CM35 R4-M1 the caps hold while one key's probes are built (20,000 rules on 63-character bounds)", () => {
  const bound = (i: number) => String(i).padStart(32, "1").split("").join(".");
  const many = Array.from({ length: 20_000 }, (_, i): DiffRule => ({ kind: "exact", status: "affected", value: bound(i), parser: "generic", raw: {} }));
  const s = one({ default_status: "unknown", rules: many }, [meta({ version_pattern: "^[\\d.]+$" })]);
  const t = performance.now();
  const r = run(s, s, {}, { ...LIMITS, maxMs: 200 });
  const wall = performance.now() - t;
  assert.equal(r.ok, false);
  assert.ok(wall < 2000, `stopped after ${Math.round(wall)} ms, more than 10x the 200 ms cap`);
});

test("CM36 R4-N1 the default-move skip reads the rules, not the fetched has_unparsed flag", () => {
  const exact: DiffRule = { kind: "exact", status: "unaffected", value: "7.0.5", parser: "generic", raw: { version: "7.0.5" } };
  const only = [meta({ version_pattern: "^7\\.0\\.5$" })];
  const r = run(one({ default_status: "affected", rules: [exact] }, only), one({ default_status: "unknown", rules: [exact], has_unparsed: true }, only));
  assert.deepEqual(moveRows(r), [["verdict-clear", undefined, "affected", "not_listed"]]);
});

// Review round 5 (R5-*). Inputs from the reviewer's probes; each asserts ok:false within 10x a 200 ms cap.
const stopsFast = (o: DiffState, n: DiffState) => {
  const t = performance.now();
  const r = run(o, n, {}, { ...LIMITS, maxMs: 200 });
  const wall = performance.now() - t;
  assert.equal(r.ok, false);
  assert.ok(wall < 2000, `stopped after ${Math.round(wall)} ms, more than 10x the 200 ms cap`);
};

test("CM37 R5-M1 the caps hold while the key set is built (one unmapped row with 50,000 CVEs, 48 products)", () => {
  const cves = Array.from({ length: 50_000 }, (_, i) => `CVE-2026-${String(10_000 + i)}`);
  const catalog = Array.from({ length: 48 }, (_, i) => meta({ slug: `acme-p${i}` }));
  const s = state({ cves: [], unmapped: [{ product_raw: "Acme Thing", cves }], catalog });
  stopsFast(s, s);
});

test("CM38 R5-M1 the caps hold in the safe-versions loop (20,000 rows, 20,000 catalog products)", () => {
  const catalog = Array.from({ length: 20_000 }, (_, i) => meta({ slug: `acme-p${i}` }));
  const rows = Array.from({ length: 20_000 }, (_, i): SafeVersionRow => ({ product: `other-${i}`, train: "7", lowest_clear: "7.0.1", lowest_clear_kind: "first_fixed" }));
  stopsFast(state({ catalog }), state({ catalog, safeVersions: rows }));
});

// Last: before the fix this input exhausts the heap and ends the process.
test("CM31 R2-M1 a 40 KB bound returns ok fast", () => {
  const big = Array(20_000).fill("1").join(".");
  const t = performance.now();
  const r = run(one({}), one({ rules: [rule({ hi: big })] }), {}, { ...LIMITS, maxMs: 10_000 });
  mustOk(r);
  assert.ok(performance.now() - t < 2000, `took ${Math.round(performance.now() - t)} ms`);
});
