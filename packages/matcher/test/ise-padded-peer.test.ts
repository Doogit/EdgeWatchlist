// Within-train rule and zero-padded releases: expected behaviour, written before the change (rule 2: never
// not_affected or not_listed by mistake).
//   Cisco's ISE records list a release padded with a zero ("3.3.0") beside its patches written on the short spelling
//   ("3.3 Patch 2"). A word where a peer has a number orders below every number, so "3.3 Patch 1" sorts below "3.3.0"
//   and was never between two listed releases: not_listed. A record that wrote "3.3" instead gave unverified. The
//   within-train rule (withinTrainSkip) also reads an affected exact release whose tokens end in numeric zeros past two
//   parts as its short spelling ("3.3.0" as "3.3": same rule, same qualifier, same trains), so the verdict no longer
//   depends on the spelling. The reason keeps the record's spelling. The short spelling never pairs with any
//   spelling of its own release, from the same row or another. Evaluation only: rules do not change (no NORMALIZER_VERSION bump).
// Labels: (+) asserts new behaviour and fails by assertion before the change; (-) behaviour that must not change,
// checked against the snapshot of origin/main (fixtures/nv7-matcher) as well as by status.
// Fixtures: the real CVE-2026-20180 ISE entry in fixtures/labelled-cves.json and short lists in its spellings, through
// the real normaliser, with the catalog version_pattern of the ISE product.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, NormalizedEntry, Verdict } from "../src/types.ts";
import { evaluate as evaluateBefore } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as normalizeBefore } from "./fixtures/nv7-matcher/normalize.ts";

const PRODUCT = "Cisco Identity Services Engine Software";
const catalog = JSON.parse(readFileSync(new URL("../../../catalog/vendors/cisco.json", import.meta.url), "utf8")) as { products: { name: string; version_pattern: string }[] };
const PATTERN = catalog.products.find((p) => p.name === PRODUCT)?.version_pattern ?? "";
assert.ok(PATTERN, "the ISE product has a version_pattern");
const ANY = "^.+$";

const records = JSON.parse(readFileSync(new URL("../fixtures/labelled-cves.json", import.meta.url), "utf8")) as { id: string; affected: CnaAffected[] }[];
const real = records.find((r) => r.id === "CVE-2026-20180")?.affected.find((e) => e.product === PRODUCT);
assert.ok(real, "CVE-2026-20180 has the ISE entry");

const ise = (values: string[], defaultStatus?: string): CnaAffected => ({
  vendor: "Cisco",
  product: PRODUCT,
  ...(defaultStatus ? { defaultStatus } : {}),
  versions: values.map((version) => ({ version, status: "affected", versionType: "custom" })),
});

const run = (entry: CnaAffected, version: string, versionPattern = PATTERN): { now: Verdict; before: Verdict } => ({
  now: evaluate([normalizeEntry(entry, { filedByVendor: true })], { version, versionPattern }),
  before: evaluateBefore([normalizeBefore(entry, { filedByVendor: true })], { version, versionPattern }),
});

const between = (lo: string, hi: string, v: string) => `the record lists ${lo} and ${hi} as affected but not ${v}, which falls between them; check the advisory`;

// Positive: unverified with the record's spelling in the reason. The snapshot was origin/main before this rule when
// these tests were written (Red: not_listed; the "(was ...)" in the names). A later refresh takes in this rule, so
// skipped now checks that src/ gives the same verdict as the snapshot; the src/ assertions are unchanged.
const skipped = (entry: CnaAffected, version: string, lo: string, hi: string) => {
  const { now, before } = run(entry, version);
  assert.deepEqual(now, before, `${version}: unchanged from origin/main`);
  assert.equal(now.status, "unverified", `${version}: ${now.reason}`);
  assert.equal(now.reason, between(lo, hi, version));
  assert.equal(now.rule?.kind, "exact");
  assert.equal(now.rule?.status, "affected");
  assert.equal(now.rule?.value, lo);
};

// Negative: same verdict as origin/main.
const unchanged = (entry: CnaAffected, version: string, status: Verdict["status"], versionPattern = PATTERN) => {
  const { now, before } = run(entry, version, versionPattern);
  assert.deepEqual(now, before, `${version}: unchanged from origin/main`);
  assert.equal(now.status, status, `${version}: ${now.reason}`);
};

// ---- Positive ----

test("(+) 3.3.0 and 3.3 Patch 2 listed: 3.3 Patch 1 is unverified (was not_listed)", () => {
  skipped(ise(["3.3.0", "3.3 Patch 2"], "unknown"), "3.3 Patch 1", "3.3.0", "3.3 Patch 2");
  skipped(ise(["3.3.0", "3.3 Patch 2"]), "3.3 Patch 1", "3.3.0", "3.3 Patch 2");
});

test("(+) 3.3.0 and 3.3.2 listed: 3.3 Patch 4 is unverified (was not_listed)", () => {
  skipped(ise(["3.3.0", "3.3.2"], "unknown"), "3.3 Patch 4", "3.3.0", "3.3.2");
});

test("(+) a release padded with two zeros reads as its short spelling too (3.3.0.0 and 3.3 Patch 2 bracket 3.3 Patch 1)", () => {
  skipped(ise(["3.3.0.0", "3.3 Patch 2"], "unknown"), "3.3 Patch 1", "3.3.0.0", "3.3 Patch 2");
});

test("(+) the real CVE-2026-20180 ISE entry with 3.3 Patch 1 left out: 3.3 Patch 1 is unverified (was not_listed)", () => {
  const e = { ...real, versions: (real.versions ?? []).filter((s) => s.version !== "3.3 Patch 1") };
  skipped(e, "3.3 Patch 1", "3.3.0", "3.3 Patch 2");
});

// ---- Negative ----

test("(-) versions outside the pair stay not_listed (3.3.0 and 3.3 Patch 2 listed)", () => {
  const e = ise(["3.3.0", "3.3 Patch 2"], "unknown");
  unchanged(e, "3.3 Patch 3", "not_listed");
  unchanged(e, "3.3 Patch 10", "not_listed");
  unchanged(e, "3.4 Patch 1", "not_listed");
  unchanged(e, "3.2 Patch 9", "not_listed");
  unchanged(e, "3.4.0", "not_listed");
});

test("(-) a listed release stays affected in either spelling", () => {
  const e = ise(["3.3.0", "3.3 Patch 2"], "unknown");
  unchanged(e, "3.3.0", "affected");
  unchanged(e, "3.3 Patch 2", "affected");
  unchanged(e, "3.3", "affected", ANY);
});

test("(-) the short spelling as the record writes it: 3.3 and 3.3 Patch 2 already bracket 3.3 Patch 1", () => {
  unchanged(ise(["3.3", "3.3 Patch 2"], "unknown"), "3.3 Patch 1", "unverified");
});

test("(-) a padded release alone pairs with nothing, not with its own short spelling", () => {
  const e = ise(["3.3.0"], "unknown");
  unchanged(e, "3.3 Patch 1", "not_listed");
  unchanged(e, "3.3 Patch 5", "not_listed");
});

test("(-) default unaffected decides before the within-train rule", () => {
  unchanged(ise(["3.3.0", "3.3 Patch 2"], "unaffected"), "3.3 Patch 1", "not_affected");
});

test("(-) default affected decides before the within-train rule", () => {
  unchanged(ise(["3.3.0", "3.3 Patch 2"], "affected"), "3.3 Patch 1", "affected");
});

test("(-) a release between two numeric peers keeps its reason (3.3.0 and 3.3.2 bracket 3.3.1)", () => {
  unchanged(ise(["3.3.0", "3.3.2"], "unknown"), "3.3.1", "unverified", ANY);
});

test("(-) padded releases of two trains make no wider train (6.4.0 and 6.6.0 do not bracket 6.5.1)", () => {
  unchanged(ise(["6.4.0", "6.6.0"], "unknown"), "6.5.1", "not_listed", ANY);
  unchanged(ise(["3.2.0", "3.3.0"], "unknown"), "3.2 Patch 9", "not_listed");
});

test("(-) the real CVE-2026-20180 ISE entry: every listed release affected, the next patch not_listed", () => {
  for (const { version } of real.versions ?? []) if (version !== undefined && new RegExp(PATTERN).test(version)) unchanged(real, version, "affected");
  unchanged(real, "3.3 Patch 8", "not_listed");
});

// ---- Review round 1 ----

test("(-) two rows of one release, in one spelling or two, pair with nothing (a release does not fall between itself)", () => {
  unchanged(ise(["3.3.0", "3.3.0"], "unknown"), "3.3 Patch 1", "not_listed");
  unchanged(ise(["3.3.0", "3.3.0.0"], "unknown"), "3.3 Patch 1", "not_listed");
  unchanged(ise(["3.3.0.0", "3.3.0"], "unknown"), "3.3 Patch 1", "not_listed");
  unchanged(ise(["3.3.0.0", "3.3.00"], "unknown"), "3.3 Patch 4", "not_listed");
  unchanged(ise(["3.3.0", "3.3.0"]), "3.3 Patch 1", "not_listed");
});

test("(+) a release listed twice still pairs with a later patch (3.3.0 twice and 3.3 Patch 2 bracket 3.3 Patch 1)", () => {
  skipped(ise(["3.3.0", "3.3.0", "3.3 Patch 2"], "unknown"), "3.3 Patch 1", "3.3.0", "3.3 Patch 2");
  skipped(ise(["3.3.0", "3.3.0.0", "3.3 Patch 2"], "unknown"), "3.3 Patch 1", "3.3.0", "3.3 Patch 2");
});

// Rules with qualifiers, as a published file holds them (the ISE records carry none).
const published = (rules: [string, string | undefined][]): NormalizedEntry => ({
  vendor: "Cisco",
  product: PRODUCT,
  defaultStatus: "unknown",
  profile: "cisco",
  rules: rules.map(([value, qualifier]) => ({ kind: "exact", status: "affected", value, ...(qualifier ? { qualifier } : {}), parser: "generic:exact", raw: { version: value } })),
});
const runPublished = (e: NormalizedEntry, version: string, qualifier?: string) => {
  const installed = { version, versionPattern: ANY, ...(qualifier ? { qualifier } : {}) };
  return { now: evaluate([e], installed), before: evaluateBefore([e], installed) };
};

test("(-) the short spelling keeps the release's qualifier: 3.3.0 on one platform and 3.3 Patch 2 on another do not pair", () => {
  const e = published([
    ["3.3.0", "CE"],
    ["3.3 Patch 2", "Plus"],
  ]);
  for (const q of [undefined, "CE", "Plus"]) {
    const { now, before } = runPublished(e, "3.3 Patch 1", q);
    assert.deepEqual(now, before, `qualifier ${q ?? "none"}: unchanged from origin/main`);
    assert.notEqual(now.status, "unverified", `qualifier ${q ?? "none"}: ${now.reason}`);
  }
});

test("(+) the short spelling keeps the release's qualifier: 3.3.0 and 3.3 Patch 2 on one platform bracket 3.3 Patch 1", () => {
  const e = published([
    ["3.3.0", "CE"],
    ["3.3 Patch 2", "CE"],
  ]);
  const { now, before } = runPublished(e, "3.3 Patch 1", "CE");
  // Red was before.status not_listed; the snapshot now holds this rule (see skipped above).
  assert.deepEqual(now, before, "unchanged from origin/main");
  assert.equal(now.status, "unverified", now.reason);
  assert.equal(now.reason, between("3.3.0", "3.3 Patch 2", "3.3 Patch 1"));
});

// A build-aware profile (QNAP) shows a pair's reason through showBuild; a plain padded value ("5.1.0") that is also
// read as its short spelling ("5.1") keeps the record's spelling there, with a build on the other peer shown as such.
test("(-) QNAP: a plain padded release in a pair keeps the record's spelling in the reason, as on origin/main", () => {
  const qnap = (values: string[]): CnaAffected => ({
    vendor: "QNAP",
    product: "Widget",
    defaultStatus: "unknown",
    versions: values.map((version) => ({ version, status: "affected", versionType: "custom" })),
  });
  for (const [values, hi] of [
    [["5.1.0", "5.1.3"], "5.1.3"],
    [["5.1.0", "5.1.3 build 4"], "5.1.3 build 4"],
  ] as const) {
    const e = qnap([...values]);
    const now = evaluate([normalizeEntry(e)], { version: "5.1.1", versionPattern: ANY });
    const before = evaluateBefore([normalizeBefore(e)], { version: "5.1.1", versionPattern: ANY });
    assert.deepEqual(now, before, `${hi}: unchanged from origin/main`);
    assert.equal(now.status, "unverified", now.reason);
    assert.equal(now.reason, between("5.1.0", hi, "5.1.1"));
  }
});

// Spellings the change does not read: a patch written on the padded spelling, and an installed padded spelling (which
// the ISE pattern rejects). Pinned as they are on origin/main.
test("(-) a padded patch spelling is not read as its short spelling (3.3.0 and 3.3.0 Patch 2 do not bracket 3.3 Patch 1)", () => {
  unchanged(ise(["3.3.0", "3.3.0 Patch 2"], "unknown"), "3.3 Patch 1", "not_listed", ANY);
  unchanged(ise(["3.3.0", "3.3 Patch 2"], "unknown"), "3.3.0 Patch 1", "not_listed", ANY);
  unchanged(ise(["3.3.0", "3.3 Patch 2"], "unknown"), "3.3.0 Patch 1", "unverified");
});
