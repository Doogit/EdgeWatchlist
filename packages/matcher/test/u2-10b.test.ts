// U2.10b: expected behaviour, written before the change (rule 2: never not_affected by mistake).
//   Part 1. D-26 (2026-12-09 dated line): a non-vendor exact-only record never clears other versions,
//           whatever its defaultStatus. Real records CVE-2025-34175 and CVE-2025-34172 (VulnCheck, pfSense CE
//           package versions, defaultStatus "unaffected") gave CE 2.8.1 and 2.7.2 not_affected.
//   Part 2. An exclusive range whose lower bound is at or above its upper bound (Ubiquiti writes one affected
//           version as version = lessThan, CVE-2025-23091) is not an empty range: it is unparsed, so every
//           version is unverified. CVE-2026-34908 (ordinary ranges, same filer) is the negative case.
//   Part 3. The pfSense clean must not drop a "-pN" patch level from an upper bound ("< 26.07.1-RELEASE-p2"
//           read as "< 26.07.1" calls 26.07.1 not_affected).
// Each test puts its positive assertions first, so it fails by assertion on the unchanged source; the
// negative cases (behaviour that must not change) follow in the same test.
// Fixtures: fixtures/u2-10b-cves.json (provenance in fixtures/u2-10b-cves.md).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compareVersions } from "../src/compare.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { profileFor } from "../src/profiles.ts";
import { evaluate } from "./any-version.ts";
import type { CnaAffected, CnaVersion, NormalizedEntry } from "../src/types.ts";

interface Fixture { id: string; assignerOrgId: string; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10b-cves.json", import.meta.url), "utf8"));
const record = (id: string): CnaAffected[] => {
  const f = fixtures.find((x) => x.id === id);
  assert.ok(f, `${id} is in the u2-10b fixtures`);
  return f.affected;
};

const D26 = { kind: "all", status: "unknown", parser: "d26:exact-only", raw: {} };
const REASON_A = /filed by someone other than the vendor/i;
const isD26 = (r: { parser: string }) => r.parser === "d26:exact-only";
const status = (e: NormalizedEntry, version: string) => evaluate([e], { version }).status;
const firstVersion = (a: CnaAffected): CnaVersion => {
  const v = a.versions?.[0];
  assert.ok(v, `${a.product} has a version statement`);
  return v;
};

// ---------------------------------------------------------------------------------------------------------
// Part 1. D-26 ignores defaultStatus.
// ---------------------------------------------------------------------------------------------------------

// [record, the one package version it lists]
const PF_RECORDS = [
  ["CVE-2025-34175", "7.0.8_2"],
  ["CVE-2025-34172", "0.63_10"],
] as const;

test("(+/-) D-26 ignores defaultStatus (CVE-2025-34175, CVE-2025-34172): filedByVendor false gives CE 2.8.1 and 2.7.2 unverified; true or omitted stays not_affected; a range record gets no catch-all", () => {
  // 1. filedByVendor false: other versions unverified with the D-26 reason; the listed version affected.
  for (const [id, pkg] of PF_RECORDS) {
    const e = normalizeEntry(record(id)[0], { filedByVendor: false });
    for (const v of ["2.8.1", "2.7.2"]) {
      const verdict = evaluate([e], { version: v });
      assert.equal(verdict.status, "unverified", `${id} ${v}`);
      assert.match(verdict.reason, REASON_A, `${id} ${v}`);
    }
    assert.equal(status(e, pkg), "affected", `${id} ${pkg}`);
    // Exactly one catch-all, last; the entry's own default is left as the filer wrote it.
    assert.equal(e.rules.filter(isD26).length, 1, id);
    assert.deepEqual(e.rules.at(-1), D26, id);
    assert.equal(e.defaultStatus, "unaffected", id);
  }

  // The premise: one exact-only entry each, product pfSense CE, defaultStatus unaffected.
  for (const [id, pkg] of PF_RECORDS) {
    const a = record(id);
    assert.equal(a.length, 1, id);
    assert.equal(a[0].defaultStatus, "unaffected", id);
    assert.equal(a[0].product, "pfSense CE", id);
    assert.deepEqual(normalizeEntry(a[0]).rules.map((r) => [r.kind, r.value]), [["exact", pkg]], id);
  }

  // 2. filedByVendor true: the vendor's own default stands. 3. omitted: direct callers unchanged.
  for (const [id, pkg] of PF_RECORDS) {
    for (const opts of [{ filedByVendor: true }, undefined]) {
      const e = normalizeEntry(record(id)[0], opts);
      assert.equal(e.rules.some(isD26), false, `${id} ${JSON.stringify(opts)}`);
      assert.equal(status(e, "2.8.1"), "not_affected", `${id} ${JSON.stringify(opts)}`);
      assert.equal(status(e, pkg), "affected", `${id} ${JSON.stringify(opts)}`);
    }
  }

  // 5. A non-vendor record with any range rule gets no catch-all. Real record: CVE-2026-34908 is all ranges.
  for (const a of record("CVE-2026-34908")) {
    const e = normalizeEntry(a, { filedByVendor: false });
    assert.equal(e.rules.some(isD26), false, a.product);
    assert.deepEqual(e, normalizeEntry(a), a.product);
  }
  // Synthetic: one exact plus one range, default unaffected.
  const mixed = normalizeEntry(
    {
      vendor: "Netgate",
      product: "pfSense CE",
      defaultStatus: "unaffected",
      versions: [
        { version: "2.8.1", status: "affected" },
        { version: "2.0.0", lessThan: "2.5.0", status: "affected" },
      ],
    },
    { filedByVendor: false },
  );
  assert.equal(mixed.rules.some(isD26), false);
  assert.equal(status(mixed, "2.7.2"), "not_affected");
  // 4. The existing D-26 tests (defaultStatus unknown, and affected left alone) are in test/exact-only.test.ts.
});

// ---------------------------------------------------------------------------------------------------------
// Part 2. Exclusive ranges with lo >= hi are not empty ranges.
// ---------------------------------------------------------------------------------------------------------

const UBNT_PROBES = ["4.0.6", "4.1.10", "4.1.11", "4.1.12", "4.1.13", "4.2.0", "5.0"];
const ubnt = (v: CnaVersion): NormalizedEntry =>
  normalizeEntry({ vendor: "Ubiquiti Inc", product: "UDM", defaultStatus: "unaffected", versions: [{ status: "affected", versionType: "semver", ...v }] });

test("(+/-) exclusive range with lo >= hi (CVE-2025-23091 equal bounds, synthetic lo > hi) is never not_affected; ordinary and inclusive ranges unchanged", () => {
  // Real record. Since U2.18 group 4 (NORMALIZER_VERSION 12) the Ubiquiti profile reads an affected "X .. < X" as
  // affected "< X" plus unknown ">= X" (test/u2-18-ubiquiti-fixed-at.test.ts): below X affected, X and above
  // unverified, never not_affected.
  for (const a of record("CVE-2025-23091")) {
    const x = firstVersion(a).version ?? "";
    for (const opts of [undefined, { filedByVendor: true }, { filedByVendor: false }]) {
      const e = normalizeEntry(a, opts);
      assert.deepEqual(e.rules.map((r) => [r.kind, r.status]), [["range", "affected"], ["range", "unknown"]], `${a.product} ${JSON.stringify(opts)}`);
      for (const v of [...UBNT_PROBES, x]) {
        assert.equal(status(e, v), compareVersions(v, x) < 0 ? "affected" : "unverified", `${a.product} ${v} ${JSON.stringify(opts)}`);
      }
    }
  }
  // The whole record at once, no platform given.
  const all = record("CVE-2025-23091").map((a) => normalizeEntry(a));
  for (const v of UBNT_PROBES) assert.notEqual(evaluate(all, { version: v }).status, "not_affected", v);

  // Synthetic lo > hi (Ubiquiti), and bounds equal by comparison but not by text (missing components count as zero)
  // for a vendor with no profile, where "X .. < X" stays unparsed.
  const generic = (v: CnaVersion): NormalizedEntry =>
    normalizeEntry({ vendor: "ExampleCo", product: "Widget", defaultStatus: "unaffected", versions: [{ status: "affected", versionType: "semver", ...v }] });
  for (const [e, c] of [
    [ubnt({ version: "4.2.0", lessThan: "4.1.0" }), "4.2.0 .. < 4.1.0"],
    [generic({ version: "4.1.13", lessThan: "4.1.13" }), "ExampleCo 4.1.13 .. < 4.1.13"],
    [generic({ version: "4.1.13", lessThan: "4.1.13.0" }), "ExampleCo 4.1.13 .. < 4.1.13.0"],
    [generic({ version: "4.1.13.0", lessThan: "4.1.13" }), "ExampleCo 4.1.13.0 .. < 4.1.13"],
  ] as const) {
    assert.deepEqual(e.rules.map((r) => r.kind), ["unparsed"], c);
    for (const v of ["4.0.0", "4.1.0", "4.1.5", "4.1.13", "4.2.0", "5.0"]) assert.equal(status(e, v), "unverified", `${c} ${v}`);
  }
  // Synthetic: no lower bound and "< 0" is just as empty (nothing is below 0), so it is unparsed too.
  for (const c of [
    { version: "0", lessThan: "0" },
    { version: "n/a", lessThan: "0.0" },
  ]) {
    const e = ubnt(c);
    assert.deepEqual(e.rules.map((r) => r.kind), ["unparsed"], JSON.stringify(c));
    for (const v of ["0.1", "4.1.13", "5.0"]) assert.equal(status(e, v), "unverified", `${JSON.stringify(c)} ${v}`);
  }
  // Negative: "0 .. <= 0" names version 0 and stays a range.
  assert.deepEqual(ubnt({ version: "0", lessThanOrEqual: "0" }).rules.map((r) => r.kind), ["range"]);

  // The premise: version equals lessThan in every entry, with no lessThanOrEqual, default unaffected.
  const recs = record("CVE-2025-23091");
  assert.equal(recs.length, 12);
  for (const x of recs) {
    const v = firstVersion(x);
    assert.equal(x.defaultStatus, "unaffected", x.product);
    assert.equal(x.versions?.length, 1, x.product);
    assert.equal(v.version, v.lessThan, x.product);
    assert.equal(v.lessThanOrEqual, undefined, x.product);
  }

  // Negative: ordinary ranges are unchanged. Real record CVE-2026-34908 (0 .. < X).
  const byProduct = new Map(record("CVE-2026-34908").map((a) => [a.product, normalizeEntry(a)]));
  const udm = byProduct.get("UDM");
  assert.ok(udm);
  assert.deepEqual(udm.rules.map((r) => [r.kind, r.lo, r.hi]), [["range", undefined, "5.1.12"]]);
  assert.equal(status(udm, "4.1.13"), "affected");
  assert.equal(status(udm, "5.1.11"), "affected");
  assert.equal(status(udm, "5.1.12"), "not_affected");
  assert.equal(status(udm, "5.2.0"), "not_affected");
  const unas = byProduct.get("UNAS-Pro");
  assert.ok(unas);
  assert.equal(status(unas, "5.1.9"), "affected");
  assert.equal(status(unas, "5.1.10"), "not_affected");
  // Synthetic lo < hi.
  const syn = ubnt({ version: "4.1.0", lessThan: "4.1.13" });
  assert.deepEqual(syn.rules.map((r) => [r.kind, r.lo, r.hi]), [["range", "4.1.0", "4.1.13"]]);
  assert.equal(status(syn, "4.1.0"), "affected");
  assert.equal(status(syn, "4.1.12"), "affected");
  assert.equal(status(syn, "4.1.13"), "not_affected");
  assert.equal(status(syn, "4.0.9"), "not_affected");

  // An inclusive range with equal bounds may mean "4.1.13 and earlier" since U2.10e item 4 (CVE-2024-42028; review
  // r1 S2): 4.1.13 affected, earlier unverified, later follows the default.
  const incl = ubnt({ version: "4.1.13", lessThanOrEqual: "4.1.13" });
  assert.deepEqual(incl.rules.map((r) => [r.kind, r.parser]), [["exact", "generic:range"], ["range", "generic:single-point"]]);
  assert.equal(status(incl, "4.1.12"), "unverified");
  assert.equal(status(incl, "4.1.13"), "affected");
  assert.equal(status(incl, "4.2.0"), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Part 3. pfSense: an upper bound's -pN patch level is not decoration.
// No pilot or labelled record has this shape: the entry below is synthetic, shaped exactly like the repro in
// the U3.6 round-6 review finding ({version "0", lessThan "26.07.1-RELEASE-p2"}).
// ---------------------------------------------------------------------------------------------------------

const PF_PATTERN = String.raw`^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$`;
const plus = (upper: string): NormalizedEntry =>
  normalizeEntry({
    vendor: "Netgate",
    product: "pfSense Plus",
    defaultStatus: "unaffected",
    versions: [{ version: "0", lessThan: upper, status: "affected", versionType: "custom" }],
  });
const plusIncl = (upper: string): NormalizedEntry =>
  normalizeEntry({
    vendor: "Netgate",
    product: "pfSense Plus",
    defaultStatus: "unaffected",
    versions: [{ version: "0", lessThanOrEqual: upper, status: "affected", versionType: "custom" }],
  });
const pfStatus = (e: NormalizedEntry, version: string) => evaluate([e], { version, versionPattern: PF_PATTERN }).status;

test("(+/-) pfSense affected bound < or <= 26.07.1-RELEASE-p2 reads as <= 26.07.1: 25.11 to 26.07.1-RELEASE affected, 26.11 not_affected; an unaffected -pN upper bound stays unparsed; bounds without -pN and installed-version cleaning unchanged", () => {
  // Review round 3 (S2): an affected "< X-RELEASE-pN" (or "<= X-RELEASE-pN") reads as "<= X". That never clears
  // a vulnerable version: below the bound stays affected, and X itself (p0 to pN) over-reports affected.
  for (const e of [plus("26.07.1-RELEASE-p2"), plusIncl("26.07.1-RELEASE-p2")]) {
    for (const v of ["26.07.1", "26.07.1-RELEASE"]) assert.equal(pfStatus(e, v), "affected", v);
    // Below the bound in any reading.
    for (const v of ["25.11", "26.07"]) assert.equal(pfStatus(e, v), "affected", v);
    // A later train is above the bound in any reading.
    assert.equal(pfStatus(e, "26.11"), "not_affected");
    assert.deepEqual(e.rules.map((r) => [r.kind, r.status, r.hi, r.hiInclusive]), [["range", "affected", "26.07.1", true]]);
    for (const r of e.rules) assert.ok(!(r.kind === "range" && r.hi === "26.07.1" && !r.hiInclusive), `bound shortened and exclusive: ${JSON.stringify(r)}`);
  }
  // Negative: an unaffected -pN upper bound (< or <=) is still unparsed (reading it inclusive would clear p0).
  // Evaluate ignores an unparsed unaffected rule, so the default affected stands.
  // Review round 4 (SF2): an unknown -pN upper bound reads as "<= X" like the affected one. An unknown hit only
  // blocks, so the wider read over-blocks only X's later patch levels; a version above X keeps the default.
  for (const bound of [{ lessThan: "26.07.1-RELEASE-p2" }, { lessThanOrEqual: "26.07.1-RELEASE-p2" }]) {
    const u = normalizeEntry({
      vendor: "Netgate",
      product: "pfSense Plus",
      defaultStatus: "affected",
      versions: [{ version: "0", ...bound, status: "unaffected", versionType: "custom" }],
    });
    assert.deepEqual(u.rules.map((r) => [r.kind, r.parser]), [["unparsed", "pfsense:range"]], `unaffected ${JSON.stringify(bound)}`);
    for (const v of ["26.07", "26.07.1"]) assert.equal(pfStatus(u, v), "affected", `unaffected ${JSON.stringify(bound)} ${v}`);
    const k = normalizeEntry({
      vendor: "Netgate",
      product: "pfSense Plus",
      defaultStatus: "affected",
      versions: [{ version: "0", ...bound, status: "unknown", versionType: "custom" }],
    });
    for (const v of ["26.07", "26.07.0", "26.07.1", "26.07.1-RELEASE"]) assert.equal(pfStatus(k, v), "unverified", `unknown ${JSON.stringify(bound)} ${v}`);
    for (const v of ["26.07.2", "26.11", "27.01"]) assert.equal(pfStatus(k, v), "affected", `unknown ${JSON.stringify(bound)} ${v}`);
    assert.deepEqual(k.rules.map((r) => [r.kind, r.status, r.hi, r.hiInclusive]), [["range", "unknown", "26.07.1", true]], `unknown ${JSON.stringify(bound)}`);
  }
  // Review rounds 5 and 6 (SF1): a wildcard -pN upper bound ("26.07.1 .. <= 26.07.x-RELEASE-p2") that is affected or
  // unknown reads as the 26.07 train from 26.07.1, as in version 4 (it only over-reports or over-blocks). An
  // unaffected one is unparsed: reading it as the train would clear the vulnerable p0.
  for (const status of ["affected", "unknown"]) {
    const w = pf("unaffected", [{ version: "26.07.1", lessThanOrEqual: "26.07.x-RELEASE-p2", status }]);
    assert.deepEqual(w.rules.map((r) => [r.kind, r.status, r.lo, r.prefix]), [["range", status, "26.07.1", "26.07"]], status);
  }
  const wu = pf("affected", [{ version: "26.07.1", lessThanOrEqual: "26.07.x-RELEASE-p2", status: "unaffected" }]);
  assert.deepEqual(wu.rules.map((r) => [r.kind, r.parser]), [["unparsed", "pfsense:range"]]);
  for (const v of ["26.07.1", "26.07.2"]) assert.equal(pfStatus(wu, v), "affected", `unaffected wildcard bound ${v}`);

  // Review round 6 (SF2): an unaffected single train with a patch level ("26.07.x-RELEASE-p2") is unparsed, so it
  // cannot clear 26.07.0 to 26.07.1-p1; the default decides. An affected one is still the train (over-reports).
  const tu = pf("affected", [{ version: "26.07.x-RELEASE-p2", status: "unaffected" }]);
  assert.deepEqual(tu.rules.map((r) => [r.kind, r.parser]), [["unparsed", "pfsense:train"]]);
  for (const v of ["26.07.0", "26.07.1", "26.07.1-RELEASE", "26.07.3"]) assert.equal(pfStatus(tu, v), "affected", `unaffected train ${v}`);
  const ta = pf("unaffected", [{ version: "26.07.x-RELEASE-p2", status: "affected" }]);
  assert.deepEqual(ta.rules.map((r) => [r.kind, r.prefix]), [["range", "26.07"]]);
  assert.equal(pfStatus(ta, "26.07.1"), "affected");

  // Negative: a bound without -pN is unchanged; < 26.07.1 gives 26.07.1 not_affected and 26.07 affected.
  for (const upper of ["26.07.1", "26.07.1-RELEASE"]) {
    const plain = plus(upper);
    assert.deepEqual(plain.rules.map((r) => [r.kind, r.hi]), [["range", "26.07.1"]], upper);
    assert.equal(pfStatus(plain, "26.07.1"), "not_affected", upper);
    assert.equal(pfStatus(plain, "26.07.1-RELEASE"), "not_affected", upper);
    assert.equal(pfStatus(plain, "26.07"), "affected", upper);
  }

  // Negative: cleaning an installed version is unchanged (-RELEASE and -RELEASE-pN are decoration, CE/Plus a
  // qualifier; see test/properties.test.ts DECOR.pfsense).
  const clean = profileFor("Netgate").clean;
  assert.ok(clean);
  assert.deepEqual(clean("2.7.2-RELEASE"), { value: "2.7.2", wildcard: false, qualifier: undefined });
  assert.deepEqual(clean("2.7.2-RELEASE-p3"), { value: "2.7.2", wildcard: false, qualifier: undefined });
  assert.deepEqual(clean("2.8.1 CE"), { value: "2.8.1", wildcard: false, qualifier: "CE" });
  assert.deepEqual(clean("26.07.1 Plus"), { value: "26.07.1", wildcard: false, qualifier: "Plus" });
});

// ---------------------------------------------------------------------------------------------------------
// Part 4 (review round 1). A fix is usually written as a pair: affected "< X" plus unaffected ">= X" or an
// exact unaffected X. With X = "26.07.1-RELEASE-p2", a "-pN" dropped from the unaffected lower bound or exact
// value reads as "26.07.1 is unaffected", which hides the vulnerable p0 (S1). A reversed inclusive range
// ("4.1.13 .. <= 4.1.11") is as empty as a reversed exclusive one (S2). All entries synthetic: no pilot or
// labelled record has these shapes.
// ---------------------------------------------------------------------------------------------------------

const pf = (defaultStatus: string, versions: CnaVersion[]): NormalizedEntry =>
  normalizeEntry({ vendor: "Netgate", product: "pfSense Plus", defaultStatus, versions: versions.map((v) => ({ versionType: "custom", ...v })) });
const P0 = ["26.07.1", "26.07.1-RELEASE"];

test("(+/-) pfSense -pN on an unaffected lower bound or exact value (affected < X-p2 paired with unaffected X-p2): 26.07.1 and 26.07.1-RELEASE never not_affected; upper-case -P2 too; an affected -pN lower bound still over-reports affected", () => {
  const cases: [string, NormalizedEntry][] = [];
  for (const p2 of ["26.07.1-RELEASE-p2", "26.07.1-RELEASE-P2", "26.07.1-release-P2"]) {
    // A: affected < X plus unaffected X .. *, default unaffected.
    cases.push([`A ${p2}`, pf("unaffected", [{ version: "0", lessThan: p2, status: "affected" }, { version: p2, lessThan: "*", status: "unaffected" }])]);
    // B: affected < X plus exact unaffected X, default unknown and unaffected.
    for (const d of ["unknown", "unaffected"]) {
      cases.push([`B ${p2} ${d}`, pf(d, [{ version: "0", lessThan: p2, status: "affected" }, { version: p2, status: "unaffected" }])]);
    }
    // B2, B3: default affected, only the unaffected -pN statement (exact, then X .. *).
    cases.push([`B2 ${p2}`, pf("affected", [{ version: p2, status: "unaffected" }])]);
    cases.push([`B3 ${p2}`, pf("affected", [{ version: p2, lessThan: "*", status: "unaffected" }])]);
  }
  for (const [name, e] of cases) {
    for (const v of P0) {
      assert.notEqual(pfStatus(e, v), "not_affected", `${name} ${v}`);
      assert.ok(["affected", "unverified"].includes(pfStatus(e, v)), `${name} ${v}`);
    }
    // No unaffected rule claims 26.07.1 by a shortened value or lower bound.
    for (const r of e.rules) {
      assert.ok(!(r.status === "unaffected" && (r.value === "26.07.1" || r.lo === "26.07.1")), `${name} shortened: ${JSON.stringify(r)}`);
    }
  }
  // B3: the vendor says everything but the fix is affected; the p0 is affected (the -pN lower bound is ignored).
  for (const [name, e] of cases.filter(([n]) => n.startsWith("B3"))) {
    for (const v of P0) assert.equal(pfStatus(e, v), "affected", `${name} ${v}`);
  }
  // B2 (review round 2): the shortened exact value cannot tell p0 from p2, so 26.07.1 is unverified, not
  // claimed affected by the default.
  for (const [name, e] of cases.filter(([n]) => n.startsWith("B2"))) {
    for (const v of P0) assert.equal(pfStatus(e, v), "unverified", `${name} ${v}`);
  }

  // N1: upper-case -P2 on an upper bound is lossy too.
  for (const upper of ["26.07.1-RELEASE-P2", "26.07.1-release-P2"]) {
    for (const v of P0) assert.notEqual(pfStatus(plus(upper), v), "not_affected", `${upper} ${v}`);
  }

  // Negative: an affected lower bound with -pN still reads as 26.07.1 and over-reports (the safe direction).
  const over = pf("unaffected", [{ version: "26.07.1-RELEASE-p2", lessThan: "26.07.2", status: "affected" }]);
  assert.deepEqual(over.rules.map((r) => [r.kind, r.lo, r.hi]), [["range", "26.07.1", "26.07.2"]]);
  for (const v of P0) assert.equal(pfStatus(over, v), "affected", v);
  assert.equal(pfStatus(over, "26.07.2"), "not_affected");
  // Negative: an unaffected statement without -pN is unchanged.
  const fixed = pf("unaffected", [{ version: "0", lessThan: "26.07.1", status: "affected" }, { version: "26.07.1-RELEASE", lessThan: "*", status: "unaffected" }]);
  assert.deepEqual(fixed.rules.map((r) => [r.kind, r.status, r.lo, r.hi]), [["range", "affected", undefined, "26.07.1"], ["range", "unaffected", "26.07.1", undefined]]);
  for (const v of P0) assert.equal(pfStatus(fixed, v), "not_affected", v);
  assert.equal(pfStatus(fixed, "26.07"), "affected");
  const exactFixed = pf("affected", [{ version: "26.07.1", status: "unaffected" }]);
  assert.equal(pfStatus(exactFixed, "26.07.1"), "not_affected");
  assert.equal(pfStatus(exactFixed, "26.07"), "affected");
});

test("(+/-) reversed inclusive range (lessThanOrEqual below version; Ubiquiti and generic) is unparsed and never not_affected; lo == hi with <= keeps lo affected and makes earlier versions unverified (U2.10e item 4)", () => {
  // C: Ubiquiti 4.1.13 .. <= 4.1.11.
  const c = ubnt({ version: "4.1.13", lessThanOrEqual: "4.1.11" });
  for (const v of ["4.1.10", "4.1.11", "4.1.12", "4.1.13", "4.2.0"]) assert.equal(status(c, v), "unverified", `C ${v}`);
  assert.deepEqual(c.rules.map((r) => r.kind), ["unparsed"]);
  // C2: generic vendor 2.0 .. <= 1.9.
  const c2 = normalizeEntry({ vendor: "Acme", product: "X", defaultStatus: "unaffected", versions: [{ version: "2.0", lessThanOrEqual: "1.9", status: "affected" }] });
  for (const v of ["1.8", "1.9", "2.0", "2.1"]) assert.equal(status(c2, v), "unverified", `C2 ${v}`);
  assert.deepEqual(c2.rules.map((r) => r.kind), ["unparsed"]);

  // Equal bounds with <= (also equal by comparison only) may mean "X and earlier" since U2.10e item 4
  // (CVE-2024-42028): X affected, earlier unverified, later follows the default.
  for (const hi of ["4.1.13", "4.1.13.0"]) {
    const one = ubnt({ version: "4.1.13", lessThanOrEqual: hi });
    assert.deepEqual(one.rules.map((r) => [r.kind, r.parser]), [["exact", "generic:range"], ["range", "generic:single-point"]], hi);
    assert.equal(status(one, "4.1.12"), "unverified", hi);
    assert.equal(status(one, "4.1.13"), "affected", hi);
    assert.equal(status(one, "4.1.14"), "not_affected", hi);
  }
  // Negative: an ordinary inclusive range is unchanged.
  const ord = ubnt({ version: "4.1.0", lessThanOrEqual: "4.1.11" });
  assert.equal(status(ord, "4.1.11"), "affected");
  assert.equal(status(ord, "4.1.12"), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Part 5 (review round 2). An unaffected statement that evaluate ignores (unparsed or unspecified) does not
// make an exact-only entry more than exact-only, so D-26 keeps its catch-all beside it (M1, N3). A -pN exact
// unaffected value names only that fix level, so the shortened version is unknown, not clear (N4). All
// entries synthetic, shaped like the review's probes.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) D-26 keeps its catch-all beside inert unaffected rules (non-vendor exact affected + exact unaffected -p2, or + unparsed/n/a unaffected); a vendor's -p2 exact unaffected leaves 26.07.1 unverified", () => {
  // M1: non-vendor, affected 26.07.1-RELEASE plus unaffected 26.07.1-RELEASE-p2, both exact.
  for (const d of ["unknown", "unaffected"]) {
    const e = normalizeEntry(
      {
        vendor: "Netgate",
        product: "pfSense Plus",
        defaultStatus: d,
        versions: [
          { version: "26.07.1-RELEASE", status: "affected", versionType: "custom" },
          { version: "26.07.1-RELEASE-p2", status: "unaffected", versionType: "custom" },
        ],
      },
      { filedByVendor: false },
    );
    for (const v of ["26.07.0", "25.11"]) {
      const verdict = evaluate([e], { version: v, versionPattern: PF_PATTERN });
      assert.equal(verdict.status, "unverified", `M1 ${d} ${v}`);
      assert.match(verdict.reason, REASON_A, `M1 ${d} ${v}`);
    }
    assert.equal(pfStatus(e, "26.07.1-RELEASE"), "affected", `M1 ${d}`);
    assert.equal(e.rules.filter(isD26).length, 1, `M1 ${d}`);
  }

  // N3: non-vendor exact-only plus an unaffected statement evaluate cannot read, default unaffected.
  for (const other of ["2.9.0 and later", "n/a"]) {
    const e = normalizeEntry(
      {
        vendor: "Netgate",
        product: "pfSense CE",
        defaultStatus: "unaffected",
        versions: [
          { version: "2.8.1", status: "affected" },
          { version: other, status: "unaffected" },
        ],
      },
      { filedByVendor: false },
    );
    for (const v of ["2.7.2", "2.8.0"]) {
      const verdict = evaluate([e], { version: v });
      assert.equal(verdict.status, "unverified", `N3 ${other} ${v}`);
      assert.match(verdict.reason, REASON_A, `N3 ${other} ${v}`);
    }
    assert.equal(status(e, "2.8.1"), "affected", `N3 ${other}`);
    // Negative: filed by the vendor, the default stands.
    const own = normalizeEntry(
      { vendor: "Netgate", product: "pfSense CE", defaultStatus: "unaffected", versions: [{ version: "2.8.1", status: "affected" }, { version: other, status: "unaffected" }] },
      { filedByVendor: true },
    );
    assert.equal(own.rules.some(isD26), false, `N3 own ${other}`);
    // U2.10e r11 re-pin: "2.9.0 and later" is an unparsed statement, and under NV8 a statement that cannot be read
    // for the version blocks a clear verdict, so the vendor's default no longer clears 2.7.2 (was not_affected).
    // "n/a" carries no version (unspecified), so the default still stands.
    assert.equal(status(own, "2.7.2"), other === "n/a" ? "not_affected" : "unverified", `N3 own ${other}`);
  }

  // N4: vendor-filed, affected 0 .. < 26.07.1 plus exact unaffected 26.07.1-RELEASE-p2. Only p2 is named as
  // clear, so 26.07.1 (p0) is not known to be clear.
  for (const d of ["unknown", "unaffected"]) {
    const e = normalizeEntry(
      {
        vendor: "Netgate",
        product: "pfSense Plus",
        defaultStatus: d,
        versions: [
          { version: "0", lessThan: "26.07.1", status: "affected", versionType: "custom" },
          { version: "26.07.1-RELEASE-p2", status: "unaffected", versionType: "custom" },
        ],
      },
      { filedByVendor: true },
    );
    for (const v of P0) assert.equal(pfStatus(e, v), "unverified", `N4 ${d} ${v}`);
    // Negative: below the bound stays affected; the vendor's own default stands above 26.07.1.
    assert.equal(pfStatus(e, "26.07"), "affected", `N4 ${d}`);
    assert.equal(pfStatus(e, "26.08"), d === "unaffected" ? "not_affected" : "not_listed", `N4 ${d}`);
  }

  // Negative: a non-vendor entry with a readable unaffected range is not exact-only; no catch-all.
  const ranged = normalizeEntry(
    {
      vendor: "Netgate",
      product: "pfSense CE",
      defaultStatus: "unaffected",
      versions: [
        { version: "2.8.1", status: "affected" },
        { version: "2.9.0", lessThan: "*", status: "unaffected" },
      ],
    },
    { filedByVendor: false },
  );
  assert.equal(ranged.rules.some(isD26), false);
  assert.equal(status(ranged, "2.7.2"), "not_affected");
  // Only an unaffected statement with no upper bound that could not be read: it still names one version, so it counts
  // as an exact and the entry gets the catch-all (U2.10e review r10 adversary M1; was: no catch-all, every version
  // not_affected). Negative: an entry with only an unreadable unaffected range gets none.
  const inert = normalizeEntry(
    { vendor: "Netgate", product: "pfSense CE", defaultStatus: "unaffected", versions: [{ version: "2.9.0 and later", status: "unaffected" }] },
    { filedByVendor: false },
  );
  assert.equal(inert.rules.some(isD26), true);
  assert.equal(status(inert, "2.7.2"), "unverified");
  const inertRange = normalizeEntry(
    { vendor: "Netgate", product: "pfSense CE", defaultStatus: "unaffected", versions: [{ version: "2.9.0", lessThan: "2.8.0", status: "unaffected" }] },
    { filedByVendor: false },
  );
  assert.equal(inertRange.rules.some(isD26), false);
});

// ---------------------------------------------------------------------------------------------------------
// Part 6 (review round 3). Only what the pfSense clean shortens ("-RELEASE-pN") is lossy. An affected -pN exact
// stays affected (it over-reports); the lossy unaffected exact carries the parser "pfsense:exact". A bare
// "-pN" is not shortened, so it is neither lossy nor orderable. All entries synthetic.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) pfSense -pN exacts: affected 26.07.1-RELEASE-p2 stays an affected exact on 26.07.1; unaffected 26.07.1-RELEASE-p2 is unknown with parser pfsense:exact; a bare 26.07.1-p2 is not shortened, so its unaffected exact is kept and its upper bound is unparsed", () => {
  // N2: the clean leaves a bare -pN in place, so an unaffected exact 26.07.1-p2 names only that string.
  const bare = pf("affected", [{ version: "26.07.1-p2", status: "unaffected" }]);
  assert.deepEqual(bare.rules.map((r) => [r.kind, r.status, r.value]), [["exact", "unaffected", "26.07.1-p2"]]);
  assert.equal(pfStatus(bare, "26.07.1"), "affected");
  // A bare -pN upper bound is not orderable, so it is unparsed and never shortened.
  const bareHi = plus("26.07.1-p2");
  assert.deepEqual(bareHi.rules.map((r) => [r.kind, r.parser]), [["unparsed", "generic:range"]]);
  for (const v of ["26.07", "26.07.1"]) assert.equal(pfStatus(bareHi, v), "unverified", v);

  // N1: an affected -RELEASE-pN exact is not made unknown; it over-reports on 26.07.1.
  const aff = pf("unaffected", [{ version: "26.07.1-RELEASE-p2", status: "affected" }]);
  assert.deepEqual(aff.rules.map((r) => [r.kind, r.status, r.value, r.parser]), [["exact", "affected", "26.07.1", "generic:exact"]]);
  for (const v of P0) assert.equal(pfStatus(aff, v), "affected", v);

  // N7: the lossy unaffected exact is unknown, labelled pfsense:exact.
  const lossy = pf("affected", [{ version: "26.07.1-RELEASE-p2", status: "unaffected" }]);
  assert.deepEqual(lossy.rules.map((r) => [r.kind, r.status, r.value, r.parser]), [["exact", "unknown", "26.07.1", "pfsense:exact"]]);
});
