// U2.10e: expected behaviour, written before the change (rule 2: never not_affected or not_listed by mistake).
//   Item 1. Within-train skips: in an entry with no default (or `unknown`), a version that no rule decides and
//       that orders strictly between two listed `affected` exact releases of the same train, on the same platform
//       (equal qualifiers, or one with none), is unverified, not not_listed. A listed release's train = every token before the last number (`X8.5.2` ->
//       `x 8 5`, `2.7.0 p8` -> `2 7 0 p`, `14SU2a` -> `14 su`; `14` has no head, but is in the train of its own
//       tokens below, so `14` and `14.5` pair while `14` and `16` share no train); a release padded with zeros
//       (`7.3.1.0`) is also in the train of its shorter spelling (`7 3`), and a release ending in a number
//       (`9.23.1`) is also in the train of its padded spelling (`9.23.1.0`), which is its own tokens (`9 23 1`;
//       CVE-2026-20023). The installed version is in a train when its tokens start with it and go on (`7.3.2.0`
//       and `9.16.2.7` are in `7 3` and `9 16`). A base release starts its suffix series: a release whose tokens
//       are another listed release's train, or that train less its final words (`11.5(4)` and `11.5(4)SU2`,
//       CVE-2024-20352), pairs with it. A QNAP build is no part of a train, and builds order as in item 3. Train
//       ends are unchanged. Evaluation only. Panel question 1 decided as option (a): outlier top-of-train peers
//       (NX-OS `10.3(99w)`) stay in. IOS XR maintenance releases (third part 10 or more) cannot be ordered
//       against three-part releases, so in an IOS XR exact list with no default an unlisted one in a train with a
//       listed affected three-part release is unverified (the U2.10d band, now for exact lists too).
//   Item 2. SonicWall: a value with a digit followed by an x-run or a run of other placeholder characters
//       (`7.0.1-5xxx`, `7.0.1-5***`) names no build; the statement is unparsed (parser "sonicwall:placeholder"),
//       and so is an x-run or placeholder run straight after `-` (`7.0.1-xxxx`, `7.0.1-x`) or a run of two or
//       more after `.` (`7.0.1.xxxx`). Gen6 letter suffixes (`28n`, `92sv`), `7.0.x` and `7.0.*` unchanged.
//       A single `.x` or `.*` followed by another separator (`10.2.x.x`, `7.x.x`) and a run before a Gen6 suffix
//       (`10.2.0.8-xxsv`) are placeholders too. Only the Gen6 suffixes the corpus holds (`n`, `o`, `sv`) are
//       dropped; any other letters (`7.0.1-5zz`) leave the value unorderable.
//   Item 3. QNAP ` build N`: the build is kept as an ordering token; builds compare only when both sides carry
//       one. An `affected` or `unknown` build bound against an installed version without a build cannot be
//       compared (unverified); an `unaffected` one blocks clear verdicts too (rule (a), review r11).
//       An exact release with a build against another build of the same release cannot be compared either.
//       Reasons show a build as ` build N`, the vendor's spelling. A QNAP value that already holds `+` is
//       unparsed (parser "qnap:placeholder"), not read as a build. A build is no version part when counting
//       whether an installed version is less precise than a bound (`5.1.8 build N` against `5.1.8.2823` is
//       unverified). `X build N .. <= X build M` with N below M is a range between two builds.
//   Item 4. A range `{version X, lessThanOrEqual X}` may mean "X and earlier" (CVE-2024-42028). An affected or
//       unknown one becomes an exact X with its status plus an `unknown` range `< X` (parser
//       "generic:single-point"), so X keeps its status, earlier versions are unverified and later ones follow the
//       default; under default affected, an affected one is just X (earlier versions are affected under both
//       readings). An unaffected one is unparsed (it blocks clear verdicts under rule (a)). A lossy pfSense bound is a real range when the upper
//       bound's `-pN` is above the lower bound's, a single point when equal, unparsed when below (whichever
//       side carries the `-pN`). A wildcard lower bound (`7.0.x .. <= 7.0`, also with a QNAP build on the upper
//       bound) is no single point; it stays unparsed. The shorter spelling of the two bounds is the point's
//       value (`8.4.0 .. <= 8.4` is two-part, as `8.4 .. <= 8.4.0`). `0 .. <= 0`
//       padded stays `<= 0`. An every-version unaffected row (the default written as a row) on the point's
//       platform is ignored, so it cannot clear the versions below X. A two-part X opens its D-26 open head, as
//       the plain two-part exact does; three-part X opens none. For QNAP, a point whose bounds name the same release and one carries a build is the range as
//       written plus the unknown `< X build N` (`< X` for `X .. <= X build N`). For D-26 a single point counts as an exact: filed by someone other than
//       the vendor, or on a partial-list product, it gets the catch-all, so the versions above X are unverified.
//   NORMALIZER_VERSION "8" was pinned in normalizer-version.test.ts (later versions pin their own).
// Each test puts its positive assertions first, so it fails by assertion on the unchanged source; the
// negative cases (behaviour that must not change) follow in the same test.
// Fixtures: fixtures/u2-10e-cves.json (provenance in fixtures/u2-10e-cves.md).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry, type NormalizeOptions } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import { EXACT_ONLY_PARSER, OPEN_HEAD_PARSER, PARTIAL_LIST_PARSER, type CnaAffected } from "../src/types.ts";

interface Fixture { id: string; filedBy: string; filedByVendor: boolean; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10e-cves.json", import.meta.url), "utf8"));
const record = (id: string): Fixture => {
  const f = fixtures.find((x) => x.id === id);
  assert.ok(f, `${id} is in the fixtures`);
  return f;
};
// One real entry, normalised with the record's own filer flag, as the worker does.
interface Real { a: CnaAffected; opts: NormalizeOptions }
const real = (id: string, product: RegExp): Real => {
  const r = record(id);
  const a = r.affected.find((x) => product.test(x.product ?? ""));
  assert.ok(a, `${id} has a product matching ${product}`);
  return { a, opts: { filedByVendor: r.filedByVendor } };
};
const VENDOR = { filedByVendor: true } as const;
const run = (e: Real | CnaAffected, version: string) => {
  const { a, opts } = "a" in e ? e : { a: e, opts: VENDOR };
  return evaluate([normalizeEntry(a, opts)], { version });
};
const status = (e: Real | CnaAffected, version: string) => run(e, version).status;
const rulesOf = (e: Real | CnaAffected) => {
  const { a, opts } = "a" in e ? e : { a: e, opts: VENDOR };
  return normalizeEntry(a, opts).rules;
};

// Item 1's verdict: unverified, its rule the lower listed release, and the spec's reason naming both peers.
const GAP = /^the record lists (.+) and (.+) as affected but not (.+), which falls between them; check the advisory$/;
const assertGap = (e: Real | CnaAffected, version: string) => {
  const v = run(e, version);
  assert.equal(v.status, "unverified", `${version}: ${v.reason}`);
  const m = GAP.exec(v.reason);
  assert.ok(m, `${version}: reason "${v.reason}"`);
  // The reason names the installed version after the profile's clean (same text here, case aside).
  assert.equal(m[3].toLowerCase(), version.toLowerCase());
  assert.equal(v.rule?.kind, "exact");
  assert.equal(v.rule?.status, "affected");
  assert.equal(v.rule?.value, m[1], "the verdict's rule is the lower listed release");
};

// ---------------------------------------------------------------------------------------------------------
// Item 1. Within-train skips.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 1 cases 1, 7, 8: CVE-2024-20508 UTD Snort exact list, default unknown: 17.6.4 between 17.6.1a and 17.6.6 is unverified", () => {
  const snort = real("CVE-2024-20508", /UTD SNORT/i);
  for (const v of ["17.6.4", "17.6.3", "17.6.3a", "17.6.5"]) assertGap(snort, v);
  // The reason names the nearest pair: 17.6.2 (not 17.6.1a) below and 17.6.6 above.
  assert.equal(
    run(snort, "17.6.4").reason,
    "the record lists 17.6.2 and 17.6.6 as affected but not 17.6.4, which falls between them; check the advisory",
  );
  // Case 7: a listed release is still matched first.
  assert.equal(status(snort, "17.6.2"), "affected");
  // Case 8: above the train's top, and a train with no listed release, stay not_listed.
  assert.equal(status(snort, "17.6.7"), "not_listed");
  assert.equal(status(snort, "17.16.1"), "not_listed");
});

test("(+/-) item 1 cases 2, 9: CVE-2024-20254 VCS Expressway, no default: X8.5.2 between X8.5.1 and X8.5.3 unverified, train start X14.0.0 not_listed", () => {
  const vcs = real("CVE-2024-20254", /Video Communication Server/);
  assertGap(vcs, "X8.5.2");
  // Case 9: X14.0.0 is below X14.0.1, the lowest listed release of its train, so it is not between.
  assert.equal(status(vcs, "X14.0.0"), "not_listed");
  assert.equal(status(vcs, "X8.5.1"), "affected");
  assert.equal(status(vcs, "X8.5"), "affected");
});

test("(+/-) item 1 cases 3, 15: CVE-2024-20466 ISE ' pN' list: 2.7.0 p8 and 3.1.0 p8 unverified; CVE-2024-20417 '3.3 Patch 4' stays not_listed (no upper peer in its train)", () => {
  const ise = real("CVE-2024-20466", /Identity Services Engine/);
  assertGap(ise, "2.7.0 p8");
  assertGap(ise, "3.1.0 p8");
  assert.equal(status(ise, "2.7.0 p9"), "affected");
  // Case 15: CVE-2024-20417 lists 3.3 Patch 1, 3.3 Patch 2 and 3.3.0, no higher 3.3 Patch N. Train of
  // '3.3 Patch 4' is '3 3 patch'; 3.3.0 is another train, so there is no upper peer.
  const guard = real("CVE-2024-20417", /Identity Services Engine/);
  assert.equal(status(guard, "3.3 Patch 4"), "not_listed");
  assert.equal(status(guard, "3.3 Patch 3"), "not_listed");
  assert.equal(status(guard, "3.3 Patch 2"), "affected");
  assert.equal(status(guard, "3.3.0"), "affected");
});

test("(+/-) item 1 case 4: CVE-2024-20333 DNA Center, no default: 2.2.2.7 between 2.2.2.6 and 2.2.2.8 unverified", () => {
  const dnac = real("CVE-2024-20333", /DNA Center/);
  assertGap(dnac, "2.2.2.7");
  assert.equal(status(dnac, "2.2.2.6"), "affected");
  // Above the top listed 2.2.2.x release: unchanged.
  assert.equal(status(dnac, "2.2.2.10"), "not_listed");
});

test("(+) item 1 case 5: CVE-2025-20112 entry 2 Finesse '12.6(2)ESn' list without ES5: 12.6(2)ES5 unverified", () => {
  const finesse = real("CVE-2025-20112", /^Cisco Finesse$/);
  assertGap(finesse, "12.6(2)ES5");
});

test("(+/-) item 1 case 14: CVE-2025-20112 entry 5 CUCM '14SUn' list: 14SU2a unverified, 14SU5 not_listed, '14' is no peer", () => {
  const cucm = real("CVE-2025-20112", /^Cisco Unified Communications Manager$/);
  assertGap(cucm, "14SU2a");
  assertGap(cucm, "14SU1a");
  // Above 14SU4, the train's top: unchanged.
  assert.equal(status(cucm, "14SU5"), "not_listed");
  assert.equal(status(cucm, "14"), "affected");
  // SYNTHETIC: '14' and '16' share no train ('14' is only in the train of its own tokens), so they are never peers of '15'.
  const bare: CnaAffected = { vendor: "Cisco", product: "Cisco Unified Communications Manager", versions: [{ version: "14", status: "affected" }, { version: "16", status: "affected" }] };
  assert.equal(status(bare, "15"), "not_listed");
});

test("(+/-) item 1 cases 6, 10: SYNTHETIC pfSense '2.7.0 CE' and '2.7.2 CE', no default: 2.7.1 CE and bare 2.7.1 unverified, 2.7.1 Plus not_listed", () => {
  const pf: CnaAffected = {
    vendor: "Netgate",
    product: "pfSense",
    versions: [
      { version: "2.7.0 CE", status: "affected" },
      { version: "2.7.2 CE", status: "affected" },
    ],
  };
  assert.equal(status(pf, "2.7.1 CE"), "unverified");
  assert.match(run(pf, "2.7.1 CE").reason, GAP);
  assert.equal(status(pf, "2.7.1"), "unverified");
  // Case 10: another qualifier excludes both peers.
  assert.equal(status(pf, "2.7.1 Plus"), "not_listed");
  assert.equal(status(pf, "2.7.2 CE"), "affected");
  // Peers pair only within one qualifier: a CE release and a Plus release are no pair.
  const mixed: CnaAffected = { vendor: "Netgate", product: "pfSense", versions: [{ version: "2.7.0 CE", status: "affected" }, { version: "2.7.2 Plus", status: "affected" }] };
  assert.equal(status(mixed, "2.7.1"), "not_listed");
});

test("(+/-) item 1: SYNTHETIC a release with no qualifier applies to every platform, so it pairs with a qualified one ('2.7.0' and '2.7.2 CE')", () => {
  const pf: CnaAffected = { vendor: "Netgate", product: "pfSense", versions: [{ version: "2.7.0", status: "affected" }, { version: "2.7.2 CE", status: "affected" }] };
  for (const v of ["2.7.1 CE", "2.7.1"]) {
    const r = run(pf, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
    assert.match(r.reason, GAP, v);
  }
  // QNAP (qualifierRestricts): '5.1.0.2444' and 'QTS 5.1.0.2466'.
  const q: CnaAffected = { vendor: "QNAP", product: "QTS", versions: [{ version: "5.1.0.2444", status: "affected" }, { version: "QTS 5.1.0.2466", status: "affected" }] };
  for (const v of ["QTS 5.1.0.2450", "5.1.0.2450"]) {
    const r = run(q, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
    assert.match(r.reason, GAP, v);
  }
  // Negatives: on another platform the qualified peer does not apply, so there is no pair; train ends stay.
  assert.equal(status(pf, "2.7.1 Plus"), "not_listed");
  assert.equal(status(pf, "2.7.3 CE"), "not_listed");
});

const acme = (values: string[]): CnaAffected => ({ vendor: "Acme", product: "Widget", versions: values.map((version) => ({ version, status: "affected" })) });

test("(+/-) item 1: SYNTHETIC a release written with more or fewer parts than its peers pairs; train ends do not", () => {
  // 7.3.2.0 equals 7.3.2, which pairs; 9.16.2.7 is in the 9.16 line between 9.16.1 and 9.16.3.
  assertGap(acme(["7.3.1", "7.3.3"]), "7.3.2.0");
  assertGap(acme(["9.16.1", "9.16.3"]), "9.16.2.7");
  // Peers padded with zeros pair as their shorter spelling.
  assertGap(acme(["7.3.1.0", "7.3.3.0"]), "7.3.2");
  assertGap(acme(["7.3.1.0", "7.3.3.0"]), "7.3.2.0");
  // ASA shape (CVE-2023-20269): 9.8.2, 9.8.2.8 .. 9.8.2.38 and 9.8.3 listed; 9.8.2.45 is past the 9.8.2.x list but
  // between 9.8.2 and 9.8.3, so the reason names those two.
  const asa = acme(["9.8.2", "9.8.2.8", "9.8.2.38", "9.8.3"]);
  assertGap(asa, "9.8.2.45");
  assert.match(run(asa, "9.8.2.45").reason, /^the record lists 9\.8\.2 and 9\.8\.3 /);
  // 7.3.0 and 7.3.5 still pair in the 7.3 train.
  assertGap(acme(["7.3.0", "7.3.5"]), "7.3.2");
  // Negatives: above the top, another train, and the end of a deeper train with no higher peer in it.
  assert.equal(status(acme(["7.3.1", "7.3.3"]), "7.3.4.0"), "not_listed");
  assert.equal(status(acme(["7.3.1", "7.3.3"]), "7.4.2"), "not_listed");
  assert.equal(status(acme(["9.16.1.28", "9.16.3.4"]), "9.16.1.30"), "not_listed");
  // Zeros are dropped only down to three parts: 6.4.0 and 6.6.0 are the 6.4 and 6.6 trains, not one 6 train, so
  // 6.5.1 and a 6.4.0.x past the list are not between them.
  assert.equal(status(acme(["6.4.0", "6.6.0"]), "6.5.1"), "not_listed");
  assert.equal(status(acme(["6.4.0", "6.4.0.17", "6.6.0"]), "6.4.0.18"), "not_listed");
  // Known limit (documented): a version with fewer parts than both peers' trains is not paired.
  assert.equal(status(acme(["9.16.1.28", "9.16.3.4"]), "9.16.2"), "not_listed");
});

test("(+/-) item 1: CVE-2026-20023 ASA '9.23.1', '9.23.1.7': 9.23.1.1 to 9.23.1.6 unverified, as 9.23.1.10 is", () => {
  const asa = real("CVE-2026-20023", /Adaptive Security Appliance/);
  // 9.23.1 equals 9.23.1.0, which is in the 9.23.1 train, so 9.23.1 and 9.23.1.7 pair as 9.23.1.0 and 9.23.1.7 do.
  for (const v of ["9.23.1.1", "9.23.1.3", "9.23.1.6"]) {
    assertGap(asa, v);
    assert.match(run(asa, v).reason, /^the record lists 9\.23\.1 and 9\.23\.1\.7 /, v);
  }
  assertGap(asa, "9.23.1.10");
  assert.equal(status(asa, "9.23.1"), "affected");
  // SYNTHETIC: the shapes from the review, and a two-part release beside its three-part line.
  assertGap(acme(["9.23.1", "9.23.1.7"]), "9.23.1.3");
  assertGap(acme(["17.6.1", "17.6.1.4"]), "17.6.1.2");
  assertGap(acme(["6.4", "6.4.5"]), "6.4.3");
  // Any part count: a four-part release beside its five-part line.
  assertGap(acme(["9.23.1.7", "9.23.1.7.4"]), "9.23.1.7.2");
  // Negatives: the train's top and a release below the short one stay not_listed; the own-tokens train is
  // narrower than the release's train, so it pairs nothing across trains.
  // U2.17: on the real ASA entry the train's top build is unverified as an unlisted hot fix of listed 9.23.1 (was
  // not_listed); the pair rule still does not reach it.
  assert.match(run(asa, "9.23.1.23").reason, /^the record lists 9\.23\.1 but not build 9\.23\.1\.23; Cisco leaves ASA and FTD hot-fix builds out/);
  assert.equal(status(acme(["9.23.1", "9.23.1.7"]), "9.23.1.8"), "not_listed");
  assert.equal(status(acme(["9.23.1", "9.23.1.7"]), "9.23.0.5"), "not_listed");
  assert.equal(status(acme(["9.23.1", "9.23.2.7"]), "9.23.2.3"), "not_listed");
});

test("(+) item 1: SYNTHETIC the reason names the nearest lower and upper peers, whatever the record's order", () => {
  assert.equal(
    run(acme(["1.2.1", "1.2.5", "1.2.9"]), "1.2.3").reason,
    "the record lists 1.2.1 and 1.2.5 as affected but not 1.2.3, which falls between them; check the advisory",
  );
  // Whatever the record's order: descending, and two lower peers out of order.
  for (const values of [["1.2.9", "1.2.5", "1.2.1"], ["1.2.5", "1.2.1", "1.2.9"]]) {
    assert.equal(
      run(acme(values), "1.2.3").reason,
      "the record lists 1.2.1 and 1.2.5 as affected but not 1.2.3, which falls between them; check the advisory",
      values.join(" "),
    );
  }
  for (const values of [["1.2.2", "1.2.1", "1.2.5"], ["1.2.5", "1.2.1", "1.2.2"], ["1.2.9", "1.2.1", "1.2.5", "1.2.2"]]) {
    assert.equal(
      run(acme(values), "1.2.3").reason,
      "the record lists 1.2.2 and 1.2.5 as affected but not 1.2.3, which falls between them; check the advisory",
      values.join(" "),
    );
  }
});

test("(+/-) item 1: SYNTHETIC QNAP builds are no part of the train and order by build", () => {
  const q = (values: string[]): CnaAffected => ({ vendor: "QNAP Systems Inc.", product: "QTS", versions: values.map((version) => ({ version, status: "affected" })) });
  const bare = q(["QTS 5.1.0.1000", "QTS 5.1.0.1200"]);
  const built = q(["QTS 5.1.0.1000 build 20230101", "QTS 5.1.0.1200 build 20230501"]);
  for (const [e, v] of [
    [bare, "QTS 5.1.0.1100"],
    [bare, "QTS 5.1.0.1100 build 20230301"],
    [built, "QTS 5.1.0.1100 build 20230301"],
    [built, "QTS 5.1.0.1100"],
  ] as const) {
    const r = run(e, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
    assert.match(r.reason, GAP, v);
  }
  // Peers 5.1.8.2800 and 5.1.8.2900 without builds, installed with a build.
  assert.match(run(q(["QTS 5.1.8.2800", "QTS 5.1.8.2900"]), "QTS 5.1.8.2823 build 20240601").reason, GAP);
  // Peers order by build, and a peer listed with and without a build ties on its base: the reason names the
  // spelling with the build, whatever the record's order.
  for (const values of [
    ["QTS 5.1.0.1000", "QTS 5.1.0.1000 build 20230101", "QTS 5.1.0.1200"],
    ["QTS 5.1.0.1000 build 20230101", "QTS 5.1.0.1000", "QTS 5.1.0.1200"],
  ]) {
    assert.equal(
      run(q(values), "QTS 5.1.0.1100").reason,
      "the record lists 5.1.0.1000 build 20230101 and 5.1.0.1200 as affected but not 5.1.0.1100, which falls between them; check the advisory",
      values.join(", "),
    );
  }
  for (const values of [
    ["QTS 5.1.0.1000", "QTS 5.1.0.1200", "QTS 5.1.0.1200 build 20230501"],
    ["QTS 5.1.0.1000", "QTS 5.1.0.1200 build 20230501", "QTS 5.1.0.1200"],
  ]) {
    assert.equal(
      run(q(values), "QTS 5.1.0.1100").reason,
      "the record lists 5.1.0.1000 and 5.1.0.1200 build 20230501 as affected but not 5.1.0.1100, which falls between them; check the advisory",
      values.join(", "),
    );
  }
  // Train ends.
  assert.equal(status(built, "QTS 5.1.0.1300 build 20230601"), "not_listed");
  assert.equal(status(bare, "QTS 5.1.0.900 build 20221201"), "not_listed");
});

test("(+/-) item 1 cases 11, 12, 13: SYNTHETIC Acme '1.2.1' and '1.2.3': no default 1.2.2 unverified; default unaffected, an unaffected exact and default affected unchanged", () => {
  const versions = [
    { version: "1.2.1", status: "affected" },
    { version: "1.2.3", status: "affected" },
  ];
  const noDefault: CnaAffected = { vendor: "Acme", product: "Widget", versions };
  assertGap(noDefault, "1.2.2");
  assert.equal(status({ ...noDefault, defaultStatus: "unknown" }, "1.2.2"), "unverified");
  // Case 11: default unaffected is out of scope.
  assert.equal(status({ ...noDefault, defaultStatus: "unaffected" }, "1.2.2"), "not_affected");
  // Case 12: an unaffected exact covering the version wins.
  const unaffMid: CnaAffected = { vendor: "Acme", product: "Widget", versions: [versions[0], { version: "1.2.2", status: "unaffected" }, versions[1]] };
  assert.equal(status(unaffMid, "1.2.2"), "not_affected");
  // Case 13: default affected.
  assert.equal(status({ ...noDefault, defaultStatus: "affected" }, "1.2.2"), "affected");
  // Train ends: below the lowest and above the highest listed release stay not_listed.
  assert.equal(status(noDefault, "1.2.0"), "not_listed");
  assert.equal(status(noDefault, "1.2.4"), "not_listed");
  // 1.2.2.5 starts with the peers' train 1.2 and orders between them: a skipped 1.2.2 line (was
  // not_listed when the train came from the installed version's own part count).
  assertGap(noDefault, "1.2.2.5");
  // An `unknown` exact is no peer; it blocks only its own value.
  const unknownPeer: CnaAffected = { vendor: "Acme", product: "Widget", versions: [versions[0], { version: "1.2.3", status: "unknown" }] };
  assert.equal(status(unknownPeer, "1.2.2"), "not_listed");
  // A range is no peer.
  const rangePeer: CnaAffected = { vendor: "Acme", product: "Widget", versions: [{ version: "1.2.0", lessThan: "1.2.1", status: "affected" }, versions[1]] };
  assert.equal(status(rangePeer, "1.2.2"), "not_listed");
});

test("(+) item 1 panel question 1 (a): CVE-2024-20289 NX-OS, the outlier top-of-train '10.3(99w)' stays a peer: 10.3(5) and 10.3(9) unverified", () => {
  const nxos = real("CVE-2024-20289", /^Cisco NX-OS Software$/);
  // 10.3(4g) is the highest ordinary 10.3 release listed; 10.3(99w) is the special build above it.
  for (const v of ["10.3(5)", "10.3(9)"]) assertGap(nxos, v);
  assert.equal(status(nxos, "10.3(4g)"), "affected");
});

// ---------------------------------------------------------------------------------------------------------
// Item 2. SonicWall x-run placeholder (nits row 278). Synthetic from the nit; the corpus has none.
// ---------------------------------------------------------------------------------------------------------

const sonicos = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "SonicWall",
  product: "SonicOS",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const placeholder = (e: CnaAffected) => rulesOf(e).filter((r) => r.parser === "sonicwall:placeholder");

test("(+) item 2 case 1: SYNTHETIC SonicOS '0 .. <= 7.0.1-5xxx': 7.0.1-5035 unverified, with or without default unaffected", () => {
  const rows = [{ version: "0", status: "affected", lessThanOrEqual: "7.0.1-5xxx" }];
  for (const d of [undefined, "unaffected"]) {
    const e = sonicos(rows, d);
    assert.equal(status(e, "7.0.1-5035"), "unverified", `default ${d}`);
    const p = placeholder(e);
    assert.equal(p.length, 1, `default ${d}`);
    assert.equal(p[0].kind, "unparsed");
    assert.equal(p[0].status, "affected");
  }
});

test("(+/-) item 2 cases 2, 3, 4, 5, 6: SYNTHETIC '5xxx' prose and exact unverified; real Gen6 suffixes (CVE-2026-0516, CVE-2025-40603) and '7.0.x' unchanged", () => {
  for (const version of ["7.0.1-5xxx and older versions", "7.0.1-5xxx"]) {
    const e = sonicos([{ version, status: "affected" }]);
    assert.equal(status(e, "7.0.1-5035"), "unverified", version);
    assert.equal(placeholder(e).length, 1, version);
  }
  // Case 4: real CVE-2026-0516 entry, copied whole (train scoping reads its other bounds).
  const gen6 = real("CVE-2026-0516", /SonicOS/);
  assert.equal(status(gen6, "6.5.5.2-28n"), "affected");
  assert.equal(status(gen6, "6.5.5.2-29n"), "not_listed", "unchanged from NV7");
  assert.equal(status(gen6, "6.5.5.2-27n"), "affected");
  assert.equal(status(gen6, "7.0.1-5169"), "affected");
  assert.ok(!rulesOf(gen6).some((r) => r.parser === "sonicwall:placeholder"));
  // Case 5: real CVE-2025-40603 (SMA100) 'sv' suffix.
  const sma = real("CVE-2025-40603", /SMA100/);
  assert.equal(status(sma, "10.2.2.2-92sv"), "affected");
  assert.ok(!rulesOf(sma).some((r) => r.parser === "sonicwall:placeholder"));
  // Case 6: the '.x' train wildcard (x after a dot) is still a train.
  const train = sonicos([{ version: "7.0.x", status: "affected" }]);
  assert.equal(status(train, "7.0.1-5035"), "affected");
  assert.equal(placeholder(train).length, 0);
  const star = sonicos([{ version: "7.0.*", status: "affected" }]);
  assert.equal(status(star, "7.0.1-5035"), "affected");
  assert.equal(placeholder(star).length, 0);
});

test("(+) item 2: SYNTHETIC placeholder in lessThan, short x-runs and other placeholder characters are unparsed", () => {
  // The placeholder in lessThan (clean would read "7.0.1-5xxx" as build 5 and put 7.0.1-5035 outside).
  const lt = sonicos([{ version: "7.0.0", lessThan: "7.0.1-5xxx", status: "affected" }]);
  assert.equal(status(lt, "7.0.1-5035"), "unverified");
  assert.equal(placeholder(lt).length, 1);
  // '5x', '5xx', '5***', '5??', '5###', and a run before a bracket.
  for (const version of ["7.0.1-5x", "7.0.1-5xx", "7.0.1-5***", "7.0.1-5??", "7.0.1-5###", "7.0.1-5*** (TZ)"]) {
    const e = sonicos([{ version, status: "affected" }], "unaffected");
    assert.equal(status(e, "7.0.1-5035"), "unverified", version);
    assert.equal(placeholder(e).length, 1, version);
  }
});

test("(+/-) item 2: SYNTHETIC a placeholder with no digit before it is unparsed; a run followed by a digit is not a placeholder", () => {
  for (const version of ["7.0.1-xxxx", "7.0.1.xxxx", "7.0.1-x", "7.0.1-XXXX (TZ)", "7.0.1-****", "7.0.1.??"]) {
    const e = sonicos([{ version, status: "affected" }], "unaffected");
    assert.equal(status(e, "7.0.1-5035"), "unverified", version);
    assert.equal(placeholder(e).length, 1, version);
  }
  const lt = sonicos([{ version: "7.0.0", lessThan: "7.0.1-xxxx", status: "affected" }], "unaffected");
  assert.equal(status(lt, "7.0.1-5035"), "unverified");
  // Negatives: 'x' followed by a digit (SYNTHETIC '7.0.1-5x1', '7.0.1-x86') and the single '.x' / '.*' train
  // wildcards are no placeholders.
  for (const version of ["7.0.1-5x1", "7.0.1-x86", "7.0.x", "7.0.*"]) {
    assert.equal(placeholder(sonicos([{ version, status: "affected" }])).length, 0, version);
  }
});

// ---------------------------------------------------------------------------------------------------------
// Item 3. QNAP ' build N' (nits row 756).
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 3 case 1: CVE-2026-22896 NVS '< QTS 5.1.8.2823 build 20240712', default unaffected: an earlier build affected, no build unverified", () => {
  const nvs = real("CVE-2026-22896", /Network & Virtual Switch/);
  assert.equal(status(nvs, "QTS 5.1.8.2823 build 20240601"), "affected");
  assert.equal(status(nvs, "QTS 5.1.8.2823"), "unverified");
  // The bound cannot be compared, so the rule says why, not the D-22 format guard.
  assert.match(run(nvs, "QTS 5.1.8.2823").reason, /^could not evaluate: /);
  assert.equal(status(nvs, "QTS 5.1.8.2823 build 20240712"), "not_affected");
  assert.equal(status(nvs, "QTS 5.1.7.2770 build 20240520"), "affected");
});

test("(+/-) item 3 case 2: CVE-2023-39300 entry 1 QTS '4.2.6 .. < 4.2.6 build 20240618' is a range, not an empty one", () => {
  const qts = real("CVE-2023-39300", /^QTS$/);
  assert.ok(!rulesOf(qts).some((r) => r.kind === "unparsed"), "every statement parses");
  assert.equal(status(qts, "4.2.6 build 20240301"), "affected");
  // U2.10e r11 re-pin: both bounds name one release, so only the build decides; under NV8 a build comparison can
  // add affected but never clear (NV7 read no builds), so the fix build is unverified (was not_affected).
  assert.equal(status(qts, "4.2.6 build 20240618"), "unverified");
  assert.equal(status(qts, "4.2.6"), "unverified");
});

test("(+/-) item 3 case 3: CVE-2024-13086 entry 1 QTS '5.x .. < QTS 5.2.0.2851 build 20240808': an earlier build of the fix affected", () => {
  const qts = real("CVE-2024-13086", /^QTS$/);
  assert.equal(status(qts, "QTS 5.2.0.2851 build 20240701"), "affected");
  assert.equal(status(qts, "QTS 5.2.0.2851 build 20240808"), "not_affected");
});

const qnap = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "QNAP",
  product: "QTS",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});

test("(+/-) item 3 cases 4, 5, 6, 8: SYNTHETIC an exact with a build against no build unverified; build-less bounds hold every build", () => {
  // Case 5: exact with build; installed without one cannot be compared, and must not be not_listed.
  const withBuild = qnap([{ version: "QTS 5.2.0.2851 build 20240808", status: "affected" }]);
  assert.equal(status(withBuild, "QTS 5.2.0.2851"), "unverified");
  assert.match(run(withBuild, "QTS 5.2.0.2851").reason, /^could not evaluate: /);
  assert.equal(status(withBuild, "QTS 5.2.0.2851 build 20240808"), "affected");
  // Case 4: an exact without build holds every build of it.
  assert.equal(status(qnap([{ version: "QTS 5.2.0.2851", status: "affected" }]), "QTS 5.2.0.2851 build 20240808"), "affected");
  // Case 6: '< X' without build holds no build of X.
  assert.equal(status(qnap([{ version: "5.2.x", status: "affected", lessThan: "QTS 5.2.1.2930" }], "unaffected"), "QTS 5.2.1.2930 build 20241025"), "not_affected");
  // Case 8: '<= X' without build holds every build of X.
  assert.equal(status(qnap([{ version: "5.2.x", status: "affected", lessThanOrEqual: "QTS 5.2.1.2930" }]), "QTS 5.2.1.2930 build 20241025"), "affected");
});

test("(+/-) item 3: SYNTHETIC an exact with a build against another build of the same release is unverified, never cleared", () => {
  const row = { version: "QTS 5.1.8.2823 build 20240712", status: "affected" };
  for (const d of ["unaffected", undefined]) {
    for (const v of ["QTS 5.1.8.2823 build 20240601", "QTS 5.1.8.2823 build 20240801"]) {
      const r = run(qnap([row], d), v);
      assert.equal(r.status, "unverified", `default ${d}, ${v}: ${r.reason}`);
      assert.match(r.reason, /^could not evaluate: /);
    }
  }
  // Negatives: the same build is affected; another release is outside, by the default.
  assert.equal(status(qnap([row], "unaffected"), "QTS 5.1.8.2823 build 20240712"), "affected");
  assert.equal(status(qnap([row], "unaffected"), "QTS 5.1.8.2900 build 20240801"), "not_affected");
  // An unaffected exact with a build never clears another build of it.
  const unaff = qnap([{ version: "QTS 5.1.8.2823 build 20240712", status: "unaffected" }], "affected");
  assert.equal(status(unaff, "QTS 5.1.8.2823 build 20240801"), "affected");
  assert.equal(status(unaff, "QTS 5.1.8.2823 build 20240712"), "not_affected");
  // A range bound with a build orders builds: a later build is past '<= X build N' (probe Q4; documented move).
  const upTo = qnap([{ version: "5.1.x", lessThanOrEqual: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "unaffected");
  assert.equal(status(upTo, "QTS 5.1.8.2823 build 20240601"), "affected");
  // U2.10e r11 re-pin: only the build places 20240801 past the bound, and under NV8 a build comparison never
  // clears (NV7 read no builds), so it is unverified (was not_affected).
  assert.equal(status(upTo, "QTS 5.1.8.2823 build 20240801"), "unverified");
});

test("(-) item 3: SYNTHETIC an unknown or affected exact with a build, default affected: another build of the release is unverified", () => {
  // Review r12 N2: pins the exact's "other build" branch in contains (a mutant that reads it as outside gives affected
  // from the default). Pins existing behaviour.
  for (const s of ["unknown", "affected"]) {
    const r = run(qnap([{ version: "QTS 5.1.8 build 20240712", status: s }], "affected"), "QTS 5.1.8 build 20240101");
    assert.equal(r.status, "unverified", `${s}: ${r.reason}`);
    assert.match(r.reason, /^could not evaluate: /);
  }
});

test("(-) item 3: SYNTHETIC an unaffected one-release build range, default affected, never clears an earlier build", () => {
  // Review r12 N3: '4.2.6 .. < 4.2.6 build 20240618' unaffected covers 4.2.6 build 20240101 only by its build, and
  // rule (b) lets a build comparison never clear (NV7 gave affected by the default). Pins existing behaviour.
  const e = qnap([{ version: "4.2.6", status: "unaffected", lessThan: "4.2.6 build 20240618", versionType: "custom" }], "affected");
  const r = run(e, "4.2.6 build 20240101");
  assert.notEqual(r.status, "not_affected", r.reason);
  assert.equal(r.status, "unverified", r.reason);
});

test("(+) item 3: SYNTHETIC reasons show a build as the vendor writes it, ' build N'", () => {
  const exact = qnap([{ version: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "unaffected");
  assert.equal(run(exact, "QTS 5.1.8.2823 build 20240712").reason, "version 5.1.8.2823 build 20240712");
  assert.equal(run(exact, "QTS 5.1.8.2823").reason, "could not evaluate: version 5.1.8.2823 build 20240712");
  const bound = qnap([{ version: "0", lessThan: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "unaffected");
  assert.equal(run(bound, "QTS 5.1.8.2823 build 20240601").reason, "< 5.1.8.2823 build 20240712 (QTS)");
  const built = qnap([
    { version: "QTS 5.1.0.1000 build 20230101", status: "affected" },
    { version: "QTS 5.1.0.1200 build 20230501", status: "affected" },
  ]);
  assert.equal(
    run(built, "QTS 5.1.0.1100 build 20230301").reason,
    "the record lists 5.1.0.1000 build 20230101 and 5.1.0.1200 build 20230501 as affected but not 5.1.0.1100 build 20230301, which falls between them; check the advisory",
  );
});

test("(+) item 3 case 7: SYNTHETIC an unaffected bound with a build never clears a version without a build", () => {
  const e = qnap([
    { version: "QTS 5.2.0.2851 build 20240808", status: "unaffected", lessThan: "*" },
    { version: "0", status: "affected", lessThan: "QTS 5.2.0.2851 build 20240808" },
  ]);
  assert.equal(status(e, "QTS 5.2.0.2851"), "unverified");
  assert.match(run(e, "QTS 5.2.0.2851").reason, /^could not evaluate: /);
  // U2.10e r11 re-pin: an unaffected build bound it cannot compare is no longer skipped; under NV8 a rule that
  // cannot be compared for the version blocks every clear verdict (was not_affected and not_listed). Affected stands.
  const rows = [
    { version: "5.0.0", lessThan: "5.1.0", status: "affected" },
    { version: "QTS 5.1.8.2823 build 20240712", lessThan: "*", status: "unaffected" },
  ];
  assert.equal(status(qnap(rows, "unaffected"), "QTS 5.1.8.2823"), "unverified");
  assert.equal(status(qnap(rows), "QTS 5.1.8.2823"), "unverified");
  assert.equal(status(qnap(rows, "affected"), "QTS 5.1.8.2823"), "affected");
});

test("(+/-) item 3: SYNTHETIC a build lower bound cannot be compared; 'Build N' in capitals is a build", () => {
  // A lower bound with a build against the same release without one is not inside the range.
  const lower = qnap([{ version: "QTS 5.2.0.2851 build 20240808", lessThan: "QTS 5.3", status: "affected" }]);
  const v = run(lower, "QTS 5.2.0.2851");
  assert.equal(v.status, "unverified");
  assert.match(v.reason, /^could not evaluate: /);
  assert.equal(status(lower, "QTS 5.2.0.2851 build 20240901"), "affected");
  // ' Build N' and ' BUILD N'.
  const caps = qnap([{ version: "0", lessThan: "QTS 5.1.8.2823 Build 20240712", status: "affected" }], "unaffected");
  assert.equal(status(caps, "QTS 5.1.8.2823 build 20240601"), "affected");
  assert.equal(status(caps, "QTS 5.1.8.2823 BUILD 20240712"), "not_affected");
});

test("(+/-) item 3: SYNTHETIC a QNAP value that already holds '+' is unparsed, not read as a build", () => {
  for (const row of [
    { version: "QTS 5.1.0+1234", status: "affected" },
    { version: "0", lessThan: "QTS 5.1.0+1234", status: "affected" },
  ]) {
    const e = qnap([row], "unaffected");
    const rules = rulesOf(e);
    assert.deepEqual(rules.map((r) => [r.kind, r.parser]), [["unparsed", "qnap:placeholder"]], JSON.stringify(row));
    assert.equal(status(e, "QTS 5.1.0.1000"), "unverified");
  }
});

test("(+/-) item 3: CVE-2023-39300 earlier build affected; WatchGuard '+build' values (CVE-2024-5974) keep their meaning", () => {
  // Positive first (the WatchGuard part is the negative).
  assert.equal(status(real("CVE-2023-39300", /^QTS$/), "4.2.6 build 20240301"), "affected");
  const wg = real("CVE-2024-5974", /Fireware OS/);
  const fw = { a: record("CVE-2024-5974").affected[1], opts: wg.opts };
  assert.equal(fw.a.versions?.[0]?.lessThan, "12.5.12+701324");
  assert.equal(status(fw, "12.5.11"), "affected");
  assert.equal(status(fw, "12.5.12"), "affected");
  // The NV7 verdicts, pinned: '12.5.12' with no build still orders below the bound (the follow-up nit).
  assert.equal(status(fw, "12.5.12+701323"), "affected");
  assert.equal(status(fw, "12.5.12+701324"), "not_affected");
  assert.equal(status(fw, "12.5.13"), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Item 4. A range {version X, lessThanOrEqual X}: X, and an unknown range below it ("X and earlier"?).
// ---------------------------------------------------------------------------------------------------------

const SINGLE_POINT = /^the record gives (.+) as both the start and the end of a range, which may mean \1 and earlier; check the advisory$/;

test("(+/-) item 4 case 1: CVE-2024-42028 UniFi Network Application '8.4.62 .. <= 8.4.62', default unaffected, not vendor-filed: 8.4.62 affected, every other version unverified (D-26)", () => {
  const unifi = real("CVE-2024-42028", /UniFi Network Application/);
  assert.equal(record("CVE-2024-42028").filedByVendor, false);
  // 8.4.62 is affected under both readings ("only 8.4.62", "8.4.62 and earlier").
  assert.equal(status(unifi, "8.4.62"), "affected");
  const earlier = run(unifi, "8.3.32");
  assert.equal(earlier.status, "unverified");
  assert.match(earlier.reason, SINGLE_POINT);
  assert.equal(status(unifi, "7.0.0"), "unverified");
  // The record names one version and nothing above it, so it is the D-26 exact-only shape: it clears nothing,
  // as the same record written as a plain exact '8.4.62' does.
  for (const v of ["8.4.63", "8.5.6", "9.0.114"]) assert.equal(status(unifi, v), "unverified", v);
  const plain: Real = { a: { ...unifi.a, versions: [{ version: "8.4.62", status: "affected" }] }, opts: unifi.opts };
  for (const v of ["8.3.32", "8.4.62", "8.4.63", "9.0.114"]) assert.equal(status(unifi, v), status(plain, v), v);
  assert.deepEqual(
    rulesOf(unifi).map((r) => [r.kind, r.status, r.value, r.lo, r.hi, r.hiInclusive, r.parser]),
    [
      ["exact", "affected", "8.4.62", undefined, undefined, undefined, "generic:range"],
      ["range", "unknown", undefined, undefined, "8.4.62", false, "generic:single-point"],
      ["all", "unknown", undefined, undefined, undefined, undefined, "d26:exact-only"],
    ],
  );
  // Negative: the same record filed by the vendor says the versions above X follow the default.
  assert.equal(status({ a: unifi.a, opts: VENDOR }, "8.4.63"), "not_affected");
});

test("(+/-) item 4 cases 2, 3, 4, 5, 6: SYNTHETIC single point unknown unverified, unaffected unparsed (blocks clear verdicts); lossy pfSense, real ranges and exacts unchanged", () => {
  const point = (st: string, defaultStatus?: string): CnaAffected => ({
    vendor: "Ubiquiti Inc",
    product: "UniFi Network Application",
    ...(defaultStatus ? { defaultStatus } : {}),
    versions: [{ version: "8.4.62", status: st, lessThanOrEqual: "8.4.62" }],
  });
  // Case 2: an unknown point: the point and earlier unverified; later follows the (absent) default.
  assert.equal(status(point("unknown"), "8.0.0"), "unverified");
  assert.equal(status(point("unknown"), "8.4.62"), "unverified");
  assert.equal(status(point("unknown"), "9.0.0"), "not_listed");
  // Default affected makes every version affected under both readings.
  for (const v of ["8.0.0", "8.4.62", "9.0.0"]) assert.equal(status(point("affected", "affected"), v), "affected", v);
  // Under default affected an unknown point still blocks itself and earlier versions.
  assert.equal(status(point("unknown", "affected"), "8.0.0"), "unverified");
  assert.equal(status(point("unknown", "affected"), "9.0.0"), "affected");
  // No default: earlier unverified, the point affected, later not_listed.
  assert.equal(status(point("affected"), "8.4.61"), "unverified");
  assert.equal(status(point("affected"), "8.4.62"), "affected");
  assert.equal(status(point("affected"), "8.4.63"), "not_listed");
  // Case 3: the unparsed unaffected point blocks clear verdicts (rule (a)); under default affected that is affected.
  assert.equal(status(point("unaffected", "affected"), "8.4.62"), "affected");
  // Case 4: pfSense lossy '-RELEASE-pN' bound stays the point 2.7.2.
  const pf: CnaAffected = { vendor: "Netgate", product: "pfSense", versions: [{ version: "2.7.2-RELEASE", status: "affected", lessThanOrEqual: "2.7.2-RELEASE-p1" }] };
  assert.equal(status(pf, "2.7.2"), "affected");
  // Case 5: a real range.
  const range: CnaAffected = { vendor: "Ubiquiti Inc", product: "UniFi Network Application", defaultStatus: "unaffected", versions: [{ version: "8.4.0", status: "affected", lessThanOrEqual: "8.4.62" }] };
  assert.equal(status(range, "8.4.10"), "affected");
  assert.equal(status(range, "8.4.63"), "not_affected");
  // Case 6: an exact single point.
  const exact: CnaAffected = { vendor: "Ubiquiti Inc", product: "UniFi Network Application", defaultStatus: "unaffected", versions: [{ version: "8.4.62", status: "affected" }] };
  assert.equal(status(exact, "8.4.61"), "not_affected");
  assert.equal(status(exact, "8.4.62"), "affected");
  // '0.0 .. <= 0.0' stays the range '<= 0', as '0 .. <= 0' does.
  const zero: CnaAffected = { vendor: "Acme", product: "Widget", defaultStatus: "unaffected", versions: [{ version: "0.0", status: "affected", lessThanOrEqual: "0.0" }] };
  assert.deepEqual(rulesOf(zero).map((r) => [r.kind, r.hi, r.hiInclusive]), [["range", "0.0", true]]);
  assert.equal(status(zero, "0.0"), "affected");
  assert.equal(status(zero, "1.0"), "not_affected");
});

test("(+/-) item 4: SYNTHETIC a wildcard lower bound ('7.0.x .. <= 7.0') is no single point; it stays unparsed", () => {
  for (const vendor of ["Acme", "SonicWall"]) {
    const e: CnaAffected = { vendor, product: vendor === "SonicWall" ? "SonicOS" : "Widget", defaultStatus: "unaffected", versions: [{ version: "7.0.x", lessThanOrEqual: "7.0", status: "affected" }] };
    assert.ok(!rulesOf(e).some((r) => r.parser === "generic:single-point"), vendor);
    assert.deepEqual(rulesOf(e).map((r) => r.kind), ["unparsed"], vendor);
    for (const v of vendor === "SonicWall" ? ["7.0.1-5035", "7.0.0-5000", "6.5.4.4-44n"] : ["7.0.1", "7.0", "6.9"]) {
      assert.notEqual(status(e, v), "not_affected", `${vendor} ${v}`);
      assert.equal(status(e, v), "unverified", `${vendor} ${v}`);
    }
  }
});

test("(+/-) item 4 case 3: SYNTHETIC an unaffected QNAP single point with a build is unparsed and blocks clear verdicts: under default affected, affected", () => {
  for (const version of ["QTS 5.1.8.2823 build 20240712", "QTS 5.1.8.2823"]) {
    const e = qnap([{ version, lessThanOrEqual: "QTS 5.1.8.2823 build 20240712", status: "unaffected" }], "affected");
    assert.deepEqual(rulesOf(e).map((r) => [r.kind, r.status]), [["unparsed", "unaffected"]], version);
    for (const v of ["QTS 5.1.8.2823 build 20240712", "QTS 5.1.8.2823 build 20240601", "QTS 5.1.7.2770 build 20240101"]) {
      assert.equal(status(e, v), "affected", `${version}: ${v}`);
    }
  }
});

test("(+/-) item 4: SYNTHETIC a pfSense single point with the same -pN on both sides is a single point, not a real range", () => {
  const pf = (version: string, upper: string, product = "pfSense CE"): CnaAffected => ({
    vendor: "Netgate",
    product,
    defaultStatus: "unaffected",
    versions: [{ version, lessThanOrEqual: upper, status: "affected" }],
  });
  const same = pf("2.7.2-RELEASE-p1", "2.7.2-RELEASE-p1");
  for (const v of ["2.7.1-RELEASE", "2.7.1"]) {
    const r = run(same, v);
    assert.equal(r.status, "unverified", v);
    assert.match(r.reason, SINGLE_POINT, v);
  }
  assert.equal(status(same, "2.7.2"), "affected");
  assert.equal(status(pf("24.03-RELEASE-p1", "24.03-RELEASE-p1", "pfSense Plus"), "23.09.1-RELEASE"), "unverified");
  // '-RELEASE-p0' is the same point as no -pN.
  assert.equal(status(pf("2.7.2", "2.7.2-RELEASE-p0"), "2.7.1"), "unverified");
  // Negative: p0 to p1, and p1 to p2, are real ranges; nothing earlier is named.
  assert.equal(status(pf("2.7.2-RELEASE", "2.7.2-RELEASE-p1"), "2.7.1"), "not_affected");
  assert.equal(status(pf("2.7.2-RELEASE-p1", "2.7.2-RELEASE-p2"), "2.7.1"), "not_affected");
});

test("(+/-) item 4: SYNTHETIC the single point keeps its qualifier: '2.7.2 CE .. <= 2.7.2 CE' says nothing of Plus", () => {
  const pf: CnaAffected = { vendor: "Netgate", product: "pfSense", defaultStatus: "unaffected", versions: [{ version: "2.7.2 CE", lessThanOrEqual: "2.7.2 CE", status: "affected" }] };
  assert.equal(status(pf, "2.7.2 CE"), "affected");
  assert.equal(status(pf, "2.7.1 CE"), "unverified");
  assert.equal(status(pf, "2.7.2 Plus"), "not_affected");
  assert.equal(status(pf, "2.7.1 Plus"), "not_affected");
});

test("(-) item 4: the single point's unknown '< X' range is no D-24 train statement (SonicWall hard mode)", () => {
  const e = sonicos([
    { version: "7.3.3-7015 and older versions", status: "affected" },
    { version: "8.2.2-8015 and older versions", status: "affected" },
    { version: "7.1.1-7040", lessThanOrEqual: "7.1.1-7040", status: "affected" },
  ]);
  const rules = rulesOf(e);
  const sp = rules.filter((r) => r.parser === "generic:single-point");
  assert.equal(sp.length, 1);
  assert.equal(sp[0].prefix, undefined);
  assert.equal(sp[0].softPrefix, undefined);
  // The two prose statements keep their trains (7 and 8), as without the third row.
  const base = rulesOf(sonicos([
    { version: "7.3.3-7015 and older versions", status: "affected" },
    { version: "8.2.2-8015 and older versions", status: "affected" },
  ]));
  assert.deepEqual(rules.slice(0, 2), base);
});

// ---------------------------------------------------------------------------------------------------------
// Every-version rows, QNAP single points, build precision and placeholder edges.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 4: SYNTHETIC an every-version unaffected row cannot clear the versions below a single point", () => {
  // CVE-2024-42028's entry with its default written as a row (N3, 2026-12-11), in each every-version spelling.
  const point = { version: "8.4.62", lessThanOrEqual: "8.4.62", status: "affected", versionType: "semver" };
  for (const [row, defaultStatus] of [
    [{ version: "0", lessThan: "*", status: "unaffected", versionType: "semver" }, undefined],
    [{ version: "0.0.0", lessThan: "*", status: "unaffected", versionType: "semver" }, "unknown"],
  ] as const) {
    const e: CnaAffected = { vendor: "Ubiquiti", product: "UniFi Network Application", ...(defaultStatus ? { defaultStatus } : {}), versions: [point, row] };
    for (const v of ["8.3.32", "7.5.187"]) {
      const r = run(e, v);
      assert.equal(r.status, "unverified", `${row.version}, ${v}: ${r.reason}`);
      assert.match(r.reason, SINGLE_POINT);
    }
    assert.equal(status(e, "8.4.62"), "affected");
    // Above the point the row is ignored too: nothing decides, so not_listed (never affected).
    assert.equal(status(e, "8.4.63"), "not_listed");
  }
  // The qualified row form: a QTS row is ignored for a QTS point; a QuTS hero row still clears hero versions.
  const q = qnap([
    { version: "QTS 5.1.8", lessThanOrEqual: "QTS 5.1.8", status: "affected" },
    { version: "QTS 0", lessThan: "*", status: "unaffected" },
    { version: "QuTS hero h0", lessThan: "*", status: "unaffected" },
  ]);
  const below = run(q, "QTS 5.1.7");
  assert.equal(below.status, "unverified", below.reason);
  assert.match(below.reason, SINGLE_POINT);
  assert.equal(status(q, "QTS 5.1.8"), "affected");
  assert.equal(status(q, "QuTS hero h5.1.7"), "not_affected");
});

test("(+/-) item 4: SYNTHETIC a two-part single point under default unaffected opens its D-26 head, as the plain two-part exact does", () => {
  // '8.4' may be the whole 8.4 line, whether written as an exact or as '8.4 .. <= 8.4' (D-26, 2026-12-11).
  for (const upper of ["8.4", "8.4.0"]) {
    const e: CnaAffected = { vendor: "Acme", product: "Widget", defaultStatus: "unaffected", versions: [{ version: "8.4", lessThanOrEqual: upper, status: "affected" }] };
    for (const v of ["8.4.1", "8.4.5", "8.5", "9.0"]) assert.equal(status(e, v), "unverified", `${upper}: ${v}`);
    assert.ok(rulesOf(e).some((r) => r.parser === "generic:open-head"), upper);
    assert.equal(status(e, "8.4"), "affected");
    assert.equal(status(e, "8.3.9"), "unverified");
    // Never safer than the plain exact: every version the plain exact does not clear, the point does not clear.
    const alone: CnaAffected = { vendor: "Acme", product: "Widget", defaultStatus: "unaffected", versions: [{ version: "8.4", status: "affected" }] };
    for (const v of ["8.3", "8.3.9", "8.4", "8.4.1", "8.4.5", "8.5", "9.0"]) {
      if (status(alone, v) !== "not_affected") assert.notEqual(status(e, v), "not_affected", `${upper}: ${v}`);
    }
  }
  // Negative: a three-part single point opens no head (CVE-2024-42028 filed by the vendor: above X follows the default).
  const three: CnaAffected = { vendor: "Acme", product: "Widget", defaultStatus: "unaffected", versions: [{ version: "8.4.62", lessThanOrEqual: "8.4.62", status: "affected" }] };
  assert.equal(status(three, "8.4.63"), "not_affected");
  assert.ok(!rulesOf(three).some((r) => r.parser === "generic:open-head"));
});

test("(+/-) item 4: SYNTHETIC QNAP single points with builds ('X build N .. <= X build N', 'X .. <= X build N')", () => {
  // 'X build N .. <= X build N': a later build of X is past the point under both readings; an earlier one is not.
  const same = qnap([{ version: "QTS 5.1.8.2823 build 20240712", lessThanOrEqual: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "unaffected");
  assert.equal(status(same, "QTS 5.1.8.2823 build 20240712"), "affected");
  // U2.10e r11 re-pin: only the build places a later build past the point; a build comparison never clears under
  // NV8 (was not_affected).
  assert.equal(status(same, "QTS 5.1.8.2823 build 20240801"), "unverified");
  const earlierBuild = run(same, "QTS 5.1.8.2823 build 20240601");
  assert.equal(earlierBuild.status, "unverified", earlierBuild.reason);
  assert.equal(
    earlierBuild.reason,
    "the record gives 5.1.8.2823 build 20240712 as both the start and the end of a range, which may mean 5.1.8.2823 build 20240712 and earlier; check the advisory",
  );
  assert.equal(status(same, "QTS 5.1.7.2770 build 20240101"), "unverified");
  assert.equal(status(same, "QTS 5.1.8.2823"), "unverified");
  // 'X .. <= X build N' names one release, too: earlier releases are unknown, not cleared.
  const half = qnap([{ version: "QTS 5.1.8.2823", lessThanOrEqual: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "unaffected");
  const r = run(half, "QTS 5.1.7.2770");
  assert.equal(r.status, "unverified", r.reason);
  assert.match(r.reason, /^the record gives 5\.1\.8\.2823 as both the start and the end/);
  assert.equal(status(half, "QTS 5.1.8.2823 build 20240601"), "affected");
  // U2.10e r11 re-pin: only the build places 20240801 past the bound; a build never clears under NV8 (was not_affected).
  assert.equal(status(half, "QTS 5.1.8.2823 build 20240801"), "unverified");
  // Under default affected the versions below an affected point are affected under both readings.
  const halfAffected = qnap([{ version: "QTS 5.1.8.2823", lessThanOrEqual: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "affected");
  assert.equal(status(halfAffected, "QTS 5.1.7.2770"), "affected");
  // Negative: '4.2.6 .. < 4.2.6 build N' (strict) stays a real range (item 3 case 2).
  const strict = qnap([{ version: "QTS 4.2.6", lessThan: "QTS 4.2.6 build 20240618", status: "affected" }], "unaffected");
  // U2.10e r11 re-pin: both bounds name one release, so only a build decides; under NV8 a build comparison never
  // clears, so 4.2.5 is unverified (was not_affected).
  assert.equal(status(strict, "QTS 4.2.5"), "unverified");
});

test("(+/-) item 3: SYNTHETIC a QNAP build is no version part when checking precision against a bound", () => {
  const e = qnap([{ version: "QTS 5.1.8.2823", lessThan: "QTS 5.2", status: "affected" }], "unaffected");
  const r = run(e, "QTS 5.1.8 build 20240801");
  assert.equal(r.status, "unverified", r.reason);
  assert.equal(r.reason, "version format not recognised");
  assert.equal(status(e, "QTS 5.1.8"), "unverified");
  // Negatives: full versions with builds are placed as before.
  assert.equal(status(e, "QTS 5.1.8.2900 build 20240801"), "affected");
  assert.equal(status(e, "QTS 5.1.7.2000 build 20230101"), "not_affected");
});

test("(+/-) item 2: SYNTHETIC several wildcard parts, and a run before a Gen6 suffix, are placeholders", () => {
  for (const [version, installed] of [
    ["10.2.x.x", "10.2.1.5"],
    ["7.x.x", "7.0.1-5035"],
    ["10.2.0.8-xxsv", "10.2.0.8-37sv"],
    ["10.2.*.*", "10.2.1.5"],
    ["7.0.x-5035", "7.0.1-5035"],
  ]) {
    const e = sonicos([{ version, status: "affected" }], "unaffected");
    assert.equal(status(e, installed), "unverified", version);
    assert.equal(placeholder(e).length, 1, version);
  }
  // Negatives: a single trailing '.x' / '.*' is the train wildcard; a real Gen6 build is no placeholder.
  for (const version of ["10.2.x", "7.x", "10.2.0.8-37sv"]) assert.equal(placeholder(sonicos([{ version, status: "affected" }])).length, 0, version);
});

test("(+/-) item 2: SYNTHETIC only the Gen6 suffixes the corpus holds (n, o, sv) are dropped", () => {
  for (const upper of ["7.0.1-5zz", "7.0.1-5nnn", "7.0.1-5yyy"]) {
    const e = sonicos([{ version: "0", lessThanOrEqual: upper, status: "affected" }], "unaffected");
    assert.equal(status(e, "7.0.1-5035"), "unverified", upper);
    const prose = sonicos([{ version: `${upper} and older versions`, status: "affected" }], "unaffected");
    assert.equal(status(prose, "7.0.1-5035"), "unverified", `${upper} prose`);
  }
  // Negatives: the three real suffixes still order (CVE-2026-0516 'n', CVE-2025-40603 'sv' above; 'o' here).
  const o = sonicos([{ version: "5.9.2.14-12o and older versions", status: "affected" }], "unaffected");
  assert.equal(status(o, "5.9.2.14-11o"), "affected");
  assert.equal(status(o, "5.9.2.14-13o"), "not_affected");
  const sv = sonicos([{ version: "10.2.1.15-81sv and earlier versions", status: "affected" }], "unaffected");
  assert.equal(status(sv, "10.2.1.15-80sv"), "affected");
});

test("(+/-) item 2: SYNTHETIC a '.x' or '.*' on a build number ('7.0.1-5.x') is a placeholder, not the train 7.0.1-5", () => {
  // As '7.0.1-5xxx' names the 5xxx builds, '-5.x' may; read as the train 7.0.1-5, a lone affected exact under
  // default unaffected would clear 7.0.1-5035.
  for (const version of ["7.0.1-5.x", "7.0.1-5.*", "7.0.1-5.X"]) {
    const e = sonicos([{ version, status: "affected" }], "unaffected");
    assert.equal(status(e, "7.0.1-5035"), "unverified", version);
    assert.equal(placeholder(e).length, 1, version);
  }
  const hi = sonicos([{ version: "7.0.0", lessThanOrEqual: "7.0.1-5.x", status: "affected" }], "unaffected");
  assert.equal(status(hi, "7.0.1-5035"), "unverified");
  assert.equal(placeholder(hi).length, 1);
  // Negatives: the '.x' train wildcard after a dotted release, and a build followed by more parts, are unchanged.
  for (const version of ["7.0.x", "7.0.1.x", "6.5.4.4-44n"]) assert.equal(placeholder(sonicos([{ version, status: "affected" }])).length, 0, version);
});

test("(+) items 1, 2, 3: SYNTHETIC pins for placeholder edges, build reasons and one-number trains", () => {
  // '.?' alone is a placeholder; '.xx86' (a run followed by a digit) is not.
  assert.equal(placeholder(sonicos([{ version: "7.0.1.?", status: "affected" }])).length, 1);
  assert.equal(placeholder(sonicos([{ version: "7.0.1.xx86", status: "affected" }])).length, 0);
  // WatchGuard is not build-aware: its '+' stays in the reason.
  const wg: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", versions: [{ version: "12.0", lessThan: "12.5.12+701324", status: "affected" }] };
  assert.equal(run(wg, "12.5.11").reason, ">= 12.0 and < 12.5.12+701324");
  // A QNAP lower bound with a build reads ' build N'.
  const lower = qnap([{ version: "QTS 5.2.0.2851 build 20240808", lessThan: "QTS 5.3", status: "affected" }]);
  assert.equal(run(lower, "QTS 5.2.0.2851 build 20240901").reason, ">= 5.2.0.2851 build 20240808 and < 5.3 (QTS)");
  // A one-number release is in the train of its own tokens: '14' and '14.5' pair.
  const one: CnaAffected = { vendor: "Acme", product: "Widget", versions: [{ version: "14", status: "affected" }, { version: "14.5", status: "affected" }] };
  assertGap(one, "14.3");
});

test("(+/-) item 1: CVE-2024-20352 Emergency Responder lists '11.5(4)' and '11.5(4)SU2' ... 'SU11': the base release starts the SU series, so 11.5(4)SU1 is unverified", () => {
  const cer = real("CVE-2024-20352", /Emergency Responder/);
  assert.equal(record("CVE-2024-20352").filedByVendor, true);
  const r = run(cer, "11.5(4)SU1");
  assert.equal(r.status, "unverified", r.reason);
  assert.equal(r.reason, "the record lists 11.5(4) and 11.5(4)SU2 as affected but not 11.5(4)SU1, which falls between them; check the advisory");
  assert.equal(status(cer, "11.5(4)SU5"), "unverified");
  assert.equal(status(cer, "11.5(4)"), "affected");
  assert.equal(status(cer, "11.5(4)SU2"), "affected");
  // Negative: past the series' last listed member is a train end.
  assert.equal(status(cer, "11.5(4)SU12"), "not_listed");
});

test("(+/-) item 1: SYNTHETIC a base release and its suffix series in other spellings (IOS 'M', ISE ' Patch', WatchGuard '_U')", () => {
  const cisco = (product: string, values: string[]): CnaAffected => ({ vendor: "Cisco", product, versions: values.map((version) => ({ version, status: "affected" })) });
  // The base's tokens are the series' train ('15.2(4)M' before '15.2(4)M2'), or the train less its word.
  assertGap(cisco("IOS", ["15.2(4)M", "15.2(4)M2"]), "15.2(4)M1");
  assertGap(cisco("Identity Services Engine Software", ["3.3", "3.3 Patch 3"]), "3.3 Patch 1");
  const wg: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", versions: [{ version: "12.10.3", status: "affected" }, { version: "12.10.3_U3", status: "affected" }] };
  assertGap(wg, "12.10.3_U1");
  // A suffix of two words (CVE-2026-20075 writes '3.10.6' and '3.10.6 Security Update 03').
  assertGap(cisco("Secure Firewall Management Center", ["3.10.6", "3.10.6 Security Update 03"]), "3.10.6 Security Update 1");
  // Negatives: train ends, and a release that is not the series' base.
  assert.equal(status(cisco("IOS", ["15.2(4)M", "15.2(4)M2"]), "15.2(4)M3"), "not_listed");
  assert.equal(status(cisco("Identity Services Engine Software", ["3.3", "3.3 Patch 3"]), "3.3 Patch 4"), "not_listed");
  assert.equal(status(wg, "12.10.4"), "not_listed");
  assert.equal(status(cisco("Emergency Responder", ["11.5(3)", "11.5(4)SU2"]), "11.5(4)SU1"), "not_listed");
  assert.equal(status(cisco("IOS", ["15.2(3)M", "15.2(4)M2"]), "15.2(4)M1"), "not_listed");
});

test("(+/-) item 4: a single point filed by someone other than the vendor, or on a partial-list product, is exact-only (D-26)", () => {
  const mx = (version: string): CnaAffected => ({ vendor: "Cisco", product: "Meraki MX", versions: [{ version, lessThanOrEqual: version, status: "affected" }] });
  const partial: Real = { a: mx("18.107"), opts: { filedByVendor: true, partialList: true } };
  assert.equal(status(partial, "18.107"), "affected");
  for (const v of ["18.106", "18.108", "19.1"]) assert.equal(status(partial, v), "unverified", v);
  // Negative: the vendor on a product without the flag; the versions above X follow the (absent) default.
  assert.equal(status(mx("18.107"), "18.108"), "not_listed");
  // A QNAP single point with a build, not vendor-filed: no build or release above it is cleared.
  const q: Real = { a: qnap([{ version: "QTS 5.1.8.2823 build 20240712", lessThanOrEqual: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "unaffected"), opts: { filedByVendor: false } };
  for (const v of ["QTS 5.1.8.2823 build 20240801", "QTS 5.2.0.2851 build 20240808"]) assert.equal(status(q, v), "unverified", v);
  assert.equal(status(q, "QTS 5.1.8.2823 build 20240712"), "affected");
  // Negative: a real range beside the point makes the entry more than exact-only.
  const ranged: Real = {
    a: { vendor: "Ubiquiti Inc", product: "UniFi Network Application", defaultStatus: "unaffected", versions: [{ version: "8.4.62", lessThanOrEqual: "8.4.62", status: "affected" }, { version: "7.0.0", lessThan: "7.1.0", status: "affected" }] },
    opts: { filedByVendor: false },
  };
  assert.equal(status(ranged, "8.5.6"), "not_affected");
});

test("(+/-) item 4: SYNTHETIC a reversed pfSense lossy range ('-p2 .. <= -p1') is unparsed, not a single point", () => {
  const e: CnaAffected = { vendor: "Netgate", product: "pfSense Plus", defaultStatus: "unaffected", versions: [{ version: "23.05-RELEASE-p2", lessThanOrEqual: "23.05-RELEASE-p1", status: "affected" }] };
  assert.deepEqual(rulesOf(e).map((r) => [r.kind, r.parser]), [["unparsed", "pfsense:range"]]);
  assert.equal(status(e, "23.05"), "unverified");
  // Reversed with '-pN' on the lower bound only ('-p2 .. <= p0'): unparsed too, as its '-p2 .. <= -p1' twin.
  for (const [version, upper] of [["2.7.2-RELEASE-p2", "2.7.2-RELEASE"], ["2.7.2-RELEASE-p2", "2.7.2"]]) {
    const rev: CnaAffected = { vendor: "Netgate", product: "pfSense CE", defaultStatus: "unaffected", versions: [{ version, lessThanOrEqual: upper, status: "affected" }] };
    assert.deepEqual(rulesOf(rev).map((r) => [r.kind, r.parser]), [["unparsed", "pfsense:range"]], `${version} .. <= ${upper}`);
  }
  // Negative: '-p1 .. <= -p1' and 'p0 .. <= p0' stay single points.
  for (const v of ["2.7.2-RELEASE", "2.7.2"]) {
    const p0: CnaAffected = { ...e, versions: [{ version: v, lessThanOrEqual: "2.7.2-RELEASE", status: "affected" }] };
    assert.ok(rulesOf(p0).some((r) => r.parser === "generic:single-point"), v);
  }
  // Negative: the same -pN on both sides is still the single point.
  const same: CnaAffected = { ...e, versions: [{ version: "23.05-RELEASE-p1", lessThanOrEqual: "23.05-RELEASE-p1", status: "affected" }] };
  assert.ok(rulesOf(same).some((r) => r.parser === "generic:single-point"));
});

test("(+/-) item 3: SYNTHETIC a QNAP range between two builds of one release ('X build N .. <= X build M', N < M) is the range as written for affected; a build never clears", () => {
  const e = qnap([{ version: "QTS 5.1.8.2823 build 20240601", lessThanOrEqual: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "unaffected");
  assert.ok(!rulesOf(e).some((r) => r.parser === "generic:single-point"));
  // U2.10e r11 re-pin: both bounds name one release, so the build decides for every version; under NV8 a build
  // comparison adds affected but never clears (was not_affected for 5.1.7.2000 and for builds 20240501, 20240801).
  assert.equal(status(e, "QTS 5.1.7.2000 build 20240101"), "unverified");
  assert.equal(status(e, "QTS 5.1.8.2823 build 20240501"), "unverified");
  assert.equal(status(e, "QTS 5.1.8.2823 build 20240601"), "affected");
  assert.equal(status(e, "QTS 5.1.8.2823 build 20240712"), "affected");
  assert.equal(status(e, "QTS 5.1.8.2823 build 20240801"), "unverified");
});

test("(+/-) item 3: SYNTHETIC a QNAP build is no part of a release train, for a train wildcard and for a train-scoped bound", () => {
  // '5.1.0.x' is the 5.1.0 train; '5.1 build N' is 5.1 (equal to 5.1.0) with a build.
  const train = qnap([{ version: "QTS 5.1.0.x", status: "affected" }], "unaffected");
  assert.equal(status(train, "QTS 5.1 build 20240712"), "affected");
  assert.equal(status(train, "QTS 5.2 build 20240712"), "not_affected");
  // A train-scoped bound (no lower bound, a train prefix), as published.
  const scoped = {
    vendor: "QNAP",
    product: "QTS",
    defaultStatus: "unaffected" as const,
    profile: "qnap",
    rules: [{ kind: "range" as const, status: "affected" as const, hi: "5.1.9", hiInclusive: false, prefix: "5.1.0", parser: "generic:range", raw: {} }],
  };
  assert.equal(evaluate([scoped], { version: "QTS 5.1 build 20240712" }).status, "affected");
  assert.equal(evaluate([scoped], { version: "QTS 5.2 build 20240712" }).status, "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// IOS XR maintenance releases in exact lists, the wildcard guard with a QNAP build, peer order, point spelling.
// ---------------------------------------------------------------------------------------------------------

// CVE-2022-20846 (IOS XR, vendor-filed, no default, an exact list) from the U2.10d fixtures.
const xrRecord = (JSON.parse(readFileSync(new URL("../fixtures/u2-10d-cves.json", import.meta.url), "utf8")) as Fixture[]).find((x) => x.id === "CVE-2022-20846");
const xrList = (): CnaAffected => {
  const a = xrRecord?.affected.find((x) => /IOS XR/.test(x.product ?? ""));
  assert.ok(a, "CVE-2022-20846 has an IOS XR entry");
  return a;
};

test("(+/-) item 1: CVE-2022-20846 IOS XR exact list, no default: an unlisted maintenance release (third part 10 or more) is unverified", () => {
  // IOS XR maintenance releases cannot be ordered against three-part releases (7.3.15 shipped between 7.3.1 and
  // 7.3.2), so numeric order would call 7.3.26 a train end. The record lists 7.3.1, 7.3.15, 7.3.16, 7.3.2, 7.3.27,
  // 7.3.3, 7.3.4; 7.2.0, 7.2.1, 7.2.12, 7.2.2; 7.4.1, 7.4.15, 7.4.16, 7.4.2.
  const xr = xrList();
  for (const v of ["7.3.26", "7.3.51", "7.2.13", "7.4.17", "7.3.10"]) {
    const r = run(xr, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
    assert.equal(r.rule?.parser, "cisco:xr-maintenance", v);
  }
  // The reason fits an exact list as well as a range: it names no bound.
  assert.equal(run(xr, "7.3.26").reason, "IOS XR maintenance releases in the 7.3 train cannot be ordered against the versions the record names; check the advisory");
  // Listed releases are matched first.
  for (const v of ["7.3.16", "7.3.27", "7.2.12", "6.5.92", "7.3.2"]) assert.equal(status(xr, v), "affected", v);
  // A three-part release above the train's top, and a train with no listed release, stay not_listed.
  for (const v of ["6.9.2", "6.8.3", "7.8.1", "7.8.12"]) assert.equal(status(xr, v), "not_listed", v);
});

test("(+/-) item 1: SYNTHETIC the IOS XR exact-list band applies only with no default; a listed unaffected release still wins", () => {
  const xr = (defaultStatus: string | undefined, extra: CnaAffected["versions"] = []): CnaAffected => ({
    vendor: "Cisco",
    product: "Cisco IOS XR Software",
    ...(defaultStatus ? { defaultStatus } : {}),
    versions: [...["7.3.1", "7.3.15", "7.3.2", "7.3.3", "7.3.5"].map((version) => ({ version, status: "affected" })), ...extra],
  });
  for (const d of [undefined, "unknown"]) {
    assert.equal(status(xr(d), "7.3.16"), "unverified", String(d));
    assert.equal(status(xr(d), "7.3.15"), "affected", String(d));
  }
  // The vendor's default decides the unlisted releases, as before.
  assert.equal(status(xr("unaffected"), "7.3.16"), "not_affected");
  assert.equal(status(xr("affected"), "7.3.16"), "affected");
  for (const d of ["unaffected", "affected"]) assert.ok(!rulesOf(xr(d)).some((r) => r.parser === "cisco:xr-maintenance"), d);
  // A maintenance release the record lists as unaffected is not_affected.
  assert.equal(status(xr(undefined, [{ version: "7.3.16", status: "unaffected" }]), "7.3.16"), "not_affected");
  // Other Cisco products are unchanged: an ASA exact list orders its releases numerically.
  const asa: CnaAffected = { vendor: "Cisco", product: "Cisco Adaptive Security Appliance (ASA) Software", versions: ["9.18.1", "9.18.2"].map((version) => ({ version, status: "affected" })) };
  assert.equal(status(asa, "9.18.12"), "not_listed");
  assert.ok(!rulesOf(asa).some((r) => r.parser === "cisco:xr-maintenance"));
});

test("(+/-) item 4: SYNTHETIC a QNAP build on the upper bound does not get a wildcard lower bound past the guard ('5.1.x .. <= 5.1 build N')", () => {
  // '5.1.x .. <= 5.1' names the 5.1 train but bounds it at 5.1, which would clear 5.1.5: unparsed. A build on the
  // upper bound does not change that.
  for (const upper of [{ lessThanOrEqual: "5.1 build 20230101" }, { lessThan: "5.1 build 20230101" }, { lessThanOrEqual: "QTS 5.1 build 20230101" }]) {
    const e = qnap([{ version: "5.1.x", ...upper, status: "affected" }], "unaffected");
    const what = JSON.stringify(upper);
    assert.deepEqual(rulesOf(e).map((r) => r.kind), ["unparsed"], what);
    for (const v of ["QTS 5.1.5.2645 build 20231001", "QTS 5.1.0.2444", "QTS 5.1 build 20230101"]) {
      const r = run(e, v);
      assert.equal(r.status, "unverified", `${what} ${v}: ${r.reason}`);
    }
  }
  // Negative: the hosted shapes, a wildcard lower bound with an upper bound past the train start, are real ranges.
  const real = qnap([{ version: "5.1.x", lessThan: "QTS 5.1.8.2823 build 20240712", status: "affected" }], "unaffected");
  assert.equal(status(real, "QTS 5.1.5.2645 build 20231001"), "affected");
  assert.equal(status(real, "QTS 5.1.9.2900 build 20241001"), "not_affected");
});

test("(+/-) item 1: SYNTHETIC a qualified lower peer pairs with an unqualified upper peer ('2.7.0 CE' and '2.7.2')", () => {
  const pf: CnaAffected = { vendor: "Netgate", product: "pfSense", versions: [{ version: "2.7.0 CE", status: "affected" }, { version: "2.7.2", status: "affected" }] };
  for (const v of ["2.7.1 CE", "2.7.1"]) {
    const r = run(pf, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
    assert.match(r.reason, GAP, v);
  }
  const q: CnaAffected = { vendor: "QNAP", product: "QTS", versions: [{ version: "QTS 5.1.0.2444", status: "affected" }, { version: "5.1.0.2466", status: "affected" }] };
  for (const v of ["QTS 5.1.0.2450", "5.1.0.2450"]) {
    const r = run(q, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
    assert.match(r.reason, GAP, v);
  }
  // Negatives: on another platform the qualified lower peer does not apply; train ends stay.
  assert.equal(status(pf, "2.7.1 Plus"), "not_listed");
  assert.equal(status(pf, "2.7.3"), "not_listed");
  assert.equal(status(q, "QuTS hero h5.1.0.2450"), "not_listed");
});

test("(+/-) item 4: SYNTHETIC a single point's shorter spelling decides whether it is two-part ('8.4.0 .. <= 8.4' as '8.4 .. <= 8.4.0')", () => {
  for (const [lo, hi] of [["8.4", "8.4.0"], ["8.4.0", "8.4"]]) {
    const e: CnaAffected = { vendor: "Acme", product: "Widget", defaultStatus: "unaffected", versions: [{ version: lo, lessThanOrEqual: hi, status: "affected" }] };
    assert.ok(rulesOf(e).some((r) => r.parser === "generic:open-head"), `${lo} .. <= ${hi}`);
    for (const v of ["8.4.5", "8.5"]) assert.equal(status(e, v), "unverified", `${lo} .. <= ${hi}: ${v}`);
    assert.equal(status(e, "8.4"), "affected");
    assert.equal(status(e, "8.4.0"), "affected");
  }
  // Negative: both bounds three-part opens no head.
  const three: CnaAffected = { vendor: "Acme", product: "Widget", defaultStatus: "unaffected", versions: [{ version: "8.4.0", lessThanOrEqual: "8.4.0", status: "affected" }] };
  assert.equal(status(three, "8.4.5"), "not_affected");
});

test("(+/-) items 3, 4: SYNTHETIC a QNAP two-part value with a build opens its D-26 open head, as the plain two-part value does", () => {
  // '5.2 build N' names a two-part release; the build is no version part, so the versions above it are not
  // stated (D-26), exactly as for '5.2'. Exact, single point with a build on both sides, and on the upper bound only.
  const shapes: [string, CnaAffected["versions"]][] = [
    ["exact", [{ version: "QTS 5.2 build 20240101", status: "affected" }]],
    ["point", [{ version: "QTS 5.2 build 20240101", lessThanOrEqual: "QTS 5.2 build 20240101", status: "affected" }]],
    ["half point", [{ version: "QTS 5.2", lessThanOrEqual: "QTS 5.2 build 20240101", status: "affected" }]],
  ];
  for (const [what, versions] of shapes) {
    const e = qnap(versions, "unaffected");
    assert.ok(rulesOf(e).some((r) => r.parser === "generic:open-head"), `${what}: open head`);
    for (const v of ["QTS 5.2.1 build 20240301", "QTS 5.3.0.1234 build 20250101", "QTS 5.2.1"]) {
      const r = run(e, v);
      assert.equal(r.status, "unverified", `${what} ${v}: ${r.reason}`);
    }
    assert.equal(status(e, "QTS 5.2 build 20240101"), "affected", what);
    // Negative: below the value nothing changes: the exact's default, and a single point's unknown "< X" (item 4).
    assert.equal(status(e, "QTS 5.1.0.2444 build 20230101"), what === "exact" ? "not_affected" : "unverified", what);
  }
  // Negative: a three-part value with a build opens no head.
  const three = qnap([{ version: "QTS 5.2.0 build 20240101", status: "affected" }], "unaffected");
  assert.ok(!rulesOf(three).some((r) => r.parser === "generic:open-head"));
  assert.equal(status(three, "QTS 5.2.1 build 20240301"), "not_affected");
});

test("(+/-) item 3: SYNTHETIC a three-part bound with a build holds the four-part spelling of its release ('< 5.1.8 build N' and 5.1.8.2823)", () => {
  // The record spells the release 5.1.8 and the device 5.1.8.2823: the builds decide, so the base alone cannot.
  const e = qnap([{ version: "QTS 5.1.0", lessThan: "QTS 5.1.8 build 20240712", status: "affected" }], "unaffected");
  for (const v of ["QTS 5.1.8.2823 build 20240601", "QTS 5.1.8.2823 build 20240801", "QTS 5.1.8.2823"]) {
    const r = run(e, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
  }
  const exact = qnap([{ version: "QTS 5.1.8 build 20240712", status: "affected" }], "unaffected");
  assert.equal(status(exact, "QTS 5.1.8.2823 build 20240601"), "unverified");
  // Negatives: the same spelling compares as before; other releases are placed by their base.
  assert.equal(status(e, "QTS 5.1.8 build 20240601"), "affected");
  assert.equal(status(e, "QTS 5.1.8 build 20240801"), "not_affected");
  assert.equal(status(e, "QTS 5.1.7.2770 build 20240101"), "affected");
  assert.equal(status(e, "QTS 5.1.9.2900 build 20241001"), "not_affected");
  assert.equal(status(exact, "QTS 5.1.9.2900 build 20241001"), "not_affected");
});

test("(-) item 1: SYNTHETIC the IOS XR exact-list band comes only from affected three-part exacts, not unaffected ones", () => {
  const xr: CnaAffected = {
    vendor: "Cisco",
    product: "Cisco IOS XR Software",
    versions: [
      { version: "7.3.1", status: "unaffected" },
      { version: "7.4.1", status: "affected" },
    ],
  };
  assert.ok(!rulesOf(xr).some((r) => r.parser === "cisco:xr-maintenance" && r.prefix === "7.3"), "no 7.3 band");
  assert.equal(status(xr, "7.3.16"), "not_listed");
  // The affected exact's train gets its band.
  assert.equal(status(xr, "7.4.16"), "unverified");
  // Only a three-part exact a.b.c names train a.b: an affected two-part exact '7.3' adds no 7.3 band.
  const twoPart: CnaAffected = { ...xr, versions: [
      { version: "7.3", status: "affected" },
      { version: "7.4.1", status: "affected" },
    ],
  };
  assert.ok(!rulesOf(twoPart).some((r) => r.parser === "cisco:xr-maintenance" && r.prefix === "7.3"), "no 7.3 band from '7.3'");
  assert.equal(status(twoPart, "7.3.16"), "not_listed");
  assert.equal(status(twoPart, "7.4.16"), "unverified");
});

test("(+/-) item 3: SYNTHETIC a QNAP range is reversed when its lower release is above its upper one, whatever the builds", () => {
  // '5.1.7.2770 .. < 5.1 build N' runs backwards: the releases are compared first, and the build only between two
  // spellings of one release. Read as a range it would place every version outside it.
  for (const v of [
    { version: "QTS 5.1.7.2770", lessThan: "QTS 5.1 build 20240101" },
    { version: "QTS 5.1.7", lessThanOrEqual: "QTS 5.1 build 20240101" },
    { version: "QTS 5.1.7.2770 build 20240520", lessThan: "QTS 5.1 build 20240101" },
    { version: "QTS 5.1.8.2823 build 20240712", lessThanOrEqual: "QTS 5.1.8 build 20240712" },
  ]) {
    for (const def of ["unaffected", undefined]) {
      const e = qnap([{ ...v, status: "affected" }], def);
      const rules = rulesOf(e);
      assert.equal(rules.length, 1, `${JSON.stringify(v)} ${def}`);
      assert.equal(rules[0].kind, "unparsed", `${JSON.stringify(v)} ${def}`);
      for (const installed of ["QTS 5.0.1.2425 build 20230609", "QTS 5.1.6.2722 build 20240402", "QTS 5.2.0.2737 build 20240417", "QTS 5.2.0.2860 build 20240817"]) {
        const r = run(e, installed);
        assert.equal(r.status, "unverified", `${JSON.stringify(v)} ${def} ${installed}: ${r.reason}`);
      }
    }
  }
  // The control without a build is unparsed too.
  assert.equal(rulesOf(qnap([{ version: "QTS 5.1.7.2770", lessThan: "QTS 5.1", status: "affected" }], "unaffected"))[0].kind, "unparsed");
  // The other way round is a real range from a build of 5.1 up to 5.1.7.2770.
  const fwd = qnap([{ version: "QTS 5.1 build 20240101", lessThan: "QTS 5.1.7.2770", status: "affected" }], "unaffected");
  const fr = rulesOf(fwd);
  assert.equal(fr.length, 1);
  assert.equal(fr[0].kind, "range");
  assert.equal(fr[0].lo, "5.1+20240101");
  assert.equal(fr[0].hi, "5.1.7.2770");
  assert.equal(status(fwd, "QTS 5.0.1.2425 build 20230609"), "not_affected");
  assert.equal(status(fwd, "QTS 5.2.0.2737 build 20240417"), "not_affected");
  // A 5.1 release with more parts cannot be placed against the lower bound's build.
  assert.equal(status(fwd, "QTS 5.1.6.2722 build 20240402"), "unverified");
  // Negatives: the same release spelled with or without a trailing zero is one release; the builds decide.
  const padded = qnap([{ version: "QTS 5.1.0 build 20240101", lessThanOrEqual: "QTS 5.1 build 20240101", status: "affected" }], "unaffected");
  assert.ok(rulesOf(padded).some((r) => r.parser === "generic:single-point"), "a padded spelling of one build is a single point");
  const reversedBuilds = qnap([{ version: "QTS 5.1.0 build 20240301", lessThan: "QTS 5.1 build 20240101", status: "affected" }], "unaffected");
  assert.equal(rulesOf(reversedBuilds)[0].kind, "unparsed", "a later build below an earlier one is reversed");
  const builds = qnap([{ version: "QTS 5.1.0 build 20240101", lessThan: "QTS 5.1 build 20240301", status: "affected" }], "unaffected");
  assert.equal(rulesOf(builds)[0].kind, "range");
  assert.equal(status(builds, "QTS 5.1 build 20240201"), "affected");
});

test("(+/-) item 2: SYNTHETIC an installed version with a letter suffix the profile does not read is not cleared by an exact of its release", () => {
  // '6.5.4.4-44v' is no Gen6 suffix the clean drops, so the version cannot be ordered; against the exact
  // '6.5.4.4-44n' (read as 6.5.4.4-44) it may be the same release, so it is unverified, as against a range.
  for (const def of ["unaffected", undefined]) {
    const e = sonicos([{ version: "6.5.4.4-44n", status: "affected" }], def);
    const r = run(e, "6.5.4.4-44v");
    assert.equal(r.status, "unverified", `${def}: ${r.reason}`);
  }
  // SonicWall only: other vendors write such suffixes as their own releases (Cisco IOS XE '16.12.4a' beside
  // '16.12.4'), and a vendor's exact list that leaves one out is not_listed (D-21), as before.
  assert.equal(status(acme(["16.12.4"]), "16.12.4a"), "not_listed");
  // Negatives: the real suffix still matches, other releases are placed as before.
  const e = sonicos([{ version: "6.5.4.4-44n", status: "affected" }], "unaffected");
  assert.equal(status(e, "6.5.4.4-44n"), "affected");
  assert.equal(status(e, "6.5.4.4-45n"), "not_affected");
  assert.equal(status(e, "6.5.4.4-43v"), "not_affected");
  assert.equal(status(acme(["16.12.4"]), "16.12.5a"), "not_listed");
});

test("(+) item 1: SYNTHETIC two spellings of one release tie, and the reason names the first in string order, whatever the record's order", () => {
  for (const values of [["9.8.2", "9.8.2.0", "9.8.3"], ["9.8.2.0", "9.8.2", "9.8.3"]]) {
    assert.equal(
      run(acme(values), "9.8.2.45").reason,
      "the record lists 9.8.2 and 9.8.3 as affected but not 9.8.2.45, which falls between them; check the advisory",
      values.join(" "),
    );
  }
  for (const values of [["9.8.1", "9.8.3", "9.8.3.0"], ["9.8.1", "9.8.3.0", "9.8.3"]]) {
    assert.equal(
      run(acme(values), "9.8.2").reason,
      "the record lists 9.8.1 and 9.8.3 as affected but not 9.8.2, which falls between them; check the advisory",
      values.join(" "),
    );
  }
});

// ---------------------------------------------------------------------------------------------------------
// Review r10 and the NV7-vs-NV8 differential check (nv7-diff.test.ts). Rule 2: an affected or unknown rule this
// version cannot read or compare, and a statement it ignores, must not let a version be cleared.
// ---------------------------------------------------------------------------------------------------------

const xrE = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "Cisco",
  product: "Cisco IOS XR Software",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const asaE = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "Cisco",
  product: "Cisco Adaptive Security Appliance (ASA) Software",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});

test("(+/-) r10 A: SYNTHETIC an affected or unknown rule that cannot be read or compared for the version outranks a listed unaffected one", () => {
  // QNAP: the exact names another build of the installed release (incomparable); the unaffected 'h5.x' train
  // covers the release, but the record also says this release is affected.
  const q = qnap([{ version: "h5.x", status: "unaffected" }, { version: "5.1.7.2770 build 20240520", status: "affected" }], "affected");
  for (const v of ["5.1.7.2770 build 20240521", "5.1.7.2770"]) {
    const r = run(q, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
    assert.equal(r.rule?.status, "affected", v);
  }
  // SonicWall: a placeholder bound is unparsed, so it may cover any version the unaffected train covers.
  for (const st of ["affected", "unknown"]) {
    const s = sonicos([{ version: "6.5.4.4-44sv", status: st, lessThan: "7.0.1-5XXX", versionType: "custom" }, { version: "7.0.x", status: "unaffected" }], "affected");
    for (const v of ["7.0", "7.0.1-5035", "7.0.2-7000"]) assert.equal(status(s, v), "unverified", `${st} ${v}`);
    const p = sonicos([{ version: "7.0.1-5xxx", status: st }, { version: "7.0.1-5035", status: "unaffected" }], "unaffected");
    assert.equal(status(p, "7.0.1-5035"), "unverified", st);
  }
  // Negatives: a readable affected rule that does not cover the version leaves the unaffected hit standing; a rule
  // with no version ('n/a', unspecified) does not outrank a listed unaffected version, as before.
  assert.equal(status(q, "5.1.8.2823 build 20240712"), "not_affected");
  assert.equal(status(q, "5.1.7.2770 build 20240520"), "affected");
  // U2.10e r11 re-pin: an unaffected unparsed rule now blocks a clear verdict too (NV8: no clear verdict while a
  // statement cannot be read for the version), so the listed unaffected 7.0.1-5035 is unverified (was not_affected).
  const inert = sonicos([{ version: "7.0.1-5xxx", status: "unaffected" }, { version: "7.0.1-5035", status: "unaffected" }, { version: "6.5.4.4-44n", status: "affected" }], "affected");
  assert.equal(status(inert, "7.0.1-5035"), "unverified");
  const na = acme([]);
  na.versions = [{ version: "n/a", status: "affected" }, { version: "7.0.5", status: "unaffected" }];
  assert.equal(status(na, "7.0.5"), "not_affected");
});

test("(+/-) r10 B and tests N2: SYNTHETIC a SonicWall exact with its own unread suffix is not cleared for another suffix of its release", () => {
  const cases: [CnaAffected, string[]][] = [
    [sonicos([{ version: "6.5.4.4-44v", status: "affected" }], "unaffected"), ["6.5.4.4-44vn", "6.5.4.4-44w", "6.5.4.4-44"]],
    [sonicos([{ version: "7.0.1-5zz", status: "affected" }], "unknown"), ["7.0.1-5zzn", "7.0.1-5z", "7.0.1-5"]],
    [sonicos([{ version: "7.0.1-5035a", status: "affected" }], "unaffected"), ["7.0.1-5035b", "7.0.1-5035"]],
    [sonicos([{ version: "7.0.1-5035a", status: "affected" }]), ["7.0.1-5035b", "7.0.1-5035"]],
  ];
  for (const [e, versions] of cases) {
    for (const v of versions) {
      const r = run(e, v);
      assert.equal(r.status, "unverified", `${JSON.stringify(e.versions)} ${v}: ${r.reason}`);
    }
  }
  // An installed version with fewer parts than the exact's release, once both lose their letters, cannot be placed.
  assert.equal(status(sonicos([{ version: "7.0.1-5zz", status: "affected" }], "unaffected"), "7.0.1zz"), "unverified");
  // Negatives: the exact itself is affected; another release is placed as before.
  assert.equal(status(cases[0][0], "6.5.4.4-44v"), "affected");
  assert.equal(status(cases[2][0], "7.0.1-5035a"), "affected");
  assert.equal(status(cases[2][0], "7.0.1-5036b"), "not_affected");
  assert.equal(status(cases[0][0], "6.5.4.4-45v"), "not_affected");
});

test("(+) r10 tests N1: SYNTHETIC an upper-case or several-letter unread suffix is not cleared by an exact of its release", () => {
  for (const def of ["unaffected", undefined]) {
    const e = sonicos([{ version: "6.5.4.4-44n", status: "affected" }], def);
    for (const v of ["6.5.4.4-44V", "6.5.4.4-44nv", "6.5.4.4-44VN"]) {
      const r = run(e, v);
      assert.equal(r.status, "unverified", `${def} ${v}: ${r.reason}`);
    }
  }
});

test("(+/-) r10 C: SYNTHETIC an unaffected statement read as unparsed keeps the precision check and still blocks IOS XR maintenance releases", () => {
  // IOS XR: an unaffected single point is unparsed; with a three-part bound it may clear a maintenance release, so
  // it becomes unknown (as an unaffected XR range does), which blocks every version; no band is added.
  for (const def of ["unknown", undefined, "unaffected"]) {
    const x = xrE([{ version: "7.3.1", status: "unaffected", lessThanOrEqual: "7.3.1", versionType: "custom" }], def);
    for (const v of ["7.3.1", "7.3.15", "7.3", "7"]) {
      const r = run(x, v);
      assert.equal(r.status, "unverified", `${def} ${v}: ${r.reason}`);
    }
  }
  // ASA: an unaffected single point names 9.23; '9' has fewer parts and cannot be placed against it.
  for (const def of ["unknown", "unaffected"]) {
    assert.equal(status(asaE([{ version: "9.23", status: "unaffected", lessThanOrEqual: "9.23", versionType: "custom" }], def), "9"), "unverified", def);
  }
  // SonicWall: an unaffected placeholder still names its release: '7.0' is less precise than '7.0.1-5xxx'.
  assert.equal(status(sonicos([{ version: "7.0.1-5xxx", status: "unaffected" }, { version: "6.5.4.4-44n", status: "affected" }], "unaffected"), "7.0"), "unverified");
  // QNAP: a build-only reversed unaffected range still names 5.1.8.2823.
  assert.equal(status(qnap([{ version: "QTS 5.1.8.2823 build 20240712", lessThan: "QTS 5.1.8.2823 build 20240601", status: "unaffected" }], "unaffected"), "QTS 5.1.8"), "unverified");
  // Negatives: a version as precise as the statement is placed by the other rules.
  // U2.10e r11 re-pin: under NV8 the unparsed unaffected statement blocks every clear verdict, so 9.20 is
  // unverified (was not_affected); the affected 9.16.2 stands.
  const asa = asaE([{ version: "9.23", status: "unaffected", lessThanOrEqual: "9.23", versionType: "custom" }, { version: "9.16.2", status: "affected" }], "unaffected");
  assert.equal(status(asa, "9.20"), "unverified");
  assert.equal(status(asa, "9.16.2"), "affected");
});

test("(+/-) r10 tests S2: SYNTHETIC a QNAP range with a build only on its lower bound, up to the same release, is reversed", () => {
  // Within one release a value with no build is below its builds, so 'X build N .. < X' and '.. <= X' run backwards.
  for (const v of [
    { version: "QTS 5.1.0.2000 build 20240301", lessThan: "QTS 5.1.0.2000" },
    { version: "QTS 5.1.0.2000 build 20240301", lessThanOrEqual: "QTS 5.1.0.2000" },
    { version: "QTS 5.1.7 build 20240301", lessThan: "QTS 5.1.7.0" },
  ]) {
    const e = qnap([{ ...v, status: "affected" }], "unaffected");
    const rules = rulesOf(e);
    assert.equal(rules.length, 1, JSON.stringify(v));
    assert.equal(rules[0].kind, "unparsed", JSON.stringify(v));
    for (const installed of ["QTS 5.1.0.2000 build 20240101", "QTS 5.1.0.2000 build 20240401", "QTS 5.0.1.2425 build 20230609", "QTS 5.2.0.2737 build 20240417"]) {
      assert.equal(status(e, installed), "unverified", `${JSON.stringify(v)} ${installed}`);
    }
  }
});

test("(+/-) r10 matcher N2: SYNTHETIC a QNAP '_' suffix ('4.4.0.16_20240819') is not read as a later version", () => {
  const qsync = (versions: CnaAffected["versions"]): CnaAffected => ({ vendor: "QNAP Systems Inc.", product: "Qsync Central", defaultStatus: "unaffected", versions });
  const exact = qsync([{ version: "4.4.0.16", status: "affected" }]);
  const range = qsync([{ version: "4.4.0", lessThanOrEqual: "4.4.0.16", status: "affected", versionType: "custom" }]);
  // U2.10e r11 re-pin: NV8 no longer reads '_YYYYMMDD' as a build (a follow-up unit reads it). Every '_' spelling,
  // in a statement or installed, is unread: the statement is unparsed and every version against it unverified.
  // Was: installed '4.4.0.16_20240819' affected against the exact and the range; the bound '< 4.4.0.16_20240819' a
  // range with 20240818 affected and 20240819 and 4.4.0.17 not_affected.
  for (const e of [exact, range]) assert.equal(status(e, "4.4.0.16_20240819"), "unverified");
  const bound = qsync([{ version: "0", lessThan: "4.4.0.16_20240819", status: "affected", versionType: "custom" }]);
  assert.equal(rulesOf(bound)[0].kind, "unparsed");
  for (const v of ["4.4.0.16_20240818", "4.4.0.16_20240819", "4.4.0.16", "4.4.0.17"]) assert.equal(status(bound, v), "unverified", v);
  for (const odd of ["4.4.0_16", "4.4.0.16_2024", "4.4.0.16_20240819_1"]) {
    const e = qsync([{ version: "0", lessThan: odd, status: "affected", versionType: "custom" }]);
    assert.equal(rulesOf(e)[0].kind, "unparsed", odd);
    assert.equal(rulesOf(e)[0].parser, "qnap:placeholder", odd);
    const r = run(exact, odd);
    assert.equal(r.status, "unverified", `${odd}: ${r.reason}`);
    assert.equal(r.reason, "version format not recognised", odd);
  }
  // Negatives: plain versions are placed as before.
  assert.equal(status(exact, "4.4.0.16"), "affected");
  assert.equal(status(exact, "4.4.0.17"), "not_affected");
  assert.equal(status(range, "4.4.0.17"), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Review r10 adversary (pre-push check of the r10 fixes).
// ---------------------------------------------------------------------------------------------------------

test("(+/-) r10 adversary M1: SYNTHETIC an exact this version cannot read still counts as an exact for D-26 exact-only and partial lists", () => {
  // A statement with no upper bound that is unparsed (QNAP '_N', a SonicWall placeholder) still names one version:
  // version 7 read it as an exact, so a non-vendor entry with only such statements got the catch-all.
  const nonVendor = { filedByVendor: false } as const;
  const cases: [CnaAffected, string[]][] = [
    [qnap([{ version: "5.1.8.2823_1", status: "unaffected" }], "unaffected"), ["5.2.0.2850", "4.5.4.1000", "5.1.8.2823"]],
    [qnap([{ version: "5.1.8.2823_1", status: "unaffected" }]), ["5.2.0.2850", "5.1.8.2823"]],
    [sonicos([{ version: "7.0.1-5xxx", status: "unaffected" }], "unaffected"), ["7.0.1-5035", "7.1.1-7040", "6.5.4.4-44n"]],
    [sonicos([{ version: "7.0.1-5xxx", status: "unaffected" }, { version: "6.5.4.4-44n", status: "unaffected", lessThan: "6.5.4.4-44", versionType: "custom" }]), ["6.5.4.4-44n", "7.1.1-7040"]],
  ];
  for (const [e, versions] of cases) {
    assert.ok(rulesOf({ a: e, opts: nonVendor }).some((r) => r.parser === EXACT_ONLY_PARSER), JSON.stringify(e.versions));
    for (const v of versions) {
      const r = run({ a: e, opts: nonVendor }, v);
      assert.equal(r.status, "unverified", `${JSON.stringify(e.versions)} ${v}: ${r.reason}`);
    }
  }
  // Partial list (vendor-filed): the same entry gets the partial-list catch-all.
  const partial = { a: qnap([{ version: "5.1.8.2823_1", status: "unaffected" }], "unaffected"), opts: { filedByVendor: true, partialList: true } };
  assert.ok(rulesOf(partial).some((r) => r.parser === PARTIAL_LIST_PARSER));
  assert.equal(status(partial, "5.2.0.2850"), "unverified");
  // Negatives: vendor-filed, not a partial list: no catch-all, the default decides. An unparsed range (it has an
  // upper bound) is no exact: a non-vendor entry with only that gets no catch-all.
  assert.ok(!rulesOf(cases[0][0]).some((r) => r.parser === EXACT_ONLY_PARSER));
  // U2.10e r11 re-pin: the default no longer decides while the unparsed statement cannot be read for the version
  // (NV8 central rule), so 5.2.0.2850 is unverified (was not_affected).
  assert.equal(status(cases[0][0], "5.2.0.2850"), "unverified");
  const range = { a: sonicos([{ version: "0", status: "unaffected", lessThan: "7.0.1-5xxx", versionType: "custom" }], "unaffected"), opts: nonVendor };
  assert.ok(!rulesOf(range).some((r) => r.parser === EXACT_ONLY_PARSER));
});

test("(+/-) r10 adversary S2: SYNTHETIC a SonicWall two-part value with a letter the clean keeps ('7.0a') opens its D-26 head", () => {
  // Version 7 dropped the letter and read 7.0, a two-part value: the versions above it are unverified.
  const e = sonicos([{ version: "7.0a", status: "affected" }], "unaffected");
  for (const v of ["7.0.5", "7.1", "8.0a", "7.0b", "7.0"]) {
    const r = run(e, v);
    assert.equal(r.status, "unverified", `${v}: ${r.reason}`);
  }
  assert.ok(rulesOf(e).some((r) => r.parser === OPEN_HEAD_PARSER && r.lo === "7.0"));
  // Negatives: the value itself is affected; below the head the default decides; a full value with a letter
  // ('7.0.1-5035a') is no two-part value and opens no head.
  assert.equal(status(e, "7.0a"), "affected");
  assert.equal(status(e, "6.9"), "not_affected");
  assert.ok(!rulesOf(sonicos([{ version: "7.0.1-5035a", status: "affected" }], "unaffected")).some((r) => r.parser === OPEN_HEAD_PARSER));
});

test("(+/-) r10 adversary N1: SYNTHETIC QNAP leaves the real Qsync spelling '4.4.0.16_20240819 ( 2024/08/19 )' unread", () => {
  // U2.10e r11 re-pin: NV8 leaves the dated spellings unparsed (a follow-up unit reads them), so every version
  // against such a bound is unverified. Was: a range with hi '4.4.0.16+20240819', 20240818 affected, 4.4.0.17
  // not_affected; and CVE-2024-50404's '4.4.x.x' bound unparsed by its lower bound (generic:range).
  const qsync = (versions: CnaAffected["versions"]): CnaAffected => ({ vendor: "QNAP Systems Inc.", product: "Qsync Central", defaultStatus: "unaffected", versions });
  const real = "4.4.0.16_20240819 ( 2024/08/19 )";
  const bound = qsync([{ version: "0", lessThan: real, status: "affected", versionType: "custom" }]);
  assert.equal(rulesOf(bound)[0].kind, "unparsed");
  assert.equal(rulesOf(bound)[0].parser, "qnap:placeholder");
  for (const v of ["4.4.0.16_20240818", "4.4.0.16", "4.4.0.17"]) assert.equal(status(bound, v), "unverified", v);
  const cve = qsync([{ version: "4.4.x.x", lessThan: real, status: "affected", versionType: "custom" }]);
  assert.equal(rulesOf(cve)[0].kind, "unparsed");
  // Every other '_' or date spelling stays unread too.
  for (const odd of ["4.4.0.16_2024 ( 2024/08/19 )", "4.4.0.16_20240819 (2024-08-19)", "4.4.0.16_1 ( 2024/08/19 )"]) {
    const e = qsync([{ version: "0", lessThan: odd, status: "affected", versionType: "custom" }]);
    assert.equal(rulesOf(e)[0].parser, "qnap:placeholder", odd);
  }
});

// ---------------------------------------------------------------------------------------------------------
// Review r10 adversary 2 (second pre-push check).
// ---------------------------------------------------------------------------------------------------------

test("(+/-) r10 adversary 2 S-A: SYNTHETIC a QNAP range whose two bounds are one release ('X .. < X build N', 'X build A .. < X build B') counts as an exact for D-26", () => {
  // Such a range names builds of one release only, as the point 'X .. <= X build N' does: a non-vendor entry, or a
  // vendor entry on a partial-list product, with only such statements says nothing about other releases.
  const shapes: CnaAffected["versions"][] = [
    [{ version: "4.2.6", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }],
    [{ version: "4.2.6 build 20240101", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }],
    [{ version: "4.2.6 build 20240101", status: "affected", lessThanOrEqual: "4.2.6 build 20240618", versionType: "custom" }],
  ];
  const nonVendor = { filedByVendor: false } as const;
  const partial = { filedByVendor: true, partialList: true } as const;
  for (const versions of shapes) {
    for (const [opts, parser] of [
      [nonVendor, EXACT_ONLY_PARSER],
      [partial, PARTIAL_LIST_PARSER],
    ] as const) {
      const e = { a: qnap(versions), opts };
      assert.ok(rulesOf(e).some((r) => r.parser === parser), `${JSON.stringify(versions)} ${parser}`);
      for (const v of ["5.0.1", "4.2.7", "4.2.6 build 20240701", "6.1"]) assert.equal(status(e, v), "unverified", `${JSON.stringify(versions)} ${parser} ${v}`);
      // The stated builds keep their status.
      assert.equal(status(e, "4.2.6 build 20240301"), "affected", `${JSON.stringify(versions)} ${parser}`);
    }
    // Negative: vendor-filed, not a partial list: no catch-all.
    assert.ok(!rulesOf(qnap(versions)).some((r) => r.parser === EXACT_ONLY_PARSER || r.parser === PARTIAL_LIST_PARSER));
    // U2.10e r11 re-pin: both bounds name one release, so only builds decide; under NV8 a build comparison never
    // clears, so 5.0.1 is unverified (was not_listed).
    assert.equal(status(qnap(versions), "5.0.1"), "unverified");
  }
  // The adversary's seed 9004 shape: an affected build exact beside an unaffected '5.1.0 .. < 5.1 build N'.
  const seed = { a: qnap([{ version: "5.1 build 20240101", status: "affected" }, { version: "5.1.0", status: "unaffected", lessThan: "5.1 build 20240101", versionType: "custom" }]), opts: nonVendor };
  assert.ok(rulesOf(seed).some((r) => r.parser === EXACT_ONLY_PARSER));
  for (const v of ["6.1", "5.2.0.2850", "4.5.4"]) assert.equal(status(seed, v), "unverified", v);
  // Negatives: bounds of two releases ('4.2.6 .. < 4.3.0 build N') or no build at all are no single release.
  for (const versions of [
    [{ version: "4.2.6", status: "affected", lessThan: "4.3.0 build 20240618", versionType: "custom" }],
    [{ version: "4.2.6", status: "affected", lessThan: "4.2.7", versionType: "custom" }],
  ] as CnaAffected["versions"][]) {
    assert.ok(!rulesOf({ a: qnap(versions), opts: nonVendor }).some((r) => r.parser === EXACT_ONLY_PARSER), JSON.stringify(versions));
  }
});

test("(+/-) r10 adversary 2 N-b: SYNTHETIC IOS XR: an unparsed unaffected statement whose upper bound alone is three-part becomes unknown", () => {
  // '7.3a .. <= 7.3.1' and the reversed '7.4 .. < 7.3.1' cannot be read, but name 7.3.1, which may clear a
  // maintenance release: unknown, as when the lower bound is the three-part one.
  for (const first of [
    { version: "7.3a", status: "unaffected", lessThanOrEqual: "7.3.1", versionType: "custom" },
    { version: "7.4", status: "unaffected", lessThan: "7.3.1", versionType: "custom" },
  ]) {
    const e = xrE([first, { version: "7.3.2", status: "affected" }]);
    const r = rulesOf(e)[0];
    assert.equal(r.kind, "unparsed", first.version);
    assert.equal(r.status, "unknown", first.version);
    for (const v of ["7.3.1", "7.3.15", "7.5.1"]) assert.equal(status(e, v), "unverified", `${first.version} ${v}`);
  }
  // Negative: no three-part value on either side ('7.3a .. <= 7.4'): stays unaffected (unparsed; blocks clear verdicts).
  const none = rulesOf(xrE([{ version: "7.3a", status: "unaffected", lessThanOrEqual: "7.4", versionType: "custom" }, { version: "7.3.2", status: "affected" }]))[0];
  assert.equal(none.kind, "unparsed");
  assert.equal(none.status, "unaffected");
});

// ---------------------------------------------------------------------------------------------------------
// Unaffected one-release statements, SonicWall placeholder letters, unparsed text precision, wildcard words.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) SYNTHETIC an entry whose only statements are unaffected single points counts as exact-only for D-26", () => {
  // Each unaffected form is unparsed (it blocks clear verdicts), but names one version or one release, as the plain unaffected exact
  // does: filed by someone other than the vendor, or on a partial-list product, it clears no other version.
  const ubnt = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({ vendor: "Ubiquiti Inc", product: "UniFi Network Application", ...(defaultStatus ? { defaultStatus } : {}), versions });
  const pf = (versions: CnaAffected["versions"]): CnaAffected => ({ vendor: "Netgate", product: "pfSense", defaultStatus: "unaffected", versions });
  const point = (version: string, upper: string, lt = false) => [{ version, status: "unaffected", ...(lt ? { lessThan: upper } : { lessThanOrEqual: upper }), versionType: "custom" }];
  const cases: [CnaAffected, string[]][] = [
    [ubnt(point("8.4.62", "8.4.62"), "unaffected"), ["8.4.63", "8.4.10", "7.0.0"]],
    [ubnt(point("8.4.62", "8.4.62")), ["8.4.63", "8.4.10"]],
    [ubnt(point("8.4.62", "8.4.62", true), "unaffected"), ["8.4.63", "8.4.10"]],
    [pf(point("2.8.1", "2.8.1")), ["2.7.2", "2.8.0"]],
    [qnap(point("5.1.8.2823 build 20240712", "5.1.8.2823 build 20240712"), "unaffected"), ["5.1.8.2823 build 20240713", "5.2.0.2850", "4.5.4.1000"]],
    [qnap(point("5.1.8.2823", "5.1.8.2823 build 20240712"), "unaffected"), ["5.1.8.2823 build 20240713", "5.2.0.2850"]],
  ];
  // U2.10e r11 re-pin: the '_YYYYMMDD' forms are unread under NV8 (a follow-up unit reads them), so they no longer
  // count as single points for D-26; every version against them is unverified by the central rule instead, with or
  // without a catch-all, vendor-filed too. Was: in the list above (catch-all expected).
  for (const [e, versions] of [
    [qnap(point("4.4.0.16", "4.4.0.16_20240819"), "unaffected"), ["4.4.0.17", "4.3.0"]],
    [qnap(point("4.4.0.16_20240819", "4.4.0.16_20240819"), "unaffected"), ["4.4.0.17", "4.3.0"]],
    [qnap(point("5.1.8.2823 build 20240712", "5.1.8.2823_20240712"), "unaffected"), ["5.1.8.2823 build 20240713", "5.2.0.2850"]],
  ] as [CnaAffected, string[]][]) {
    for (const opts of [{ filedByVendor: false }, { filedByVendor: true, partialList: true }, { filedByVendor: true }]) {
      for (const v of versions) assert.equal(status({ a: e, opts }, v), "unverified", `${JSON.stringify(e.versions)} ${JSON.stringify(opts)} ${v}`);
    }
  }
  for (const [e, versions] of cases) {
    for (const [opts, parser] of [
      [{ filedByVendor: false }, EXACT_ONLY_PARSER],
      [{ filedByVendor: true, partialList: true }, PARTIAL_LIST_PARSER],
    ] as const) {
      const x = { a: e, opts };
      assert.ok(rulesOf(x).some((r) => r.parser === parser), `${JSON.stringify(e.versions)} ${parser}`);
      for (const v of versions) {
        const r = run(x, v);
        assert.equal(r.status, "unverified", `${JSON.stringify(e.versions)} ${parser} ${v}: ${r.reason}`);
      }
    }
    // Negative: vendor-filed on a full-list product, no catch-all.
    assert.ok(!rulesOf(e).some((r) => r.parser === EXACT_ONLY_PARSER || r.parser === PARTIAL_LIST_PARSER), JSON.stringify(e.versions));
  }
  // Negatives: an unaffected statement over two releases (reversed, unparsed) names no one version.
  const two = { a: ubnt(point("8.4.70", "8.4.62"), "unaffected"), opts: { filedByVendor: false } };
  assert.ok(!rulesOf(two).some((r) => r.parser === EXACT_ONLY_PARSER));
});

test("(+/-) SYNTHETIC a SonicWall placeholder run followed by other letters ('7.0.1-5xxxv') is a placeholder", () => {
  for (const value of ["7.0.1-5xxxv", "7.0.1-5xxxa", "7.0.1-5XXXV"]) {
    for (const def of ["unaffected", undefined]) {
      const e = sonicos([{ version: value, status: "affected" }], def);
      assert.equal(rulesOf(e)[0].parser, "sonicwall:placeholder", value);
      for (const v of ["7.0.1-5035", "7.0.1-5100"]) assert.equal(status(e, v), "unverified", `${value} ${def} ${v}`);
    }
  }
  // Negatives: a run followed by a digit, and a letter suffix with no run, are no placeholders.
  for (const value of ["7.0.1-x86", "6.5.4.4-44v"]) assert.notEqual(rulesOf(sonicos([{ version: value, status: "affected" }]))[0].parser, "sonicwall:placeholder", value);
});

test("(+/-) SYNTHETIC QNAP: an installed version in the bracketed-date or the bare dated spelling is unverified", () => {
  // U2.10e r11 re-pin: NV8 reads neither dated spelling (a follow-up unit does). Was: the bare '_YYYYMMDD' spelling
  // placed against a dated bound (20240819 not_affected, 20240818 affected). A plain bound places plain versions.
  const qsync = (versions: CnaAffected["versions"]): CnaAffected => ({ vendor: "QNAP Systems Inc.", product: "Qsync Central", defaultStatus: "unaffected", versions });
  const e = qsync([{ version: "0", lessThan: "4.4.0.17", status: "affected", versionType: "custom" }]);
  for (const v of ["4.4.0.16_20240819 ( 2024/08/19 )", "4.4.0.16_20240819", "4.4.0.16_20240818"]) {
    const r = run(e, v);
    assert.equal(r.status, "unverified", v);
    assert.equal(r.reason, "version format not recognised", v);
  }
  assert.equal(status(e, "4.4.0.16"), "affected");
  assert.equal(status(e, "4.4.0.17"), "not_affected");
});

test("(+/-) SYNTHETIC an unparsed statement's trailing words do not make its own version less precise than itself", () => {
  const acmeE = (versions: CnaAffected["versions"]): CnaAffected => ({ vendor: "Acme", product: "Widget", defaultStatus: "unaffected", versions });
  const e = acmeE([{ version: "1.0", status: "affected", lessThan: "2.0.0", versionType: "custom" }, { version: "2.0.0 and later", status: "unaffected" }]);
  // U2.10e r11 re-pin: the precision check no longer rejects these versions ("could not evaluate", not "version
  // format not recognised"), but under NV8 the unparsed statement blocks every clear verdict, so they are
  // unverified (was not_affected). The affected 1.5 stands.
  for (const v of ["2.0.0", "2.0", "3.0.0"]) {
    const r = run(e, v);
    assert.equal(r.status, "unverified", v);
    assert.match(r.reason, /^could not evaluate: /, v);
  }
  assert.equal(status(e, "1.5"), "affected");
  const plus = { vendor: "Netgate", product: "pfSense", defaultStatus: "unaffected", versions: [{ version: "23.05", status: "affected", lessThan: "23.09", versionType: "custom" }, { version: "23.09 and later", status: "unaffected" }] };
  assert.equal(status(plus, "23.09"), "unverified");
  // Negative: a version with fewer parts than the statement's own is still less precise.
  const asa = asaE([{ version: "9.23 and later", status: "unaffected" }, { version: "9.16.2", status: "affected" }], "unaffected");
  const r = run(asa, "9");
  assert.equal(r.status, "unverified");
  // U2.10e r11 re-pin (reason only): under NV8 the statement that cannot be read gives the reason first (was
  // "version format not recognised"); the status is unverified either way.
  assert.equal(r.reason, 'could not evaluate: unparsed "9.23 and later"');
});

test("(+/-) SYNTHETIC an exact with a train wildcard followed by a word ('8.x firmware') is unparsed, never compared by equality", () => {
  const sma = sonicos([{ version: "8.x firmware", status: "affected" }], "unaffected");
  const forti: CnaAffected = { vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", versions: [{ version: "7.2.x firmware", status: "affected" }] };
  assert.equal(rulesOf(sma)[0].kind, "unparsed");
  assert.equal(rulesOf(forti)[0].kind, "unparsed");
  assert.equal(status(sma, "8.1.0"), "unverified");
  assert.equal(status(forti, "7.2.5"), "unverified");
  // Negatives: the plain wildcard is still the train; a value with no wildcard is still an exact.
  assert.equal(rulesOf(sonicos([{ version: "8.x", status: "affected" }]))[0].parser, "generic:train");
  assert.equal(rulesOf(sonicos([{ version: "8.1.0", status: "affected" }]))[0].kind, "exact");
});

// Real records for the unaffected-train, dated-value and wildcard-word shapes (they are in the rules hash too).
test("(+/-) real records: CVE-2024-32771 QTS, CVE-2024-50404 Qsync Central, CVE-2021-20028 SMA100", () => {
  // CVE-2024-32771 QTS: affected '5.1.x .. < 5.2.0.2782 build 20240601' cannot be read (a train as the lower bound), so
  // every version is unverified, the listed unaffected trains 5.0.x and 4.5.x too (version 7: not_affected).
  const qtsE = real("CVE-2024-32771", /^QTS$/);
  assert.equal(rulesOf(qtsE)[0].kind, "unparsed");
  for (const v of ["5.0.1.2425", "4.5.4.2627", "5.1.7.2770 build 20240520", "5.2.0.2851 build 20240808"]) assert.equal(status(qtsE, v), "unverified", v);
  // CVE-2024-50404 Qsync Central: the upper bound '4.4.0.16_20240819 ( 2024/08/19 )' is a dated build the profile reads,
  // but the lower bound '4.4.x.x' is no train: the statement is unparsed, and every version unverified.
  const qsync = real("CVE-2024-50404", /Qsync/);
  assert.equal(rulesOf(qsync).length, 1);
  assert.equal(rulesOf(qsync)[0].kind, "unparsed");
  for (const v of ["4.4.0.15", "4.4.0.16", "4.4.0.16 build 20240819", "4.4.0.17"]) assert.equal(status(qsync, v), "unverified", v);
  // CVE-2021-20028 SMA100: '8.x firmware' is unparsed (no exact that clears the train), '9.0.0.9-26sv and earlier.' is
  // '<= 9.0.0.9-26'. Versions up to the bound are affected; later ones unverified (version 7: not_listed).
  const sma = real("CVE-2021-20028", /SMA100/);
  assert.deepEqual(
    rulesOf(sma).map((r) => [r.kind, r.status]),
    [
      ["unparsed", "affected"],
      ["range", "affected"],
    ],
  );
  for (const v of ["8.1.0", "9.0.0.9-26sv"]) assert.equal(status(sma, v), "affected", v);
  for (const v of ["9.0.0.10-28sv", "10.2.1.15-81sv"]) assert.equal(status(sma, v), "unverified", v);
});
