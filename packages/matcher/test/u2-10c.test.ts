// U2.10c: expected behaviour, written before the change (rule 2: never not_affected by mistake).
//   Item 1. SonicWall writes "SonicOS 7.1.1-7040" (CVE-2024-22394) and "SonicOS 6.5.4.7-79n and earlier"
//           (CVE-2020-5135): the product name in front of the version, and "and earlier" without "versions".
//   Item 2. SonicWall prose ending in a period: "12.4.3-02804 (platform-hotfix) and earlier versions."
//           (CVE-2025-23006, CVE-2026-4112).
//   Item 3. Fortinet "7.4.0 .. < 7.4.*" (CVE-2026-106175, CVE-2026-59839, CVE-2021-26091): the whole train
//           from the lower bound. CVE-2021-26091 FortiMail lists "6.2.0 .. <= 6.2.9" beside "6.2.0 .. < 6.2.*",
//           which only fits the train reading. An unaffected one, or one whose lower bound is outside the
//           train, stays unparsed.
//   Item 4. QNAP "< 5.7.2 ( 2023/11/23 )" (CVE-2023-41287): the release date adds no ordering. CVE-2025-30261
//           "5.0.x.x .. < 5.0.0.0 ( 2025/06/13 )" must stay unparsed after the date is stripped.
//   Item 5. Open promoted should-fix nits from the 2026-12-09 sweep (rows 275 remainder, 277, 286).
// Each test puts its positive assertions first, so it fails by assertion on the unchanged source; the
// negative cases (behaviour that must not change) follow in the same test.
// Fixtures: fixtures/u2-10c-cves.json (provenance in fixtures/u2-10c-cves.md).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import type { CnaAffected } from "../src/types.ts";

interface Fixture { id: string; assignerOrgId: string; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10c-cves.json", import.meta.url), "utf8"));
const entry = (id: string, product: string): CnaAffected => {
  const f = fixtures.find((x) => x.id === id);
  assert.ok(f, `${id} is in the u2-10c fixtures`);
  const a = f.affected.find((x) => x.product === product);
  assert.ok(a, `${id} has product ${product}`);
  return a;
};

const status = (a: CnaAffected, version: string, qualifier?: string) =>
  evaluate([normalizeEntry(a)], qualifier === undefined ? { version } : { version, qualifier }).status;
const kinds = (a: CnaAffected) => normalizeEntry(a).rules.map((r) => r.kind);

// ---------------------------------------------------------------------------------------------------------
// Item 1. "SonicOS " / "SonicOSv " in front of the version.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 1: CVE-2024-22394 'SonicOS 7.1.1-7040' gives 7.1.1-7040 affected", () => {
  const a = entry("CVE-2024-22394", "SonicOS");
  assert.equal(status(a, "7.1.1-7040"), "affected");
  assert.deepEqual(normalizeEntry(a).rules.map((r) => [r.kind, r.value]), [["exact", "7.1.1-7040"]]);
  // Negative: another build is not listed; the vendor's default is unknown, so it is not_listed, never not_affected.
  assert.equal(status(a, "7.1.2-7019"), "not_listed");
});

test("(+/-) item 1: CVE-2020-5135 'SonicOS 6.5.4.7-79n and earlier' reads as prose; 'SonicOS 7.0.0.0-1' as exact", () => {
  const a = entry("CVE-2020-5135", "SonicOS");
  assert.equal(status(a, "6.5.4.7-79n"), "affected");
  assert.equal(status(a, "6.0.5.3-93o"), "affected");
  assert.equal(status(a, "7.0.0.0-1"), "affected");
  // Only the SonicOSv build "6.5.4.4-44v-21-794" (a letter inside the build) stays unparsed.
  const unparsed = normalizeEntry(a).rules.filter((r) => r.kind === "unparsed").map((r) => r.raw.version);
  assert.deepEqual(unparsed, ["SonicOSv 6.5.4.4-44v-21-794 and earlier"]);
  // Negative: a later build than every parsed statement is not affected by them, but the unparsed
  // SonicOSv rule above blocks a clear (the entry is soft-scoped), so unverified, not not_listed.
  assert.equal(status(a, "6.5.4.8-89n"), "unverified");
});

// ---------------------------------------------------------------------------------------------------------
// Item 2. Prose ending in a period.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 2: SMA1000 'and earlier versions.' (CVE-2025-23006, CVE-2026-4112) reads as the same prose without the period", () => {
  const a = entry("CVE-2025-23006", "SMA1000");
  assert.equal(status(a, "12.4.3-02804"), "affected");
  assert.equal(status(a, "12.4.3-02700"), "affected");
  assert.deepEqual(kinds(a), ["range"]);
  const b = entry("CVE-2026-4112", "SMA1000");
  assert.equal(status(b, "12.5.0-02283"), "affected");
  assert.equal(status(b, "12.4.3-03245"), "affected");
  // Negative: the same entry without the period gives the same rules.
  const noPeriod: CnaAffected = { ...a, versions: a.versions?.map((v) => ({ ...v, version: v.version?.replace(/\.$/, "") })) };
  assert.deepEqual(normalizeEntry(a).rules.map((r) => [r.kind, r.hi, r.hiInclusive, r.qualifier]), normalizeEntry(noPeriod).rules.map((r) => [r.kind, r.hi, r.hiInclusive, r.qualifier]));
  // A later build is not inside the bound; the vendor's default is unknown, so it is not_listed.
  assert.equal(status(a, "12.4.3-02900"), "not_listed");
});

// ---------------------------------------------------------------------------------------------------------
// Item 3. Fortinet "lo .. < X.*".
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 3: CVE-2026-106175 FortiOS '7.4.0 .. < 7.4.*' is the whole 7.4 train", () => {
  const a = entry("CVE-2026-106175", "FortiOS");
  for (const v of ["7.4.0", "7.4.5", "7.4.11", "7.2.0", "7.2.13", "7.6.9"]) assert.equal(status(a, v), "affected", v);
  // Negatives: outside every stated range, default unaffected.
  for (const v of ["7.6.10", "8.0.0", "7.0.17", "6.4.16"]) assert.equal(status(a, v), "not_affected", v);

  // Negatives: an unaffected "< X.*", a lower bound outside the train, or no lower bound stays unparsed.
  const base = { vendor: "Fortinet", product: "FortiOS", defaultStatus: "affected" } as const;
  const unaff: CnaAffected = { ...base, versions: [{ version: "7.4.0", lessThan: "7.4.*", status: "unaffected", versionType: "semver" }] };
  assert.deepEqual(kinds(unaff), ["unparsed"]);
  const outside: CnaAffected = { ...base, defaultStatus: "unaffected", versions: [{ version: "7.2.0", lessThan: "7.4.*", status: "affected", versionType: "semver" }] };
  assert.deepEqual(kinds(outside), ["unparsed"]);
  assert.equal(status(outside, "7.3.1"), "unverified");
  const noLo: CnaAffected = { ...base, defaultStatus: "unaffected", versions: [{ version: "0", lessThan: "7.4.*", status: "affected", versionType: "semver" }] };
  assert.deepEqual(kinds(noLo), ["unparsed"]);
});

test("(+/-) item 3: CVE-2026-59839 FortiPAM trains and CVE-2021-26091 FortiMail '6.2.0 .. < 6.2.*' beside '<= 6.2.9'", () => {
  const pam = entry("CVE-2026-59839", "FortiPAM");
  for (const v of ["1.6.3", "1.0.0", "1.7.2", "1.8.0"]) assert.equal(status(pam, v), "affected", v);
  for (const v of ["1.7.3", "1.9.0"]) assert.equal(status(pam, v), "not_affected", v);
  const f = fixtures.find((x) => x.id === "CVE-2021-26091");
  const mail = f?.affected.find((x) => x.product === "FortiMail" && x.versions?.some((v) => v.lessThan === "6.2.*"));
  assert.ok(mail, "CVE-2021-26091 FortiMail entry with '< 6.2.*'");
  for (const v of ["6.2.9", "6.2.10", "6.4.4"]) assert.equal(status(mail, v), "affected", v);
  for (const v of ["6.4.5", "7.0.0"]) assert.equal(status(mail, v), "not_affected", v);
});

// ---------------------------------------------------------------------------------------------------------
// Item 4. QNAP "( YYYY/MM/DD )".
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 4: CVE-2023-41287 Video Station '5.7.x .. < 5.7.2 ( 2023/11/23 )' reads as '< 5.7.2'", () => {
  // U2.10e r11 re-pin: NV8 leaves the bracketed-date spelling unparsed (a follow-up unit reads it), so every
  // version is unverified. Was: range '< 5.7.2', 5.7.1 and 5.7.0 affected, 5.7.2, 5.8.0 and 5.6.9 not_affected.
  const a = entry("CVE-2023-41287", "Video Station");
  for (const v of ["5.7.1", "5.7.0", "5.7.2", "5.8.0", "5.6.9"]) assert.equal(status(a, v), "unverified", v);
  assert.deepEqual(kinds(a), ["unparsed"]);

  // Negative: CVE-2025-30261 Qsync Central "5.0.x.x .. < 5.0.0.0 ( 2025/06/13 )" stays unparsed (not an empty range).
  const q = entry("CVE-2025-30261", "Qsync Central");
  assert.deepEqual(kinds(q), ["unparsed"]);
  for (const v of ["4.9.0.0", "5.0.0.0", "5.0.1.0", "5.1.0"]) assert.equal(status(q, v), "unverified", v);
});

// ---------------------------------------------------------------------------------------------------------
// Item 5a (nits row 275 remainder): a wildcard lower bound whose upper bound does not go past the train.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) row 275: {7.0.x .. <= 7.0} under default unaffected gives 7.0.5 unverified, not not_affected", () => {
  const a: CnaAffected = {
    vendor: "Example",
    product: "Widget",
    defaultStatus: "unaffected",
    versions: [{ version: "7.0.x", lessThanOrEqual: "7.0", status: "affected", versionType: "custom" }],
  };
  for (const v of ["7.0.5", "7.0.0", "7.0"]) assert.equal(status(a, v), "unverified", v);
  // Negative: a wildcard lower bound whose upper bound is past the train start still reads as before.
  const ok: CnaAffected = { ...a, versions: [{ version: "7.0.x", lessThan: "7.0.6", status: "affected", versionType: "custom" }] };
  assert.equal(status(ok, "7.0.5"), "affected");
  assert.equal(status(ok, "7.0.6"), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Item 5b (nits row 277): both lessThan and lessThanOrEqual on one version statement.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) row 277: {1.0 .. < 2.0, <= 2.5} is unparsed, so 2.2 and 2.5 are unverified, not not_affected", () => {
  const a: CnaAffected = {
    vendor: "Example",
    product: "Widget",
    defaultStatus: "unaffected",
    versions: [{ version: "1.0", lessThan: "2.0", lessThanOrEqual: "2.5", status: "affected", versionType: "semver" }],
  };
  for (const v of ["2.2", "2.5", "1.5"]) assert.equal(status(a, v), "unverified", v);
  assert.equal(normalizeEntry(a).rules[0].kind, "unparsed");
  // Negative: one upper bound alone is unchanged.
  const lt: CnaAffected = { ...a, versions: [{ version: "1.0", lessThan: "2.0", status: "affected", versionType: "semver" }] };
  assert.equal(status(lt, "1.5"), "affected");
  assert.equal(status(lt, "2.2"), "not_affected");
  const le: CnaAffected = { ...a, versions: [{ version: "1.0", lessThanOrEqual: "2.5", status: "affected", versionType: "semver" }] };
  assert.equal(status(le, "2.5"), "affected");
  assert.equal(status(le, "2.6"), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Item 5c (nits row 286): a SonicWall train whose qualifier excludes the user must not scope the user out.
// Evaluation change, not normalisation: no re-normalisation needed for this item.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) row 286: SonicWall '7.3.3-7015 (TZ)' + '8.2.2-8015' with qualifier NSa gives 7.3.4 and 7.3.3-7015 unverified", () => {
  const a: CnaAffected = {
    vendor: "SonicWall",
    product: "SonicOS",
    versions: [
      { version: "7.3.3-7015 (TZ) and older versions", status: "affected" },
      { version: "8.2.2-8015 and older versions", status: "affected" },
    ],
  };
  for (const v of ["7.3.4", "7.3.3-7015"]) assert.equal(status(a, v, "NSa"), "unverified", v);
  // Negatives: the TZ user is still matched by the TZ statement; the Gen8 train is still matched.
  assert.equal(status(a, "7.3.3-7015", "TZ"), "affected");
  assert.equal(status(a, "8.2.2-8015", "NSa"), "affected");
  // Without the qualifier, 7.3.4 sits above the 7.3 train's bound: not_listed, as before.
  const plain: CnaAffected = {
    ...a,
    versions: [
      { version: "7.3.3-7015 and older versions", status: "affected" },
      { version: "8.2.2-8015 and older versions", status: "affected" },
    ],
  };
  assert.equal(status(plain, "7.3.4"), "not_listed");
});

// ---------------------------------------------------------------------------------------------------------
// Review r1 follow-ups.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) r1 M1: SonicWall '(platform-hotfix)' names a build type, not a platform: a stated qualifier still matches", () => {
  const a = entry("CVE-2026-4112", "SMA1000");
  for (const q of ["NSa", "SMA 6210"]) {
    assert.equal(status(a, "12.4.3-02000", q), "affected", q);
    assert.equal(status(a, "12.5.0-02283", q), "affected", q);
  }
  assert.ok(normalizeEntry(a).rules.every((r) => r.qualifier === undefined));
  // Negative: a platform parenthetical is still a qualifier (row 286's "(TZ)").
  const tz: CnaAffected = { vendor: "SonicWall", product: "SonicOS", versions: [{ version: "7.3.3-7015 (TZ) and older versions", status: "affected" }] };
  assert.equal(normalizeEntry(tz).rules[0].qualifier, "TZ");
});

test("(+/-) r1 S2: CVE-2024-12803 Gen6 beside Gen7 prose gets D-24 hard trains 6 and 7", () => {
  const a = entry("CVE-2024-12803", "SonicOS");
  for (const v of ["6.5.4.15-117n", "6.5.4.14-109n", "7.0.1-5161", "7.1.2-7019", "8.0.0-8035"]) assert.equal(status(a, v), "affected", v);
  // D-24 hard mode: above a stated train's bound is not listed; in no stated train below the bounds is unverified.
  for (const v of ["6.5.4.16-1n", "6.5.5.2-1n", "7.1.1-7040"]) assert.equal(status(a, v), "not_listed", v);
  assert.equal(status(a, "5.9.2.14-12o"), "unverified");
  assert.deepEqual(normalizeEntry(a).rules.filter((r) => r.kind === "range").map((r) => r.prefix), ["6", "7"]);
});

test("(+/-) r1 N3: unknown '< X.*', QNAP unaffected dated exact, unaffected both bounds, row 275 '.0' forms", () => {
  const unknown: CnaAffected = { vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", versions: [{ version: "7.4.0", lessThan: "7.4.*", status: "unknown", versionType: "semver" }] };
  assert.equal(status(unknown, "7.4.9"), "unverified");
  assert.equal(status(unknown, "7.2.9"), "not_affected");
  const qnap: CnaAffected = { vendor: "QNAP Systems Inc.", product: "Video Station", defaultStatus: "affected", versions: [{ version: "5.7.2 ( 2023/11/23 )", status: "unaffected" }] };
  // U2.10e r11 re-pin: the bracketed-date exact is unparsed under NV8, an unaffected statement that cannot be read
  // clears nothing, and the default 'affected' stands for 5.7.2 too (was not_affected). Over-reports, never hides.
  assert.equal(status(qnap, "5.7.2"), "affected");
  assert.equal(status(qnap, "5.7.1"), "affected");
  const both: CnaAffected = { vendor: "Example", product: "Widget", defaultStatus: "affected", versions: [{ version: "1.0", lessThan: "2.0", lessThanOrEqual: "2.5", status: "unaffected" }] };
  assert.deepEqual(kinds(both), ["unparsed"]);
  assert.equal(status(both, "1.5"), "affected");
  for (const upper of [{ lessThan: "7.0.0" }, { lessThanOrEqual: "7.0.0" }]) {
    const w: CnaAffected = { vendor: "Example", product: "Widget", defaultStatus: "unaffected", versions: [{ version: "7.0.x", ...upper, status: "affected" }] };
    assert.equal(status(w, "7.0.5"), "unverified", JSON.stringify(upper));
    assert.equal(status(w, "7.0"), "unverified", JSON.stringify(upper));
  }
});
