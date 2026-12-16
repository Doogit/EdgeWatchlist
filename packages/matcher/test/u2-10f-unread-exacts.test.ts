// U2.10f: expected behaviour, written before the change (rule 2: never not_affected or not_listed by mistake).
//   (Adversary rounds 1 and 2 widened this; see their sections below: any character outside letters, digits,
//   space and `. _ ( ) + -`, a letter run outside the known exact words, two version runs, wildcard parts.)
//   An exact rule whose value as stored is a list (`,` or `;`), a wildcard part beyond a single trailing `.x`
//   (`7.x.x`, `7.4.x.x`, QNAP `c5.x.x`), a range word PROSE misses (`upto`, `until`, `till`, `onward(s)`, `from`,
//   `since`, `to`, `lower`, `higher`, `less`, `greater`, `newer`, `except`, `latest`), a `v` prefix the clean does
//   not strip (`v 7.4.3`, `v. 7.4.3`, `v.7.4.3`), a trailing `.`, `-` or `+`, or a parenthesised note after
//   whitespace (`5.1.0 (LD)`) is never equality-matched: it cannot be compared, so under rule (a) its entry gives no
//   clear verdict. An affected rule that covers the version still gives affected. Evaluation only: stored rules and
//   NORMALIZER_VERSION do not change. Such a value is no peer in the within-train rule (the entry is blocked first),
//   names no train in the safe-version table and makes every train its CVE touches unparsed.
//   QNAP: an installed `5.2.0.2737 beta bld 20240101` or `5.2.0.2737 build 20240101.1` is unverified (version
//   format not recognised); the same spellings in an exact cannot be compared.
//   Cisco equality (D-21) is untouched: `16.12.4a`, `15.2(4)M2`, `3.3 Patch 2`, `RoomOS 10.11.2.2`, ... still match
//   themselves, and a different release stays not_listed.
// Labels: (+) asserts new behaviour and fails by assertion on the source before its round; (+/-) puts the new
// behaviour first, then the negative cases (behaviour that must not change); (-) asserts behaviour that must not
// change; (pin) pins behaviour an earlier round already had, so it passes on the source before its round too;
// (known limit) pins today's answer for a shape the rules do not catch, so a change to it shows up.
// Fixtures: fixtures/u2-10f-cves.json (provenance in fixtures/u2-10f-cves.md).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { unreadExact } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { profileFor } from "../src/profiles.ts";
import { buildSafeVersionTable } from "../src/safe-versions.ts";
import { evaluate } from "./any-version.ts";
import { type CnaAffected, type CnaVersion, type NormalizedEntry, UNREAD_EXACT } from "../src/types.ts";

interface Fixture { id: string; filedBy: string; filedByVendor: boolean; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10f-cves.json", import.meta.url), "utf8"));
const realEntry = (id: string, product: RegExp): NormalizedEntry => {
  const r = fixtures.find((x) => x.id === id);
  assert.ok(r, `${id} is in the fixtures`);
  const a = r.affected.find((x) => product.test(x.product ?? ""));
  assert.ok(a, `${id} has a product matching ${product}`);
  return normalizeEntry(a, { filedByVendor: r.filedByVendor });
};
const run = (e: NormalizedEntry, version: string) => evaluate([e], { version });
const status = (e: NormalizedEntry, version: string) => run(e, version).status;
const UNREAD = /^could not evaluate: version /;
const assertUnread = (e: NormalizedEntry, version: string, value?: string) => {
  const v = run(e, version);
  assert.equal(v.status, "unverified", `${version}: ${v.status} (${v.reason})`);
  assert.match(v.reason, UNREAD, `${version}: reason "${v.reason}"`);
  if (value !== undefined) assert.equal(v.rule?.value, value, `${version}: the blocking rule`);
};

const synth = (vendor: string, product: string, versions: CnaVersion[], defaultStatus?: string): NormalizedEntry =>
  normalizeEntry({ vendor, product, ...(defaultStatus ? { defaultStatus } : {}), versions }, { filedByVendor: true });
const forti = (versions: CnaVersion[], defaultStatus?: string) => synth("Fortinet", "FortiOS", versions, defaultStatus);
const affected = (version: string): CnaVersion => ({ version, status: "affected" });

// ---------------------------------------------------------------------------------------------------------
// Real records.
// ---------------------------------------------------------------------------------------------------------

test("(+) CVE-2022-40684 list exact (Fortinet, one value naming FortiOS, FortiProxy and FortiSwitchManager): listed and unlisted FortiOS versions are unverified", () => {
  const e = realEntry("CVE-2022-40684", /FortiOS/);
  assert.equal(e.rules.length, 1);
  assert.equal(e.rules[0].kind, "exact", "stored rules do not change: still one exact");
  for (const v of ["7.0.5", "7.2.1", "7.2.2"]) assertUnread(e, v);
});

test("(+/-) CVE-2023-34974 QNAP QuTScloud 'c5.x.x' unaffected under default unaffected: c5.1.0 is not cleared", () => {
  const cloud = realEntry("CVE-2023-34974", /QuTScloud/);
  assertUnread(cloud, "c5.1.0");
  assertUnread(cloud, "5.1.0");
  // An unaffected exact that can be read still clears its version.
  const qvr = realEntry("CVE-2023-34974", /^QVR$/);
  assert.equal(status(qvr, "5.1.0"), "not_affected");
});

// Cisco values that must keep matching by equality (D-21).
const CISCO_EQUAL = [
  "16.12.4a",
  "15.2(4)M2",
  "9.3(7a)",
  "12.0(10)S3b",
  "11.6(1)_ES3",
  "3.2.0-FIPS",
  "3.3 Patch 2",
  "3.2.0 p1",
  "23.0 ap380391",
  "21.sp1 ap379554",
  "3.10 Update 01",
  "RoomOS 10.11.2.2",
  "MX 18.1.0",
  "6.0(2)A3(1)",
  "10.1(1.9)",
  "X8.5.2",
  "12.2(10a)",
  "X15.2.4",
];

test("(+/-) CVE-2026-76435 Cisco VCS Expressway 'X15.2.4.' (trailing dot) beside 'X15.2.4': unlisted versions are unverified, listed ones stay affected; Cisco equality unchanged", () => {
  const vcs = realEntry("CVE-2026-76435", /Video Communication Server/);
  // The record also lists X15.2.4 itself, so X15.2.4 stays affected; the trailing-dot value blocks clear verdicts.
  for (const v of ["X15.2.5", "X16.0.0", "X8.0"]) assertUnread(vcs, v, "X15.2.4.");
  assert.equal(status(vcs, "X15.2.4"), "affected");
  assert.equal(status(vcs, "X8.5.2"), "affected");
  // Every Cisco spelling that is one release still matches itself, and a different release is not_listed.
  for (const value of CISCO_EQUAL) {
    const e = synth("Cisco", "Cisco IOS XE Software", [affected(value)], "unknown");
    assert.equal(e.rules[0].kind, "exact", `${value} is stored as an exact`);
    assert.equal(status(e, value), "affected", `${value} matches itself`);
    assert.equal(status(e, "99.9.9"), "not_listed", `99.9.9 against ${value}`);
  }
});

test("(+/-) CVE-2022-20939 Cisco Smart Software Manager On-Prem '5.1.0 (LD)' (spaced note): 5.1.0 is unverified", () => {
  const ssm = realEntry("CVE-2022-20939", /Smart Software Manager/);
  assertUnread(ssm, "5.1.0", "5.1.0 (LD)");
  assertUnread(ssm, "9.9.9", "5.1.0 (LD)");
  assert.equal(status(ssm, "1.2"), "affected");
  assert.equal(status(ssm, "8-202004"), "affected");
});

// ---------------------------------------------------------------------------------------------------------
// Synthetic shapes (no hosted value), each with default none and default unaffected.
// ---------------------------------------------------------------------------------------------------------

const SHAPES: [string, string, string][] = [
  // [shape, exact value, an installed version the value names]
  ["wildcard part not at the end", "7.x.x", "7.4.3"],
  ["two wildcard parts", "7.4.x.x", "7.4.3"],
  ["wildcard first", "x.2", "7.2"],
  ["range word 'upto'", "upto 7.4.3", "7.4.3"],
  ["range word 'until'", "until 7.4.3", "7.4.3"],
  ["range word 'till'", "till 7.4.3", "7.4.3"],
  ["range word 'onward'", "7.4.3 onward", "7.4.3"],
  ["range word 'onwards'", "7.4.3 onwards", "7.4.3"],
  ["range word 'from'", "from 7.4.3", "7.4.3"],
  ["range word 'since'", "since 7.4.3", "7.4.3"],
  ["range word 'to'", "7.2.0 to 7.4.3", "7.4.3"],
  ["range word 'lower'", "7.4.3 lower", "7.4.3"],
  ["range word 'higher'", "7.4.3 higher", "7.4.3"],
  ["range word 'less'", "less than 7.4.3", "7.4.3"],
  ["range word 'greater'", "greater than 7.4.3", "7.4.3"],
  ["range word 'newer'", "7.4.3 newer", "7.4.3"],
  ["range word 'except'", "7.4 except 7.4.3", "7.4.3"],
  ["range word 'latest'", "latest 7.4.3", "7.4.3"],
  ["spaced 'v' prefix", "v 7.4.3", "7.4.3"],
  ["spaced 'v.' prefix", "v. 7.4.3", "7.4.3"],
  ["'v.' prefix", "v.7.4.3", "7.4.3"],
  ["trailing '.'", "6.2.0.", "6.2.0"],
  ["trailing '-'", "7.0-", "7.0"],
  ["trailing '+'", "7.0+", "7.0"],
  ["spaced parenthesised note", "7.2.0 (GA)", "7.2.0"],
  ["list with ';'", "7.2.1; 7.2.0", "7.2.1"],
  ["list with ','", "7.2.1, 7.2.0", "7.2.0"],
];

for (const [shape, value, installed] of SHAPES) {
  test(`(+/-) ${shape}: affected exact '${value}' gives unverified for ${installed}, default none and default unaffected`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = forti([affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `'${value}' is stored as an exact`);
      assertUnread(e, installed, value);
      assertUnread(e, "1.0.0", value);
    }
    // Under default affected it blocks the default as an unparsed statement does.
    assertUnread(forti([affected(value)], "affected"), "1.0.0", value);
    assert.equal(status(forti([affected(value)], "affected"), "1.0.0"), status(forti([{ version: "1.0.0", lessThan: "nonsense", status: "affected" }], "affected"), "1.0.0"));
  });
}

test("(+/-) a single trailing '.x' is still a train, and 'v7.4.3' is still read as 7.4.3", () => {
  // Positive first: '7.4.x.x' beside the train blocks the train's outside.
  assertUnread(forti([affected("7.4.x"), affected("7.4.x.x")], "unaffected"), "7.5.0", "7.4.x.x");
  const train = forti([affected("7.4.x")]);
  assert.equal(train.rules[0].kind, "range");
  assert.equal(status(train, "7.4.9"), "affected");
  assert.equal(status(train, "7.5.0"), "not_listed");
  const v = forti([affected("v7.4.3")]);
  assert.equal(v.rules[0].value, "7.4.3");
  assert.equal(status(v, "7.4.3"), "affected");
  assert.equal(status(v, "7.4.2"), "not_listed");
});

test("(+/-) an affected range in the same entry that covers the version still gives affected", () => {
  const e = forti([{ version: "7.0.0", lessThan: "7.4.4", status: "affected", versionType: "semver" }, affected("upto 7.4.3")], "unaffected");
  assertUnread(e, "7.4.5", "upto 7.4.3");
  assert.equal(status(e, "7.4.1"), "affected");
  assert.equal(status(e, "7.0.0"), "affected");
});

test("(+/-) within-train rule: an unreadable exact is no peer; the entry is blocked by it, not by a skip between peers", () => {
  const e = forti([affected("7.4.1"), affected("7.4.3.")]);
  assertUnread(e, "7.4.2", "7.4.3.");
  assert.equal(status(e, "7.4.1"), "affected");
  // Readable peers still give the within-train reason.
  const peers = forti([affected("7.4.1"), affected("7.4.3")]);
  assert.match(run(peers, "7.4.2").reason, /^the record lists 7\.4\.1 and 7\.4\.3 as affected but not 7\.4\.2/);
});

// ---------------------------------------------------------------------------------------------------------
// Safe-version table.
// ---------------------------------------------------------------------------------------------------------

const FORTI = String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`; // the catalog's FortiOS pattern
const table = (cves: NormalizedEntry[][]) =>
  buildSafeVersionTable({
    product: { id: "fortios", vendor: "Fortinet", versionPattern: FORTI },
    cves: cves.map((entries, i) => ({ id: `CVE-2026-${1000 + i}`, entries })),
    unmappedCount: 0,
    asOf: "2026-12-15",
    coverage: { since: "2026-01-01", plus_kev: true },
  });
const fix74 = forti([{ version: "7.4.0", lessThan: "7.4.3", status: "affected", versionType: "semver" }], "unaffected");

test("(+/-) safe-version table: a CVE with an unreadable exact gives no clear_from and makes the train unparsed", () => {
  for (const value of ["upto 7.4.3", "7.4.x.x", "7.4.3.", "7.4.3, 7.4.4"]) {
    const rows = table([[fix74], [forti([affected(value)], "unaffected")]]);
    const r = rows.find((x) => x.train === "7.4");
    assert.ok(r, `${value}: a 7.4 row`);
    assert.equal(r.status, "unparsed", `${value}: status`);
    assert.equal(r.lowest_clear, null, `${value}: lowest_clear`);
  }
  // The unreadable value names no train of its own.
  const own = table([[fix74], [forti([affected("9.1.x.x")], "unaffected")]]);
  assert.equal(own.find((x) => x.train === "9.1"), undefined, "no 9.1 row from '9.1.x.x'");
  // An unread exact that names no train makes every train of the product unparsed, not only the one it mentions.
  const fix72 = forti([{ version: "7.2.0", lessThan: "7.2.9", status: "affected", versionType: "semver" }], "unaffected");
  const both = table([[fix74, fix72], [forti([affected("upto 7.4.3")], "unaffected")]]);
  assert.equal(both.find((x) => x.train === "7.2")?.status, "unparsed", "7.2 row beside 'upto 7.4.3'");
  assert.equal(both.find((x) => x.train === "7.4")?.status, "unparsed", "7.4 row beside 'upto 7.4.3'");
  assert.equal(table([[fix74, fix72]]).find((x) => x.train === "7.2")?.status, "clear_from", "7.2 without the unread exact");
  // Without it, the train is clear from the fix.
  const clear = table([[fix74]]).find((x) => x.train === "7.4");
  assert.equal(clear?.status, "clear_from");
  assert.equal(clear?.lowest_clear, "7.4.3");
});

// ---------------------------------------------------------------------------------------------------------
// QNAP spellings (0 hosted values).
// ---------------------------------------------------------------------------------------------------------

const qnap = (versions: CnaVersion[], defaultStatus = "unaffected") => synth("QNAP Systems Inc.", "QTS", versions, defaultStatus);

test("(+/-) QNAP installed '5.2.0.2737 beta bld 20240101' and '5.2.0.2737 build 20240101.1' are unverified (version format not recognised)", () => {
  const e = qnap([affected("5.1.0")]);
  for (const v of ["5.2.0.2737 beta bld 20240101", "5.2.0.2737 build 20240101.1", "QTS 5.2.0.2737 build 20240101.1"]) {
    const verdict = run(e, v);
    assert.equal(verdict.status, "unverified", `${v}: ${verdict.reason}`);
    assert.equal(verdict.reason, "version format not recognised", v);
  }
  // A plain build is still read.
  assert.equal(status(e, "5.2.0.2737 build 20240101"), "not_affected");
  assert.equal(status(e, "5.1.0"), "affected");
});

test("(+/-) QNAP exact '5.2.0.2737 beta bld 20240101' and '5.2.0.2737 build 20240101.1' cannot be compared", () => {
  for (const value of ["5.2.0.2737 beta bld 20240101", "5.2.0.2737 build 20240101.1"]) {
    const e = qnap([affected(value)]);
    assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `'${value}' is stored as an exact`);
    assertUnread(e, "5.2.0.2737");
    assertUnread(e, "5.2.0.2800");
  }
  // A plain build exact still matches its own build.
  const plain = qnap([affected("5.2.0.2737 build 20240101")]);
  assert.equal(status(plain, "5.2.0.2737 build 20240101"), "affected");
  assert.equal(status(plain, "5.2.0.2800 build 20240101"), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Pre-push adversary (U2.10f). Every value below is stored as an exact. At 90e05d8 and at the first U2.10f build
// each gave not_affected under default unaffected (not_listed under default none); now each is unverified.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) M1: a QNAP unread exact whose clean leaves a flavour qualifier blocks an installed version of another flavour", () => {
  // The clean reads "QuTS hero" as the qualifier, so the value's other flavour ("QTS") was ruled out by the
  // qualifier before the value was seen to be no single release.
  for (const value of ["QuTS hero h5.1.x.x, QTS 5.1.x.x", "QuTS hero h5.1.0 to QTS 5.1.4"]) {
    const e = qnap([affected(value)]);
    assert.equal(e.rules[0].kind, "exact", `'${value}' is stored as an exact`);
    for (const v of ["QTS 5.1.0.2444", "QTS 5.1.4", "5.1.0.2444"]) assertUnread(e, v);
  }
  // A readable qualified exact still rules out another flavour.
  const hero = qnap([affected("QuTS hero h5.1.0")]);
  assert.equal(status(hero, "QTS 5.1.0"), "not_affected");
  assert.equal(status(hero, "QuTS hero h5.1.0"), "affected");
});

const ADV_SHAPES: [string, string, string][] = [
  // [clause, exact value, an installed version the value names]
  // (a) a character outside letters, digits, space and . _ ( ) + -
  ["'/'", "7.2.1/7.2.0", "7.2.0"],
  ["'&'", "7.2.1 & 7.2.0", "7.2.0"],
  ["'|'", "7.2.1|7.2.0", "7.2.0"],
  ["'~'", "7.2.1~7.2.3", "7.2.2"],
  ["full-width comma", "7.2.1，7.2.0", "7.2.0"],
  ["ideographic comma", "7.2.1、7.2.0", "7.2.0"],
  ["en dash", "7.2.1–7.2.3", "7.2.2"],
  ["tab", "7.2.1\t7.2.0", "7.2.0"],
  ["newline", "7.2.1\n7.2.0", "7.2.0"],
  ["zero-width space", "7.2.1​", "7.2.1"],
  ["'?'", "7.2.?", "7.2.1"],
  ["'#'", "7.2.#", "7.2.1"],
  // (b) range, scope and prefix words
  ["word 'til'", "til 7.4.3", "7.4.3"],
  ["word 'untill'", "untill 7.4.3", "7.4.3"],
  ["word 'unto'", "unto 7.4.3", "7.4.3"],
  ["word 'pre'", "pre 7.4.3", "7.4.2"],
  ["word 'min'", "min 7.4.3", "7.4.3"],
  ["word 'max'", "max 7.4.3", "7.4.3"],
  ["word 'starting'", "starting 7.4.3", "7.4.4"],
  ["word 'previous'", "previous 7.4.3", "7.4.2"],
  ["word 'any'", "any 7.4", "7.4.3"],
  ["word 'every'", "every 7.4", "7.4.3"],
  ["word 'series'", "7.4 series", "7.4.3"],
  ["word 'branch'", "7.4 branch", "7.4.3"],
  ["word 'train'", "7.4 train", "7.4.3"],
  ["word 'line'", "7.4 line", "7.4.3"],
  ["word 'family'", "7.4 family", "7.4.3"],
  ["word 'up'", "7.4.3 up", "7.4.4"],
  ["word 'forward'", "7.4.3 forward", "7.4.4"],
  ["word 'ver'", "ver 7.4.3", "7.4.3"],
  ["'ver' glued to a digit", "ver7.4.3", "7.4.3"],
  ["'version' glued to a digit", "version7.4.3", "7.4.3"],
  // (c) wildcard parts
  ["'xx' part at the end", "7.0.xx", "7.0.5"],
  ["'xx' part after the major", "7.xx", "7.0.5"],
  ["lone 'n' part at the end", "7.0.n", "7.0.5"],
  ["lone 'n' part in the middle", "7.n.1", "7.4.1"],
  // (d) a range or list between two dotted runs
  ["'..'", "7.0.0..7.0.6", "7.0.3"],
  ["'...'", "7.0.0...7.0.6", "7.0.3"],
  ["two runs with a space", "7.0.0 7.0.6", "7.0.3"],
  ["two runs with the same major and '-'", "7.0.0-7.0.6", "7.0.3"],
  ["two runs with ' - '", "7.0.0 - 7.0.6", "7.0.3"],
  // S1: kill the mutants the adversary left alive (these already pass at the first build)
  ["'*' wildcard part in the middle", "7.*.*", "7.4.3"],
  ["'x' wildcard part at the end after '-'", "7.0-x", "7.0.3"],
  ["'*' wildcard part at the end after a space", "7.0 *", "7.0.3"],
  ["upper-case wildcard parts", "7.X.X", "7.4.3"],
  ["upper-case range word", "UPTO 7.4.3", "7.4.3"],
  ["upper-case 'V' prefix", "V 7.4.3", "7.4.3"],
];

for (const [clause, value, installed] of ADV_SHAPES) {
  test(`(+) adversary ${clause}: affected exact ${JSON.stringify(value)} gives unverified for ${installed}, default none and default unaffected`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = forti([affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
      assertUnread(e, installed, value);
      assertUnread(e, "1.0.0", value);
    }
  });
}

test("(-) adversary clauses leave single releases alone: Cisco letter suffixes, SonicWall builds, QNAP builds", () => {
  // A letter glued to a digit or a bracket is a release (D-21), not a wildcard part.
  for (const value of ["17.3.1x", "17.9.1x1", "12.2(31)SB3x", "12.3(8)XX", "12.3(8)XX2d", "3.3.0XO", "10.3(99x)", "4.1(2x)", "3.10.1xbS"]) {
    const e = synth("Cisco", "Cisco IOS XE Software", [affected(value)], "unknown");
    assert.equal(status(e, value), "affected", `${value} matches itself`);
    assert.equal(status(e, "99.9.9"), "not_listed", `99.9.9 against ${value}`);
  }
  // A dash between a release and a build number is no range.
  const sw = synth("SonicWall", "SonicOS", [affected("7.0.1-5035")], "unaffected");
  assert.equal(status(sw, "7.0.1-5035"), "affected");
  assert.equal(status(sw, "7.0.1-5036"), "not_affected");
  const build = qnap([affected("QTS 5.1.0.2444 build 20230629")]);
  assert.equal(status(build, "QTS 5.1.0.2444 build 20230629"), "affected");
  assert.equal(status(build, "5.1.0.2466"), "not_affected");
  // One dotted run beside words or a build is one release.
  const e = forti([affected("7.2.1")], "unaffected");
  assert.equal(status(e, "7.2.1"), "affected");
  assert.equal(status(e, "7.2.0"), "not_affected");
});

test("(pin) N3 safe-version table: an unaffected unread exact beside a fix range in the same entry makes the train unparsed", () => {
  const e = forti([{ version: "7.4.0", lessThan: "7.4.3", status: "affected", versionType: "semver" }, { version: "7.4.3, 7.4.4", status: "unaffected" }], "unaffected");
  const r = table([[e]]).find((x) => x.train === "7.4");
  assert.ok(r, "a 7.4 row");
  assert.equal(r.status, "unparsed");
  assert.equal(r.lowest_clear, null);
  // The same entry with a readable unaffected exact is clear from the fix.
  const readable = forti([{ version: "7.4.0", lessThan: "7.4.3", status: "affected", versionType: "semver" }, { version: "7.4.4", status: "unaffected" }], "unaffected");
  assert.equal(table([[readable]]).find((x) => x.train === "7.4")?.status, "clear_from");
});

// ---------------------------------------------------------------------------------------------------------
// Pre-push adversary round 2 (U2.10f). Each value is stored as an exact. At 418b9d4 each gave not_affected
// under default unaffected for both versions below (not_listed under default none); now each is unverified.
// A word list never closes the set of English, foreign and glued words, so every letter run in an exact must be
// a known exact word (src/exact-words.ts); any other word makes the exact unread.
// ---------------------------------------------------------------------------------------------------------

const ADV2_SHAPES: [string, string, string][] = [
  // [group, exact value, an installed version the value names]
  // M-A: two version runs
  ["M-A '-' between runs of different majors", "6.4.9-7.0.1", "6.4.10"],
  ["M-A product names around ' - '", "FortiOS 7.0.1 - FortiOS 7.0.6", "7.0.3"],
  ["M-A two products, no separator", "FortiOS 7.2.1 FortiProxy 7.2.0", "7.2.0"],
  ["M-A foreign 'und'", "7.2.1 und 7.2.0", "7.2.0"],
  ["M-A '_' between runs", "7.0.0_7.0.6", "7.0.3"],
  ["M-A '+' between runs", "7.0.0+7.0.6", "7.0.3"],
  ["M-A 'v' prefix on both runs", "v7.0.0-v7.0.6", "7.0.3"],
  ["M-A 'R' prefix on both runs", "R7.0.0-R7.0.6", "7.0.3"],
  ["M-A zero-padded first major", "07.0.0-7.0.6", "7.0.3"],
  ["M-A bare major, '-', same major", "7-7.0.6", "7.0.3"],
  ["M-A release-build range in SonicWall spelling, Fortinet profile", "7.0.1-5035-7.0.1-5050", "7.0.1-5040"],
  // M-B: words outside the known exact words (glued, English, foreign, made up)
  ["M-B 'to' glued to a run", "7.0.0 to7.0.6", "7.0.3"],
  ["M-B 'pre' glued to a run", "pre7.0.6", "7.0.5"],
  ["M-B words joined by '_'", "7.0.0_and_later", "7.0.3"],
  ["M-B English 'at least'", "at least 7.0.6", "7.0.7"],
  ["M-B English 'lt'", "lt 7.0.6", "7.0.5"],
  ["M-B English 'gte'", "gte 7.0.6", "7.0.7"],
  ["M-B English 'under'", "under 7.0.6", "7.0.5"],
  ["M-B English 'after'", "after 7.0.6", "7.0.7"],
  ["M-B English 'releases'", "7.0 releases", "7.0.3"],
  ["M-B English 'builds'", "7.0 builds", "7.0.3"],
  ["M-B English 'including'", "including 7.0.6", "7.0.6"],
  ["M-B German 'bis'", "bis 7.0.6", "7.0.5"],
  ["M-B Spanish 'hasta'", "hasta 7.0.6", "7.0.5"],
  ["M-B German 'ab'", "ab 7.0.6", "7.0.7"],
  ["M-B French 'depuis'", "depuis 7.0.6", "7.0.7"],
  ["M-B a word in no list", "7.0.6 zzzq", "7.0.5"],
  // M-C: wildcard parts
  ["M-C '_x' part", "7.0_x", "7.0.3"],
  ["M-C '+x' part", "7.0+x", "7.0.3"],
  ["M-C '(x)' part", "7.0(x)", "7.0.3"],
  ["M-C '(n)' part", "7.0(n)", "7.0.3"],
  ["M-C 'nn' part", "7.0.nn", "7.0.3"],
  ["M-C trailing '_'", "7.0_", "7.0"],
  // S1: mutant killers (these already give unverified at 418b9d4)
  ["S1 spaced 'x' part", "7.0 x", "7.0.3"],
  ["S1 'x' part before '-'", "7.0.x-1", "7.0.3"],
  ["S1 'n' part before a space", "7.0.n GA", "7.0.3"],
  ["S1 'inclusive'", "7.0.6 inclusive", "7.0.6"],
  ["S1 two spaces between runs", "7.0.0  7.0.6", "7.0.3"],
];

for (const [group, value, installed] of ADV2_SHAPES) {
  test(`(+) adversary r2 ${group}: affected exact ${JSON.stringify(value)} gives unverified for ${installed} and 1.0.0, default none and default unaffected`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = forti([affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
      assertUnread(e, "1.0.0");
      assertUnread(e, installed);
    }
  });
}

test("(+/-) adversary r2 S1: QNAP installed 'Build N.M' and 'BLD' in any case are unverified", () => {
  const e = qnap([affected("5.1.0")]);
  for (const v of ["5.2.0.2737 Build 20240101.1", "5.2.0.2737 BUILD 20240101.1", "5.2.0.2737 beta BLD 20240101"]) {
    const verdict = run(e, v);
    assert.equal(verdict.status, "unverified", `${v}: ${verdict.reason}`);
    assert.equal(verdict.reason, "version format not recognised", v);
  }
  assert.equal(status(e, "5.2.0.2737 build 20240101"), "not_affected");
});

test("(pin) adversary r2 S1 safe-version table: an unaffected unread exact alone in its CVE, and a QNAP-only unread spelling, make the train unparsed", () => {
  // Alone in its CVE: no fix range in that entry, only an unaffected list.
  const alone = table([[fix74], [forti([{ version: "7.4.3, 7.4.4", status: "unaffected" }], "unaffected")]]).find((x) => x.train === "7.4");
  assert.equal(alone?.status, "unparsed", "unaffected unread exact alone");
  assert.equal(alone?.lowest_clear, null);
  // QNAP: '_' and 'bld' are unread only for QNAP's profile.
  const QTS = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`;
  const qtsTable = (extra: NormalizedEntry[][]) =>
    buildSafeVersionTable({
      product: { id: "qts", vendor: "QNAP Systems Inc.", versionPattern: QTS },
      cves: [[qnap([{ version: "5.2.0.0", lessThan: "5.2.0.2737", status: "affected", versionType: "custom" }])], ...extra].map((entries, i) => ({ id: `CVE-2026-${2000 + i}`, entries })),
      unmappedCount: 0,
      asOf: "2026-12-15",
      coverage: { since: "2026-01-01", plus_kev: true },
    });
  const base = qtsTable([]).find((x) => x.train === "5.2");
  assert.equal(base?.status, "clear_from", "without the unread exact the train is clear");
  for (const value of ["5.2.0.2737_20240101", "5.2.0.2737 beta bld 20240101"]) {
    const r = qtsTable([[qnap([{ version: value, status: "unaffected" }])]]).find((x) => x.train === "5.2");
    assert.equal(r?.status, "unparsed", `${value}: status`);
    assert.equal(r?.lowest_clear, null, `${value}: lowest_clear`);
  }
});

test("(-) adversary r2 S2/N3: real single releases with words, brackets or builds stay equality-matched", () => {
  const phone = synth("Cisco", "Cisco IP Phone", [affected("10.4(1)SR2 3rd Party")], "unaffected");
  assert.equal(status(phone, "10.4(1)SR2 3rd Party"), "affected");
  assert.equal(status(phone, "10.4(1)SR3 3rd Party"), "not_affected");
  for (const value of ["7.1.1-7058", "7.3.3-7015", "10.2.1.13-72"]) {
    const sw = synth("SonicWall", "SonicOS", [affected(value)], "unaffected");
    assert.equal(status(sw, value), "affected", `${value} matches itself`);
    assert.equal(status(sw, "1.0.0"), "not_affected", `1.0.0 against ${value}`);
  }
});

test("(+/-) adversary r2 S2: 'SMA 100 10.2.1.13-72' is unread; since PR review r1 S2 the shape rules alone read '100 10.2.1.13-72' (a bare number before a dotted run) as two runs", async () => {
  const { UNREAD_EXACT } = await import("../src/types.ts");
  // Until PR review r1 a bare number before a dotted run was left to the word rules; the bare-major clause now reads
  // it as two runs (no hosted exact has this shape).
  assert.equal(UNREAD_EXACT.test("100 10.2.1.13-72"), true);
  // Adversary r6 widened the spaced-word shape ("Patch 1 - 3.0 Patch 3"), so the regex alone now also reads
  // "SMA 100 10.2.1.13-72" as two releases; the value was already unread through the word rule, so its verdict
  // stays unverified.
  assertUnread(synth("SonicWall", "SonicOS", [affected("SMA 100 10.2.1.13-72")], "unaffected"), "10.2.1.13-72");
});

test("(+/-) known exact words: every letter run of every exact the real fixtures read as one release is a known word", async () => {
  // A variable path, so this test fails by assertion (not a load error) before src/exact-words.ts exists.
  const path = "../src/exact-words.ts";
  const mod = await import(path).catch(() => undefined);
  assert.ok(mod?.KNOWN_EXACT_WORDS instanceof Set, "src/exact-words.ts exports KNOWN_EXACT_WORDS");
  const words: Set<string> = mod.KNOWN_EXACT_WORDS;
  const { unreadExact } = await import("../src/evaluate.ts");
  const { profileFor } = await import("../src/profiles.ts");
  // The set is lower case and sorted as committed.
  for (const w of words) assert.match(w, /^[a-z]+$/, `word ${JSON.stringify(w)}`);
  assert.deepEqual([...words], [...words].sort(), "sorted");
  for (const w of ["to", "from", "until", "and", "or", "versions", "below", "fortios", "fortiproxy", "pfsense", "suricata", "package"]) assert.equal(words.has(w), false, `${w} is not a known exact word`);
  const dir = new URL("../fixtures/", import.meta.url);
  const { readdirSync } = await import("node:fs");
  let checked = 0;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    const j = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    const recs: { id?: string; filedByVendor?: boolean; affected?: CnaAffected[] }[] = Array.isArray(j) ? j : [{ id: f, affected: j.containers.cna.affected }];
    for (const r of recs)
      for (const a of r.affected ?? []) {
        let e: NormalizedEntry;
        try {
          e = normalizeEntry(a, { filedByVendor: r.filedByVendor ?? true });
        } catch {
          continue;
        }
        for (const rule of e.rules) {
          if (rule.kind !== "exact" || typeof rule.value !== "string") continue;
          if (unreadExact(rule.value, profileFor(a.vendor))) continue;
          for (const w of rule.value.match(/[A-Za-z]+/g) ?? []) assert.ok(words.has(w.toLowerCase()), `${f} ${r.id}: ${JSON.stringify(rule.value)} word ${w}`);
          checked++;
        }
      }
  }
  assert.ok(checked > 100, `checked ${checked} exacts`);
});

// ---------------------------------------------------------------------------------------------------------
// Pre-push adversary round 3 (U2.10f). Each value is stored as an exact and must give unverified for the
// installed version it names and for 1.0.0, under default none and default unaffected.
// S1: two Cisco-style runs with brackets (a range or a list) read as one release.
// S2: a letter run standing alone (between spaces or at the value's ends) is a connector unless it is a word
//     real Cisco exacts write alone (the Cisco spaced words); for any other vendor no word stands alone.
// S3: one row per surviving mutant of round 2's clauses (each row kills that mutant).
// N1, N2, N5: SonicWall release-build-build ranges, ranges and runs in brackets, wildcard parts before "_ + space".
// ---------------------------------------------------------------------------------------------------------

const ADV3_SHAPES: [string, "Fortinet" | "Cisco" | "SonicWall", string, string][] = [
  // [group, vendor, exact value, an installed version the value names]
  ["S1 bracketed runs joined by '-'", "Cisco", "15.2(4)M1-15.2(4)M5", "15.2(4)M3"],
  ["S1 bracketed runs joined by ' - '", "Cisco", "15.2(4)M1 - 15.2(4)M5", "15.2(4)M3"],
  ["S1 bracketed runs joined by a space after a letter suffix", "Cisco", "15.2(4)M1 15.2(4)M5", "15.2(4)M3"],
  ["S1 bracketed runs joined by '-'", "Cisco", "9.3(5)-9.3(7)", "9.3(7)"],
  ["S1 bracketed runs joined by '-'", "Fortinet", "9.3(5)-9.3(7)", "9.3(7)"],
  ["S1 bracketed runs joined by a space", "Cisco", "9.3(5) 9.3(7)", "9.3(7)"],
  ["S1 bracketed runs joined by '_'", "Cisco", "9.3(5)_9.3(7)", "9.3(7)"],
  ["S1 bracketed runs joined by '+'", "Cisco", "9.3(5)+9.3(7)", "9.3(7)"],
  ["S1 bracketed runs joined by a spaced word", "Cisco", "12.2(33)SXI e 12.2(33)SXJ", "12.2(33)SXJ"],
  ["S1/S2 bracketed runs joined by a spaced 'w'", "Cisco", "15.2(4)M1 w 15.2(4)M5", "15.2(4)M5"],
  // S2: spaced connector words (each word is a known glued exact word)
  ["S2 spaced 'da' before a run", "Fortinet", "da 7.0.6", "7.0.6"],
  ["S2 spaced 'da' before a run", "Cisco", "da 7.0.6", "7.0.6"],
  ["S2 spaced 'de' and 'a'", "Fortinet", "de 7.0 a 8.0", "8.0"],
  ["S2 spaced 'de' and 'a'", "Cisco", "de 7.0 a 8.0", "8.0"],
  ["S2 spaced 'e' between runs", "Fortinet", "7.0 e 8.0", "8.0"],
  ["S2 spaced 'e' between runs", "Cisco", "7.0 e 8.0", "8.0"],
  ["S2 spaced 'y' between runs", "Fortinet", "7.0 y 8.0", "8.0"],
  ["S2 spaced 'y' between runs", "Cisco", "7.0 y 8.0", "8.0"],
  ["S2 spaced 'o' between runs", "Fortinet", "7.0 o 8.0", "8.0"],
  ["S2 spaced 'o' between runs", "Cisco", "7.0 o 8.0", "8.0"],
  ["S2 spaced 'et' between runs (a Cisco spaced word, so Fortinet only)", "Fortinet", "7.0 et 8.0", "8.0"],
  ["S2 spaced 'a' between runs", "Fortinet", "7.0 a 8.0", "7.5"],
  ["S2 spaced 'e' before a bare major", "Fortinet", "7.0.1 e 8", "8"],
  ["S2 spaced 'w' between zero-part runs", "Fortinet", "7.0 w 8.0", "8.0"],
  ["S2 spaced 'w' before a bare major", "Fortinet", "7.0.1 w 8", "8"],
  ["S2 spaced 'w' before a run", "Fortinet", "w 7.0.6", "7.0.6"],
  ["S2 spaced 'w' after a run", "Fortinet", "7.0.6 w", "7.0.6"],
  ["S2 spaced 'w' after a run", "Cisco", "7.0.6 w", "7.0.6"],
  // S3: each row kills one surviving mutant of round 2
  ["S3 char class ',' (a list)", "Fortinet", "7.0.1, 8", "8"],
  ["S3 char class ',' (no space)", "Fortinet", "7,8", "8"],
  ["S3 char class '/'", "Fortinet", "7.0.1/8", "8"],
  ["S3 char class ';'", "Fortinet", "7;8", "8"],
  ["S3 char class tab", "Fortinet", "7\t8", "8"],
  ["S3 char class '~'", "Fortinet", "7~8", "8"],
  ["S3 char class '*'", "Fortinet", "7*8", "8"],
  ["S3 char class '&'", "Fortinet", "7&8", "8"],
  ["S3 char class '|'", "Fortinet", "7|8", "8"],
  ["S3 char class '[ ]'", "Fortinet", "7[8]", "8"],
  ["S3 spaced bracket note", "Fortinet", "7.0.1 (B)", "7.0.1"],
  ["S3 spaced runs, bare second major", "Fortinet", "7.0 8", "8"],
  ["S3 spaced runs, bare second major after three parts", "Fortinet", "7.0.1 8", "8"],
  ["S3 spaced dash between zero-part runs", "Fortinet", "7.0 - 8.0", "7.5"],
  ["S3 two spaces before a bare major", "Fortinet", "7.0  8", "8"],
  ["S3 same major after a dotted run", "Fortinet", "7.0.1-7", "7.0.1"],
  ["S3 same major after a two-part run", "Fortinet", "7.0-7", "7.0"],
  // N1: SonicWall release, build, '-', build
  ["N1 SonicWall build range", "SonicWall", "7.0.1-5035-5050", "7.0.1-5040"],
  // N2: ranges and runs in brackets
  ["N2 range in brackets", "Fortinet", "7.0.(1-6)", "7.0.3"],
  ["N2 run in brackets", "Fortinet", "7.0.1(7.0.6)", "7.0.3"],
  ["N2 dashed run in brackets", "Fortinet", "7.0.1(-7.0.6)", "7.0.3"],
  // N5: wildcard parts before '_', '+' or a space, and 'xx' alone in brackets (mutant killers)
  ["N5 wildcard part before '_'", "Fortinet", "7.0.x_1", "7.0.3"],
  ["N5 wildcard part before '+'", "Fortinet", "7.0.x+1", "7.0.3"],
  ["N5 'xx' alone in brackets", "Fortinet", "7.0(xx)", "7.0.3"],
];

const PRODUCT: Record<string, string> = { Fortinet: "FortiOS", Cisco: "Cisco IOS XE Software", SonicWall: "SonicOS" };
for (const [group, vendor, value, installed] of ADV3_SHAPES) {
  test(`(+) adversary r3 ${group} (${vendor}): affected exact ${JSON.stringify(value)} gives unverified for ${installed} and 1.0.0, default none and default unaffected`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = synth(vendor, PRODUCT[vendor], [affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
      assertUnread(e, "1.0.0");
      assertUnread(e, installed);
    }
  });
}

test("(+/-) adversary r3 N3: QNAP installed builds in any other spelling are unverified; 'build N' stays read", () => {
  const e = qnap([affected("QTS 5.2.0.2737 build 20240101")]);
  for (const v of [
    "QTS 5.2.0.2737 build20240101",
    "QTS 5.2.0.2737 bld20240101",
    "QTS 5.2.0.2737 Build: 20240101.1",
    "QTS 5.2.0.2737 build 20240101 .1",
    "QTS 5.2.0.2737 build 20240101-1",
    "QTS 5.2.0.2737 build 20240101,1",
    "QTS 5.2.0.2737 b20240101.1",
    "QTS 5.2.0.2737 20240101",
  ]) {
    const verdict = run(e, v);
    assert.equal(verdict.status, "unverified", `${v}: ${verdict.status} (${verdict.reason})`);
    assert.equal(verdict.reason, "version format not recognised", v);
  }
  assert.equal(status(e, "QTS 5.2.0.2737 build 20240101"), "affected");
  // Another build of the listed release is neither in nor out (U2.10e).
  assert.match(run(e, "QTS 5.2.0.2737 build 20240102").reason, UNREAD);
  assert.equal(status(e, "QTS 5.2.1.2800 build 20240301"), "not_affected");
  assert.equal(status(e, "5.2.1.2800"), "not_affected");
  const hero = qnap([affected("QuTS hero h5.2.1.2929 build 20241025")]);
  assert.equal(status(hero, "QuTS hero h5.2.1.2929 build 20241025"), "affected");
});

test("(-) adversary r3: real single releases with brackets, builds and spaced words stay equality-matched", () => {
  const cisco = [
    "9.3(4) 3rd Party",
    "9.3(4)SR3 3rd Party",
    "11.0.0(Ritz)-128",
    "10.1(1.9)",
    "4.3(2.230207)",
    "6.0(2)A3(1)",
    "11.6(1)_ES3",
    "12.3(8)XX",
    "17.3.1x",
    "16.12.4a",
    "15.2(4)M2",
    "9.3(7a)",
    "12.5(1) SU ET",
    "3.1.5-VA on AWS",
    "Connector 3 Jan 2023",
    "VA Launchpad 1.2.1",
    "3.10.6 Security Update 03",
    "20.15.3_ LI _Images",
    "8.5.182.11 ME",
    "11.0(0.7) MPP",
    "RoomOS 10.19 StepUpg",
    "Cisco CCGM 1.0.0.0",
    // A lone "v" glued to a digit (CVE-2026-20308, CVE-2026-76485).
    "17.2.1v",
    "9.2(2v)",
  ];
  for (const value of cisco) {
    const e = synth("Cisco", "Cisco IOS XE Software", [affected(value)], "unaffected");
    assert.equal(status(e, value), "affected", `${value} matches itself`);
    assert.equal(status(e, "99.9.9"), "not_affected", `99.9.9 against ${value}`);
  }
  for (const value of ["7.0.1-5035", "10.2.1.13-72", "7.1.1-7058", "7.3.3-7015"]) {
    const sw = synth("SonicWall", "SonicOS", [affected(value)], "unaffected");
    assert.equal(status(sw, value), "affected", `${value} matches itself`);
    assert.equal(status(sw, "1.0.0"), "not_affected", `1.0.0 against ${value}`);
  }
});

test("(+/-) adversary r3 N7: a QNAP exact only its profile cannot read ('b' glued to a build) blocks its entry and its train", () => {
  const value = "QTS 5.2.0.2737 b20240101";
  const e = qnap([affected(value)]);
  assert.equal(e.rules[0].kind, "exact", "stored as an exact");
  assertUnread(e, "5.1.0");
  assertUnread(e, "5.2.0.2737");
  // The same value for another vendor is one release by the shared rules.
  assert.equal(status(forti([affected("5.2.0.2737 b20240101")], "unaffected"), "5.1.0"), "not_affected");
  const QTS = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`;
  const qtsTable = (extra: NormalizedEntry[][]) =>
    buildSafeVersionTable({
      product: { id: "qts", vendor: "QNAP Systems Inc.", versionPattern: QTS },
      cves: [[qnap([{ version: "5.2.0.0", lessThan: "5.2.0.2737", status: "affected", versionType: "custom" }])], ...extra].map((entries, i) => ({ id: `CVE-2026-${3000 + i}`, entries })),
      unmappedCount: 0,
      asOf: "2026-12-15",
      coverage: { since: "2026-01-01", plus_kev: true },
    });
  assert.equal(qtsTable([]).find((x) => x.train === "5.2")?.status, "clear_from");
  const r = qtsTable([[qnap([{ version: value, status: "unaffected" }])]]).find((x) => x.train === "5.2");
  assert.equal(r?.status, "unparsed");
  assert.equal(r?.lowest_clear, null);
});

test("(pin) adversary r3 N7: in the safe-version table a Cisco exact with a Cisco spaced word ('3.3 Patch 2') is one release; a connector word is not", () => {
  const cisco = (versions: CnaVersion[], d = "unknown") => synth("Cisco", "Cisco Identity Services Engine Software", versions, d);
  const fix = cisco([{ version: "3.3.0", lessThan: "3.3.9", status: "affected", versionType: "custom" }], "unaffected");
  const train = (value: string) =>
    buildSafeVersionTable({
      product: { id: "ise", vendor: "Cisco", versionPattern: String.raw`^\d+\.\d+\.\d+$` },
      cves: [[fix], [cisco([affected(value)])]].map((entries, i) => ({ id: `CVE-2026-${4000 + i}`, entries })),
      unmappedCount: 0,
      asOf: "2026-12-15",
      coverage: { since: "2026-01-01", plus_kev: true },
    }).find((x) => x.train === "3.3")?.status;
  assert.equal(train("da 3.3.4"), "unparsed");
  assert.equal(train("3.3 Patch 2"), "enumerated_only");
  assert.equal(train("3.3.4"), "enumerated_only");
});

// ---------------------------------------------------------------------------------------------------------
// Adversary r4 (pre-push): a second release written as a suffix only, a word first, SonicWall build lists, a word
// glued to the first run, QNAP 'beta' before a number, and mutant killers.
// ---------------------------------------------------------------------------------------------------------

type Vendor4 = "Fortinet" | "Cisco" | "SonicWall" | "QNAP" | "WatchGuard";
const PRODUCT4: Record<Vendor4, [string, string]> = {
  Fortinet: ["Fortinet", "FortiOS"],
  Cisco: ["Cisco", "Cisco IOS XE Software"],
  SonicWall: ["SonicWall", "SonicOS"],
  QNAP: ["QNAP Systems Inc.", "QTS"],
  WatchGuard: ["WatchGuard", "Fireware OS"],
};
const ADV4_SHAPES: [string, Vendor4, string, string][] = [
  // [group, vendor, exact value, an installed version the value names]
  // S1: the second release written as its suffix only
  ["S1 letter suffix repeated after '-'", "Cisco", "15.2(4)M1-M5", "15.2(4)M3"],
  ["S1 letter suffix repeated after a space", "Cisco", "15.2(4)M1 M5", "15.2(4)M5"],
  ["S1 letter suffix repeated after '_'", "Cisco", "15.2(4)M1_M5", "15.2(4)M5"],
  ["S1 letter suffix repeated after '+'", "Cisco", "15.2(4)M1+M5", "15.2(4)M5"],
  ["S1 letter suffix repeated after '-'", "Cisco", "12.2(33)SXI1-SXI5", "12.2(33)SXI3"],
  ["S1 letter suffix repeated after a space", "Cisco", "12.2(33)SXI1 SXI5", "12.2(33)SXI5"],
  ["S1 letter suffix repeated after ' - '", "Cisco", "12.2(33)SXI1 - SXI5", "12.2(33)SXI3"],
  ["S1 spaced suffix repeated after a space", "Cisco", "12.0.1 SR1 SR2", "12.0.1 SR2"],
  ["S1 spaced suffix repeated after '-'", "Cisco", "12.0.1 SR1-SR3", "12.0.1 SR2"],
  ["S1 letter suffix repeated in another case", "Cisco", "11.5(1)SU3 su4", "11.5(1)SU4"],
  ["S1 letter suffix repeated after a space", "Cisco", "11.5(1)SU3 SU4", "11.5(1)SU4"],
  ["S1 letter suffix repeated after '-'", "Cisco", "11.5(1)SU3-SU7", "11.5(1)SU5"],
  ["S1 patch suffix repeated after a space", "Cisco", "2.7.0 p1 p2", "2.7.0 p2"],
  ["S1 patch suffix repeated after '-'", "Cisco", "2.7.0 p1-p5", "2.7.0 p3"],
  ["S1 bracketed suffix repeated after '-'", "Cisco", "7.0(3)I7(1)-I7(9)", "7.0(3)I7(5)"],
  ["S1 letter suffix repeated after '-'", "Fortinet", "7.0.1a-7.0.1b", "7.0.1a"],
  ["S1 letter range", "Cisco", "17.3.1a-c", "17.3.1b"],
  ["S1 letter range with spaces", "Cisco", "17.3.1a - c", "17.3.1b"],
  ["S1 letter range after '_'", "Cisco", "17.3.1a_c", "17.3.1b"],
  ["S1 brackets joined by '-'", "Cisco", "9.8(4.10)-(4.40)", "9.8(4.20)"],
  ["S1 brackets joined by a space", "Cisco", "9.8(4.10) (4.40)", "9.8(4.20)"],
  ["S1 brackets joined by '_'", "Cisco", "9.8(4.10)_(4.40)", "9.8(4.20)"],
  // S2: a spaced word first (only a product name may come first)
  ["S2 'on' first", "Cisco", "on 7.0.6", "7.0.6"],
  ["S2 'et' first", "Cisco", "et 7.0.6", "7.0.6"],
  ["S2 'me' first", "Cisco", "me 7.0.6", "7.0.6"],
  ["S2 'su' first", "Cisco", "su 7.0.6", "7.0.6"],
  ["S2 'update' first", "Cisco", "update 7.0.6", "7.0.6"],
  ["S2 'Patch' first", "Cisco", "Patch 7.0.6", "7.0.6"],
  ["S2 'update' first before two runs", "Cisco", "update 7.0.1 8.0", "8.0"],
  ["S2 'beta' first", "QNAP", "beta 5.2.0.2737", "5.2.0.2737"],
  ["S2 'Update' first", "WatchGuard", "Update 12.1.3", "12.1.3"],
  // N1: SonicWall release, build, then another build
  ["N1 SonicWall build list ' - '", "SonicWall", "7.0.1-5035 - 5050", "7.0.1-5040"],
  ["N1 SonicWall build list space", "SonicWall", "7.0.1-5035 5050", "7.0.1-5040"],
  ["N1 SonicWall build list ' -'", "SonicWall", "7.0.1-5035 -5050", "7.0.1-5040"],
  ["N1 SonicWall build list '- '", "SonicWall", "7.0.1-5035- 5050", "7.0.1-5040"],
  ["N1 SonicWall build list '_'", "SonicWall", "7.0.1-5035_5050", "7.0.1-5040"],
  ["N1 SonicWall build list '+'", "SonicWall", "7.0.1-5035+5050", "7.0.1-5040"],
  ["N1 SonicWall build list with letter suffixes", "SonicWall", "10.2.1.13-72sv-80sv", "10.2.1.13-75sv"],
  ["N1 SonicWall build list with 'R' prefixes", "SonicWall", "7.0.1-R5035-R5050", "7.0.1-5040"],
  ["N1 build list", "Fortinet", "7.0.1-5035 5050", "7.0.1-5040"],
  // N2: a known word glued to the first run with punctuation (not Cisco)
  ["N2 word glued with '-'", "Fortinet", "da-7.0.6", "7.0.6"],
  ["N2 word glued with '_'", "Fortinet", "da_7.0.6", "7.0.6"],
  ["N2 word glued with '.'", "Fortinet", "da.7.0.6", "7.0.6"],
  ["N2 word glued with '+'", "Fortinet", "da+7.0.6", "7.0.6"],
  ["N2 word glued with '-'", "WatchGuard", "on-12.1.3", "12.1.3"],
  // N5: mutant killers
  ["N5 Cisco spaced 'e' before a bare major", "Cisco", "7.0.1 e 8", "8"],
  ["N5 Cisco 'da' first", "Cisco", "da 7.0.6", "7.0.6"],
  ["N5 spaced range in brackets", "Fortinet", "7.0.(1 - 6)", "7.0.3"],
];

for (const [group, vendor, value, installed] of ADV4_SHAPES) {
  test(`(+) adversary r4 ${group} (${vendor}): affected exact ${JSON.stringify(value)} gives unverified for ${installed} and 1.0.0, default none and default unaffected`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
      assertUnread(e, "1.0.0");
      assertUnread(e, installed);
    }
  });
}

test("(+/-) adversary r4 N3: QNAP 'beta' is read only last or right before 'build'", () => {
  const e = qnap([affected("QTS 5.2.0.2737 beta 20240101")], "unknown");
  assert.equal(e.rules[0].kind, "exact", "stored as an exact");
  assert.equal(status(e, "QTS 5.2.0.2737 beta 20240102"), "unverified");
  assert.equal(status(e, "QTS 5.2.0.2737 beta 20240101"), "unverified");
  assertUnread(e, "5.2.0.2737");
  const installed = run(qnap([affected("QTS 5.2.0.2737")]), "QTS 5.2.0.2737 beta 20240101");
  assert.equal(installed.status, "unverified");
  assert.equal(installed.reason, "version format not recognised");
  // A "beta" last, or right before "build", stays read (adversary r11).
  const beta = qnap([affected("QTS 5.2.0.2737 beta")]);
  assert.equal(status(beta, "QTS 5.2.0.2737 beta"), "affected");
  assert.equal(status(beta, "5.2.1.2800"), "not_affected");
  const build = qnap([affected("QTS 5.2.0.2737 beta build 20240101")]);
  assert.equal(build.rules[0].kind, "exact");
  assert.equal(status(build, "QTS 5.2.0.2737 beta build 20240101"), "affected");
  // Another release against it: see "PR review r1 S1" below (not_affected under default unaffected, as before U2.10f).
});

test("(+) PR review r1 tests S1: WatchGuard 'Update N' alone has no real record, so it fails safe like 'Patch N'; Cisco 'EA' and Fortinet 'M' alone stay unread (known limit, fails safe)", () => {
  for (const value of ["12.1.3 Update 1", "12.6.2 Update 2", "12.5.9 Update 2"]) {
    const e = synth("WatchGuard", "Fireware OS", [affected(value)], "unaffected");
    assertUnread(e, value);
    assertUnread(e, "12.1.4");
  }
  // PR review r1 tests S1: WatchGuard 'Update' alone has no real record, so it fails safe.
  for (const value of ["12.5.9 Update 2", "v12.5.9 Update 2"]) assertUnread(synth("WatchGuard", "Fireware OS", [affected(value)], "unaffected"), "12.1.4");
  assertUnread(synth("WatchGuard", "Fireware OS", [affected("12.1.3 Update 1")]), "12.1.3 Update 2");
  assertUnread(synth("WatchGuard", "Fireware OS", [affected("12.1.3 patch 1")]), "12.1.3");
  assertUnread(synth("Cisco", "Cisco IOS XE Software", [affected("1.2.3 EA")]), "1.2.3");
  assertUnread(forti([affected("7.0.15 M")]), "7.0.15");
});

test("(-) adversary r4: hosted values with each Cisco spaced word and hosted near-misses stay equality-matched", () => {
  const cisco = [
    "Agent 5.0", // agent
    "3.1.5-VA on AWS", // aws, on
    "Cisco CCGM 1.0.0.0", // cisco, ccgm
    "CG 33.1.3", // cg
    "Connector 3 Jan 2023", // connector, jan
    "12.5(1) SU ET", // su, et
    "20.15.3_ LI _Images", // li, images
    "20.9.3_LI_ Images", // images
    "VA Launchpad 1.2.1", // va, launchpad
    "8.5.182.11 ME", // me
    "11.0(0.7) MPP", // mpp
    "MR 33.1.2", // mr
    "MV 7.3", // mv
    "MX 18.211.2", // mx
    "10.4(1)SR2 3rd Party", // party
    "3.3 Patch 2", // patch
    "RoomOS 10.11.2.2", // roomos
    "3.10.6 Security Update 03", // security, update
    "RoomOS 10.19 StepUpg", // stepupg
    "UCCX 15.0.1", // uccx
    "2.2.1 Update 01", // update
    // Hosted near-misses of the r4 clauses.
    "12.5(1)SU ES1",
    "11.2.3 MSR1-1",
    "11-0-1MSR1-1",
    "2.3.5.5-70026-HF51",
    "2.3.3.6-70045-HF1",
    "Fuji-16.9.5",
    "RI.2021.02",
    "15.2(4)M1",
    "17.3.1a",
  ];
  for (const value of cisco) {
    const e = synth("Cisco", "Cisco IOS XE Software", [affected(value)], "unaffected");
    assert.equal(status(e, value), "affected", `${value} matches itself`);
    assert.equal(status(e, "99.9.9"), "not_affected", `99.9.9 against ${value}`);
  }
  for (const value of ["10.2.1.13-72sv", "7.0.1-R5035", "6.5.4.4-44n"]) {
    const sw = synth("SonicWall", "SonicOS", [affected(value)], "unaffected");
    assert.equal(status(sw, value), "affected", `${value} matches itself`);
    assert.equal(status(sw, "1.0.0"), "not_affected", `1.0.0 against ${value}`);
  }
  for (const value of ["QTS 5.2.0.2737 build 20240101", "QTS 5.2.0.2737 beta"]) {
    const e = qnap([affected(value)]);
    assert.equal(status(e, value), "affected", `${value} matches itself`);
    assert.equal(status(e, "5.2.1.2800"), "not_affected", `5.2.1.2800 against ${value}`);
  }
});

// ---------------------------------------------------------------------------------------------------------
// Adversary r5 (pre-push): a second release written as a spaced word and a number, suffix and bracket gaps, and
// mutant killers.
// ---------------------------------------------------------------------------------------------------------

const ADV5_SHAPES: [string, Vendor4, string, string][] = [
  // [group, vendor, exact value, an installed version the value names]
  // S1: the second release as a spaced word and a number, or a bare number, after "Patch N" / "Update N"
  ["S1 spaced word repeated after ' - '", "Cisco", "3.3 Patch 1 - Patch 3", "3.3 Patch 2"],
  ["S1 spaced word repeated after a space", "Cisco", "3.3 Patch 1 Patch 3", "3.3 Patch 3"],
  ["S1 bare number after ' - '", "Cisco", "3.3 Patch 1 - 3", "3.3 Patch 2"],
  ["S1 bare number after '-'", "Cisco", "3.3 Patch 1-3", "3.3 Patch 2"],
  ["S1 bare number after a space", "Cisco", "3.3 Patch 1 3", "3.3 Patch 3"],
  ["S1 bare number after '_'", "Cisco", "3.3 Patch 1_3", "3.3 Patch 3"],
  ["S1 bare number after '+'", "Cisco", "3.3 Patch 1+3", "3.3 Patch 3"],
  ["S1 spaced word repeated after ' - '", "Cisco", "3.1.0 Update 1 - Update 3", "3.1.0 Update 2"],
  ["S1 spaced word repeated after a space", "Cisco", "3.1.0 Update 1 Update 3", "3.1.0 Update 3"],
  ["S1 bare number after '-'", "Cisco", "3.1.0 Update 1-3", "3.1.0 Update 2"],
  ["S1 bare number after a space", "Cisco", "3.1.0 Update 1 3", "3.1.0 Update 3"],
  ["S1 two spaced words repeated after ' - '", "Cisco", "3.1.0 Security Update 1 - Security Update 3", "3.1.0 Security Update 2"],
  ["S1 lead word and bare major after ' - '", "Cisco", "RoomOS 10 - 11", "11"],
  ["S1 lead word and bare major repeated", "Cisco", "MX 18 MX 19", "19"],
  ["S1 spaced word repeated after ' - '", "WatchGuard", "12.1.3 Update 1 - Update 3", "12.1.3 Update 2"],
  ["S1 spaced word repeated after a space", "WatchGuard", "12.1.3 Update 1 Update 3", "12.1.3 Update 3"],
  ["S1 bare number after '-'", "WatchGuard", "12.1.3 Update 1-3", "12.1.3 Update 2"],
  ["S1 bare number after ' - '", "WatchGuard", "12.1.3 Update 1 - 3", "12.1.3 Update 2"],
  ["S1 bare number after a space", "WatchGuard", "12.1.3 Update 1 3", "12.1.3 Update 3"],
  // N2: a bracket after a suffix, a letter range after '+', a letter range with the digit repeated
  ["N2 suffix, then brackets after '-'", "Cisco", "15.2(4)M1-(4)M5", "15.2(4)M5"],
  ["N2 letter range after '+'", "Cisco", "17.3.1a+c", "17.3.1b"],
  ["N2 letter range with the digit repeated", "Cisco", "17.3.1a-1c", "17.3.1b"],
  // N5: mutant killers
  ["N5 suffix repeated after a spaced word", "Cisco", "15.2(4)M1 et M5", "15.2(4)M5"],
  ["N5 suffix repeated after 'Patch'", "Cisco", "15.2(4)M1 Patch M5", "15.2(4)M5"],
  ["N5 one letter glued with '-'", "Fortinet", "v-7.0.6", "7.0.6"],
  ["N5 SonicWall one-digit build list", "SonicWall", "7.0.1-5 6", "7.0.1-6"],
];

for (const [group, vendor, value, installed] of ADV5_SHAPES) {
  test(`(+) adversary r5 ${group} (${vendor}): affected exact ${JSON.stringify(value)} gives unverified for ${installed} and 1.0.0, default none and default unaffected`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
      assertUnread(e, "1.0.0");
      assertUnread(e, installed);
    }
  });
}

test("(-) adversary r5: one release with a spaced word and a number stays equality-matched", () => {
  const pins: [Vendor4, string, string][] = [
    // [vendor, exact value, another release]
    ["Cisco", "3.3 Patch 2", "99.9.9"],
    ["Cisco", "3.1.5 Security Update 2", "99.9.9"],
    ["Cisco", "2.2.2 Update 03", "99.9.9"],
    ["Cisco", "Connector 3 Jan 2023", "99.9.9"],
    ["Cisco", "Connector 3-May 2023", "99.9.9"],
    ["Cisco", "21.sp1 ap375355", "99.9.9"],
    ["Cisco", "9.3(4)SR3 3rd Party", "99.9.9"],
  ];
  for (const [vendor, value, other] of pins) {
    const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [affected(value)], "unaffected");
    assert.equal(status(e, value), "affected", `${value} matches itself`);
    assert.equal(status(e, other), "not_affected", `${other} against ${value}`);
  }
});

// ---------------------------------------------------------------------------------------------------------
// Adversary r6 (pre-push): a full second release after a spaced word and a number, mixed glue and joiners, and
// mutant killers.
// ---------------------------------------------------------------------------------------------------------

const ADV6_SHAPES: [string, Vendor4, string, string][] = [
  // [group, vendor, exact value, an installed version the value names]
  // S1: a bracket release, a spaced word and a number, then a full second release
  ["S1 bracket release repeated after ' - '", "Cisco", "12.5(1) SU 1 - 12.5(1) SU 3", "12.5(1) SU 2"],
  ["S1 bracket release repeated after a space", "Cisco", "12.5(1) SU 1 12.5(1) SU 3", "12.5(1) SU 3"],
  ["S1 bracket release repeated after '-'", "Cisco", "12.5(1) SU 1-12.5(1) SU 3", "12.5(1) SU 2"],
  ["S1 bracket release repeated after ' - '", "Cisco", "12.0(1) SU 1 - 12.0(1) SU 3", "12.0(1) SU 2"],
  ["S1 bare bracket release after ' - '", "Cisco", "12.5(1) SU 1 - 12.5(1)", "12.5(1)"],
  ["S1 suffixed bracket release repeated", "Cisco", "15.2(4)M1 Patch 1 - 15.2(4)M1 Patch 3", "15.2(4)M1 Patch 2"],
  ["S1 MPP release repeated", "Cisco", "11.0(0.7) MPP 1 - 11.0(0.7) MPP 2", "11.0(0.7) MPP 2"],
  // N1: mixed glue and joiners
  ["N1 second word glued", "Cisco", "3.3 Patch 1 - Patch3", "3.3 Patch 2"],
  ["N1 first word glued", "Cisco", "3.3 Patch1 - Patch 3", "3.3 Patch 2"],
  ["N1 bracket suffix glued, then spaced", "Cisco", "12.5(1)SU1 - SU 3", "12.5(1)SU2"],
  ["N1 lead word, second glued", "Cisco", "MX 18 - MX19", "19"],
  ["N1 spaced '_'", "Cisco", "3.3 Patch 1 _ 3", "3.3 Patch 2"],
  ["N1 spaced '+'", "Cisco", "3.3 Patch 1 + 3", "3.3 Patch 2"],
  ["N1 spaced '+' and word", "Cisco", "3.3 Patch 1 + Patch 3", "3.3 Patch 2"],
  ["N1 double dash", "Cisco", "3.3 Patch 1 -- Patch 3", "3.3 Patch 2"],
  ["N1 second word glued", "WatchGuard", "12.5.9 Update 1 - Update3", "12.5.9 Update 2"],
  ["N1 first word glued", "WatchGuard", "12.5.9 Update1 - Update 3", "12.5.9 Update 2"],
  ["N1 spaced '+'", "WatchGuard", "12.5.9 Update 1 + 3", "12.5.9 Update 2"],
  // N2: letter tails
  ["N2 letter tails", "Cisco", "3.3 Patch 1a - Patch 3a", "3.3 Patch 2"],
  // N3: a second release with only zero parts after its major, behind a word
  ["N3 run and word repeated after ' - '", "Cisco", "3.0 Patch 1 - 3.0 Patch 3", "3.0 Patch 2"],
  ["N3 run and word repeated after a space", "Cisco", "3.0 Patch 1 3.0 Patch 3", "3.0 Patch 3"],
  ["N3 run and word repeated after '-'", "Cisco", "3.0 Patch 1-3.0 Patch 3", "3.0 Patch 2"],
  ["N3 next major after ' - '", "Cisco", "3.3 Patch 1 - 4.0", "3.3 Patch 2"],
  ["N3 lead word and zero run repeated", "Cisco", "RoomOS 10.0 - RoomOS 11.0", "RoomOS 11.0"],
  ["N3 run and word repeated after ' - '", "WatchGuard", "12.0 Update 1 - 12.0 Update 3", "12.0 Update 2"],
  ["N3 next major after ' - '", "WatchGuard", "12.0 Update 1 - 13.0", "12.0 Update 2"],
  // N4: mutant killers
  ["N4 two spaces after the word", "Cisco", "3.3 Patch  1 - Patch 3", "3.3 Patch 2"],
  ["N4 two spaces round the dash", "Cisco", "3.3 Patch 1  -  Patch 3", "3.3 Patch 2"],
  ["N4 bracket after the second number", "Cisco", "3.3 Patch 1 - 3(1)", "3.3 Patch 2"],
  ["N4 letter after the second number", "Cisco", "3.3 Patch 1 - 3a", "3.3 Patch 2"],
  ["N4 word glued after a suffix", "Cisco", "15.2(4)M1SU 1 - SU 3", "15.2(4)M1SU 2"],
  ["N4 letter range after a spaced dash", "Cisco", "17.3.1a - c", "17.3.1b"],
  ["N4 two words before the repeated word", "Cisco", "3.1.0 Security Update 1 - Cisco Security Update 3", "3.1.0 Security Update 2"],
  ["N4 one-letter suffix, then a spaced number", "Cisco", "17.3.1a 1 - 3", "17.3.1a"],
  ["N4 two spaces after the repeated glued word", "Cisco", "3.3 Patch1 - Patch  3", "3.3 Patch 2"],
];

for (const [group, vendor, value, installed] of ADV6_SHAPES) {
  test(`(+) adversary r6 ${group} (${vendor}): affected exact ${JSON.stringify(value)} gives unverified for ${installed} and 1.0.0, default none and default unaffected`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
      assertUnread(e, "1.0.0");
      assertUnread(e, installed);
    }
  });
}

test("(-) adversary r6: one release with a spaced word, a bracket or a build stays equality-matched", () => {
  const pins: [Vendor4, string, string][] = [
    // [vendor, exact value, another release]
    ["Cisco", "12.5(1) SU 2", "99.9.9"],
    ["Cisco", "11.0(0.7) MPP", "99.9.9"],
    ["Cisco", "12.5.9 Update 2", "99.9.9"],
    ["Cisco", "v12.5.9 Update 2", "99.9.9"],
    ["Cisco", "3.10.6 Security Update 03", "99.9.9"],
    ["Cisco", "RoomOS 10.19 StepUpg", "99.9.9"],
    ["SonicWall", "7.0.1-5035", "1.0.0"],
    ["SonicWall", "10.2.1.13-72sv", "1.0.0"],
    ["QNAP", "QTS 5.2.0.2737 build 20240101", "5.2.1.2800"],
  ];
  for (const [vendor, value, other] of pins) {
    const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [affected(value)], "unaffected");
    assert.equal(status(e, value), "affected", `${value} matches itself`);
    assert.equal(status(e, other), "not_affected", `${other} against ${value}`);
  }
});

// ---------------------------------------------------------------------------------------------------------
// Adversary r7 (pre-push): pins for the spaced-word clause (a trailing dot, double spaces, letter tails and case),
// and single releases with a lead word and a build or model number, which are unread by design (fail safe).
// ---------------------------------------------------------------------------------------------------------

const ADV7_SHAPES: [string, Vendor4, string, string][] = [
  // [group, vendor, exact value, an installed version the value names]
  ["N1 trailing dot on the first number", "Cisco", "3.3 Patch 1. - Patch 3", "3.3 Patch 2"],
  ["N1 two spaces between a lead word and number pair", "Cisco", "MX 18  MX 19", "19"],
  ["N1 two spaces inside two repeated words", "Cisco", "3.1.0 Security  Update 1 - Security  Update 3", "3.1.0 Security Update 2"],
  ["N1 upper-case letter tails", "Cisco", "3.3 Patch 1A - Patch 3A", "3.3 Patch 2"],
  ["N1 lower-case spaced word", "Cisco", "3.3 patch 1 - patch 3", "3.3 Patch 2"],
];

for (const [group, vendor, value, installed] of ADV7_SHAPES) {
  test(`(+) adversary r7 ${group} (${vendor}): affected exact ${JSON.stringify(value)} gives unverified for ${installed} and 1.0.0, default none and default unaffected`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
      assertUnread(e, "1.0.0");
      assertUnread(e, installed);
    }
  });
}

test("(pin) adversary r7 N3: one release with a lead word and a build or model number is unread by design (known limit, fails safe)", () => {
  for (const value of ["Agent 5.1.2-1", "Cisco 20.3.2_925", "MX 64 18.107.2", "Cisco 8000 7.3.2"]) {
    const e = synth("Cisco", "Cisco IOS XE Software", [affected(value)], "unaffected");
    assertUnread(e, value);
    assertUnread(e, "99.9.9");
  }
});

// ---------------------------------------------------------------------------------------------------------
// PR review r1: QNAP 'beta build' exacts and the build comparison, a bare major before a dotted run, an exact
// value over 64 characters, no lookbehind in UNREAD_EXACT, SonicWall release-build ranges, and the known limits.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) PR review r1 S1: a QNAP 'beta build' exact is read with the QNAP profile in the build comparison too", () => {
  const e = qnap([affected("QTS 5.2.0.2737 beta build 20240101")]);
  assert.equal(e.rules[0].kind, "exact");
  // Another release under default unaffected: not_affected, as before U2.10f.
  assert.equal(status(e, "5.1.0.1000"), "not_affected");
  assert.equal(status(e, "5.2.1.2800"), "not_affected");
  assert.equal(status(e, "QTS 5.2.0.2737 beta build 20240101"), "affected");
  // The same release without the build is still decided by the build alone, so it is not cleared.
  assert.equal(status(e, "5.2.0.2737"), "unverified");
});

const BARE_MAJOR: [string, string][] = [
  ["'-'", "6-7.0.6"],
  ["' - '", "6 - 7.0.6"],
  ["a space", "6 7.0.6"],
  ["'_'", "6_7.0.6"],
  ["'+'", "6+7.0.6"],
  ["two spaces", "6  7.0.6"],
  ["'-' (two-digit majors)", "10-11.0.1"],
];

for (const [joiner, value] of BARE_MAJOR) {
  test(`(+) PR review r1 S2: a bare major, ${joiner}, then a dotted run with a non-zero part (${JSON.stringify(value)}) is two runs`, () => {
    for (const d of [undefined, "unaffected"]) {
      const e = forti([affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
      assertUnread(e, "7.0.5");
      assertUnread(e, "1.0.0");
    }
  });
}

test("(-) PR review r1 S2: single releases near the bare-major shape stay equality-matched", () => {
  // A build after a dotted run, a SonicWall build, a Cisco suffix with a number, a run with only zero parts after it.
  for (const [vendor, value, other] of [
    ["SonicWall", "7.0.1-5035", "7.0.1-5036"],
    ["Cisco", "2.3.5.5-70026-HF51", "2.3.5.5-70027-HF51"],
    ["Cisco", "11-0-1MSR1-1", "11-0-1MSR1-2"],
    ["Cisco", "3.3 Patch 2", "3.3 Patch 3"],
    ["Cisco", "Connector 3 Jan 2023", "Connector 3 Jan 2024"],
  ] as [Vendor4, string, string][]) {
    const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [affected(value)], "unaffected");
    assert.equal(status(e, value), "affected", `${value} matches itself`);
    assert.equal(status(e, other), "not_affected", `${other} against ${value}`);
  }
});

test("(pin) PR review r1 N1: an unread unaffected exact under default affected leaves the default in place (affected), as an unparsed one does", () => {
  for (const [vendor, value] of [
    ["Fortinet", "7.0.15 M"],
    ["Cisco", "Agent 5.1.2-1"],
    ["WatchGuard", "12.1.3 Patch 1"],
  ] as [Vendor4, string][]) {
    const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [{ version: value, status: "unaffected" }], "affected");
    assert.equal(status(e, value), "affected", `${value} against itself`);
    assert.equal(status(e, "1.0.0"), "affected", `1.0.0 against ${value}`);
  }
});

test("(+/-) PR review r1 N2: an exact value over 64 characters is not compared; 64 characters is still read", () => {
  const long = `1${".0".repeat(32)}`; // 65 characters
  assert.equal(long.length, 65);
  const e = forti([affected(long)], "unaffected");
  assert.equal(e.rules[0].kind, "exact");
  assertUnread(e, "2.0");
  assertUnread(e, "1.0");
  const at64 = `10${".0".repeat(31)}`;
  assert.equal(at64.length, 64);
  const ok = forti([affected(at64)], "unaffected");
  assert.equal(status(ok, "10.0"), "affected", "64 characters: one release");
  assert.equal(status(ok, "2.0"), "not_affected");
});

test("(+) PR review r1 N2: unreadExact on a 40,000-character value returns at once, for every profile", () => {
  for (const value of ["1".repeat(40_000), "1.".repeat(20_000), "a1 ".repeat(13_333), "1 ".repeat(20_000)]) {
    for (const vendor of ["Fortinet", "Cisco", "SonicWall", "QNAP Systems Inc.", "WatchGuard", "unknown"]) {
      const t = performance.now();
      const read = unreadExact(value, profileFor(vendor));
      const ms = performance.now() - t;
      assert.equal(read, true, `${vendor}: a ${value.length}-character value is unread`);
      assert.ok(ms < 50, `${vendor}: ${ms.toFixed(1)} ms for ${JSON.stringify(value.slice(0, 6))}...`);
    }
  }
});

test("(+) PR review r1 N3: UNREAD_EXACT has no lookbehind (older browsers cannot compile one)", () => {
  assert.doesNotMatch(UNREAD_EXACT.source, /\(\?<[!=]/);
});

test("(pin) PR review r1 tests N1/N6: a SonicWall release-build range is unread under the SonicWall profile", () => {
  for (const value of ["7.0.0-5035-7.0.0-5050", "7.0.1-5035-7.0.1-5050"]) {
    for (const d of [undefined, "unaffected"]) {
      const e = synth("SonicWall", "SonicOS", [affected(value)], d);
      assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${value} is stored as an exact`);
      assertUnread(e, "7.0.0-5040");
      assertUnread(e, "1.0.0");
    }
  }
});

// Known limits (docs/ops/renormalize.md, U2.10f): shapes the rules do not catch. Each is still compared by equality,
// so under default unaffected another version gives not_affected. These pin today's answer; they are not the
// behaviour we want, and a rule that catches one moves it to unverified (update the docs with the test).
const KNOWN_LIMITS: [Vendor4, string, string][] = [
  ["Fortinet", "7.0-8.0", "7.5"],
  ["Fortinet", "6.4-7", "6.5"],
  ["Fortinet", "7-8", "7.5"],
  ["Fortinet", "7 8", "7.5"],
  ["Fortinet", "7.0.a", "7.0.3"],
  ["Fortinet", "7.0.y", "7.0.3"],
  ["Fortinet", "7.0x", "7.0.3"],
  ["Fortinet", "by7.0.6", "7.0.5"],
  ["Fortinet", "see7.0.6", "7.0.5"],
  ["Fortinet", "as7.0.6", "7.0.5"],
  ["Fortinet", "de7.0.6", "7.0.5"],
  ["Fortinet", "7.0.6be", "7.0.5"],
  ["Cisco", "7.0 et 8.0", "7.5"],
  ["Cisco", "7.0 on 8.0", "7.5"],
  ["Cisco", "15.2(4)M1 on 15.2(4)M5", "15.2(4)M3"],
  ["Cisco", "3.3 Patch 1 et 3", "3.3 Patch 2"],
  ["Fortinet", "7.0.1-e-8", "7.0.5"],
  ["Fortinet", "7.0.1.e.8", "7.0.5"],
  ["Fortinet", "7.0.1_e_8", "7.0.5"],
  ["Fortinet", "7.0.1(e)7.0.6", "7.0.5"],
  ["Fortinet", "7.0.1 e. 8", "7.0.5"],
  ["Fortinet", "7.0.1e 8", "7.0.5"],
  ["Fortinet", "on. 7.0.6", "7.0.5"],
  ["Fortinet", "on_ 7.0.6", "7.0.5"],
  ["Cisco", "12.2(33)SXI1-SXJ1", "12.2(33)SXI5"],
  ["Cisco", "3.3 Patch 1 - Update 3", "3.3 Patch 2"],
  ["Cisco", "3.1.0 Update 1 - Security Patch 3", "3.1.0 Update 2"],
  ["Cisco", "3.3 Patch 1 - SU 3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1 - Patch-3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1 - Patch_3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1 - Patch.3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1 - P3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1 . 3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1 -.3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1-.3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1(a) - Patch 3", "3.3 Patch 2"],
  ["Cisco", "3.3 Patch 1(2) - Patch 3", "3.3 Patch 2"],
  ["Cisco", "Connector 3-May 2023 - Connector 3-Jun 2024", "Connector 3-Jan 2024"],
  ["Cisco", "MX on 18.211.2", "18.211.1"],
];

for (const [vendor, value, other] of KNOWN_LIMITS) {
  test(`(known limit) PR review r1 tests N2 (${vendor}): ${JSON.stringify(value)} is still compared by equality; ${other} gives not_affected under default unaffected`, () => {
    const e = synth(PRODUCT4[vendor][0], PRODUCT4[vendor][1], [affected(value)], "unaffected");
    assert.equal(e.rules.find((r) => r.raw.version === value)?.kind, "exact", `${JSON.stringify(value)} is stored as an exact`);
    assert.equal(status(e, value), "affected", "it matches itself");
    assert.equal(status(e, other), "not_affected", "known limit: not caught");
  });
}
