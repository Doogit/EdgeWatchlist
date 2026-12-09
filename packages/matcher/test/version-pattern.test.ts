// U2.8 / D-22: a catalog version pattern gates the verdict. Tests written before the change.
// A version that fails the product's pattern, or is less precise than a rule bound, is unverified with
// reason "version format not recognised"; no pattern is unverified with "version pattern not set".
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate, evaluateEntry } from "../src/evaluate.ts";
import type { CnaAffected, NormalizedEntry } from "../src/types.ts";

// Installed gains versionPattern (not in src yet); the cast keeps this file compiling and running before the change.
type Inst = { version: string; versionPattern?: string | null; qualifier?: string; platform?: string };
const ev = (e: NormalizedEntry, i: Inst) => evaluateEntry(e, i);

const FORTI = String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`;
const BAD_FORMAT = "version format not recognised";
const NOT_SET = "version pattern not set";
const UNREADABLE = "version pattern could not be read";

const range = (lo: string, hi: string): NormalizedEntry => ({
  vendor: "Fortinet",
  product: "FortiOS",
  defaultStatus: "unknown",
  rules: [{ kind: "range", status: "affected", lo, hi, parser: "generic", raw: { version: lo, upper: hi } }],
  profile: "generic",
});

test("pattern mismatch is unverified; matching forms (v, V, padded) are still affected", () => {
  const e = range("7.4.0", "7.4.7");
  // Positive first: these pass on the old source.
  for (const version of ["7.4.5", "v7.4.5", " 7.4.5 ", "V7.4.5"]) {
    assert.equal(ev(e, { version, versionPattern: FORTI }).status, "affected", version);
  }
  const v = ev(e, { version: "7.4.5-build2878", versionPattern: FORTI });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, BAD_FORMAT);
});

test("pattern not set: undefined, null and empty string are unverified", () => {
  const e = range("7.4.0", "7.4.7");
  for (const versionPattern of [undefined, null, ""]) {
    const v = ev(e, { version: "7.4.5", versionPattern });
    assert.equal(v.status, "unverified", String(versionPattern));
    assert.equal(v.reason, NOT_SET, String(versionPattern));
  }
});

test("a pattern that does not compile is unverified", () => {
  const v = ev(range("7.4.0", "7.4.7"), { version: "7.4.5", versionPattern: "^(" });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, UNREADABLE);
});

test("the pattern is case-sensitive (no flags)", () => {
  const e: NormalizedEntry = {
    vendor: "Netgate",
    product: "pfSense",
    defaultStatus: "unknown",
    rules: [{ kind: "exact", status: "affected", value: "2.7.2", parser: "generic:exact", raw: { version: "2.7.2" } }],
    profile: "generic",
  };
  // Bounded parts: ^\d+\.\d+\.\d+-RELEASE$ scores 65^3 = 274625 choices, over the round-5 bound of 10000 (here 729).
  const pattern = String.raw`^\d{1,9}\.\d{1,9}\.\d{1,9}-RELEASE$`;
  const v = ev(e, { version: "2.7.2-release", versionPattern: pattern });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, BAD_FORMAT);
});

test("precision guard: a version that is a strict token prefix of a bound is unverified", () => {
  const e = range("7.0.0", "7.4.3");
  // No quantified group around a quantifier: ^\d+(\.\d+)*$ is now refused as unreadable (U2.8 review r1, S1).
  const any = String.raw`^\d{1,9}(\.\d{1,9})?(\.\d{1,9})?(\.\d{1,9})?$`; // 9 x 10^3 = 9000 choices, under the r5 bound
  // Owner decision 2026-12-08, D-22: the guard fires only when the otherwise verdict is not_affected or
  // not_listed; 7.4 is inside 7.0.0 .. 7.4.3, so it stays affected.
  assert.equal(ev(e, { version: "7.4", versionPattern: any }).status, "affected", "7.4 vs hi 7.4.3");
  // Missing parts count as zero: 7.4 against a bound 7.4.0 is not less precise.
  assert.equal(ev(range("7.0.0", "7.4.0"), { version: "7.4", versionPattern: any }).status, "not_listed");
  // 7.5 is not a prefix of 7.4.3: evaluated normally, above the bound, so not_listed.
  assert.equal(ev(e, { version: "7.5", versionPattern: any }).status, "not_listed");
  // 12.12 against hi 12.12 has equal length: no guard, exclusive bound so not_listed.
  assert.equal(ev(range("12.0", "12.12"), { version: "12.12", versionPattern: any }).status, "not_listed");
  // A lo bound counts too: 7.4 vs lo 7.4.1.
  const lo = ev(range("7.4.1", "7.9.0"), { version: "7.4", versionPattern: any });
  assert.equal(lo.status, "unverified", "7.4 vs lo 7.4.1");
  assert.equal(lo.reason, BAD_FORMAT);
});

test("precision guard on an exact value: 11.12.4 vs 11.12.4_Update1 tokens 11,12,4,update,1", () => {
  const e: NormalizedEntry = {
    vendor: "WatchGuard",
    product: "Fireware OS",
    defaultStatus: "unknown",
    rules: [{ kind: "exact", status: "affected", value: "11.12.4_Update1", parser: "generic:exact", raw: { version: "11.12.4_Update1" } }],
    profile: "generic",
  };
  const pattern = String.raw`^\d{2,4}\.\d{1,2}(\.\d{1,2})?(_Update\d+)?$`;
  const v = ev(e, { version: "11.12.4", versionPattern: pattern });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, BAD_FORMAT);
  assert.equal(ev(e, { version: "11.12.4_Update1", versionPattern: pattern }).status, "affected");
});

// Real record CVE-2026-8247 (WatchGuard Fireware OS): 12.0 up to 12.12.1 (exclusive), 2025.1 up to 2026.2.1.
interface Rec { containers: { cna: { affected: CnaAffected[] } } }
const rec: Rec = JSON.parse(readFileSync(new URL("../fixtures/cve-2026-8247-fireware.json", import.meta.url), "utf8"));

test("real record CVE-2026-8247: a version less precise than the 12.12.1 bound is unverified", () => {
  const e = normalizeEntry(rec.containers.cna.affected[0]);
  const pattern = String.raw`^\d{2,4}\.\d{1,2}(\.\d{1,2})?(_Update\d+)?$`;
  // Positive first (passes on the old source): a full version inside the range.
  assert.equal(ev(e, { version: "12.11.2", versionPattern: pattern }).status, "affected");
  // Owner decision 2026-12-08, D-22: both land inside a range, so the guard does not fire and they stay affected.
  for (const version of ["12.12", "2026.2"]) {
    assert.equal(ev(e, { version, versionPattern: pattern }).status, "affected", version);
  }
  // Same version number as the 12.12 case, not less precise than 12.12.1 once it has three parts.
  assert.equal(ev(e, { version: "12.12.0", versionPattern: pattern }).status, "affected");
  // Fails the pattern outright.
  const bad = ev(e, { version: "12.12.0-beta", versionPattern: pattern });
  assert.equal(bad.status, "unverified");
  assert.equal(bad.reason, BAD_FORMAT);
});

test("evaluate(): a version failing the pattern is unverified even when an entry says affected", () => {
  const entries = [range("7.4.0", "7.4.7"), { ...range("7.0.0", "7.0.2"), product: "FortiOS" }];
  assert.equal(evaluate(entries, { version: "7.4.5", versionPattern: FORTI } as Inst).status, "affected");
  const v = evaluate(entries, { version: "7.4.5-build2878", versionPattern: FORTI } as Inst);
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, BAD_FORMAT);
  const unset = evaluate(entries, { version: "7.4.5" } as Inst);
  assert.equal(unset.status, "unverified");
  assert.equal(unset.reason, NOT_SET);
});

test("published-data problems keep their 'update the CLI' reason ahead of the pattern check", () => {
  // Control first: the same version and pattern on a readable entry gives the format reason.
  const control = ev(range("7.4.0", "7.4.7"), { version: "7.4.5-build2878", versionPattern: FORTI });
  assert.equal(control.reason, BAD_FORMAT);
  const bad = { ...range("7.4.0", "7.4.7") } as NormalizedEntry;
  bad.rules = [{ ...bad.rules[0], kind: "mystery" } as unknown as NormalizedEntry["rules"][number]];
  const v = ev(bad, { version: "7.4.5-build2878", versionPattern: FORTI });
  assert.equal(v.status, "unverified");
  assert.match(v.reason, /update the CLI$/);
  // Positive control on the same shape: the unreadable-kind reason is what evaluate() reports too.
  const all = evaluate([bad], { version: "7.4.5-build2878", versionPattern: FORTI } as Inst);
  assert.match(all.reason, /update the CLI$/);
});

// U2.8 review round 1, S1: a pattern that can backtrack catastrophically is refused, and a long version is not run.
test("S1: a quantified group that contains a quantifier is unreadable", () => {
  const e = range("7.4.0", "7.4.7");
  for (const versionPattern of [String.raw`^(\d+)+$`, String.raw`^(\d*)*$`, String.raw`^(\d+){2,}$`]) {
    assert.equal(ev(e, { version: "123", versionPattern }).reason, UNREADABLE, versionPattern);
    assert.equal(ev(e, { version: "123", versionPattern }).status, "unverified", versionPattern);
  }
  // Control: a group with a quantifier inside but none after it is still read. Round 5: ^(\d+)\.(\d+)\.(\d+)$ scores
  // 65^3 = 274625 choices, over the 10000 bound, so the control keeps one unbounded quantifier (65 x 9 x 9 = 5265).
  assert.equal(ev(e, { version: "7.4.5", versionPattern: String.raw`^(\d+)\.(\d{1,9})\.(\d{1,9})$` }).status, "affected");
});

// Round 2, SF1 and N-a: quantified alternation and an escaped-paren look-back slip also backtrack. Short version so nothing hangs on old code.
test("R2: a quantified group that contains an alternation or an escaped paren quantifier is unreadable", () => {
  const e = range("7.4.0", "7.4.7");
  for (const versionPattern of [String.raw`^(\d|\d)+$`, String.raw`^(?:\d|\d\d)+$`, String.raw`^((\d)|(\d))*$`, String.raw`^(\(?\(?)+$`]) {
    assert.equal(ev(e, { version: "1", versionPattern }).reason, UNREADABLE, versionPattern);
    assert.equal(ev(e, { version: "1", versionPattern }).status, "unverified", versionPattern);
  }
  // Controls: an optional alternation group, or an escaped | or ( , is still read.
  assert.equal(ev(e, { version: "7.4.5", versionPattern: String.raw`^(?:v|V)?\d\.\d\.\d$` }).status, "affected");
  assert.equal(ev(e, { version: "7.4.5", versionPattern: String.raw`^\(?\d\.\d\.\d$` }).status, "affected");
});

// Round 3, SF-A: a chain of top-level unbounded quantifiers is polynomial of high degree. Round 5 replaced the count
// with the 10000-choice bound.
test("R3 SF-A / R6 N-1: three or more unbounded quantifiers exceed the 10000-choice bound and are unreadable", () => {
  const e = range("1.2.0", "1.2.9");
  // Control first: 2 unbounded quantifiers stay readable (65 x 65 = 4225 choices) and give a real verdict. Version 1.2
  // equals the range's lo 1.2.0 (all-zero extra tokens do not count). ^\d+\.\d+\.\d+$ (65^3 = 274625) is refused.
  assert.equal(ev(e, { version: "1.2", versionPattern: String.raw`^\d+\.\d+$` }).status, "affected");
  assert.equal(ev(e, { version: "1.2.3", versionPattern: String.raw`^\d+\.\d+\.\d+$` }).reason, UNREADABLE);
  const versionPattern = String.raw`^[vV]?\d+[.-]?\d*[.-]?\d*[.-]?\d*[.-]?\d*[.-]?\d*[.-]?\d*$`;
  const v = ev(e, { version: "1", versionPattern });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, UNREADABLE);
});

// Round 5, SF-1: the product of quantifier and alternation choices is bounded at 10000 (an unbounded quantifier counts
// as 65, since versions are capped at 64 characters). Lookarounds and backreferences are refused. The reviewer's probe
// patterns pass every earlier check but take 0.1 to 44 s on a 64-character version; a short version keeps old code fast.
const D64 = String.raw`\d{0,64}`;
const R5_PROBES = [
  `^R${D64.repeat(8)}$`,
  String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2} ?\(${String.raw`\d{0,9}\.?`.repeat(8)}\)$`,
  `^${"[A-Za-z]{0,64}".repeat(8)}$`,
  `^R${String.raw`\d?`.repeat(28)}$`,
  `^R${D64.repeat(6)}$`,
  `^V${D64.repeat(6)}$`,
  String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\(${String.raw`\d{0,9}\.?`.repeat(6)}\d{0,9}\)$`,
  String.raw`^\d{1,2}\.\d{1,2}_Update${D64.repeat(6)}$`,
  String.raw`^\d{2}\.\d{2}-RELEASE-p${D64.repeat(6)}$`,
  String.raw`^\d{1,2}\.\d{1,2}${"[a-z]{0,64}".repeat(6)}$`,
  `^${"[A-Za-z]{0,64}".repeat(6)}$`,
  String.raw`^\d{1,2} ${D64.repeat(6)}$`,
  `^${String.raw`\d{0,9},?`.repeat(7)}$`,
  `^${String.raw`\d{0,9}_?`.repeat(7)}$`,
  `^${String.raw`[\dx]{0,64}`.repeat(6)}$`,
  `^R${String.raw`\d?`.repeat(24)}$`,
  `^${String.raw`\d{0,64}?`.repeat(6)}$`,
];

test("R5 SF-1: the reviewer's slow patterns are unreadable", () => {
  const e = range("7.4.0", "7.4.7");
  for (const versionPattern of R5_PROBES) {
    const v = ev(e, { version: "1", versionPattern });
    assert.equal(v.status, "unverified", versionPattern);
    assert.equal(v.reason, UNREADABLE, versionPattern);
  }
});

test("R5: lookarounds and backreferences are unreadable", () => {
  const e = range("7.4.0", "7.4.7");
  // Control first: the same version and shape with no lookaround is read.
  assert.equal(ev(e, { version: "7.4.5", versionPattern: String.raw`^\d\.\d\.\d$` }).status, "affected");
  const bad = [
    String.raw`^(?=\d)\d\.\d\.\d$`,
    String.raw`^(?!0)\d\.\d\.\d$`,
    String.raw`^\d\.\d\.(?<=\.)\d$`,
    String.raw`^\d\.\d\.(?<!-)\d$`,
    String.raw`^(\d)\.\d\.\d\1?$`,
    String.raw`^(?<a>\d)\.\d\.\d\k<a>?$`,
  ];
  for (const versionPattern of bad) {
    const v = ev(e, { version: "7.4.5", versionPattern });
    assert.equal(v.status, "unverified", versionPattern);
    assert.equal(v.reason, UNREADABLE, versionPattern);
  }
});

test("R5: a pattern of exactly 10000 choices is read; 10001 is unreadable", () => {
  const e = range("7.4.0", "7.4.7");
  // 100 x 100 = 10000.
  assert.equal(ev(e, { version: "7.4.5", versionPattern: String.raw`^\d{1,100}\.\d{1,100}\.\d$` }).status, "affected");
  // 73 x 137 = 10001.
  const v = ev(e, { version: "7.4.5", versionPattern: String.raw`^\d{1,73}\.\d{1,137}\.\d$` });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, UNREADABLE);
});

// Round 6, SF-1: {huge,huge} makes the score Infinity - Infinity + 1 = NaN, and NaN > 10000 is false, so the bound was
// skipped. Such a pattern is refused. It is also over 200 characters, which the matcher now refuses on its own.
test("R6 SF-1: a NaN backtracking score or a pattern over 200 characters is unreadable", () => {
  const e = range("1.2.0", "1.2.9");
  const nines = "9".repeat(400);
  // Control first: the same shape with small bounds is read.
  assert.equal(ev(e, { version: "1.2", versionPattern: String.raw`^\d+\.\d+(?:x{1,3})?$` }).status, "affected");
  const nan = String.raw`^\d+(?:x{${nines},${nines}})?$`;
  const v = ev(e, { version: "123", versionPattern: nan });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, UNREADABLE);
  // Over 200 characters, even when the pattern is cheap and matches.
  const long = `^1${"(?:)".repeat(50)}$`;
  assert.ok(long.length > 200);
  assert.equal(ev(e, { version: "1", versionPattern: `^1${"(?:)".repeat(10)}$` }).reason, BAD_FORMAT);
  const w = ev(e, { version: "1", versionPattern: long });
  assert.equal(w.status, "unverified");
  assert.equal(w.reason, UNREADABLE);
});

test("R2 N-d: a non-string version is unverified, not a throw", () => {
  const e = range("7.4.0", "7.4.7");
  for (const version of [7.4, undefined, null]) {
    const v = ev(e, { version, versionPattern: "^.+$" } as unknown as Inst);
    assert.equal(v.status, "unverified", String(version));
    assert.equal(v.reason, "installed version has no version number", String(version));
  }
});

test("S1: a version over 64 characters is not recognised; 64 is still tested", () => {
  const e = range("7.4.0", "7.4.7");
  assert.equal(ev(e, { version: "7".repeat(65), versionPattern: "^.+$" }).reason, BAD_FORMAT);
  assert.equal(ev(e, { version: "7".repeat(65), versionPattern: "^.+$" }).status, "unverified");
  assert.notEqual(ev(e, { version: "7".repeat(64), versionPattern: "^.+$" }).reason, BAD_FORMAT);
});

// N2: guard cases on the not_affected sources and the zero-token exception (may be green on arrival).
const ANY = String.raw`^\d{1,9}(\.\d{1,9})?(\.\d{1,9})?(\.\d{1,9})?$`; // 9 x 10^3 = 9000 choices, under the r5 bound

test("N2: the guard fires on an unaffected-rule hit", () => {
  const e: NormalizedEntry = {
    ...range("7.0.0", "7.4.3"),
    rules: [{ kind: "range", status: "unaffected", lo: "7.0.0", hi: "7.4.3", hiInclusive: true, parser: "generic", raw: { version: "7.0.0", upper: "7.4.3" } }],
  };
  const v = ev(e, { version: "7.4", versionPattern: ANY });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, BAD_FORMAT);
});

test("N2: the guard fires on the defaultStatus unaffected fallback", () => {
  const e: NormalizedEntry = { ...range("7.4.3", "7.4.5"), defaultStatus: "unaffected" };
  const v = ev(e, { version: "7.4", versionPattern: ANY });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, BAD_FORMAT);
});

test("N2: an off-train unverified keeps its own reason", () => {
  const e: NormalizedEntry = {
    ...range("7.4.0", "7.4.7"),
    rules: [{ kind: "range", status: "affected", hi: "7.4.7", hiInclusive: true, prefix: "7.4", parser: "generic", raw: { version: "7.4.0", upper: "7.4.7" } }],
  };
  const v = ev(e, { version: "7.3", versionPattern: ANY });
  assert.notEqual(v.reason, BAD_FORMAT);
});

test("N2: extra all-zero tokens in a bound do not fire the guard", () => {
  const e = range("7.0", "7.4.0.0");
  assert.equal(ev(e, { version: "7.4", versionPattern: ANY }).status, "not_listed");
});
