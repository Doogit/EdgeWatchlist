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
  const pattern = String.raw`^\d+\.\d+\.\d+-RELEASE$`;
  const v = ev(e, { version: "2.7.2-release", versionPattern: pattern });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, BAD_FORMAT);
});

test("precision guard: a version that is a strict token prefix of a bound is unverified", () => {
  const e = range("7.0.0", "7.4.3");
  // No quantified group around a quantifier: ^\d+(\.\d+)*$ is now refused as unreadable (U2.8 review r1, S1).
  const any = String.raw`^\d{1,9}(\.\d{1,9})?(\.\d{1,9})?(\.\d{1,9})?$`; // bounded: 4 unbounded quantifiers are refused (r3)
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
  // Control: a group with a quantifier inside but none after it is still read.
  assert.equal(ev(e, { version: "7.4.5", versionPattern: String.raw`^(\d+)\.(\d+)\.(\d+)$` }).status, "affected");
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

// Round 3, SF-A: a chain of top-level unbounded quantifiers is polynomial of high degree. More than 3 is refused.
test("R3 SF-A: a pattern with more than 3 unbounded quantifiers is unreadable", () => {
  const e = range("1.2.0", "1.2.9");
  // Control first: 3 unbounded quantifiers stay readable.
  assert.equal(ev(e, { version: "1.2.3", versionPattern: String.raw`^\d+\.\d+\.\d+$` }).status, "affected");
  const versionPattern = String.raw`^[vV]?\d+[.-]?\d*[.-]?\d*[.-]?\d*[.-]?\d*[.-]?\d*[.-]?\d*$`;
  const v = ev(e, { version: "1", versionPattern });
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, UNREADABLE);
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
const ANY = String.raw`^\d{1,9}(\.\d{1,9})?(\.\d{1,9})?(\.\d{1,9})?$`; // bounded: 4 unbounded quantifiers are refused (r3)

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
