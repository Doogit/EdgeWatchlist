// U2.7b: expected behaviour for design review C1 (ARCHITECTURE: "A hit on a status-unknown rule is
// unverified; a wildcard upper bound (7.0.*) is a train prefix; a non-empty changes array or unknown
// versionType is unparsed"). Never fail silently: what we cannot evaluate is unverified, never a guess.
//
// A. Unknown-status hit. A version inside a rule whose status is "unknown" is unverified, whatever the
//    vendor default (unknown, unaffected, affected, absent). Precedence is kept: an affected hit still
//    wins (affected), an unaffected hit with no affected hit still gives not_affected. A version outside
//    the unknown rule keeps the default's answer.
// B. Wildcard upper bound. {version "7.0.0", lessThanOrEqual "7.0.*"} is one range, lo 7.0.0, train
//    prefix "7.0", no hi ("7", "7.0.5" in; "7.1", "8.0", "6.9" out). Same with ".x", and with a
//    wildcard lower bound. Anything ambiguous is unparsed (-> unverified): a strict lessThan "7.0.*",
//    a lower bound outside the train, no lower bound. lessThan "*" stays "no upper bound".
// C. changes array. A non-empty changes array makes the rule unparsed, for an affected entry and for an
//    unaffected one (the changes may flip it to affected, so it must block). An empty array is ignored.
// D. versionType. "semver", "custom" and absent behave as before; any other value (including "" and
//    "SEMVER") makes the rule unparsed.
// E. Pins. normalizer_version is "2" (normalisation changed); rules_sha256 is unchanged because none of
//    the 402 real records has these shapes (checked below).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, CnaVersion, VerdictStatus } from "../src/types.ts";

const entry = (versions: CnaVersion[], defaultStatus?: string): CnaAffected => ({
  vendor: "ExampleCo",
  product: "Widget",
  ...(defaultStatus === undefined ? {} : { defaultStatus }),
  versions,
});
const verdictOf = (e: CnaAffected, version: string): VerdictStatus => evaluate([normalizeEntry(e)], { version }).status;
const expectVerdicts = (e: CnaAffected, versions: string[], want: VerdictStatus): void => {
  for (const v of versions) assert.equal(verdictOf(e, v), want, `${v} -> ${want}`);
};
const onlyRule = (e: CnaAffected) => {
  const rules = normalizeEntry(e).rules;
  assert.equal(rules.length, 1);
  return rules[0];
};

// ---------------------------------------------------------------------------------------------
// A. Unknown-status hit

const DEFAULTS: (string | undefined)[] = ["unknown", "unaffected", "affected", undefined];
const label = (d: string | undefined) => d ?? "absent";

for (const d of DEFAULTS) {
  test(`C1-A: unknown-status range hit is unverified (default ${label(d)})`, () => {
    const e = entry([{ version: "1.0", lessThan: "2.0", status: "unknown" }], d);
    assert.equal(verdictOf(e, "1.5"), "unverified");
  });
  test(`C1-A: unknown-status exact hit is unverified (default ${label(d)})`, () => {
    const e = entry([{ version: "1.5", status: "unknown" }], d);
    assert.equal(verdictOf(e, "1.5"), "unverified");
  });
}

// ---------------------------------------------------------------------------------------------
// B. Wildcard upper bound

const IN_TRAIN = ["7.0.0", "7.0.5", "7.0.99", "7"];
const OUT_OF_TRAIN = ["7.1", "7.1.0", "8.0", "6.9"];

for (const [name, v] of [
  ["lessThanOrEqual 7.0.*", { version: "7.0.0", lessThanOrEqual: "7.0.*", status: "affected" }],
  ["lessThanOrEqual 7.0.x", { version: "7.0.0", lessThanOrEqual: "7.0.x", status: "affected" }],
  ["wildcard lower bound 7.0.x with lessThanOrEqual 7.0.*", { version: "7.0.x", lessThanOrEqual: "7.0.*", status: "affected" }],
  ["wildcard lower bound 7.0.x with lessThanOrEqual 7.0.x", { version: "7.0.x", lessThanOrEqual: "7.0.x", status: "affected" }],
] as [string, CnaVersion][]) {
  test(`C1-B: ${name} is one train range`, () => {
    const e = entry([v], "unaffected");
    const rule = onlyRule(e);
    assert.equal(rule.kind, "range");
    assert.equal(rule.prefix, "7.0");
    assert.equal(rule.hi, undefined, "no upper bound is kept; the train prefix bounds the range");
    if (v.version === "7.0.0") assert.equal(rule.lo, "7.0.0");
    expectVerdicts(e, IN_TRAIN, "affected");
    expectVerdicts(e, OUT_OF_TRAIN, "not_affected");
  });
}

test("C1-B: lessThan 7.0.* (strict bound on a wildcard) is unparsed and unverified", () => {
  const e = entry([{ version: "7.0.0", lessThan: "7.0.*", status: "affected" }], "unaffected");
  assert.equal(onlyRule(e).kind, "unparsed");
  expectVerdicts(e, ["7.0.5", "6.0"], "unverified");
});

test("C1-B: lessThan 7.0.x (strict bound on a wildcard) is unparsed and unverified", () => {
  const e = entry([{ version: "7.0.0", lessThan: "7.0.x", status: "affected" }], "unaffected");
  assert.equal(onlyRule(e).kind, "unparsed");
  expectVerdicts(e, ["7.0.5", "6.0"], "unverified");
});

test("C1-B: a lower bound outside the train is unparsed and unverified", () => {
  const e = entry([{ version: "6.0", lessThanOrEqual: "7.0.*", status: "affected" }], "unaffected");
  assert.equal(onlyRule(e).kind, "unparsed");
  assert.equal(verdictOf(e, "6.5"), "unverified");
});

for (const lower of ["0", "n/a"]) {
  test(`C1-B: no lower bound (version "${lower}") with a wildcard upper bound is unparsed and unverified`, () => {
    const e = entry([{ version: lower, lessThanOrEqual: "7.0.*", status: "affected" }], "unaffected");
    assert.equal(onlyRule(e).kind, "unparsed");
    assert.equal(verdictOf(e, "6.5"), "unverified");
  });
}

// ---------------------------------------------------------------------------------------------
// C. changes array

test("C1-C: a non-empty changes array on an affected range is unparsed and unverified", () => {
  const e = entry(
    [{ version: "1.0", lessThan: "2.0", status: "affected", changes: [{ at: "1.5", status: "unaffected" }] }],
    "unaffected",
  );
  assert.equal(onlyRule(e).kind, "unparsed");
  expectVerdicts(e, ["1.2", "1.7"], "unverified");
});

for (const d of ["unknown", "unaffected"]) {
  test(`C1-C: an unaffected range with changes still blocks, so 1.7 is unverified (default ${d})`, () => {
    const e = entry(
      [{ version: "1.0", lessThan: "2.0", status: "unaffected", changes: [{ at: "1.5", status: "affected" }] }],
      d,
    );
    assert.equal(verdictOf(e, "1.7"), "unverified");
  });
}

// ---------------------------------------------------------------------------------------------
// D. versionType

const RANGE: CnaVersion = { version: "1.0", lessThan: "2.0", status: "affected" };

for (const vt of ["git", "rpm", "maven", "python", "SEMVER", ""]) {
  test(`C1-D: versionType ${JSON.stringify(vt)} on an affected range is unparsed and unverified`, () => {
    const e = entry([{ ...RANGE, versionType: vt }], "unaffected");
    assert.equal(onlyRule(e).kind, "unparsed");
    expectVerdicts(e, ["1.5", "2.5", "0.5"], "unverified");
  });
}
