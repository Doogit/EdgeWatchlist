// U2.7b: expected behaviour for design review C1 (ARCHITECTURE: "A hit on a status-unknown rule is
// unverified; a wildcard upper bound (7.0.*) is a train prefix; a non-empty changes array or unknown
// versionType is unparsed"). Never fail silently: what we cannot evaluate is unverified, never a guess.
//
// A. Unknown-status hit. A version inside a rule whose status is "unknown" is unverified, whatever the
//    vendor default (unknown, unaffected, affected, absent). Precedence is kept: an affected hit still
//    wins (affected). Since D-26 2026-12-18 the unknown hit also outranks an unaffected hit (unverified);
//    before, an unaffected hit with no affected hit gave not_affected. A version outside the unknown rule
//    keeps the default's answer.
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
import { evaluate } from "./any-version.ts";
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

test("C1-A: precedence kept, an affected rule containing the version beats an unknown one", () => {
  const e = entry([
    { version: "1.0", lessThan: "2.0", status: "unknown" },
    { version: "1.0", lessThan: "2.0", status: "affected" },
  ]);
  assert.equal(verdictOf(e, "1.5"), "affected");
  const reversed = entry([
    { version: "1.0", lessThan: "2.0", status: "affected" },
    { version: "1.0", lessThan: "2.0", status: "unknown" },
  ]);
  assert.equal(verdictOf(reversed, "1.5"), "affected");
});

test("C1-A: an unknown rule outranks an unaffected rule containing the version (and no affected hit): unverified (D-26 2026-12-18)", () => {
  const e = entry([
    { version: "1.0", lessThan: "2.0", status: "unknown" },
    { version: "1.0", lessThan: "2.0", status: "unaffected" },
  ]);
  assert.equal(verdictOf(e, "1.5"), "unverified");
});

test("C1-A: a version outside the unknown rule keeps the default's answer", () => {
  const rule: CnaVersion = { version: "1.0", lessThan: "2.0", status: "unknown" };
  assert.equal(verdictOf(entry([rule], "unknown"), "2.5"), "not_listed");
  assert.equal(verdictOf(entry([rule], "unaffected"), "2.5"), "not_affected");
});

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

// U2.10c: Fortinet writes the whole train as "7.4.0 .. < 7.4.*" (CVE-2021-26091 lists "6.2.0 .. <= 6.2.9" beside
// "6.2.0 .. < 6.2.*"). An affected strict bound on a wildcard is the train from the lower bound; an unaffected
// one stays unparsed (test/u2-10c.test.ts).
for (const upper of ["7.0.*", "7.0.x"]) {
  test(`C1-B: an affected lessThan ${upper} (strict bound on a wildcard) is the 7.0 train from the lower bound`, () => {
    const e = entry([{ version: "7.0.0", lessThan: upper, status: "affected" }], "unaffected");
    assert.equal(onlyRule(e).kind, "range");
    expectVerdicts(e, ["7.0.0", "7.0.5"], "affected");
    expectVerdicts(e, ["6.0", "7.1.0"], "not_affected");
  });
}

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

// "7.0.x .. *": the 7.0 train only, or 7.0 and everything after? The record does not say, so it blocks.
for (const upper of [{ lessThan: "*" }, { lessThanOrEqual: "*" }, { lessThan: "n/a" }]) {
  test(`C1-B: a wildcard lower bound with no upper bound (${JSON.stringify(upper)}) is unparsed and unverified`, () => {
    const e = entry([{ version: "7.0.x", ...upper, status: "affected" }], "unaffected");
    assert.equal(onlyRule(e).kind, "unparsed");
    for (const v of ["7.0.5", "7.5", "9.0"]) assert.equal(verdictOf(e, v), "unverified", v);
  });
}

test('C1-B: lessThanOrEqual "*" stays "no upper bound"', () => {
  const e = entry([{ version: "3.0", lessThanOrEqual: "*", status: "affected" }], "unaffected");
  const rule = onlyRule(e);
  assert.equal(rule.kind, "range");
  assert.equal(rule.lo, "3.0");
  assert.equal(rule.hi, undefined);
  assert.equal(rule.prefix, undefined);
  assert.equal(verdictOf(e, "9.9"), "affected");
  assert.equal(verdictOf(e, "2.9"), "not_affected");
});

test('C1-B: lessThan "*" stays "no upper bound"', () => {
  const e = entry([{ version: "3.0", lessThan: "*", status: "affected" }], "unaffected");
  const rule = onlyRule(e);
  assert.equal(rule.kind, "range");
  assert.equal(rule.lo, "3.0");
  assert.equal(rule.hi, undefined);
  assert.equal(rule.prefix, undefined);
  assert.equal(verdictOf(e, "9.9"), "affected");
  assert.equal(verdictOf(e, "2.9"), "not_affected");
});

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

test("C1-C: an empty changes array is ignored, exactly as if the key were absent", () => {
  const base: CnaVersion = { version: "1.0", lessThan: "2.0", status: "affected" };
  const withEmpty = entry([{ ...base, changes: [] }], "unaffected");
  const without = entry([base], "unaffected");
  const a = normalizeEntry(withEmpty).rules;
  const b = normalizeEntry(without).rules;
  assert.deepEqual(a, b);
  assert.equal(a[0].kind, "range");
  for (const v of ["0.9", "1.0", "1.5", "2.0", "2.5"]) assert.equal(verdictOf(withEmpty, v), verdictOf(without, v), v);
});

// ---------------------------------------------------------------------------------------------
// D. versionType

const RANGE: CnaVersion = { version: "1.0", lessThan: "2.0", status: "affected" };

for (const vt of ["semver", "custom"]) {
  test(`C1-D: versionType "${vt}" normalises exactly like no versionType`, () => {
    assert.deepEqual(normalizeEntry(entry([{ ...RANGE, versionType: vt }], "unaffected")).rules, normalizeEntry(entry([RANGE], "unaffected")).rules);
    assert.equal(verdictOf(entry([{ ...RANGE, versionType: vt }], "unaffected"), "1.5"), "affected");
    assert.equal(verdictOf(entry([{ ...RANGE, versionType: vt }], "unaffected"), "2.5"), "not_affected");
  });
}

test("C1 reason: a well-formed range blocked by changes or versionType says why it could not be read", () => {
  const changes = evaluate([normalizeEntry(entry([{ ...RANGE, changes: [{ at: "1.5", status: "unaffected" }] }], "unaffected"))], { version: "1.5" });
  assert.equal(changes.status, "unverified");
  assert.equal(changes.reason, 'could not evaluate: unparsed "1.0 .. 2.0" (status changes inside the range)');
  const vt = evaluate([normalizeEntry(entry([{ ...RANGE, versionType: "git" }], "unaffected"))], { version: "1.5" });
  assert.equal(vt.status, "unverified");
  assert.equal(vt.reason, 'could not evaluate: unparsed "1.0 .. 2.0" (version type not supported)');
  // Negative: an unparsed rule from another parser keeps the plain text.
  const both = evaluate([normalizeEntry(entry([{ version: "1.0", lessThan: "2.0", lessThanOrEqual: "2.5", status: "affected" }], "unaffected"))], { version: "1.5" });
  assert.equal(both.reason, 'could not evaluate: unparsed "1.0 .. 2.0"');
});

test("C1-D: versionType absent keeps today's range rule", () => {
  const e = entry([RANGE], "unaffected");
  assert.equal(onlyRule(e).kind, "range");
  assert.equal(verdictOf(e, "1.5"), "affected");
  assert.equal(verdictOf(e, "2.5"), "not_affected");
});

// Fetched data is untrusted: a versionType that is not a string is foreign too.
for (const vt of ["git", "rpm", "maven", "python", "SEMVER", "", 5, null, {}] as unknown[]) {
  test(`C1-D: versionType ${JSON.stringify(vt)} on an affected range is unparsed and unverified`, () => {
    const e = entry([{ ...RANGE, versionType: vt as never }], "unaffected");
    assert.equal(onlyRule(e).kind, "unparsed");
    expectVerdicts(e, ["1.5", "2.5", "0.5"], "unverified");
  });
}

// ---------------------------------------------------------------------------------------------
// F. Review round 1: the C1 guards apply to every rule shape, not only ranges.

const CHANGES = [{ at: "1.5", status: "unaffected" }];
const sonic = (versions: CnaVersion[], defaultStatus?: string): CnaAffected => ({ ...entry(versions, defaultStatus), vendor: "SonicWall" });

for (const [name, e, probe] of [
  ["an exact version", entry([{ version: "1.5", status: "affected", changes: CHANGES }], "unaffected"), "1.5"],
  ["a release train (5.8.x)", entry([{ version: "5.8.x", status: "affected", changes: CHANGES }], "unaffected"), "5.8.2"],
  [
    "a vendor prose string",
    sonic([{ version: "7.3.3-7015 and older versions", status: "affected", changes: CHANGES }], "unaffected"),
    "7.0.0",
  ],
  ["an unspecified version", entry([{ version: "0", status: "affected", changes: CHANGES }], "unaffected"), "1.5"],
  ["a version with no upper bound", entry([{ version: "1.0", lessThan: "*", status: "affected", changes: CHANGES }], "unaffected"), "1.5"],
] as [string, CnaAffected, string][]) {
  test(`C1-F: a changes array on ${name} is unparsed and unverified`, () => {
    assert.equal(onlyRule(e).kind, "unparsed");
    assert.equal(verdictOf(e, probe), "unverified");
  });
}

for (const [name, bad] of [
  ["an object", { at: "1.5", status: "affected" }],
  ["null", null],
  ["a string", "1.5"],
  ["a number", 1],
] as [string, unknown][]) {
  for (const status of ["affected", "unaffected"]) {
    test(`C1-F: changes as ${name} on a ${status} range is not ignored (unparsed, unverified)`, () => {
      const e = entry([{ version: "1.0", lessThan: "2.0", status, changes: bad as never }], "unknown");
      assert.equal(onlyRule(e).kind, "unparsed");
      assert.equal(verdictOf(e, "1.7"), "unverified");
    });
  }
}

for (const [name, e, probe] of [
  ["an exact version", entry([{ version: "1.5", status: "affected", versionType: "git" }], "unaffected"), "1.5"],
  ["a release train (5.8.x)", entry([{ version: "5.8.x", status: "affected", versionType: "git" }], "unaffected"), "5.8.2"],
  [
    "a vendor prose string",
    sonic([{ version: "7.3.3-7015 and older versions", status: "affected", versionType: "git" }], "unaffected"),
    "7.0.0",
  ],
  ["an unspecified version", entry([{ version: "0", status: "affected", versionType: "git" }], "unaffected"), "1.5"],
] as [string, CnaAffected, string][]) {
  test(`C1-F: a foreign versionType on ${name} is unparsed and unverified`, () => {
    assert.equal(onlyRule(e).kind, "unparsed");
    assert.equal(verdictOf(e, probe), "unverified");
  });
}

for (const d of DEFAULTS) {
  test(`C1-F: an unknown-status rule with no bounds ({0, lessThan *}) is unverified (default ${label(d)})`, () => {
    const e = entry([{ version: "0", lessThan: "*", status: "unknown" }], d);
    assert.equal(onlyRule(e).kind, "all");
    assert.equal(verdictOf(e, "3.1"), "unverified");
  });
}

test("C1-F: a wildcard lower bound outside the wildcard upper bound's train is unparsed and unverified", () => {
  for (const lower of ["6.x", "6.*", "7.1.x"]) {
    const e = entry([{ version: lower, lessThanOrEqual: "7.0.*", status: "affected" }], "unaffected");
    assert.equal(onlyRule(e).kind, "unparsed", lower);
    expectVerdicts(e, ["6.5", "7.0.5"], "unverified");
  }
});

// ---------------------------------------------------------------------------------------------
// H. Review round 4.

const qnap = (versions: CnaVersion[]): CnaAffected => ({ vendor: "QNAP", product: "Widget", defaultStatus: "unaffected", versions });
const qnapVerdict = (e: CnaAffected, version: string, qualifier?: string): VerdictStatus =>
  evaluate([normalizeEntry(e)], { version, ...(qualifier === undefined ? {} : { qualifier }) }).status;

for (const lower of ["7", "7.x", "7.0"]) {
  test(`C1-H: lower bound "${lower}" above the train of a wildcard upper bound "7.1.*" is unparsed and unverified`, () => {
    const e = entry([{ version: lower, lessThanOrEqual: "7.1.*", status: "affected" }], "unaffected");
    assert.equal(onlyRule(e).kind, "unparsed");
    assert.equal(verdictOf(e, "7.0.5"), "unverified");
  });
}

for (const qualifier of ["QTS", undefined]) {
  test(`C1-H: a QNAP unknown-status range hit is unverified (qualifier ${qualifier ?? "not stated"})`, () => {
    const e = qnap([{ version: "QTS 5.1.0", lessThan: "QTS 5.1.8", status: "unknown" }]);
    const rule = onlyRule(e);
    assert.equal(rule.kind, "range");
    assert.equal(rule.qualifier, "QTS");
    assert.equal(qnapVerdict(e, "5.1.3", qualifier), "unverified");
  });
}

for (const [name, v] of [
  ["wildcard range", { version: "QTS 5.1.0", lessThanOrEqual: "QuTS hero h5.1.*", status: "affected" }],
  ["plain range", { version: "QTS 5.1.0", lessThan: "QuTS hero h5.1.8", status: "affected" }],
] as [string, CnaVersion][]) {
  test(`C1-H: a ${name} whose two bounds name different qualifiers is unparsed and unverified`, () => {
    const e = qnap([v]);
    assert.equal(onlyRule(e).kind, "unparsed");
    for (const q of ["QTS", "QuTS hero", undefined]) assert.equal(qnapVerdict(e, "5.1.3", q), "unverified", String(q));
  });
}

test("C1-H: bounds naming the same qualifier keep it", () => {
  const e = qnap([{ version: "QuTS hero h5.1.0", lessThan: "QuTS hero h5.1.8", status: "affected" }]);
  const rule = onlyRule(e);
  assert.equal(rule.kind, "range");
  assert.equal(rule.qualifier, "QuTS hero");
  assert.equal(qnapVerdict(e, "5.1.3", "QuTS hero"), "affected");
  assert.equal(qnapVerdict(e, "5.1.3", "QTS"), "not_affected");
});

for (const [name, v] of [
  ["plain range", { version: "5.1.0", lessThan: "QTS 5.1.8", status: "affected" }],
  ["wildcard range", { version: "5.1.0", lessThanOrEqual: "QTS 5.1.*", status: "affected" }],
] as [string, CnaVersion][]) {
  test(`C1-H: a qualifier on the upper bound only of a ${name} is kept`, () => {
    const e = qnap([v]);
    const rule = onlyRule(e);
    assert.equal(rule.kind, "range");
    assert.equal(rule.qualifier, "QTS");
    assert.equal(qnapVerdict(e, "5.1.3", "QTS"), "affected");
    assert.equal(qnapVerdict(e, "5.1.3", "QuTS hero"), "not_affected");
    assert.equal(qnapVerdict(e, "5.1.3"), "unverified");
  });
}

// ---------------------------------------------------------------------------------------------
// G. Review round 2.

for (const vt of ["git", "maven", "rpm", "SemVer", " semver"]) {
  for (const d of ["unknown", "unaffected"]) {
    test(`C1-G: an unaffected range with changes and versionType ${JSON.stringify(vt)} still blocks (default ${d})`, () => {
      const e = entry(
        [{ version: "1.0", lessThan: "2.0", status: "unaffected", versionType: vt, changes: [{ at: "1.5", status: "affected" }] }],
        d,
      );
      const rule = onlyRule(e);
      assert.equal(rule.kind, "unparsed");
      assert.equal(rule.status, "unknown");
      assert.equal(verdictOf(e, "1.7"), "unverified");
    });
  }
}

test("C1-G: a wildcard upper bound with a lower bound deeper than the train prefix", () => {
  const e = entry([{ version: "7.0.3", lessThanOrEqual: "7.0.*", status: "affected" }], "unaffected");
  const rule = onlyRule(e);
  assert.equal(rule.kind, "range");
  assert.equal(rule.lo, "7.0.3");
  assert.equal(rule.prefix, "7.0");
  expectVerdicts(e, ["7.0.1", "7.0.2", "7.1", "6.9"], "not_affected");
  expectVerdicts(e, ["7.0.3", "7.0.9"], "affected");
});

test("C1-G: a wildcard lower bound shorter than the wildcard upper bound's prefix keeps the upper bound's train", () => {
  const e = entry([{ version: "7.x", lessThanOrEqual: "7.0.*", status: "affected" }], "unaffected");
  const rule = onlyRule(e);
  assert.equal(rule.kind, "range");
  assert.equal(rule.prefix, "7.0");
  expectVerdicts(e, ["7.0.3", "7.0.0"], "affected");
  expectVerdicts(e, ["7.5", "7.1.0", "8.0"], "not_affected");
});

for (const [name, v] of [
  ["6.x .. < 7.0.5", { version: "6.x", lessThan: "7.0.5", status: "affected" }],
  ["6.x .. <= 7.0.5", { version: "6.x", lessThanOrEqual: "7.0.5", status: "affected" }],
  ["6.* .. < 7.0.5", { version: "6.*", lessThan: "7.0.5", status: "affected" }],
] as [string, CnaVersion][]) {
  test(`C1-G: ${name} (wildcard lower bound, upper bound in a later train) is unparsed and unverified`, () => {
    const e = entry([v], "unaffected");
    assert.equal(onlyRule(e).kind, "unparsed");
    expectVerdicts(e, ["6.5", "7.0.1", "7.0.4"], "unverified");
  });
}

test("C1-G: a wildcard lower bound with an upper bound inside its own train stays a train range", () => {
  const e = entry([{ version: "7.0.x", lessThan: "7.0.5", status: "affected" }], "unaffected");
  const rule = onlyRule(e);
  assert.equal(rule.kind, "range");
  assert.equal(rule.prefix, "7.0");
  expectVerdicts(e, ["7.0.0", "7.0.4"], "affected");
  expectVerdicts(e, ["7.0.5", "7.1.0"], "not_affected");
});

// ---------------------------------------------------------------------------------------------
// E. Pins: none of the 402 real records has these shapes, so their rules (and the checked-in
// rules_sha256) must not move; only normalizer_version changes.

test("C1-E: none of the 402 pilot records has an unknown status, a wildcard upper bound other than '*', a changes array or a foreign versionType", () => {
  const fixtures: { id: string; affected: CnaAffected[] }[] = JSON.parse(
    readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"),
  );
  assert.equal(fixtures.length, 402);
  const found: string[] = [];
  for (const f of fixtures)
    for (const a of f.affected)
      for (const v of a.versions ?? []) {
        if (v.status === "unknown") found.push(`${f.id}: unknown status`);
        for (const u of [v.lessThan, v.lessThanOrEqual])
          if (u !== undefined && u.trim() !== "*" && /[.][x*]$/i.test(u.trim())) found.push(`${f.id}: wildcard upper ${u}`);
        // As normalize.ts: only an absent key or an empty array means "no changes" (an object counts).
        const changes: unknown = v.changes;
        if (changes !== undefined && !(Array.isArray(changes) && changes.length === 0)) found.push(`${f.id}: changes`);
        if (v.versionType !== undefined && v.versionType !== "semver" && v.versionType !== "custom") found.push(`${f.id}: versionType ${v.versionType}`);
      }
  assert.deepEqual(found, []);
});

// U2.9 (D-24) moved it on to "3"; the exact value is pinned in normalizer-version.test.ts.
test('C1-E: the checked-in normalizer_version is at least "2"', () => {
  const file = JSON.parse(readFileSync(new URL("./normalizer-version.json", import.meta.url), "utf8")) as { normalizer_version?: unknown };
  assert.ok(Number(file.normalizer_version) >= 2, `normalizer_version ${String(file.normalizer_version)}`);
});
