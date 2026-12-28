// U2.9: expected behaviour for SonicWall release-train scoping (D-24, the owner 2026-11-24: asymmetric
// scoping) and finding 2 of docs/reviews/2026-12-03-u2-7-groundwork.md (bounds compared as raw strings).
//
// SonicWall writes one "X and older versions" statement per release train ("7.3.3-7015 and older" for
// Gen7, "8.2.2-8015 and older" for Gen8). When an entry has two or more such open-ended statements,
// each is tied to its train. The rules:
//   R1. Two bounds that compare equal ("8.2.2-8015" and "8.2.2-8015.0") are one bound, not two.
//   R2. If, after dropping trailing zero components, one bound is a strict prefix of another ("2",
//       "2.0" or "2.0.0" next to "2.3"), no advisory confirms that shape, so the whole entry is scoped
//       in soft mode: a version inside a bound but outside its train is unverified, even when it sits
//       in another stated train. Spellings that compare equal give the same verdicts.
//   R3. Trains are worked out on bounds padded with zeros to the same length ("2" next to "2.3" gives
//       the trains "2.0" and "2.3").
//   R4. Hard mode (no such prefix; the confirmed SonicWall habit). A version inside a statement's bound
//       but outside its train is not matched by it when it sits in another stated train of the same
//       entry (the Gen7 fix 7.3.4 under the Gen8 statement). Otherwise, below the lowest stated train or
//       between trains, the vendor did not mention its train: unverified, with a reason that says
//       "train". This holds with default "unknown" or "unaffected", because the statement literally
//       covers it. With default "affected" both readings agree (the statement covers it; the vendor's
//       default covers an unmentioned train), so it is affected (review round 1, SF1). The same holds in
//       soft mode (review round 2, SF-A). A bound no longer than its train ("6", "12.4") also makes the
//       entry soft (review round 2, SF-B), and so does any bound that is not a full build of four
//       components or more ("6.5", "7.3.3"; review round 3, SF-C).
//   R5. A single open-ended statement is not scoped (Gen6 under one "7.3.3-7015 and older" is affected).
//   R6. NORMALIZER_VERSION goes from "2" to "3" (normalisation changes; normalizer-version.test.ts).
//   R7. Nothing moves on the 402 real records: every real SonicWall entry has defaultStatus "unknown"
//       and the sample watchlist holds no Gen6 or pre-12.4 version, so the rule count, the watchlist
//       counts (fixtures.test.ts) and golden-verdicts.tsv stay as they are.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fc from "fast-check";
import { readFileSync } from "node:fs";
import { describe } from "../src/evaluate.ts";
import { evaluate } from "./any-version.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, Verdict } from "../src/types.ts";

interface Fixture {
  id: string;
  affected: CnaAffected[];
}
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));
const record = (id: string): CnaAffected[] => {
  const f = fixtures.find((x) => x.id === id);
  assert.ok(f, `${id} is in pilot-cves.json`);
  return f.affected;
};

const sonic = (product: string, bounds: string[], defaultStatus = "unknown", word = "older"): CnaAffected => ({
  vendor: "SonicWall",
  product,
  defaultStatus,
  versions: bounds.map((b) => ({ version: `${b} and ${word} versions`, status: "affected" })),
});
const verdict = (entries: CnaAffected[], version: string): Verdict => evaluate(entries.map(normalizeEntry), { version });
// One line per installed version, so a failure shows the whole table.
const table = (entries: CnaAffected[], versions: string[]): string[] => versions.map((v) => `${v} -> ${verdict(entries, v).status}`);
const expectTable = (entries: CnaAffected[], want: [string, string][]): void =>
  assert.deepEqual(
    table(
      entries,
      want.map(([v]) => v),
    ),
    want.map(([v, s]) => `${v} -> ${s}`),
  );

// ---------------------------------------------------------------------------------------------
// A. SonicOS Gen7 + Gen8 (the shape of SNWLID-2026-0014)

const GEN7_GEN8 = ["7.3.3-7015", "8.2.2-8015"];

test("U2.9 A: Gen7 + Gen8 statements, default unknown: below the lowest train is unverified, another train's fix is not matched", () => {
  expectTable(
    [sonic("SonicOS", GEN7_GEN8)],
    [
      ["7.1.1-7058", "affected"],
      ["8.1.0-8017", "affected"],
      ["7.3.4-7013", "not_listed"], // the Gen7 fix sits in the Gen7 train: the Gen8 statement does not take it
      ["8.2.3-8015", "not_listed"],
      ["9.0.0", "not_listed"], // above every bound
      ["6.5.5.1-6n", "unverified"], // Gen6: no statement names its train
      ["6.5.4", "unverified"],
    ],
  );
});

test("U2.9 A: a version below the lowest stated train is unverified with a reason that names the train", () => {
  const got = verdict([sonic("SonicOS", GEN7_GEN8)], "6.5.4");
  assert.equal(got.status, "unverified");
  assert.match(got.reason, /train/);
});

test("U2.9 A: Gen7 + Gen8 statements, default unaffected: Gen6 is still unverified (the Gen8 statement covers it)", () => {
  expectTable(
    [sonic("SonicOS", GEN7_GEN8, "unaffected")],
    [
      ["6.5.4", "unverified"],
      ["7.3.4-7013", "not_affected"],
    ],
  );
});

const GEN7_GEN8_RECORDS = ["CVE-2026-107154", "CVE-2026-107155", "CVE-2026-19703", "CVE-2026-19868", "CVE-2026-77708", "CVE-2026-77709", "CVE-2026-82308"];

test("U2.9 A: real records (SonicOS 7.3.3-7015 and 8.2.2-8015 and older): Gen6 is unverified", () => {
  assert.deepEqual(
    GEN7_GEN8_RECORDS.map((id) => `${id}: 6.5.4 -> ${verdict(record(id), "6.5.4").status}`),
    GEN7_GEN8_RECORDS.map((id) => `${id}: 6.5.4 -> unverified`),
  );
});

// ---------------------------------------------------------------------------------------------
// B. A gap between two stated trains

test("U2.9 B: a version between two stated trains is unverified; one inside a stated train is not matched by the other statement", () => {
  expectTable(
    [sonic("SonicOS", ["7.3.3-7015", "9.1.0-9000"])],
    [
      ["8.0.1", "unverified"],
      ["7.3.4", "not_listed"],
      ["9.0.5", "affected"],
      ["6.5", "unverified"],
    ],
  );
});

// ---------------------------------------------------------------------------------------------
// C. SMA1000 12.4 + 12.5 (the shape of SNWLID-2026-0017)

const SMA = ["12.4.3-03526 (platform-hotfix)", "12.5.0-02952 (platform-hotfix)"];

test("U2.9 C: SMA1000 12.4 + 12.5 statements: 12.3 is unverified, each train's fix is not matched", () => {
  expectTable(
    [sonic("SMA1000", SMA)],
    [
      ["12.3.0-01000", "unverified"],
      ["12.4.3-03670", "not_listed"],
      ["12.5.0-02000", "affected"],
      ["12.5.0-03100", "not_listed"],
    ],
  );
});

const SMA_RECORDS = ["CVE-2026-102255", "CVE-2026-102256", "CVE-2026-102257", "CVE-2026-102258"];

test("U2.9 C: real records (SMA1000 12.4.3-03526 and 12.5.0-02952 and older): 12.3 is unverified", () => {
  assert.deepEqual(
    SMA_RECORDS.map((id) => `${id}: 12.3.0-01000 -> ${verdict(record(id), "12.3.0-01000").status}`),
    SMA_RECORDS.map((id) => `${id}: 12.3.0-01000 -> unverified`),
  );
});

// ---------------------------------------------------------------------------------------------
// D. A single open-ended statement is not scoped (R5)

test("U2.9 D: a single '7.3.3-7015 and older' statement is not scoped: Gen6 is affected", () => {
  expectTable(
    [sonic("SonicOS", ["7.3.3-7015"])],
    [
      ["6.5.4", "affected"],
      ["7.3.4", "not_listed"],
    ],
  );
});

// ---------------------------------------------------------------------------------------------
// E. Finding 2: a bound that is a prefix of another ("2" next to "2.3") puts the entry in soft mode,
// and every spelling of the shorter bound gives the same verdicts.

const E_WANT: [string, string][] = [
  ["1.5", "unverified"], // below the lowest train
  ["2", "affected"],
  ["2.0", "affected"],
  ["2.0.1", "unverified"], // inside the 2.3 bound, outside the 2.3 train
  ["2.2", "unverified"],
  ["2.3", "affected"],
  ["2.3.1", "not_listed"],
  ["2.4", "not_listed"],
];
const E_SPELLINGS = [
  ["2", "2.3"],
  ["2.0", "2.3"],
  ["2.0.0", "2.3"],
];

for (const bounds of E_SPELLINGS) {
  test(`U2.9 E: bounds [${bounds.join(", ")}] (one a prefix of the other) are scoped in soft mode`, () => {
    expectTable([sonic("SonicOS", bounds, "unknown", "earlier")], E_WANT);
  });
}

test("U2.9 E: the three spellings of the shorter bound ('2', '2.0', '2.0.0') give the same verdicts", () => {
  const tables = E_SPELLINGS.map((bounds) =>
    table(
      [sonic("SonicOS", bounds, "unknown", "earlier")],
      E_WANT.map(([v]) => v),
    ),
  );
  assert.deepEqual(tables[1], tables[0], "'2.0' vs '2'");
  assert.deepEqual(tables[2], tables[0], "'2.0.0' vs '2'");
});

// ---------------------------------------------------------------------------------------------
// F. Bounds that compare equal are one bound (R1)

test("U2.9 F: '8.2.2-8015' and '8.2.2-8015.0' are one bound, so the entry has two trains (7 and 8)", () => {
  expectTable(
    [sonic("SonicOS", ["8.2.2-8015", "8.2.2-8015.0", "7.3.3-7015"])],
    [
      ["8.1.0", "affected"],
      ["7.3.4", "not_listed"],
      ["6.5", "unverified"],
    ],
  );
});

// ---------------------------------------------------------------------------------------------
// Independent check of the U2.9 tests: S1, S2, N1 to N4

test("U2.9 S2: a version between two stated trains is unverified with a reason that names the train", () => {
  const got = verdict([sonic("SonicOS", ["7.3.3-7015", "9.1.0-9000"])], "8.0.1");
  assert.equal(got.status, "unverified");
  assert.match(got.reason, /train/);
});

test("U2.9 N1: two bounds that compare equal alone are one bound: not scoped, Gen6 is affected", () => {
  expectTable(
    [sonic("SonicOS", ["8.2.2-8015", "8.2.2-8015.0"])],
    [
      ["6.5.4", "affected"],
      ["8.2.3-8015", "not_listed"],
    ],
  );
});

test("U2.9 N2: a prefix collision makes the whole entry soft, including a third, unrelated bound", () => {
  expectTable(
    [sonic("SonicOS", ["2", "2.3", "3.1"], "unknown", "earlier")],
    [
      ["2.3.5", "unverified"], // inside the 3.1 bound, in train 2.3 above its bound
      ["2.3", "affected"],
      ["3.0.5", "affected"],
    ],
  );
});

test("U2.9 N3: statement order does not matter (Gen8 listed before Gen7)", () => {
  expectTable(
    [sonic("SonicOS", ["8.2.2-8015", "7.3.3-7015"])],
    [
      ["7.1.1-7058", "affected"],
      ["7.3.4-7013", "not_listed"],
      ["6.5.4", "unverified"],
    ],
  );
});

test("U2.9 N4: structured open-ended ranges ({version: '0', lessThanOrEqual}) are scoped like the prose form", () => {
  const structured: CnaAffected = {
    vendor: "SonicWall",
    product: "SonicOS",
    defaultStatus: "unknown",
    versions: GEN7_GEN8.map((b) => ({ version: "0", lessThanOrEqual: b, status: "affected" })),
  };
  expectTable(
    [structured],
    [
      ["7.1.1-7058", "affected"],
      ["7.3.4-7013", "not_listed"],
      ["6.5.4", "unverified"],
    ],
  );
});

// S1. Metamorphic: padding each bound independently with ".0" never changes a verdict.
const S1_BASES = ["1", "2", "2.0", "2.3", "2.3.5", "3", "3.1", "3.1.0", "8.2.2-8015", "8.2.2-8015.1"];
const S1_GRID = ["0.5", "1", "1.5", "2", "2.0.1", "2.2", "2.3", "2.3.0.5", "2.3.1", "2.3.5", "2.4", "3", "3.0.5", "3.1", "3.1.2", "4", "7.1.1", "8.2.2-8015", "8.2.2-8015.0.5", "8.2.3-8015", "9.0"];
test("U2.9 S1: property: padding SonicWall 'and older' bounds with .0, each on its own, never changes a verdict", async () => {
  await fc.assert(
    fc.property(
      fc.array(fc.tuple(fc.constantFrom(...S1_BASES), fc.integer({ min: 0, max: 2 })), { minLength: 2, maxLength: 4 }),
      fc.array(fc.integer({ min: 0, max: 2 }), { minLength: 4, maxLength: 4 }),
      fc.constantFrom("unknown", "unaffected", "affected"),
      (bounds, extra, ds) => {
        const plain = bounds.map(([b, p]) => b + ".0".repeat(p));
        const padded = bounds.map(([b, p], i) => b + ".0".repeat(p + extra[i]));
        assert.deepEqual(table([sonic("SonicOS", padded, ds)], S1_GRID), table([sonic("SonicOS", plain, ds)], S1_GRID), `${plain.join(" | ")} vs ${padded.join(" | ")}`);
      },
    ),
    { seed: 20261203, numRuns: 500 },
  );
});

// ---------------------------------------------------------------------------------------------
// R7. The 402 real records do not move (the pins themselves live in fixtures.test.ts and
// golden-verdicts.tsv; these check the premises that keep them still).

test("U2.9 R7: every real SonicWall entry has defaultStatus 'unknown'", () => {
  const defaults = new Set<string>();
  for (const f of fixtures) for (const e of f.affected) if (/sonicwall/i.test(e.vendor ?? "")) defaults.add(String(e.defaultStatus));
  assert.deepEqual([...defaults], ["unknown"]);
});

test("U2.9 R7: the sample watchlist's SonicWall versions keep their verdicts on the real two-statement records", () => {
  const got: string[] = [];
  const want: string[] = [];
  for (const id of GEN7_GEN8_RECORDS) {
    got.push(`${id}: 7.1.3-7015 -> ${verdict(record(id), "7.1.3-7015").status}`, `${id}: 7.3.4-7020 -> ${verdict(record(id), "7.3.4-7020").status}`);
    want.push(`${id}: 7.1.3-7015 -> affected`, `${id}: 7.3.4-7020 -> not_listed`);
  }
  for (const id of SMA_RECORDS) {
    got.push(`${id}: 12.5.0-03100 -> ${verdict(record(id), "12.5.0-03100").status}`);
    want.push(`${id}: 12.5.0-03100 -> not_listed`);
  }
  assert.deepEqual(got, want);
});

// ---------------------------------------------------------------------------------------------
// Review round 1 (adversarial review of the U2.9 build)

test("U2.9 review SF1: Gen7 + Gen8 statements, default affected: Gen6 and a between-train version are affected", () => {
  expectTable(
    [sonic("SonicOS", GEN7_GEN8, "affected")],
    [
      ["6.5.4", "affected"],
      ["7.1.1-7058", "affected"],
    ],
  );
  expectTable([sonic("SonicOS", ["7.3.3-7015", "9.1.0-9000"], "affected")], [["8.0.1", "affected"]]);
});

// D-24 was confirmed only on major (Gen7/Gen8) and major.minor (12.4/12.5) trains. A train that needs a
// third component (7.3.2 beside 7.3.3) is not a confirmed habit, so the entry is scoped soft.
test("U2.9 review SF2: trains below major.minor (7.3.2 beside 7.3.3) are scoped soft: a version the later statement covers is unverified", () => {
  expectTable(
    [sonic("SonicOS", ["7.3.2-7010", "7.3.3-7015"])],
    [
      ["7.3.2-7005", "affected"],
      ["7.3.2-7012", "unverified"], // above the 7.3.2 bound, inside "7.3.3-7015 and older"
      ["7.3.3-7015", "affected"],
      ["7.2.9", "unverified"],
      ["7.3.4", "not_listed"],
    ],
  );
});

test("U2.9 review SF2: one train below major.minor makes the whole entry soft", () => {
  expectTable(
    [sonic("SonicOS", ["7.3.2-7010", "7.3.3-7015", "8.2.2-8015"])],
    [
      ["7.3.2-7012", "unverified"],
      ["7.3.4", "unverified"], // inside the 8 bound, outside the 8 train
      ["8.1.0", "affected"],
    ],
  );
});

// "< 7.4.0" gives the train "7.4", yet no 7.4.x version is below 7.4.0: the statement could only push
// other versions out. The confirmed habit is "X and older" (inclusive), so an exclusive bound is soft.
const structuredLessThan = (bounds: string[]): CnaAffected => ({
  vendor: "SonicWall",
  product: "SonicOS",
  defaultStatus: "unknown",
  versions: bounds.map((b) => ({ version: "0", lessThan: b, status: "affected" })),
});

test("U2.9 review SF3: structured exclusive bounds (< 7.1.0, < 7.4.0) are scoped soft: 7.1.2 is not hidden", () => {
  expectTable(
    [structuredLessThan(["7.1.0", "7.4.0"])],
    [
      ["7.1.2", "unverified"],
      ["7.4.0", "not_listed"],
    ],
  );
});

test("U2.9 review SF3: structured exclusive bounds (< 8.0.0, < 9.0.0) are scoped soft: 8.4 is not hidden", () => {
  expectTable(
    [structuredLessThan(["8.0.0", "9.0.0"])],
    [
      ["8.4", "unverified"],
      ["9.0.0", "not_listed"],
    ],
  );
});

test("U2.9 review SF3: one exclusive bound beside an inclusive one makes the entry soft", () => {
  const mixed: CnaAffected = {
    vendor: "SonicWall",
    product: "SonicOS",
    defaultStatus: "unknown",
    versions: [
      { version: "0", lessThanOrEqual: "7.3.3-7015", status: "affected" },
      { version: "0", lessThan: "9.0.0", status: "affected" },
    ],
  };
  expectTable([mixed], [["7.3.4", "unverified"]]);
});

// ---------------------------------------------------------------------------------------------
// Review round 2

// Soft mode with default "affected" agrees with hard mode (round 1 SF1): read literally, the statement
// covers the version; read with train scoping, no statement matches it and the default covers it.
test("U2.9 review round 2 SF-A: soft-scoped entries with default affected: a version outside its statement's train is affected", () => {
  expectTable(
    [sonic("SonicOS", ["2", "2.3"], "affected")],
    [
      ["1.5", "affected"],
      ["2.2", "affected"],
    ],
  );
  expectTable(
    [sonic("SonicOS", ["7.3.2-7010", "7.3.3-7015"], "affected")],
    [
      ["7.3.2-7012", "affected"],
      ["7.2.9", "affected"],
    ],
  );
  expectTable([{ ...structuredLessThan(["7.1.0", "7.4.0"]), defaultStatus: "affected" }], [["7.1.2", "affected"]]);
  expectTable(
    [{ ...structuredLessThan(["8.0.0", "9.0.0"]), defaultStatus: "affected" }],
    [
      ["8.4", "affected"],
      ["6.5", "affected"],
    ],
  );
});

test("U2.9 review round 2 SF-A: soft-scoped entries with default unknown or unaffected stay unverified outside a train", () => {
  expectTable([sonic("SonicOS", ["2", "2.3"], "unaffected")], [["2.2", "unverified"]]);
  expectTable([{ ...structuredLessThan(["8.0.0", "9.0.0"]), defaultStatus: "unaffected" }], [["8.4", "unverified"]]);
});

// A bound at the start of its own train ("6", "6.0", "12.4") gives a train whose only covered version is
// the bound itself: hard mode would read "6 and older" as the 6.x train's last build and push 6.5.4 out of
// "7.3.3-7015 and older". The confirmed habit is a full build inside its train, so the entry is soft.
test("U2.9 review round 2 SF-B: a bound at the start of its own train makes the entry soft: the rest of that train is not hidden", () => {
  expectTable([sonic("SonicOS", ["6", "7.3.3-7015"])], [["6.5.4", "unverified"]]);
  expectTable([sonic("SonicOS", ["6.0", "7.3.3-7015"])], [["6.5.4", "unverified"]]);
  const structured: CnaAffected = {
    vendor: "SonicWall",
    product: "SonicOS",
    defaultStatus: "unknown",
    versions: ["6", "7.3.3-7015"].map((b) => ({ version: "0", lessThanOrEqual: b, status: "affected" })),
  };
  expectTable([structured], [["6.5.4", "unverified"]]);
  expectTable([sonic("SMA1000", ["12.4", "12.5.0-02952"])], [["12.4.3-03526", "unverified"]]);
  expectTable([sonic("SMA1000", ["12.4.0", "12.5.0-02952"])], [["12.4.3-03526", "unverified"]]);
});

test("U2.9 review round 2 SF-B: a full build bound inside its train stays hard (the confirmed habit)", () => {
  expectTable(
    [sonic("SonicOS", ["6.5.4.15", "7.3.3-7015"])],
    [
      ["6.5.4.16", "not_listed"],
      ["6.5.4.15", "affected"],
    ],
  );
});

// ---------------------------------------------------------------------------------------------
// Review round 3

// The confirmed habit (SNWLID-2026-0014, -0017) is a full build in every statement: 7.3.3-7015,
// 8.2.2-8015, 12.4.3-03526, 12.5.0-02952, four components each. A bound that is not a full build
// ("6.5", "7.3", "12.4", "6.5.4", "7.3.3") may mean the whole line, so hard mode could hide the rest of it.
// The entry is scoped hard only when every bound, trailing zeros dropped, has four components or more.
test("U2.9 review round 3 SF-C: a bound that is not a full build makes the entry soft, whatever train the other bound is in", () => {
  expectTable(
    [sonic("SonicOS", ["6.5", "7.3.3-7015"])],
    [
      ["6.5.4", "unverified"],
      ["6.5.5.1-6n", "unverified"],
    ],
  );
  expectTable([sonic("SonicOS", ["7.3", "8.2.2-8015"])], [["7.3.4", "unverified"]]);
  expectTable([sonic("SMA1000", ["12.4", "13.0.1-00100"])], [["12.4.3-03526", "unverified"]]);
  expectTable([sonic("SMA1000", ["12.4", "12.5.0-02952"])], [["12.4.3-03526", "unverified"]]);
  expectTable([sonic("SonicOS", ["6.5.4", "7.3.3-7015"])], [["6.5.4.15-117n", "unverified"]]);
  expectTable([sonic("SonicOS", ["7.3.3", "8.2.2-8015"])], [["7.3.3-7015", "unverified"]]);
});

// ---------------------------------------------------------------------------------------------
// Reason text says what the statement literally covers (owner 2026-12-05). Only the reason changes.

const noOddTrains = (reason: string): void => {
  assert.doesNotMatch(reason, /\.x\]/, reason);
  assert.doesNotMatch(reason, /\d\.x\b/, reason);
  assert.doesNotMatch(reason, /assumed/, reason);
};
const trainReason = (reason: string, quote: string, covers: string, soft = false): void => {
  assert.ok(reason.includes(`"${quote}"`), `quotes the vendor bound: ${reason}`);
  assert.ok(reason.includes(`literally covers ${covers}`), `says it literally covers ${covers}: ${reason}`);
  if (soft) {
    assert.doesNotMatch(reason, /did not state/, reason);
    assert.doesNotMatch(reason, /not full builds/);
    assert.match(reason, /we cannot tell which release train each statement covers/);
  } else {
    assert.match(reason, /one statement per release train/);
    assert.match(reason, /did not state this version's train/);
  }
  assert.ok(reason.includes("Check the advisory"), reason);
  noOddTrains(reason);
};

test("U2.9 reason: hard mode, below the lowest train: quotes the bound and says it literally covers the version", () => {
  const got = verdict([sonic("SonicOS", GEN7_GEN8)], "6.5.4");
  assert.equal(got.status, "unverified");
  trainReason(got.reason, "7.3.3-7015 and older versions", "6.5.4");
});

test("U2.9 reason: hard mode, between two trains: quotes the bound and says it literally covers the version", () => {
  const got = verdict([sonic("SonicOS", ["7.3.3-7015", "9.1.0-9000"])], "8.0.1");
  assert.equal(got.status, "unverified");
  trainReason(got.reason, "9.1.0-9000 and older versions", "8.0.1");
});

test("U2.9 reason: soft collision ('2' and '2.3', 2.2): quotes the bound and says it literally covers the version", () => {
  const got = verdict([sonic("SonicOS", ["2", "2.3"], "unknown", "earlier")], "2.2");
  assert.equal(got.status, "unverified");
  trainReason(got.reason, "2.3 and earlier versions", "2.2", true);
});

test("U2.9 review round 5 SF-1: soft reason does not claim the vendor did not state the train", () => {
  const cases: [string[], string][] = [
    [["7.3.3", "8.2.2-8015"], "7.3.3-7015"],
    [["2", "2.3"], "2.2"],
    [["7.3.2-7010", "7.3.3-7015"], "7.3.1-1"],
  ];
  for (const [bounds, installed] of cases) {
    const got = verdict([sonic("SonicOS", bounds)], installed);
    assert.equal(got.status, "unverified", `${bounds} ${installed}`);
    assert.doesNotMatch(got.reason, /did not state/, got.reason);
    // Round 6 SF-1: "not full builds" is false for deep and exclusive soft entries (7.3.2-7010 + 7.3.3-7015).
    assert.doesNotMatch(got.reason, /not full builds/, got.reason);
    assert.match(got.reason, /we cannot tell which release train each statement covers/, got.reason);
    noOddTrains(got.reason);
  }
});

test("U2.9 review round 5 SF-2: an affected reason shows no assumed train", () => {
  const a = verdict([sonic("SonicOS", ["7.3.2-7010", "7.3.3-7015"])], "7.3.3-1");
  assert.equal(a.status, "affected");
  noOddTrains(a.reason);
  const b = verdict([sonic("SonicOS", ["2", "2.3"], "unknown", "earlier")], "2.3");
  assert.equal(b.status, "affected");
  noOddTrains(b.reason);
});

test("U2.9 review round 5 SF-3: quoted vendor text is one clean line of at most 120 characters", () => {
  const entry = (first: string): CnaAffected => ({
    vendor: "SonicWall",
    product: "SonicOS",
    defaultStatus: "unknown",
    versions: [
      { version: first, status: "affected" },
      { version: "8.2.2-8015 and older versions", status: "affected" },
    ],
  });
  const bad = { test: (s: string) => Array.from(s).some((c) => (c.codePointAt(0) ?? 0) < 0x20 || ((c.codePointAt(0) ?? 0) >= 0x7f && (c.codePointAt(0) ?? 0) <= 0x9f)) };
  const got = verdict([entry("7.3.3-7015\r\n\r\n        and older versions")], "6.5.4");
  assert.equal(got.status, "unverified");
  assert.ok(!bad.test(got.reason), JSON.stringify(got.reason));
  assert.ok(got.reason.includes('"7.3.3-7015 and older versions"'), got.reason);
  const l = verdict([entry(`7.3.3-7015 (x\u001b[2J\u0007\t${"A".repeat(300)}) and older versions`)], "6.5.4");
  assert.equal(l.status, "unverified");
  assert.ok(!bad.test(l.reason), JSON.stringify(l.reason));
  const quoted = /says "([^"]*)"/.exec(l.reason)?.[1] ?? "";
  assert.ok(quoted.length > 0 && quoted.length <= 120, `${quoted.length}: ${l.reason}`);
  assert.ok(quoted.endsWith("…"), quoted);
});

test("U2.9 reason: structured bound is quoted too", () => {
  const structured: CnaAffected = {
    vendor: "SonicWall",
    product: "SonicOS",
    defaultStatus: "unknown",
    versions: GEN7_GEN8.map((b) => ({ version: "0", lessThanOrEqual: b, status: "affected" })),
  };
  const got = verdict([structured], "6.5.4");
  assert.equal(got.status, "unverified");
  assert.match(got.reason, /7\.3\.3-7015/);
  assert.ok(got.reason.includes("literally covers 6.5.4"), got.reason);
  noOddTrains(got.reason);
  // Review round 7 SF-1: the quote keeps the vendor's comparator.
  assert.ok(got.reason.includes('"<= 7.3.3-7015"'), got.reason);
  const lessThan: CnaAffected = { ...structured, versions: GEN7_GEN8.map((b) => ({ version: "0", lessThan: b, status: "affected" })) };
  const lt = verdict([lessThan], "6.5.4");
  assert.equal(lt.status, "unverified");
  assert.ok(lt.reason.includes('"< 7.3.3-7015"'), lt.reason);
});

test("U2.9 reason: default affected, off train: says the statement literally covers the version and the default is affected", () => {
  const soft = verdict([sonic("SonicOS", ["2", "2.3"], "affected")], "2.2");
  assert.equal(soft.status, "affected");
  assert.ok(soft.reason.includes("literally covers 2.2"), soft.reason);
  assert.match(soft.reason, /vendor default is affected/);
  assert.ok(soft.reason.includes('"2.3 and older versions"'), soft.reason);
  noOddTrains(soft.reason);
  const hard = verdict([sonic("SonicOS", GEN7_GEN8, "affected")], "6.5.4");
  assert.equal(hard.status, "affected");
  assert.ok(hard.reason.includes("literally covers 6.5.4"), hard.reason);
  assert.ok(hard.reason.includes('"7.3.3-7015 and older versions"'), hard.reason);
  noOddTrains(hard.reason);
});

// Review round 6 SF-2 and SF-3: one sanitiser for every piece of vendor text in a reason. It replaces
// control, format (bidi, zero-width), separator and lone surrogate characters with a space, turns `"`
// into `'`, collapses whitespace and caps at 120 code points without splitting a surrogate pair.
const UNSAFE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const offTrainEntry = (first: string): CnaAffected => ({
  vendor: "SonicWall",
  product: "SonicOS",
  defaultStatus: "unknown",
  versions: [
    { version: first, status: "affected" },
    { version: "8.2.2-8015 and older versions", status: "affected" },
  ],
});

test("U2.9 review round 6 SF-2: quoted vendor text has no bidi, zero-width or format characters", () => {
  const got = verdict([offTrainEntry("7.3.3-7015 (x‮​⁦﻿ y) and older versions")], "6.5.4");
  assert.equal(got.status, "unverified");
  assert.doesNotMatch(got.reason, UNSAFE, JSON.stringify(got.reason));
});

test("U2.9 review round 6 SF-2: a double quote in vendor text cannot close the quotation", () => {
  const got = verdict([offTrainEntry('7.3.3-7015 ("Gen7") and older versions')], "6.5.4");
  assert.equal(got.status, "unverified");
  assert.equal(got.reason.split('"').length - 1, 2, got.reason);
});

test("U2.9 review round 6 SF-3: the 120 cap counts code points and never splits a surrogate pair", () => {
  const got = verdict([offTrainEntry(`7.3.3-7015 (${"\u{1F600}".repeat(200)}) and older versions`)], "6.5.4");
  assert.equal(got.status, "unverified");
  assert.doesNotMatch(got.reason, LONE, JSON.stringify(got.reason));
  const quoted = /says "([^"]*)"/.exec(got.reason)?.[1] ?? "";
  assert.equal(Array.from(quoted).length, 120, quoted);
  assert.ok(quoted.endsWith("…"), quoted);
});

test("U2.9 review round 7 SF-2: a lone surrogate in vendor text does not reach the reason", () => {
  const got = verdict([offTrainEntry("7.3.3-7015 (x\uD83Dy\uDE00z) and older versions")], "6.5.4");
  assert.equal(got.status, "unverified");
  assert.ok(got.reason.includes("x y z"), got.reason);
  assert.doesNotMatch(got.reason, LONE, JSON.stringify(got.reason));
});

test("U2.9 review round 6 SF-3: describe() cleans the vendor's qualifier, value and unparsed text", () => {
  const dirty = `QuTS‮ "hero"\n​${"x".repeat(300)}`;
  const texts = [
    describe({ kind: "range", status: "affected", hi: "5.1", qualifier: dirty, parser: "t", raw: {} }),
    describe({ kind: "exact", status: "affected", value: dirty, parser: "t", raw: {} }),
    describe({ kind: "unparsed", status: "affected", parser: "t", raw: { version: dirty, upper: dirty } }),
    describe({ kind: "range", status: "affected", lo: dirty, hi: "5.1", parser: "t", raw: {} }),
    describe({ kind: "range", status: "affected", hi: dirty, parser: "t", raw: {} }),
    describe({ kind: "range", status: "affected", prefix: dirty, parser: "t", raw: {} }),
  ];
  for (const text of texts) {
    assert.doesNotMatch(text, UNSAFE, JSON.stringify(text));
    assert.doesNotMatch(text, /hero"/, text);
    assert.ok(!text.includes("x".repeat(120)), text);
  }
  assert.match(texts[2], /^unparsed "[^"]*"$/, texts[2]);
});
