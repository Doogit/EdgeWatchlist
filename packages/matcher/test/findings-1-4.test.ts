// U2.7a: expected behaviour for matcher findings 1 and 4 (docs/reviews/2026-12-03-u2-7-groundwork.md).
//
// Finding 1 (train prefix). A train ("7.0.x") holds every version whose leading components are the
// train's, with missing trailing components counted as zero, as compareVersions counts them. So:
//   + installed "7", "7.0" and "7.0.0" are all inside a "7.0.x" train.
//   + real record CVE-2026-50619 (QNAP Qsirch, 7.0.x .. < 7.0.3.0, default unaffected): "7" is affected.
//   - "7.1" and "8" stay outside a "7.0.x" train; "8" stays outside a "7.x" train.
//
// Finding 4 (installed string with no version). An installed value that, after the profile's clean,
// is empty or holds no digit cannot be matched to any version, so it is unverified whatever the
// vendor default, even when every rule is an exact version.
//   + "latest", "", "n/a", "  " and "unknown" against exact-only entries -> unverified, for a default
//     of unknown, absent, unaffected and affected.
//   + real record CVE-2026-126258 (Fortinet FortiOS, exact 8.0.0 and 7.6.7, default unaffected):
//     "latest" and "" -> unverified.
//   - a string with a digit that cannot be ordered still matches an exact rule by equality: Cisco
//     "9.3(7a)" against an exact "9.3(7a)" is affected; "9.3(7b)" keeps today's answer.
// Not pinned here: what a no-digit string gives against a rule of kind "all" (open question).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, VerdictStatus } from "../src/types.ts";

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

const verdictOf = (entries: CnaAffected[], version: string): VerdictStatus =>
  evaluate(entries.map(normalizeEntry), { version }).status;

// ---------------------------------------------------------------------------------------------
// Finding 1

test("finding 1: an installed version shorter than a train's prefix is inside the train ('7' in '7.0.x')", () => {
  const train = (v: string): CnaAffected => ({ vendor: "Fortinet", defaultStatus: "unaffected", versions: [{ version: v, status: "affected" }] });
  const seven0 = train("7.0.x");
  assert.equal(verdictOf([seven0], "7"), "affected", '"7" is "7.0", inside the 7.0.x train');
  assert.equal(verdictOf([seven0], "7.0"), "affected");
  assert.equal(verdictOf([seven0], "7.0.0"), "affected");
  assert.equal(verdictOf([train("7.0.0.x")], "7"), "affected", "two components shorter than the train");
  // negative: other trains stay out
  assert.equal(verdictOf([seven0], "7.1"), "not_affected", '"7.1" is outside the 7.0.x train');
  assert.equal(verdictOf([seven0], "8"), "not_affected", '"8" is outside the 7.0.x train');
  assert.equal(verdictOf([train("7.x")], "8"), "not_affected", '"8" is outside the 7.x train');
});

test("finding 1: real record CVE-2026-50619 (QNAP Qsirch 7.0.x .. < 7.0.3.0): installed '7' is affected", () => {
  const entries = record("CVE-2026-50619");
  assert.equal(verdictOf(entries, "7"), "affected", '"7" is "7.0", inside 7.0.x and below 7.0.3.0');
  assert.equal(verdictOf(entries, "7.0"), "affected");
  // negative
  assert.equal(verdictOf(entries, "7.1"), "not_affected");
  assert.equal(verdictOf(entries, "8"), "not_affected");
  assert.equal(verdictOf(entries, "7.0.3.0"), "not_affected");
});

// Review round 1: a train with a prefix and no lower bound (SonicWall hard scoping). Only zero padding
// puts a shorter version in a longer train: "7" is "7.0", which is in neither the 7.3 nor the 7.4 train.
// D-24 (U2.9): "7.0" is below the lowest stated train (7.3) and in no stated train, so it is unverified,
// not unmatched.
test("finding 1: a shorter installed version is not in a longer train that differs from its zero padding", () => {
  const sonic: CnaAffected = {
    vendor: "SonicWall",
    versions: ["7.3.3-7015", "7.4.1-7015"].map((h) => ({ version: `${h} and older versions`, status: "affected" })),
  };
  assert.equal(verdictOf([sonic], "7"), "unverified");
  assert.equal(verdictOf([sonic], "7.0"), "unverified");
  assert.equal(verdictOf([sonic], "7.3"), "affected");
});

// Review round 1: the one direction in which finding 1 lowers a verdict, pinned on purpose. The vendor
// says the 7.0 train is unaffected, and "7" is "7.0".
test("finding 1: an unaffected train holds the shorter spelling too ('7' in an unaffected '7.0.x')", () => {
  const entry: CnaAffected = { vendor: "Fortinet", defaultStatus: "affected", versions: [{ version: "7.0.x", status: "unaffected" }] };
  assert.equal(verdictOf([entry], "7"), "not_affected");
  assert.equal(verdictOf([entry], "7.0"), "not_affected");
  // negative: other trains keep the default
  assert.equal(verdictOf([entry], "7.1"), "affected");
  assert.equal(verdictOf([entry], "8"), "affected");
});

// ---------------------------------------------------------------------------------------------
// Finding 4

const NO_DIGIT = ["latest", "", "n/a", "  ", "unknown"];

test("finding 4: an installed string with no digit is unverified against exact-only rules, whatever the vendor default", () => {
  const got: string[] = [];
  const want: string[] = [];
  for (const vendor of ["Fortinet", "Example Networks"]) {
    for (const defaultStatus of ["unknown", undefined, "unaffected", "affected"]) {
      const entry: CnaAffected = {
        vendor,
        product: "Example Product",
        defaultStatus,
        versions: [
          { version: "7.4.8", status: "affected" },
          { version: "7.2.1", status: "affected" },
        ],
      };
      assert.ok(normalizeEntry(entry).rules.every((r) => r.kind === "exact"), "the entry is exact-only");
      for (const v of NO_DIGIT) {
        const label = `${vendor} default=${defaultStatus} installed=${JSON.stringify(v)}`;
        got.push(`${label} -> ${verdictOf([entry], v)}`);
        want.push(`${label} -> unverified`);
      }
    }
  }
  assert.deepEqual(got, want);
});

test("finding 4: real record CVE-2026-126258 (FortiOS, exact 8.0.0 and 7.6.7, default unaffected): 'latest' and '' are unverified", () => {
  const entries = record("CVE-2026-126258");
  assert.deepEqual(
    ["latest", ""].map((v) => `${JSON.stringify(v)} -> ${verdictOf(entries, v)}`),
    ['"latest" -> unverified', '"" -> unverified'],
  );
  // negative: real versions still match by equality or fall to the default
  assert.equal(verdictOf(entries, "8.0.0"), "affected");
  assert.equal(verdictOf(entries, "7.6.6"), "not_affected");
  // negative: a digit-bearing string that cannot be ordered still matches an exact rule by equality
  const cisco: CnaAffected = { vendor: "Cisco", product: "Example Product", versions: [{ version: "9.3(7a)", status: "affected" }] };
  assert.equal(verdictOf([cisco], "9.3(7a)"), "affected");
  assert.equal(verdictOf([cisco], "9.3(7b)"), "not_listed", "today's answer, pinned");
});

// Review round 2: the digit may come after a word. Cisco lists exact versions such as "RoomOS 11.5.4.6".
test("finding 4: an installed string that starts with a word and holds a digit still matches an exact rule", () => {
  const cisco: CnaAffected = { vendor: "Cisco", product: "Example Product", versions: [{ version: "RoomOS 11.5.4.6", status: "affected" }] };
  assert.equal(verdictOf([cisco], "RoomOS 11.5.4.6"), "affected");
  // negative: another version is not matched, and a string with no digit is unverified
  assert.equal(verdictOf([cisco], "RoomOS 11.5.4.7"), "not_listed");
  assert.equal(verdictOf([cisco], "RoomOS"), "unverified");
});

// Review round 1: pfSense's clean turns "-RELEASE-p3" into "", so the raw string holds a digit and
// the cleaned value does not.
test("finding 4: the no-digit check runs on the profile-cleaned value", () => {
  const netgate: CnaAffected = { vendor: "Netgate", product: "pfSense", defaultStatus: "unaffected", versions: [{ version: "2.7.2", status: "affected" }] };
  assert.equal(verdictOf([netgate], "-RELEASE-p3"), "unverified");
  // negative: a real version still gets its answer
  assert.equal(verdictOf([netgate], "2.7.2-RELEASE"), "affected");
  assert.equal(verdictOf([netgate], "2.7.1"), "not_affected");
});
