// U2.10e pre-push adversary of review r11: an exact NV8 cannot order names its release by equality, so an
// installed version that is that release plus something NV8 does not read (a QNAP build, a SonicWall letter
// suffix) is neither in nor out of it: unverified, never not_affected or not_listed (rule 2), and never clearer
// than NV7.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected } from "../src/types.ts";
import { compare, type DiffRecord } from "./nv7-diff.ts";

const ANY = "^.+$";
const record = (vendor: string, product: string, versions: CnaAffected["versions"], defaultStatus?: string): DiffRecord => ({
  entries: [{ vendor, product, ...(defaultStatus ? { defaultStatus } : {}), versions }],
  filedByVendor: true,
  partialList: false,
});
const verdict = (r: DiffRecord, version: string) =>
  evaluate(
    r.entries.map((e) => normalizeEntry(e, r)),
    { version, versionPattern: ANY },
  ).status;
const violations = (r: DiffRecord) => compare(r).violations.map((v) => `${v.version}: ${v.nv7.status} -> ${v.nv8.status}`);

const QNAP = "QNAP Systems Inc.";
const SONICWALL = "SonicWall";

// [name, record, installed version]
const CASES: [string, DiffRecord, string][] = [
  // M1: QNAP, an exact with words NV8 cannot order, installed as that release with a build.
  ["QNAP exact '5.2.0.2737 beta', default unaffected", record(QNAP, "QTS", [{ version: "5.2.0.2737 beta", status: "affected" }], "unaffected"), "5.2.0.2737 beta build 20240101"],
  ["QNAP exact '5.2.0.2737 beta', no default", record(QNAP, "QTS", [{ version: "5.2.0.2737 beta", status: "affected" }]), "5.2.0.2737 beta build 20240101"],
  // Fuzz seeds 700205 and 700390: a build with a dot is not read as a build, so the exact is unorderable.
  [
    "QNAP exact '5.1.8.2823 build 20240712.1', no default (seed 700205)",
    record(QNAP, "QTS", [{ version: "5.1.8.2823 build 20240712.1", status: "affected", versionType: "custom" }], "nonsense"),
    "5.1.8.2823 build 20240712.1 build 20240101",
  ],
  [
    "QNAP unknown exact '5.1.8.2823 build 20240712.1', default unaffected (seed 700390)",
    record(
      QNAP,
      "QTS",
      [
        { version: "5.1.8.2823 build 20240712.1", status: "unknown", versionType: "custom" },
        { version: "5.1", status: "unknown", versionType: "custom" },
      ],
      "unaffected",
    ),
    "5.1.8.2823 build 20240712.1 build 20240101",
  ],
  // M2: SonicWall, an exact NV8 cannot order, installed with letters the clean keeps.
  ["SonicWall exact '7.0.1-R5035', installed 'v'", record(SONICWALL, "SonicOS", [{ version: "7.0.1-R5035", status: "affected" }], "unaffected"), "7.0.1-R5035v"],
  [
    "SonicWall unknown exact '7.0.1-5035 Gen7', installed 'zz' (seed 700007)",
    record(
      SONICWALL,
      "SonicOS",
      [
        { version: "7.0.1-5035 Gen7", status: "unknown", versionType: "custom" },
        { version: "7.0a", status: "unknown", versionType: "custom" },
      ],
      "nonsense",
    ),
    "7.0.1-5035 Gen7zz",
  ],
  [
    "SonicWall affected exact '7.0.1-5035 Gen7', installed 'zz' (seed 700382)",
    record(SONICWALL, "SonicOS", [{ version: "7.0.1-5035 Gen7", status: "affected", versionType: "custom" }], "unknown"),
    "7.0.1-5035 Gen7zz",
  ],
  [
    "SonicWall unknown exact '7.0.1-5x1', installed 'zz' (seed 700090)",
    record(SONICWALL, "SonicOS", [{ version: "7.0.1-5x1", status: "unknown", versionType: "custom" }], "unaffected"),
    "7.0.1-5x1zz",
  ],
  ["SonicWall exact '7.0.1-5x1', installed 'v'", record(SONICWALL, "SonicOS", [{ version: "7.0.1-5x1", status: "affected" }], "unaffected"), "7.0.1-5x1v"],
  [
    "SonicWall exact '7.0.1-5035-R1234', installed 'zz' (seed 700223)",
    record(SONICWALL, "SonicOS", [{ version: "7.0.1-5035-R1234", status: "affected", versionType: "custom" }], "nonsense"),
    "7.0.1-5035-R1234zz",
  ],
];

for (const [name, r, version] of CASES) {
  test(`(-) adversary r11: ${name}: ${version} is unverified, and no NV8 verdict is clearer than NV7's`, () => {
    assert.equal(verdict(r, version), "unverified");
    assert.deepEqual(violations(r), []);
  });
}

test("(+) adversary r11: the listed release itself, spelled as listed, is still decided by the exact", () => {
  assert.equal(verdict(record(QNAP, "QTS", [{ version: "5.2.0.2737 beta", status: "affected" }], "unaffected"), "5.2.0.2737 beta"), "affected");
  assert.equal(verdict(record(SONICWALL, "SonicOS", [{ version: "7.0.1-R5035", status: "affected" }], "unaffected"), "7.0.1-R5035"), "affected");
  // Another release with a build, or other letters on another release, is not the listed one: the default decides.
  assert.equal(verdict(record(QNAP, "QTS", [{ version: "5.2.0.2737 beta", status: "affected" }], "unaffected"), "5.2.0.2738 beta build 20240101"), "not_affected");
  assert.equal(verdict(record(SONICWALL, "SonicOS", [{ version: "7.0.1-R5035", status: "affected" }], "unaffected"), "7.0.1-R5036v"), "not_affected");
});

test("(-) adversary r11 S1: an installed QNAP version with a bracket is unverified, even against an unaffected exact of the same spelling", () => {
  // "5.7.2 (beta)" is not a dated spelling, so the statement is read as an exact; the installed text is not read.
  const r = record(
    QNAP,
    "Qsync Central",
    [
      { version: "5.7.2 (beta)", status: "unaffected" },
      { version: "4.2.6", status: "affected" },
    ],
    "affected",
  );
  assert.equal(verdict(r, "5.7.2 (beta)"), "unverified");
  // (+) A plain installed version is read: not the unaffected one, so the default decides.
  assert.equal(verdict(r, "5.7.2"), "affected");
});
