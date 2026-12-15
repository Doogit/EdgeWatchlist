// U2.10e differential check, NV7 vs NV8 (rule 2: never not_affected or not_listed by mistake).
// For every generated (record, installed version): where NV7 (fixtures/nv7-matcher, origin/main at NORMALIZER_VERSION
// "7") says unverified or affected, NV8 (src/) must not say not_affected or not_listed. Records combine the real
// spellings of each vendor profile (QNAP builds, SonicWall placeholders and suffixes, pfSense -pN, IOS XR
// maintenance releases, single points, wildcards, reversed ranges), with every default, filer and partial-list
// flag; installed versions are each value the record names and its neighbours (see nv7-diff.ts). The only
// allowed moves are the checked QTS build-order shape (checkedQtsMove). Seeds are fixed, so a run is deterministic.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { CnaAffected } from "../src/types.ts";
import { compare, type DiffRecord, prng, randomRecord, type Violation } from "./nv7-diff.ts";

const SEEDS = [20261214, 7, 88];
const RECORDS_PER_SEED = 600;

const report = (violations: Violation[]): string => {
  const groups = new Map<string, Violation[]>();
  for (const v of violations) groups.set(v.shape, [...(groups.get(v.shape) ?? []), v]);
  return [...groups]
    .map(([shape, vs]) => {
      const ex = vs.reduce((a, b) => (JSON.stringify(b.record).length < JSON.stringify(a.record).length ? b : a));
      return `${vs.length} x ${shape}\n    installed ${JSON.stringify(ex.version)}: NV7 ${ex.nv7.status} (${ex.nv7.reason}), NV8 ${ex.nv8.status} (${ex.nv8.reason})\n    record ${JSON.stringify(ex.record)}`;
    })
    .join("\n");
};

const check = (records: DiffRecord[]) => {
  const violations = records.flatMap((r) => compare(r).violations);
  assert.equal(violations.length, 0, `NV8 is clearer than NV7 in ${violations.length} pairs:\n${report(violations)}`);
};

for (const seed of SEEDS) {
  test(`(+) seed ${seed}: no NV8 verdict is clearer than NV7's on ${RECORDS_PER_SEED} generated records`, () => {
    const r = prng(seed);
    check(Array.from({ length: RECORDS_PER_SEED }, () => randomRecord(r)));
  });
}

const rec = (entries: CnaAffected[], filedByVendor = true, partialList = false): DiffRecord => ({ entries, filedByVendor, partialList });
const qts = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "QNAP Systems Inc.",
  product: "QTS",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const sonic = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "SonicWall",
  product: "SonicOS",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const xr = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "Cisco",
  product: "Cisco IOS XR Software",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});

// Hand-picked shapes: each U2.10e item, the shapes past review rounds found, and the three causes the seeds found
// at 78c09f9 (A: an unaffected rule outranks an affected rule NV8 cannot read or compare; B: a SonicWall unread
// suffix against an exact with its own suffix; C: an unaffected statement NV8 now ignores takes NV7's guard with it).
const HAND: [string, DiffRecord][] = [
  [
    "CVE-2023-39300 #1 QTS shape (allowed: build order)",
    rec([qts([{ version: "4.2.6", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }], "unaffected")]),
  ],
  [
    "CVE-2023-50358 #1 QTS shape (allowed: build order)",
    rec([qts([{ version: "4.2.x", status: "affected", lessThan: "4.2.6 build 20240131", versionType: "custom" }], "unaffected")]),
  ],
  [
    "CVE-2024-42028 single point, non-vendor",
    rec([{ vendor: "Ubiquiti Inc", product: "UniFi Network Application", defaultStatus: "unaffected", versions: [{ version: "8.4.62", status: "affected", lessThanOrEqual: "8.4.62", versionType: "custom" }] }], false),
  ],
  ["QNAP two-part value with a build", rec([qts([{ version: "5.2 build 20240808", status: "affected" }], "unaffected")])],
  ["QNAP reversed range by build", rec([qts([{ version: "5.1.8.2823 build 20240712", status: "affected", lessThan: "5.1.8.2823 build 20240601", versionType: "custom" }])])],
  ["SonicWall x-run placeholder", rec([sonic([{ version: "7.0.1-5xxx", status: "affected" }, { version: "7.0.1-5035", status: "affected" }])])],
  ["B: SonicWall unread letter suffix against an exact (installed 6.5.4.4-44vn)", rec([sonic([{ version: "6.5.4.4-44v", status: "affected" }], "unaffected")])],
  ["IOS XR maintenance release in an exact list", rec([xr([{ version: "7.3.1", status: "affected" }, { version: "7.3.3", status: "affected" }])])],
  ["pfSense lossy single point", rec([{ vendor: "Netgate", product: "pfSense", versions: [{ version: "2.7.2-RELEASE", status: "affected", lessThanOrEqual: "2.7.2-RELEASE-p1", versionType: "custom" }] }])],
  [
    "A: QNAP exact with another build outranked by an unaffected train",
    rec([qts([{ version: "h5.x", status: "unaffected" }, { version: "5.1.7.2770 build 20240520", status: "affected" }], "affected")]),
  ],
  [
    "A: SonicWall placeholder bound outranked by an unaffected train",
    rec([sonic([{ version: "6.5.4.4-44sv", status: "affected", lessThan: "7.0.1-5XXX", versionType: "custom" }, { version: "7.0.x", status: "unaffected" }], "affected")]),
  ],
  ["B: SonicWall exact with its own suffix, installed adds a letter", rec([sonic([{ version: "7.0.1-5zz", status: "affected" }], "unknown")])],
  ["C: IOS XR unaffected single point drops the maintenance band", rec([xr([{ version: "7.3.1", status: "unaffected", lessThanOrEqual: "7.3.1", versionType: "custom" }], "unknown")])],
];

for (const [name, r] of HAND) {
  test(`(+) hand-picked: ${name}: no NV8 verdict is clearer than NV7's`, () => check([r]));
}

test("(-) the checked QTS moves are allowed, and they are real moves", () => {
  // CVE-2023-39300 #1: NV7 read "4.2.6 .. < 4.2.6 build 20240618" as empty (unverified); NV8 orders the build.
  const r = HAND[0][1];
  const res = compare(r, ["4.2.6 build 20240301", "4.2.6 build 20240618"]);
  assert.equal(res.violations.length, 0);
  assert.equal(res.allowed, 1, "4.2.6 build 20240618: NV7 unverified, NV8 not_affected, allowed as build order");
});
