// U2.10e differential check, NV7 vs NV8 (rule 2: never not_affected or not_listed by mistake).
// For every generated (record, installed version): where NV7 (fixtures/nv7-matcher, origin/main at NORMALIZER_VERSION
// "7") says unverified or affected, NV8 (src/) must not say not_affected or not_listed. Records combine the real
// spellings of each vendor profile (QNAP builds, SonicWall placeholders and suffixes, pfSense -pN, IOS XR
// maintenance releases, single points, wildcards, reversed ranges), with every default, filer and partial-list
// flag; installed versions are each value the record names and its neighbours (see nv7-diff.ts). The only
// allowed moves are the checked QNAP shapes (checkedQtsMove). Seeds are fixed, so a run is deterministic; a failure
// names its seed. 33 seeds of 400 records (13,200 records, about 900,000 pairs) take about 50 s on one core.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { CnaAffected } from "../src/types.ts";
import {
  catchAllMissing,
  causedOnlyBy,
  checkedQtsMove,
  compare,
  dateBuildOf,
  datedEquivalence,
  datedStandIn,
  type DiffRecord,
  prng,
  randomRecord,
  respell,
  type Violation,
} from "./nv7-diff.ts";
import { evaluate as e7 } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as n7 } from "./fixtures/nv7-matcher/normalize.ts";
import { evaluate as e8 } from "../src/evaluate.ts";
import { normalizeEntry as n8 } from "../src/normalize.ts";

// The last eight are fresh seeds that found the dated-statement moves (QNAP "X_YYYYMMDD" against an installed build,
// and dated affected or unknown statements), each checked by hand.
const SEEDS = [20261214, 7, 88, ...Array.from({ length: 30 }, (_, i) => 1000 + i), 7000, 7014, 7035, 7042, 7057, 11013, 11018, 13004];
const RECORDS_PER_SEED = 400;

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

const check = (records: DiffRecord[], where = "hand-picked") => {
  const violations = records.flatMap((r) => compare(r).violations);
  assert.equal(violations.length, 0, `${where}: NV8 is clearer than NV7 in ${violations.length} pairs:\n${report(violations)}`);
};

for (const seed of SEEDS) {
  test(`(+) seed ${seed}: no NV8 verdict is clearer than NV7's on ${RECORDS_PER_SEED} generated records`, () => {
    const r = prng(seed);
    check(
      Array.from({ length: RECORDS_PER_SEED }, () => randomRecord(r)),
      `seed ${seed}`,
    );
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
  // The r10 adversary's findings.
  ["M1: QNAP non-vendor, only an unaffected '_N' exact", rec([qts([{ version: "5.1.8.2823_1", status: "unaffected" }], "unaffected")], false)],
  ["M1: QNAP non-vendor, only an unaffected '_N' exact, no default", rec([qts([{ version: "5.1.8.2823_1", status: "unaffected" }])], false)],
  ["M1: SonicWall non-vendor, only an unaffected placeholder", rec([sonic([{ version: "7.0.1-5xxx", status: "unaffected" }], "unaffected")], false)],
  [
    "M1: SonicWall non-vendor, an unaffected placeholder beside an unparsed unaffected range",
    rec([sonic([{ version: "7.0.1-5xxx", status: "unaffected" }, { version: "6.5.4.4-44n", status: "unaffected", lessThan: "6.5.4.4-44", versionType: "custom" }])], false),
  ],
  [
    "M1: QNAP partial list, second entry only an unaffected '_N' exact",
    rec(
      [
        qts(
          [
            { version: "0", status: "unaffected", lessThan: "h5.1.0.2424", versionType: "custom" },
            { version: "5.1.7.2770 build 20240520", status: "affected", lessThan: "h5.x", versionType: "custom" },
          ],
          "unknown",
        ),
        qts([{ version: "5.1.8.2823_1", status: "unaffected" }], "unaffected"),
      ],
      true,
      true,
    ),
  ],
  [
    "M1 beside the CVE-2023-39300 shape (the allow-list must not hide it)",
    rec([qts([{ version: "4.2.6", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }], "unaffected"), qts([{ version: "5.1.8.2823_1", status: "unaffected" }], "unaffected")], false),
  ],
  ["S2: SonicWall two-part value with a letter the clean keeps", rec([sonic([{ version: "7.0a", status: "affected" }], "unaffected")])],
  // The r10 adversary 2's S-A: a QNAP range of builds of one release, with no other statement, needs the D-26
  // catch-all like an exact (NV7 read it as empty, so unverified everywhere).
  ["S-A: QNAP non-vendor 'X .. < X build N'", rec([qts([{ version: "4.2.6", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }])], false)],
  [
    "S-A: QNAP non-vendor 'X build A .. < X build B'",
    rec([qts([{ version: "4.2.6 build 20240101", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }])], false),
  ],
  ["S-A: QNAP partial list 'X .. < X build N'", rec([qts([{ version: "4.2.6", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }])], true, true)],
  [
    "S-A: seed 9004, QNAP non-vendor build exact beside an unaffected '5.1.0 .. < 5.1 build N'",
    rec([qts([{ version: "5.1 build 20240101", status: "affected" }, { version: "5.1.0", status: "unaffected", lessThan: "5.1 build 20240101", versionType: "custom" }])], false),
  ],
  // The r10 adversary 2's S-B: correct moves the gate must allow (each checked by hand).
  // Seed 5006 (also 5001, 5017): the only statement is unaffected '4.4.0.16_20240819 ( 2024/08/19 ) .. <= 4.4.0.17'.
  // An installed 4.4.0.16 with no build date cannot be placed against a lower bound of 4.4.0.16 with one, so the
  // unaffected statement clears nothing and the record names no other version: not_listed is right (NV7 counted
  // the date as a fifth part and called 4.4.0.16 less precise than the bound).
  [
    "S-B: seed 5006, unaffected range with a dated lower bound",
    rec([qts([{ version: "4.4.0.16_20240819 ( 2024/08/19 )", status: "unaffected", lessThanOrEqual: "4.4.0.17", versionType: "custom" }])], true, true),
  ],
  // Seed 5017: the same dated range beside an affected 4.2.6 under default unaffected: 4.4.0.16 is outside every
  // affected statement, so the default (unaffected) decides: not_affected is right.
  [
    "S-B: seed 5017, dated lower bound beside an affected exact, default unaffected",
    rec([
      qts([{ version: "4.2.6", status: "affected" }, { version: "4.4.0.16_20240819", status: "unaffected", lessThanOrEqual: "4.4.0.17", versionType: "custom" }], "unaffected"),
      qts([{ version: "h5.1.0", status: "unaffected", lessThanOrEqual: "h5.1.0", versionType: "custom" }], "unaffected"),
    ]),
  ],
  // Seed 5025: an unaffected exact '4.4.0.16' with no build stands for every build of 4.4.0.16, so an installed
  // '4.4.0.16_20240819' is unaffected under default affected; NV7 read the date as a fifth part and missed the exact.
  [
    "S-B: seed 5025, unaffected exact with no build against an installed dated build",
    rec([qts([{ version: "4.4.0.16_20240819", status: "unaffected", lessThanOrEqual: "4.2.6", versionType: "custom" }, { version: "4.4.0.16", status: "unaffected" }], "affected")]),
  ],
  // Seed 5025: a partial list under default unaffected with only unaffected statements names nothing affected and is
  // no exact list (no catch-all): every version is unaffected, so not_affected for 5.1.8.2823 is right (NV7 counted
  // the date in '5.x .. < 5.1.8.2823_20240712' as a fifth part).
  [
    "S-B: seed 5025, partial list with only unaffected statements, default unaffected",
    rec(
      [
        qts(
          [
            { version: "5.x", status: "unaffected", lessThan: "5.1.8.2823_20240712", versionType: "custom" },
            { version: "0", status: "unaffected", lessThan: "5.1.8.2823 build 20240712", versionType: "custom" },
          ],
          "unaffected",
        ),
      ],
      true,
      true,
    ),
  ],
  // Dated statements against an installed build, and dated affected or unknown statements (fresh seeds; each checked
  // by hand). NV7 read "X_YYYYMMDD" as a fifth version part and an installed "X build B" as less precise than it.
  // Seed 7014: the only statement is unaffected '5.1.8.2823 .. <= 5.1.8.2823_20240712', default unaffected: every
  // version is unaffected, so not_affected for '5.1.8.2823 build 20240101' is right.
  [
    "seed 7014: unaffected range to a dated build, default unaffected, installed build",
    rec([qts([{ version: "5.1.8.2823", status: "unaffected", lessThanOrEqual: "5.1.8.2823_20240712", versionType: "custom" }], "unaffected")]),
  ],
  // Seed 11013: non-vendor, default unaffected, affected '0 .. < 5.1.8.2823' and the unaffected dated point of build
  // 20240712: '5.1.8.2823 build 20240101' is past the affected range and another build than the point: not_affected.
  [
    "seed 11013: affected range below X beside an unaffected dated point, non-vendor",
    rec(
      [
        qts(
          [
            { version: "0", status: "affected", lessThan: "5.1.8.2823", versionType: "custom" },
            { version: "5.1.8.2823_20240712", status: "unaffected", lessThanOrEqual: "5.1.8.2823_20240712", versionType: "custom" },
          ],
          "unaffected",
        ),
      ],
      false,
    ),
  ],
  // Seed 7000: as 11013 with an unknown '0 .. < 4.4.0.16' and the bracketed dated point of 4.4.0.16: not_affected.
  [
    "seed 7000: unknown range below X beside an unaffected bracketed dated point, non-vendor",
    rec(
      [
        qts(
          [
            { version: "4.4.0.16_20240819 ( 2024/08/19 )", status: "unaffected", lessThanOrEqual: "4.4.0.16_20240819", versionType: "custom" },
            { version: "0", status: "unknown", lessThan: "4.4.0.16", versionType: "custom" },
          ],
          "unaffected",
        ),
      ],
      false,
    ),
  ],
  // Seed 7042: non-vendor, no usable default; '5.1' unknown, the train 'h5.x' affected (so not exact-only, no D-26
  // catch-all) and unaffected '4.4.0.16 .. <= 4.4.0.16_20240819': '4.4.0.16 build 20240101' is named by no affected or
  // unknown statement: not_listed.
  [
    "seed 7042: unaffected range to a dated build beside a train, non-vendor",
    rec(
      [
        qts(
          [
            { version: "5.1", status: "unknown" },
            { version: "h5.x", status: "affected" },
            { version: "4.4.0.16", status: "unaffected", lessThanOrEqual: "4.4.0.16_20240819", versionType: "custom" },
          ],
          "unknown",
        ),
      ],
      false,
    ),
  ],
  // Seed 7057: vendor, default unaffected; unknown '4.4.0.16 .. <= 5.1.8.2823 build 20240712', unaffected '0 .. <
  // 5.1.8.2823' and the unaffected dated point of 4.4.0.16: NV7 and NV8 both give not_affected without the dated point
  // (the listed unaffected range outranks the overlapping unknown one), and the point names another build.
  [
    "seed 7057: unaffected dated point beside an unaffected range over an unknown one",
    rec([
      qts(
        [
          { version: "4.4.0.16", status: "unknown", lessThanOrEqual: "5.1.8.2823 build 20240712", versionType: "custom" },
          { version: "0", status: "unaffected", lessThan: "5.1.8.2823", versionType: "custom" },
          { version: "4.4.0.16_20240819 ( 2024/08/19 )", status: "unaffected", lessThanOrEqual: "4.4.0.16_20240819 ( 2024/08/19 )", versionType: "custom" },
        ],
        "unaffected",
      ),
    ]),
  ],
  // Seed 7035: vendor, an unknown point of build 20240712 of 5.1.8.2823 (written once dated, once with ' build'), and
  // an unaffected reversed range NV8 cannot read (ignored): a later release, '6.1.8.2823_20240712', is outside the only
  // statement: not_listed, as after any vendor point.
  [
    "seed 7035: unknown dated point, later release installed",
    rec([
      qts(
        [
          { version: "5.1.8.2823_20240712", status: "unknown", lessThanOrEqual: "5.1.8.2823 build 20240712", versionType: "custom" },
          { version: "h5.x", status: "unaffected", lessThanOrEqual: "4.2.6 build 20240618", versionType: "custom" },
        ],
        "unknown",
      ),
    ]),
  ],
  // Seed 13004: the same unknown dated point beside other statements of the second entry; '5.4.0.16' is above 5.1.8.2823
  // and above every affected or unknown statement: not_listed.
  [
    "seed 13004: unknown dated point among other statements, later release installed",
    rec([
      qts([{ version: "5.1.x", status: "affected", lessThan: "5.1.x", versionType: "custom" }]),
      qts(
        [
          { version: "0", status: "unknown", lessThan: "4.2.6 build 20240618", versionType: "custom" },
          { version: "4.4.0.16", status: "affected", lessThanOrEqual: "5.2 build 20240808", versionType: "custom" },
          { version: "4.2.6", status: "unaffected" },
          { version: "5.1.8.2823_20240712", status: "unknown", lessThanOrEqual: "5.1.8.2823 build 20240712", versionType: "custom" },
        ],
        "unaffected",
      ),
    ]),
  ],
];

for (const [name, r] of HAND) {
  test(`(+) hand-picked: ${name}: no NV8 verdict is clearer than NV7's`, () => check([r]));
}

test("(-) r10 adversary 2 S-A: the gate does not allow a not_listed where NV7 reading the range as an exact gives the D-26 catch-all", () => {
  // Gate only: other releases, which the stand-in exact leaves to NV7's catch-all, whatever NV8 says. (A build of the
  // same release is left to catchAllMissing, which compares with NV8's rules.)
  for (const name of ["S-A: QNAP non-vendor 'X .. < X build N'", "S-A: QNAP non-vendor 'X build A", "S-A: QNAP partial list", "S-A: seed 9004"]) {
    const r = HAND.find(([n]) => n.startsWith(name))?.[1] as DiffRecord;
    const vendorOnly = rec(r.entries, true, false);
    for (const v of ["5.0.1", "6.1"]) {
      const nv7 = nv7Of(r, v);
      assert.equal(nv7.status, "unverified", `${name} ${v}`);
      assert.equal(checkedQtsMove(r, v, nv7), false, `${name} ${v}`);
    }
    // Negative: the same statements vendor-filed on a full-list product get no catch-all from NV7 either: the
    // move to not_listed for another release is the record's and stays allowed.
    if (!name.startsWith("S-A: seed")) assert.equal(checkedQtsMove(vendorOnly, "5.0.1", nv7Of(vendorOnly, "5.0.1")), true, name);
  }
});

test("(-) r10 adversary 2 S-B: the four correct moves are real moves, and allowed", () => {
  const cases: [string, string, string, string][] = [
    ["S-B: seed 5006", "4.4.0.16", "unverified", "not_listed"],
    ["S-B: seed 5017", "4.4.0.16", "unverified", "not_affected"],
    ["S-B: seed 5025, unaffected exact", "4.4.0.16_20240819", "affected", "not_affected"],
    ["S-B: seed 5025, partial list", "5.1.8.2823", "unverified", "not_affected"],
  ];
  for (const [prefix, v, s7, s8] of cases) {
    const r = HAND.find(([name]) => name.startsWith(prefix))?.[1] as DiffRecord;
    assert.equal(nv7Of(r, v).status, s7, prefix);
    assert.equal(nv8Of(r, v).status, s8, prefix);
    const res = compare(r, [v]);
    assert.equal(res.violations.length, 0, prefix);
    assert.equal(res.allowed, 1, prefix);
  }
});

test("(-) the checked QTS moves are allowed, and they are real moves", () => {
  // CVE-2023-39300 #1: NV7 read "4.2.6 .. < 4.2.6 build 20240618" as empty (unverified); NV8 orders the build.
  const r = HAND[0][1];
  const res = compare(r, ["4.2.6 build 20240301", "4.2.6 build 20240618"]);
  assert.equal(res.violations.length, 0);
  assert.equal(res.allowed, 1, "4.2.6 build 20240618: NV7 unverified, NV8 not_affected, allowed as build order");
});

const nv7Of = (r: DiffRecord, version: string) =>
  e7(
    r.entries.map((e) => n7(e, r)),
    { version, versionPattern: "^.+$" },
  );
const nv8Of = (r: DiffRecord, version: string) =>
  e8(
    r.entries.map((e) => n8(e, r)),
    { version, versionPattern: "^.+$" },
  );

test("(-) r10 adversary S1: the empty-statement clause allows only moves that statement causes", () => {
  // Entry 1 is the CVE-2023-39300 shape (NV7 unverified for every version); entry 2 alone makes NV7 unverified too
  // (non-vendor, exact-only). A clear NV8 verdict for 5.2.0.2850 would come from entry 2, so it is not allowed.
  const r = HAND.find(([name]) => name.startsWith("M1 beside"))?.[1] as DiffRecord;
  for (const v of ["5.2.0.2850", "4.5.4.1000"]) {
    const nv7 = nv7Of(r, v);
    assert.equal(nv7.status, "unverified", v);
    assert.equal(checkedQtsMove(r, v, nv7), false, v);
  }
  // With entry 1 alone, vendor-filed (as CVE-2023-39300 is), the same versions are its moves, and allowed. Non-vendor,
  // entry 1 alone needs the D-26 catch-all (r10 adversary 2 S-A), so the move is not allowed.
  const alone = rec([r.entries[0]]);
  assert.equal(checkedQtsMove(alone, "5.2.0.2850", nv7Of(alone, "5.2.0.2850")), true);
  const aloneNonVendor = rec([r.entries[0]], false);
  assert.equal(checkedQtsMove(aloneNonVendor, "5.2.0.2850", nv7Of(aloneNonVendor, "5.2.0.2850")), false);
});

test("(-) r10 adversary S1: a QTS build range 'X build A .. < X build B' moves versions outside it, as the record says", () => {
  // Only builds 20240601 up to 20240712 of 5.1.8.2823 are affected; no default. NV7 read 'X .. < X' (empty, unparsed).
  const r = rec([qts([{ version: "QTS 5.1.8.2823 build 20240601", status: "affected", lessThan: "QTS 5.1.8.2823 build 20240712", versionType: "custom" }])]);
  assert.equal(nv8Of(r, "QTS 5.1.8.2823 build 20240605").status, "affected");
  for (const v of ["3.2.6", "5.2.0.2850", "QTS 5.1.8.2823 build 20240712"]) {
    assert.equal(nv7Of(r, v).status, "unverified", v);
    assert.equal(nv8Of(r, v).status, "not_listed", v);
  }
  const res = compare(r, ["3.2.6", "5.2.0.2850"]);
  assert.equal(res.violations.length, 0);
  assert.equal(res.allowed, 2);
  // Not allowed when another statement makes NV7 unverified (an unknown exact of 3.2.6).
  const other = rec([qts([...(r.entries[0].versions ?? []), { version: "3.2.6", status: "unknown" }])]);
  assert.equal(checkedQtsMove(other, "3.2.6", nv7Of(other, "3.2.6")), false);
});

test("(-) r10 adversary S1: an installed X against an unaffected 'X_YYYYMMDD' follows the record", () => {
  // Vendor-filed, default unaffected: 4.3.x is affected; 4.4.0.16 with the 20240819 build date is unaffected. An
  // installed 4.4.0.16 with no date is outside the affected range, so the default says not affected. NV7 read the date
  // as a fifth part and called 4.4.0.16 less precise than the bound.
  // The date as an exact, as a single point, and as the upper bound of '0 .. <'.
  const shapes = (d: string): CnaAffected["versions"][] => [
    [{ version: d, status: "unaffected" }],
    [{ version: d, status: "unaffected", lessThanOrEqual: d, versionType: "custom" }],
    [{ version: "0", status: "unaffected", lessThan: d, versionType: "custom" }],
  ];
  for (const [d, versions] of ["4.4.0.16_20240819", "4.4.0.16_20240819 ( 2024/08/19 )"].flatMap((d) => shapes(d).map((s) => [d, s] as const))) {
    const r = rec([
      {
        vendor: "QNAP Systems Inc.",
        product: "Qsync Central",
        defaultStatus: "unaffected",
        versions: [{ version: "4.3.0", status: "affected", lessThan: "4.4.0", versionType: "custom" }, ...(versions ?? [])],
      },
    ]);
    assert.equal(nv7Of(r, "4.4.0.16").status, "unverified", d);
    assert.equal(nv8Of(r, "4.4.0.16").status, "not_affected", d);
    assert.equal(nv8Of(r, "4.3.5").status, "affected", d);
    const res = compare(r, ["4.4.0.16"]);
    assert.equal(res.violations.length, 0, d);
    assert.equal(res.allowed, 1, d);
    // Not this class: the installed version names another release.
    assert.equal(checkedQtsMove(r, "4.4.0.17", nv7Of(r, "4.4.0.17")), false, d);
  }
});

const hand = (prefix: string) => HAND.find(([name]) => name.startsWith(prefix))?.[1] as DiffRecord;

test("(-) dated statements: the fresh-seed moves are real moves, and allowed", () => {
  const cases: [string, string, string, string][] = [
    ["seed 7014", "5.1.8.2823 build 20240101", "unverified", "not_affected"],
    ["seed 11013", "5.1.8.2823 build 20240101", "unverified", "not_affected"],
    ["seed 7000", "4.4.0.16 build 20240101", "unverified", "not_affected"],
    ["seed 7042", "4.4.0.16 build 20240101", "unverified", "not_listed"],
    ["seed 7057", "4.4.0.16 build 20240101", "unverified", "not_affected"],
    ["seed 7035", "6.1.8.2823_20240712", "unverified", "not_listed"],
    ["seed 13004", "5.4.0.16", "unverified", "not_listed"],
  ];
  for (const [prefix, v, s7, s8] of cases) {
    const r = hand(prefix);
    assert.equal(nv7Of(r, v).status, s7, prefix);
    assert.equal(nv8Of(r, v).status, s8, prefix);
    const res = compare(r, [v]);
    assert.equal(res.violations.length, 0, prefix);
    assert.equal(res.allowed, 1, prefix);
  }
});

test("(-) dateBuildOf: unaffected dated statements only; an installed build only when the caller asks", () => {
  const s = { version: "5.1.8.2823", status: "unaffected", lessThanOrEqual: "5.1.8.2823_20240712", versionType: "custom" };
  assert.equal(dateBuildOf(s, "5.1.8.2823"), true);
  assert.equal(dateBuildOf(s, "5.1.8.2823 build 20240101"), false);
  assert.equal(dateBuildOf(s, "5.1.8.2823 build 20240101", true), true);
  // Another release, a dated installed version, and an affected or unknown statement: never.
  assert.equal(dateBuildOf(s, "5.1.7.2770 build 20240101", true), false);
  assert.equal(dateBuildOf(s, "5.1.8.2823_20240101", true), false);
  for (const status of ["affected", "unknown"]) {
    assert.equal(dateBuildOf({ ...s, status }, "5.1.8.2823"), false, status);
    assert.equal(dateBuildOf({ ...s, status }, "5.1.8.2823 build 20240101", true), false, status);
  }
  // A bound with no date names no build.
  assert.equal(dateBuildOf({ ...s, lessThanOrEqual: "5.1.8.2823 build 20240712" }, "5.1.8.2823 build 20240101", true), false);
});

test("(-) datedStandIn: an affected or unknown dated statement of one release stands in as its exact", () => {
  const opts = { filedByVendor: true, partialList: false };
  const e = qts([]);
  const point = { version: "5.1.8.2823_20240712", status: "unknown", lessThanOrEqual: "5.1.8.2823 build 20240712", versionType: "custom" };
  assert.deepEqual(datedStandIn(e, point, opts), { version: "5.1.8.2823", status: "unknown" });
  assert.deepEqual(datedStandIn(e, { version: "5.1.8.2823_20240712", status: "affected" }, opts), undefined, "NV7 reads a lone dated exact");
  assert.equal(datedStandIn(e, { ...point, status: "unaffected" }, opts), undefined);
  // Two releases, or no date: not this shape.
  assert.equal(datedStandIn(e, { ...point, version: "4.4.0.16_20240819", lessThanOrEqual: "5.1.7.2770 build 20240520" }, opts), undefined);
  assert.equal(datedStandIn(e, { ...point, version: "5.1.8.2823 build 20240601" }, opts), undefined);
});

test("(-) causedOnlyBy: the dated-statement clauses hold only in their narrow form", () => {
  // An installed build: NV7 evaluates X with the dated statements removed.
  assert.equal(causedOnlyBy(hand("seed 7014"), "5.1.8.2823 build 20240101"), true);
  // Not when another rule orders builds of X (an unaffected exact of another build of 4.4.0.16), nor when NV7 could not
  // read a statement that names no date (an unaffected build range).
  const point = { version: "4.4.0.16_20240819", status: "unaffected", lessThanOrEqual: "4.4.0.16_20240819", versionType: "custom" };
  // (Default unaffected: with the point removed, NV7 gives 4.4.0.16 not_affected in both.)
  assert.equal(causedOnlyBy(rec([qts([point, { version: "5.1.x", status: "unaffected" }], "unaffected")]), "4.4.0.16 build 20240101"), true);
  assert.equal(causedOnlyBy(rec([qts([point, { version: "4.4.0.16 build 20240301", status: "unaffected" }], "unaffected")]), "4.4.0.16 build 20240101"), false);
  const unread = { version: "5.1.8.2823 build 20240601", status: "unaffected", lessThan: "5.1.8.2823 build 20240712", versionType: "custom" };
  assert.equal(causedOnlyBy(rec([qts([point, unread], "unaffected")]), "4.4.0.16 build 20240101"), false);
  // A dated unknown point stands in only for an installed release above it.
  const r = hand("seed 7035");
  assert.equal(causedOnlyBy(r, "6.1.8.2823_20240712"), true);
  for (const v of ["5.1.8.2823 build 20240101", "5.1.8.2823", "4.2.6"]) assert.equal(causedOnlyBy(r, v), false, v);
});

test("(-) catchAllMissing: NV7 with the stand-ins gives a D-26 catch-all that NV8 does not", () => {
  // Non-vendor: '4.2.6 .. < 4.2.6 build N' stands in as the exact 4.2.6, and NV7 reads '5.x firmware' as an exact, so
  // NV7 sees an exact-only entry; NV8 reads '5.x firmware' as unparsed (affected), so it gives no catch-all.
  const versions = [
    { version: "4.2.6", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" },
    { version: "5.x firmware", status: "affected" },
  ];
  assert.equal(catchAllMissing(rec([qts(versions)], false)), true);
  // Vendor-filed on a full-list product: no catch-all either way.
  assert.equal(catchAllMissing(rec([qts(versions)])), false);
  // Every hand-picked record: NV8 gives every catch-all NV7 gives.
  for (const [name, r] of HAND) assert.equal(catchAllMissing(r), false, name);
});

test("(-) the dated-value equivalence: NV8 reads 'X_D' as 'X build D'", () => {
  assert.equal(respell("4.4.0.16_20240819 ( 2024/08/19 )"), "4.4.0.16 build 20240819");
  assert.equal(respell("5.1.8.2823_1"), "5.1.8.2823_1");
  assert.equal(datedEquivalence(hand("CVE-2023-39300")), undefined, "no dated value");
  for (const prefix of ["seed 7014", "seed 7035", "seed 7057", "S-B: seed 5006"]) {
    const r = hand(prefix);
    const eq = datedEquivalence(r);
    assert.ok(eq, prefix);
    for (const v of ["4.4.0.16", "4.4.0.16_20240819", "5.1.8.2823 build 20240712", "5.1.8.2823_20240712", "6.1.8.2823"]) {
      const [orig, resp] = eq(v);
      assert.equal(orig.status, resp.status, `${prefix} ${v}`);
    }
  }
});
