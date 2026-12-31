// U2.10e differential check, "NV7" vs "NV8" (rule 2: never not_affected or not_listed by mistake).
// For every generated (record, installed version): where "NV7" (fixtures/nv7-matcher, a snapshot of origin/main named
// in its README) says unverified or affected, "NV8" (src/) must not say not_affected or not_listed. U2.16 adds a run
// where src/ normalises every entry with a per-CVE override row (the snapshot has no such option). Records combine the real
// spellings of each vendor profile (QNAP builds, SonicWall placeholders and suffixes, pfSense -pN, IOS XR
// maintenance releases, single points, wildcards, reversed ranges), with every default, filer and partial-list
// flag; installed versions are each value the record names and its neighbours (see nv7-diff.ts). No move is
// allowed (U2.10e review r11). Seeds are fixed, so a run is deterministic; a failure
// names its seed. 33 seeds of 400 records (13,200 records, about 900,000 pairs) take about 50 s on one core.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { type CnaAffected, OPEN_HEAD_PARSER } from "../src/types.ts";
import { compare, type DiffRecord, installedFor, prng, randomRecord, trainSkipRecord, type Violation } from "./nv7-diff.ts";
import { MULTI_ALIAS_CASES, MULTI_ALIAS_PROBES } from "./multi-product-aliases-cases.ts";
import { evaluate as e7 } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as n7 } from "./fixtures/nv7-matcher/normalize.ts";
import { evaluate as e8 } from "../src/evaluate.ts";
import { normalizeEntry as n8 } from "../src/normalize.ts";

// The last eight are fresh seeds that found the dated-statement moves (QNAP "X_YYYYMMDD" against an installed build,
// and dated affected or unknown statements); since r11 NV8 leaves those dated spellings unread, so they move nothing.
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
// ISE: a release padded with a zero ("3.3.0") beside patches on the short spelling ("3.3 Patch 2"), as Cisco writes them.
const ise = (values: string[], defaultStatus?: string): CnaAffected => ({
  vendor: "Cisco",
  product: "Cisco Identity Services Engine Software",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions: values.map((version) => ({ version, status: "affected", versionType: "custom" })),
});
const iseReal = (JSON.parse(readFileSync(new URL("../fixtures/labelled-cves.json", import.meta.url), "utf8")) as { id: string; affected: CnaAffected[] }[])
  .find((r) => r.id === "CVE-2026-20180")
  ?.affected.find((e) => e.product === "Cisco Identity Services Engine Software");
assert.ok(iseReal, "CVE-2026-20180 has the ISE entry");
const iseRealValues = (iseReal.versions ?? []).flatMap((s) => (s.version === undefined ? [] : [s.version]));
const ISE_LISTS: [string, string[]][] = [
  ["3.3.0 and 3.3 Patch 2", ["3.3.0", "3.3 Patch 2"]],
  ["3.3.0 and 3.3.2", ["3.3.0", "3.3.2"]],
  ["3.3.0, 3.3 Patch 2 and 3.3.2", ["3.3.0", "3.3 Patch 2", "3.3.2"]],
  ["3.3 and 3.3 Patch 2", ["3.3", "3.3 Patch 2"]],
  ["3.3.0.0 and 3.3 Patch 2", ["3.3.0.0", "3.3 Patch 2"]],
  ["3.2.0, 3.2 Patch 8 and 3.3.0", ["3.2.0", "3.2 Patch 8", "3.3.0"]],
  ["3.3.0 twice", ["3.3.0", "3.3.0"]],
  ["3.3.0 and 3.3.0.0", ["3.3.0", "3.3.0.0"]],
  ["3.3.0.0 and 3.3.00", ["3.3.0.0", "3.3.00"]],
  ["3.3 and 3.3.0", ["3.3", "3.3.0"]],
  ["3.3.0 twice and 3.3 Patch 2", ["3.3.0", "3.3.0", "3.3 Patch 2"]],
  ["3.3.0 and 3.3.0 Patch 2", ["3.3.0", "3.3.0 Patch 2"]],
  ["CVE-2026-20180 values", iseRealValues],
  ["CVE-2026-20180 values without 3.3 Patch 1", iseRealValues.filter((v) => v !== "3.3 Patch 1")],
];
const xr = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "Cisco",
  product: "Cisco IOS XR Software",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});

const ubnt = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "Ubiquiti Inc",
  product: "UniFi Network Application",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const asa = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "Cisco",
  product: "Cisco Adaptive Security Appliance (ASA) Software",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const OPEN_HEAD_HAND: [string, DiffRecord][] = [
  ["NV9: unknown two-part exact, default unaffected", rec([ubnt([{ version: "2025.1", status: "unknown" }], "unaffected")])],
  ["NV9: unknown one-part exact, default unaffected", rec([ubnt([{ version: "8", status: "unknown" }], "unaffected")])],
  ["NV9: affected one-part exact, default unaffected", rec([ubnt([{ version: "8", status: "affected" }], "unaffected")])],
  ["NV9: affected one-part exact '14', default unaffected (ASA family)", rec([asa([{ version: "14", status: "affected" }], "unaffected")])],
  ["NV9: affected one-part exact beside an unaffected range, default unaffected", rec([ubnt([{ version: "8", status: "affected" }, { version: "8.1", status: "unaffected", lessThan: "9", versionType: "custom" }], "unaffected")])],
  ["NV9: unknown two-part exact beside an every-version unaffected row", rec([ubnt([{ version: "2025.1", status: "unknown" }, { version: "0", status: "unaffected", lessThan: "*", versionType: "custom" }])])],
  ["NV9: unknown two-part exact, default unaffected, non-vendor", rec([ubnt([{ version: "2025.1", status: "unknown" }], "unaffected")], false)],
  ["NV9: lossy pfSense unaffected exact, default unaffected", rec([{ vendor: "Netgate", product: "pfSense", defaultStatus: "unaffected", versions: [{ version: "26.07.1-RELEASE-p2", status: "unaffected" }] }])],
  ["NV9: pfSense unknown exact with -pN, default unaffected", rec([{ vendor: "Netgate", product: "pfSense", defaultStatus: "unaffected", versions: [{ version: "26.07-RELEASE-p2", status: "unknown" }] }])],
  ["NV9: three-part unknown exact, default unaffected", rec([ubnt([{ version: "8.4.62", status: "unknown" }], "unaffected")])],
];
// NV11 records: checked in the NV11 test below (no clearer verdict, and the reach), not one test per record.
const NV11_HAND: [string, DiffRecord][] = [
  ["NV11: unknown two-part single point, default unaffected", rec([ubnt([{ version: "8.4", status: "unknown", lessThanOrEqual: "8.4", versionType: "custom" }], "unaffected")])],
  ["NV11: unknown one-part single point, default unaffected", rec([ubnt([{ version: "8", status: "unknown", lessThanOrEqual: "8", versionType: "custom" }], "unaffected")])],
  ["NV11: unknown two-part single point, default unaffected, non-vendor", rec([ubnt([{ version: "2025.1", status: "unknown", lessThanOrEqual: "2025.1", versionType: "custom" }], "unaffected")], false)],
  ["NV11: unknown two-part single point beside an every-version unaffected row", rec([ubnt([{ version: "8.4", status: "unknown", lessThanOrEqual: "8.4", versionType: "custom" }, { version: "0", status: "unaffected", lessThan: "*", versionType: "custom" }])])],
  ["NV11: three-part unknown single point, default unaffected", rec([ubnt([{ version: "8.4.62", status: "unknown", lessThanOrEqual: "8.4.62", versionType: "custom" }], "unaffected")])],
  // QNAP reads a point with a build as a range; its head starts at the upper bound (headLo's buildAware branch).
  ["NV11: QNAP unknown single point with a build, default unaffected", rec([qts([{ version: "5.2 build 20240808", status: "unknown", lessThanOrEqual: "5.2 build 20240808", versionType: "custom" }], "unaffected")])],
  ["NV11: pfSense unknown single point, default unaffected", rec([{ vendor: "Netgate", product: "pfSense", defaultStatus: "unaffected", versions: [{ version: "26.07-RELEASE", status: "unknown", lessThanOrEqual: "26.07-RELEASE", versionType: "custom" }] }])],
  ["NV11: pfSense lossy unknown single point with -pN, default unaffected", rec([{ vendor: "Netgate", product: "pfSense", defaultStatus: "unaffected", versions: [{ version: "26.07-RELEASE-p2", status: "unknown", lessThanOrEqual: "26.07-RELEASE-p2", versionType: "custom" }] }])],
];

// Hand-picked shapes: each U2.10e item, the shapes past review rounds found, and the three causes the seeds found
// at 78c09f9 (A: an unaffected rule outranks an affected rule NV8 cannot read or compare; B: a SonicWall unread
// suffix against an exact with its own suffix; C: an unaffected statement NV8 now ignores takes NV7's guard with it).
const HAND: [string, DiffRecord][] = [
  [
    "CVE-2023-39300 #1 QTS shape",
    rec([qts([{ version: "4.2.6", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }], "unaffected")]),
  ],
  [
    "CVE-2023-50358 #1 QTS shape",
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
  // The r10 adversary 2's S-B: moves the r10 gate allowed; since r11 NV8 gives no clear verdict on them, so none is allowed.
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
  // an unaffected reversed range NV8 cannot read: the installed '6.1.8.2823_20240712' is a dated spelling NV8 does not
  // read, so NV8 gives unverified (as NV7 does).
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
  // and above every affected or unknown statement, but the entry holds a statement NV8 cannot read (the dated point), so
  // NV8 gives unverified (as NV7 does).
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
  // NV9: open heads for an unknown exact of one or two parts and an affected exact of one part, under default
  // unaffected or beside an every-version unaffected row. Under default unaffected on a patterned product the hosted
  // corpus had none of either shape (Supabase MCP execute_sql, read-only, 2026-12-17 02:09:11Z: 0 and 0); the
  // every-version row variant was not counted.
  ...OPEN_HEAD_HAND,
  // ISE spellings (CVE-2026-20180, CVE-2026-20146): a zero-padded release beside patches written on the short spelling,
  // and beside a later numeric release, under every default and filer.
  ...ISE_LISTS.flatMap(([name, values]) =>
    [undefined, "unknown", "unaffected", "affected"].flatMap((d) =>
      [true, false].map((byVendor): [string, DiffRecord] => [`ISE ${name}, default ${d ?? "none"}${byVendor ? "" : ", non-vendor"}`, rec([ise(values, d)], byVendor)]),
    ),
  ),
];

for (const [name, r] of HAND) {
  test(`(+) hand-picked: ${name}: no NV8 verdict is clearer than NV7's`, () => check([r]));
}

// Pairs whose src/ verdict comes from an open head. Since the faad376 refresh the snapshot opens the NV9 heads too, so
// `newHead` (a head the snapshot does not open) is 0 for these records; the records must still reach the heads.
const headPairs = (r: DiffRecord, versions: string[]): number =>
  versions.filter(
    (version) =>
      e8(
        r.entries.map((e) => n8(e, r)),
        { version, versionPattern: "^.+$" },
      ).rule?.parser === OPEN_HEAD_PARSER,
  ).length;

// NV9: the open-head records must reach the heads filter (pairs whose src/ verdict comes from a head), each of the
// unknown two-part, unknown one-part and affected one-part shapes; the lossy pfSense unaffected rewrite and the
// three-part exact must not.
test("(+) NV9 hand-picked: open-head records reach the open-head rule; lossy pfSense and three-part do not", () => {
  const reach = new Map(OPEN_HEAD_HAND.map(([name, r]) => [name, headPairs(r, installedFor(r))]));
  for (const name of [
    "NV9: unknown two-part exact, default unaffected",
    "NV9: unknown one-part exact, default unaffected",
    "NV9: affected one-part exact, default unaffected",
    "NV9: affected one-part exact '14', default unaffected (ASA family)",
    "NV9: unknown two-part exact beside an every-version unaffected row",
    "NV9: pfSense unknown exact with -pN, default unaffected",
  ]) {
    assert.ok((reach.get(name) ?? 0) > 0, `${name}: no pair reaches the open head`);
  }
  assert.equal(reach.get("NV9: lossy pfSense unaffected exact, default unaffected"), 0);
  assert.equal(reach.get("NV9: three-part unknown exact, default unaffected"), 0);
});

// NV11: an unknown single point of one or two parts opens a head under the same conditions as an unknown exact; the
// snapshot opens none for it, so these pairs reach the changed filter. A three-part point opens none. The non-vendor
// record is only in the no-clearer check: its D-26 exact-only catch-all decides first, as for the NV9 non-vendor exact.
test("(+) NV11 hand-picked: unknown single points: no verdict is clearer than the snapshot's; one or two parts reach the heads filter, three-part does not", () => {
  for (const [, r] of NV11_HAND) check([r]);
  const reach = new Map(NV11_HAND.map(([name, r]) => [name, headPairs(r, installedFor(r))]));
  for (const name of [
    "NV11: unknown two-part single point, default unaffected",
    "NV11: unknown one-part single point, default unaffected",
    "NV11: unknown two-part single point beside an every-version unaffected row",
    "NV11: QNAP unknown single point with a build, default unaffected",
    "NV11: pfSense unknown single point, default unaffected",
    "NV11: pfSense lossy unknown single point with -pN, default unaffected",
  ]) {
    assert.ok((reach.get(name) ?? 0) > 0, `${name}: no pair reaches the new head`);
  }
  assert.equal(reach.get("NV11: three-part unknown single point, default unaffected"), 0);
});

// NV12 (U2.18 group 4): Ubiquiti's affected "X .. < X" reads as affected "< X" plus unknown ">= X" (parser
// "ubiquiti:fixed-at"); the snapshot reads it as unparsed. Real spellings: CVE-2024-22054 (6.6.55, 3.2.5),
// CVE-2025-23091 (4.1.13, 4.1.11), CVE-2026-22557 (three trains), CVE-2024-29207 (3.10.7, 1.11.348), with every
// default and filer, and beside other statements. Pairs must reach the new rule, and none may be clearer.
const FIXED_AT_PARSER = "ubiquiti:fixed-at";
const fixedAt = (x: string, status = "affected"): NonNullable<CnaAffected["versions"]>[number] => ({ version: x, status, lessThan: x, versionType: "semver" });
const NV12_VERSIONS: NonNullable<CnaAffected["versions"]>[] = [
  [fixedAt("6.6.55")],
  [fixedAt("3.2.5")],
  [fixedAt("4.1.13")],
  [fixedAt("10.1.89"), fixedAt("10.2.97"), fixedAt("9.0.118")],
  [fixedAt("3.10.7"), fixedAt("1.11.348")],
  [fixedAt("6.6.55"), { version: "6.6.55", status: "unaffected", lessThan: "7.0.0", versionType: "semver" }],
  [fixedAt("6.6.55"), { version: "6.6.50", status: "unaffected" }],
  [fixedAt("6.6.55"), { version: "0", status: "unaffected", lessThan: "*", versionType: "semver" }],
  [fixedAt("6.6.55"), { version: "6.6.56", status: "unknown" }],
  [fixedAt("6.6.55"), { version: "6.6.55", status: "affected", lessThanOrEqual: "6.6.55", versionType: "semver" }],
  [fixedAt("6.6.55", "unknown")],
  [fixedAt("6.6.55", "unaffected"), { version: "6.6.40", status: "affected" }],
  // Bounds equal by comparison but not by text (review r2 T1).
  [{ version: "4.1.13", status: "affected", lessThan: "4.1.13.0", versionType: "semver" }],
  [{ version: "4.1.13.0", status: "affected", lessThan: "4.1.13", versionType: "semver" }],
];
const NV12_HAND: DiffRecord[] = NV12_VERSIONS.flatMap((versions) =>
  [undefined, "unknown", "unaffected", "affected"].flatMap((d) => [true, false].map((byVendor) => rec([ubnt(versions, d)], byVendor))),
);
const NV12_EXTRA = ["0.1", "6.5.28", "6.6", "6.7", "7", "7.0.0.1", "11.0.0", "6.6.55a", "6.6.55-beta"];
test("(+) NV12 hand-picked: Ubiquiti X .. < X: no verdict is clearer than the snapshot's, and pairs reach the new rule", () => {
  const violations: Violation[] = [];
  let reach = 0;
  let toAffected = 0;
  for (const r of NV12_HAND) {
    const versions = [...new Set([...installedFor(r), ...NV12_EXTRA])];
    violations.push(...compare(r, versions).violations);
    for (const v of versions) {
      const [a, b] = [nv7Of(r, v), nv8Of(r, v)];
      if (b.rule?.parser === FIXED_AT_PARSER) reach++;
      if (a.status === "unverified" && b.status === "affected") toAffected++;
    }
  }
  assert.equal(violations.length, 0, `NV12: src/ is clearer than the snapshot in ${violations.length} pairs:\n${report(violations)}`);
  assert.ok(reach > 0, "NV12: no pair's verdict comes from the new rule");
  assert.ok(toAffected > 0, "NV12: no pair moves from unverified to affected");
});

test("(+) NV12: generated records of the first eight seeds reach the new rule", () => {
  let reach = 0;
  for (const seed of SEEDS.slice(0, 8)) {
    const r = prng(seed);
    for (let i = 0; i < RECORDS_PER_SEED; i++) {
      const rec8 = randomRecord(r);
      for (const v of installedFor(rec8)) if (nv8Of(rec8, v).rule?.parser === FIXED_AT_PARSER) reach++;
    }
  }
  assert.ok(reach > 0, "NV12: no generated pair reaches the new rule");
});

// NV9 review r1 S1: a head on one platform ("QTS 5", "2.8 CE") beside an every-version row with no qualifier. The
// installed versions add other platforms' versions (a QuTS hero build, pfSense Plus), some the row cannot order, so
// the pairs reach the row the heads would make inert. installedFor alone names no other platform.
const ROW = { version: "0.0.0", status: "unaffected", lessThan: "*", versionType: "custom" };
const pfs = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "Netgate",
  product: "pfSense",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const OTHER_PLATFORM = ["QuTS hero h5.2.0.2800 build 20240101", "QuTS hero h9a", "QuTS hero h5.x.y", "2.8.1 Plus", "9a Plus", "2.8a Plus", "26.07-RELEASE-p1 Plus"];
// Review r3 S1: each record also with the row spelled "0 .. < *", which normalises to kind "all" (not a range).
const ROW_ALL = { version: "0", status: "unaffected", lessThan: "*", versionType: "custom" };
const QUALIFIED_HEAD_HAND: [string, DiffRecord][] = (
  [
    [ROW, ""],
    [ROW_ALL, " (row 0 .. < *)"],
  ] as const
).flatMap(([row, tag]): [string, DiffRecord][] => [
  [`QNAP affected one-part 'QTS 5' beside an unqualified row${tag}`, rec([qts([{ version: "QTS 5", status: "affected" }, row])])],
  [`QNAP unknown two-part 'QTS 5.2' beside an unqualified row${tag}`, rec([qts([{ version: "QTS 5.2", status: "unknown" }, row])])],
  [`QNAP affected one-part 'QTS 5' beside an unqualified row, default unaffected${tag}`, rec([qts([{ version: "QTS 5", status: "affected" }, row], "unaffected")])],
  [`pfSense unknown '2.8 CE' beside an unqualified row${tag}`, rec([pfs([{ version: "2.8 CE", status: "unknown" }, row])])],
  [`pfSense unknown '2.8 CE' beside an unqualified row, default unaffected${tag}`, rec([pfs([{ version: "2.8 CE", status: "unknown" }, row], "unaffected")])],
]);
for (const [name, r] of QUALIFIED_HEAD_HAND) {
  test(`(+) NV9 hand-picked: ${name}: no verdict on another platform is clearer than the snapshot's`, () => {
    const versions = [...installedFor(r), ...OTHER_PLATFORM];
    const c = compare(r, versions);
    assert.ok(headPairs(r, versions) > 0, `${name}: no pair reaches the head`);
    assert.equal(c.violations.length, 0, `${name}: src/ is clearer than the snapshot in ${c.violations.length} pairs:\n${report(c.violations)}`);
  });
}

// NV9 review r2 S1/S2: the same records with versions on the head's own platform, where the row must clear nothing the
// head covers; and a two-part affected 'QTS 5.2' head (version 7) beside the unqualified row, which keeps the version
// 7 reading on every platform.
const OWN_PLATFORM = ["QTS 5.3.1.2930", "QTS 5.3.1.1000", "QTS 5.2.1.2930", "5.3.1.2930", "QTS 4.5.4.2790", "2.8.1 CE", "2.9 CE", "2.7.2 CE"];
const V7_QUALIFIED_HAND: [string, DiffRecord][] = [
  ["QNAP affected two-part 'QTS 5.2' beside an unqualified row", rec([qts([{ version: "QTS 5.2", status: "affected" }, ROW])])],
  ["QNAP affected two-part 'QTS 5.2' beside an unqualified row, default unaffected", rec([qts([{ version: "QTS 5.2", status: "affected" }, ROW], "unaffected")])],
];
for (const [name, r] of [...QUALIFIED_HEAD_HAND, ...V7_QUALIFIED_HAND]) {
  test(`(+) NV9 hand-picked: ${name}: no verdict on the head's own platform is clearer than the snapshot's`, () => {
    const c = compare(r, [...installedFor(r), ...OWN_PLATFORM, ...OTHER_PLATFORM]);
    assert.equal(c.violations.length, 0, `${name}: src/ is clearer than the snapshot in ${c.violations.length} pairs:\n${report(c.violations)}`);
  });
}
test("(+) NV9 hand-picked: a version 9 qualified head reaches its own platform's versions above the head", () => {
  for (const [name, r] of QUALIFIED_HEAD_HAND) {
    const above = r.entries[0].versions?.[0].version?.startsWith("QTS") ? ["QTS 5.3.1.2930"] : ["2.8.1 CE"];
    assert.ok(headPairs(r, above) > 0, `${name}: no own-platform pair reaches the head`);
  }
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

// Review r3 S1: beside the "0 .. < *" row (kind all), a version on the head's platform that the head cannot order
// moved from the NV8 snapshot's not_affected (the row cleared it) to unverified; beside "0.0.0 .. < *" it was already
// unverified (the row cannot order it either). Since the faad376 refresh the snapshot holds the move.
test("(+) NV9 hand-picked: beside a kind-all row, QTS 9a and 2.8a CE are unverified, in src/ and the snapshot", () => {
  for (const [name, r] of QUALIFIED_HEAD_HAND) {
    const v = name.startsWith("QNAP") ? "QTS 9a" : "2.8a CE";
    const [a, b] = [nv7Of(r, v), nv8Of(r, v)];
    assert.equal(b.status, "unverified", `${name}: ${v}: ${b.reason}`);
    assert.equal(a.status, "unverified", `${name}: ${v} in the snapshot: ${a.reason}`);
  }
});

// The ISE hand-picked cases reach the within-train rule's short spelling of a padded release: src/ gives unverified
// through it with a padded release ("3.3.0", "3.3.0.0") as the lower peer, for a version on the short spelling
// ("3.3 Patch N"). The snapshot was origin/main before that rule when this test was written (it counted moves from
// not_listed); a later refresh takes the rule in, so the snapshot now gives the same verdict.
test("(+) ISE hand-picked: pairs reach the padded release's short spelling", () => {
  const moved: string[] = [];
  for (const [name, r] of HAND) {
    if (!name.startsWith("ISE ")) continue;
    for (const version of installedFor(r)) {
      const [a, b] = [nv7Of(r, version), nv8Of(r, version)];
      if (b.status === "unverified" && /^the record lists 3\.\d+\.0(\.0)? and .* but not 3\.\d+ Patch \d+, which falls between them/.test(b.reason)) {
        assert.deepEqual(b, a, `${name}: ${version}: the snapshot holds the rule`);
        moved.push(`${name}: ${version}`);
      }
    }
  }
  assert.ok(moved.some((m) => m.startsWith("ISE 3.3.0 and 3.3 Patch 2, default unknown: 3.3 Patch 1")), `moved: ${moved.join("; ")}`);
  assert.ok(moved.length > 30, `only ${moved.length} pairs reach the change: ${moved.join("; ")}`);
});

// The within-train skip rule made linear: generated records with several affected exact releases of one train (no
// usable default, so evaluateRules reaches withinTrainSkip), and pairs must reach the rule.
const SKIP_SEEDS = [31, 32, 33, 34, 35, 36, 37, 38];
test("(+) within-train skip records: no verdict is clearer than the snapshot's, and pairs reach the skip rule", () => {
  let skip = 0;
  let skipQualified = 0;
  const violations: Violation[] = [];
  for (const seed of SKIP_SEEDS) {
    const r = prng(seed);
    for (let i = 0; i < 100; i++) {
      const { rec, versions } = trainSkipRecord(r);
      const c = compare(rec, versions);
      violations.push(...c.violations);
      skip += c.skip;
      skipQualified += c.skipQualified;
    }
  }
  assert.equal(violations.length, 0, `skip: src/ is clearer than the snapshot in ${violations.length} pairs:\n${report(violations)}`);
  assert.ok(skip > 1000, `only ${skip} pairs reach the within-train skip rule`);
  assert.ok(skipQualified > 100, `only ${skipQualified} pairs reach it through a peer with a platform word`);
});

test("(-) the gate allows nothing: a pair where NV7 is weaker and NV8 clearer is a violation", () => {
  // CVE-2023-39300 #1: NV7 read '4.2.6 .. < 4.2.6 build 20240618' as empty (unverified for every version). Under NV8
  // the build never clears, so the fix build is unverified too: no violation, and no allow-list to pass it.
  const r = HAND[0][1];
  const fix = "4.2.6 build 20240618";
  assert.equal(nv7Of(r, fix).status, "unverified");
  assert.equal(nv8Of(r, fix).status, "unverified");
  assert.deepEqual(compare(r, [fix]).violations, []);
});

// R2-1 (NORMALIZER_VERSION 10): range bounds over 64 characters are unparsed. Records with such a bound, under every
// default and filer, beside short statements: no pair may be clearer than the snapshot's, and pairs must reach the cap
// (src/ unverified from an unparsed rule with a long bound). Since the bc394545 refresh the snapshot has the cap too,
// so reach is counted on src/'s rule, not on a difference from the snapshot.
const LONG_TEN = `10${".0".repeat(32)}`; // 66 characters, compares equal to 10
const LONG_ONE = `1${".0".repeat(32)}`; // 65 characters, compares equal to 1
const LONG_BOUND: DiffRecord[] = [undefined, "unknown", "unaffected", "affected"].flatMap((d) =>
  [true, false].flatMap((byVendor) => [
    rec([ubnt([{ version: "0", status: "affected", lessThan: LONG_TEN, versionType: "custom" }], d)], byVendor),
    rec([ubnt([{ version: "1.0", status: "unaffected", lessThan: LONG_TEN, versionType: "custom" }], d)], byVendor),
    rec([ubnt([{ version: LONG_ONE, status: "unknown", lessThanOrEqual: "3.0", versionType: "custom" }, { version: "2.5", status: "affected" }], d)], byVendor),
    rec([sonic([{ version: "0", status: "affected", lessThan: "7.0.1" }, { version: "0", status: "affected", lessThan: `7.1${".1".repeat(32)}`, versionType: "custom" }], d)], byVendor),
    // SonicWall prose ("X and older versions"): the bound comes from `version`, with no lessThan.
    rec([sonic([{ version: "0", status: "affected", lessThan: "7.0.1" }, { version: `7.1${".1".repeat(32)} and older versions`, status: "affected" }], d)], byVendor),
  ]),
);
test("(+) R2-1 hand-picked: bounds over 64 characters: no verdict is clearer than the snapshot's, and pairs reach the cap", () => {
  const violations: Violation[] = [];
  let reached = 0;
  for (const r of LONG_BOUND) {
    const versions = [...new Set([...installedFor(r), "0.5", "1.0", "2.5", "5.0", "9.9", "10", "11.0", "7.0.0", "7.0.5", "7.2"])];
    violations.push(...compare(r, versions).violations);
    for (const v of versions) {
      const b = nv8Of(r, v);
      const bounds = [b.rule?.raw.version, b.rule?.raw.upper];
      if (b.status === "unverified" && b.rule?.kind === "unparsed" && bounds.some((s) => (s?.length ?? 0) > 64)) reached++;
    }
  }
  assert.equal(violations.length, 0, `R2-1: src/ is clearer than the snapshot in ${violations.length} pairs:\n${report(violations)}`);
  assert.ok(reached > 20, `only ${reached} pairs reach the cap`);
});

// Condition 4 (D-13, 2026-12-21): every value a multi_product_aliases row covers, under every default and filer. The
// entry is put on each product its string names, so src/ must not read the value: every pair stays unverified, and
// from the value's own rule.
test("(+) multi-product alias values: every pair is unverified in src/ and the snapshot, from the value itself", () => {
  const fortinet = JSON.parse(readFileSync(new URL("../../../catalog/vendors/fortinet.json", import.meta.url), "utf8")) as {
    multi_product_aliases?: { cna_product: string }[];
  };
  const covered = [...new Set(MULTI_ALIAS_CASES.map((c) => c.cnaProduct))].sort();
  assert.deepEqual((fortinet.multi_product_aliases ?? []).map((row) => row.cna_product).sort(), covered, "Fortinet differential coverage");
  for (const c of MULTI_ALIAS_CASES) {
    for (const d of [undefined, "unknown", "unaffected", "affected"]) {
      for (const byVendor of [true, false]) {
        const r = rec([{ vendor: "Fortinet", product: c.cnaProduct, ...(d ? { defaultStatus: d } : {}), versions: [{ version: c.version, status: "affected" }] }], byVendor);
        const what = `${c.cveId}, default ${d ?? "none"}, ${byVendor ? "vendor" : "non-vendor"}`;
        assert.deepEqual(compare(r, MULTI_ALIAS_PROBES).violations, [], what);
        for (const version of MULTI_ALIAS_PROBES) {
          const now = nv8Of(r, version);
          assert.equal(nv7Of(r, version).status, "unverified", `${what}, snapshot, ${version}`);
          assert.equal(now.status, "unverified", `${what}, ${version}`);
          assert.equal(now.rule?.raw.version, c.version, `${what}, ${version}: ${now.reason}`);
        }
      }
    }
  }
});

// U2.16: the same check with a per-CVE override row on every entry. src/ adds the override rule; the snapshot reads the
// record as before. The rule may only make a verdict less certain, so no pair may move to not_affected or not_listed;
// and pairs must reach the rule (a check that never reaches the change is not evidence). Generated records from the
// first eight seeds, plus the three real Fortinet records the override list names in its tests.
const OVERRIDE_SEEDS = SEEDS.slice(0, 8);
const realOverridden: DiffRecord[] = (
  JSON.parse(readFileSync(new URL("../fixtures/u2-16-cves.json", import.meta.url), "utf8")) as { filedByVendor: boolean; affected: CnaAffected[] }[]
).map((r) => ({ entries: r.affected, filedByVendor: r.filedByVendor, partialList: false, override: true }));

test("(+) U2.16 override on every entry: no verdict is clearer than the snapshot's, and pairs reach the override rule", () => {
  const records: DiffRecord[] = [...realOverridden];
  for (const seed of OVERRIDE_SEEDS) {
    const r = prng(seed);
    for (let i = 0; i < RECORDS_PER_SEED; i++) records.push({ ...randomRecord(r), override: true });
  }
  let reached = 0;
  let realReached = 0;
  const violations: Violation[] = [];
  for (const [i, rec] of records.entries()) {
    const c = compare(rec);
    violations.push(...c.violations);
    reached += c.reached;
    if (i < realOverridden.length) realReached += c.reached;
  }
  assert.equal(violations.length, 0, `override: src/ is clearer than the snapshot in ${violations.length} pairs:\n${report(violations)}`);
  assert.ok(realReached > 0, "no pair of the real overridden records reaches the override rule");
  assert.ok(reached > 1000, `only ${reached} pairs reach the override rule`);
});

// U2.17: the real CVE-2026-20154 ASA and FTD entries (and the other catalog spellings of the two products, and every
// default), with their listed values' neighbours and hand-picked 4-part builds. No pair may move to a clearer verdict,
// and pairs must reach the unlisted hot-fix build rule; so must the generated records (the ASA family holds 9.20.4.235).
const ASA_FTD_PRODUCTS = [
  "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
  "Cisco Adaptive Security Appliance (ASA) Software",
  "Cisco Adaptive Security Appliance unknown",
  "Cisco Secure Firewall Threat Defense (FTD) Software",
  "Cisco Firepower Threat Defense Software",
  // The catalog slugs, which published entries carry as product (the CLI evaluates those).
  "cisco-secure-firewall-adaptive-security-appliance-asa-software",
  "cisco-secure-firewall-threat-defense-ftd-software",
];
const HOT_FIX_BUILDS = ["9.20.4.235", "9.20.4.49", "9.20.4.15", "9.20.4.0", "9.20.5.10", "9.21.1.3", "9.23.1.99", "7.4.2.5", "7.4.4.1", "7.7.11.2", "7.7.10.9", "7.0.8.2", "9.20.4.235.1"];
// Each real entry under every default is tried with its values' neighbours and the builds; the other spellings (the
// products only differ in name) with the builds alone, which keeps the run short.
const asaFtd: [DiffRecord, string[]][] = (() => {
  const real = (JSON.parse(readFileSync(new URL("../fixtures/labelled-cves.json", import.meta.url), "utf8")) as { id: string; affected: CnaAffected[] }[]).find(
    (r) => r.id === "CVE-2026-20154",
  );
  assert.ok(real, "CVE-2026-20154 is in fixtures/labelled-cves.json");
  const out: [DiffRecord, string[]][] = [];
  for (const e of real.affected) {
    for (const product of ASA_FTD_PRODUCTS) {
      for (const defaultStatus of [e.defaultStatus, "unaffected", "affected", undefined]) {
        const r = rec([{ vendor: e.vendor, product, ...(defaultStatus ? { defaultStatus } : {}), versions: e.versions }]);
        out.push([r, product === e.product ? [...new Set([...installedFor(r), ...HOT_FIX_BUILDS])] : HOT_FIX_BUILDS]);
      }
    }
  }
  return out;
})();

test("(+) U2.17 hand-picked: real ASA/FTD entries with 4-part builds: no verdict is clearer than the snapshot's, and pairs reach the hot-fix rule", () => {
  let hotFix = 0;
  const violations: Violation[] = [];
  for (const [r, versions] of asaFtd) {
    const c = compare(r, versions);
    violations.push(...c.violations);
    hotFix += c.hotFix;
  }
  assert.equal(violations.length, 0, `U2.17: src/ is clearer than the snapshot in ${violations.length} pairs:\n${report(violations)}`);
  assert.ok(hotFix > 0, "no pair of the real ASA/FTD entries reaches the hot-fix rule");
});

test("(+) U2.17: generated records of the first eight seeds reach the hot-fix rule", () => {
  let hotFix = 0;
  for (const seed of OVERRIDE_SEEDS) {
    const r = prng(seed);
    for (let i = 0; i < RECORDS_PER_SEED; i++) hotFix += compare(randomRecord(r)).hotFix;
  }
  assert.ok(hotFix > 0, "no generated pair reaches the hot-fix rule");
});

// U2.16 review r1: the same records, src/ without the option against src/ with it. The rule keeps every affected
// verdict (it never clears an affected version) and never makes a verdict clearer.
test("(+) U2.16 override on every entry: src/ keeps every affected verdict it gives without the option, and is never clearer", () => {
  const records: DiffRecord[] = [...realOverridden];
  for (const seed of OVERRIDE_SEEDS) {
    const r = prng(seed);
    for (let i = 0; i < RECORDS_PER_SEED; i++) records.push({ ...randomRecord(r), override: true });
  }
  const bad: string[] = [];
  let affected = 0;
  for (const rec of records) {
    const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList };
    let off: ReturnType<typeof n8>[];
    let on: ReturnType<typeof n8>[];
    try {
      off = rec.entries.map((e) => n8(e, opts));
      on = rec.entries.map((e) => n8(e, { ...opts, override: true }));
    } catch {
      continue; // a record src/ cannot normalise is the snapshot run's concern, not this one's
    }
    for (const version of installedFor(rec)) {
      const installed = { version, versionPattern: "^.+$" };
      const a = e8(off, installed).status;
      const b = e8(on, installed).status;
      if (a === "affected") affected++;
      const clearer = (b === "not_affected" || b === "not_listed") && a !== b;
      if ((a === "affected" && b !== "affected") || clearer) bad.push(`${rec.entries[0].vendor}/${rec.entries[0].product} ${version}: ${a} -> ${b}`);
    }
  }
  assert.deepEqual(bad.slice(0, 20), [], `${bad.length} pairs changed the wrong way`);
  assert.ok(affected > 1000, `only ${affected} affected pairs compared`);
});

// D-26 2026-12-18: records that reach each evaluation change. No pair may be clearer than the snapshot's. The
// installed versions add each platform's spelling and none, so a qualified rule meets an install with no qualifier.
// When this was written the snapshot was origin/main before the change, and pairs had to leave its not_affected; the
// bd55dd8 refresh takes the change in, so the snapshot now gives src/'s verdict and the pairs that left not_affected
// are those where src/ is not not_affected.
const PLUS = { version: "2.8.1 Plus", status: "unaffected" };
const QUALIFIED_UNAFFECTED: DiffRecord[] = [
  rec([pfs([{ version: "2.8 CE", status: "unknown" }, PLUS], "unaffected")]),
  rec([pfs([{ version: "2.8.1 CE", status: "unknown" }, PLUS], "unaffected")]),
  rec([pfs([PLUS], "affected")]),
  rec([pfs([PLUS], "unknown")]),
  rec([pfs([PLUS, { version: "2.8.1 CE", status: "affected" }])]),
  rec([qts([{ version: "QTS 5.1.7.3000", status: "affected" }, { version: "5.1.7.3000", status: "unaffected" }], "unaffected")]),
  rec([qts([{ version: "QuTS hero h5.2.0", status: "unaffected" }], "affected")]),
  rec([qts([{ version: "QuTS hero h5.2.0", status: "unaffected", lessThan: "QuTS hero h5.3.0", versionType: "custom" }], "affected")]),
];
const QUALIFIED_INSTALLED = ["2.8.1", "2.8.1 Plus", "2.8.1 CE", "2.8.2", "5.1.7.3000", "QTS 5.1.7.3000", "5.2.0", "5.2.1", "h5.2.0", "QuTS hero h5.2.0", "QTS 5.2.0"];
const UNKNOWN_BESIDE_UNAFFECTED: DiffRecord[] = [undefined, "unknown", "unaffected", "affected"].flatMap((d) => [
  rec([ubnt([{ version: "7.4.2", status: "unaffected" }, { version: "7.4.2", status: "unknown" }], d)]),
  rec([ubnt([{ version: "7.4.0", status: "unknown", lessThan: "7.5.0", versionType: "custom" }, { version: "7.4.2", status: "unaffected" }], d)]),
  rec([ubnt([{ version: "7.4.2", status: "unknown" }, { version: "7.4.0", status: "unaffected", lessThan: "7.5.0", versionType: "custom" }], d)]),
  rec([ubnt([{ version: "7.4.2", status: "unknown" }, ROW], d)]),
]);
for (const [name, records, extra] of [
  ["a qualified unaffected rule against an install with no qualifier", QUALIFIED_UNAFFECTED, QUALIFIED_INSTALLED],
  ["an unknown rule beside a listed unaffected one", UNKNOWN_BESIDE_UNAFFECTED, []],
] as const) {
  test(`(+) D-26 2026-12-18 hand-picked: ${name}: pairs leave not_affected, none is clearer than the snapshot's`, () => {
    const violations: Violation[] = [];
    const moves: string[] = [];
    for (const r of records) {
      const versions = [...new Set([...installedFor(r), ...extra])];
      const c = compare(r, versions);
      violations.push(...c.violations);
      for (const v of versions) {
        const [a, b] = [nv7Of(r, v), nv8Of(r, v)];
        assert.deepEqual(b, a, `${v}: the snapshot holds the change`);
        if (b.status !== "not_affected") moves.push(b.status);
      }
    }
    assert.equal(violations.length, 0, `${name}: src/ is clearer than the snapshot in ${violations.length} pairs:\n${report(violations)}`);
    const counts = Object.fromEntries(["affected", "unverified", "not_listed"].map((s) => [s, moves.filter((m) => m === s).length]));
    assert.ok(moves.length > 0, `${name}: no pair leaves the snapshot's not_affected`);
    console.log(`${name}: ${moves.length} pairs leave not_affected: ${JSON.stringify(counts)}`);
  });
}

test("(+) D-26 2026-12-18 hand-picked: a record with only a qualified unaffected rule moves a pair, so the qualified change itself is reached", () => {
  // No unknown rule and no qualified affected rule: only the qualified unaffected change can move this pair. Since the
  // bd55dd8 refresh the snapshot holds the change, so both say affected and nothing leaves not_affected.
  const r = rec([pfs([PLUS], "affected")]);
  assert.equal(nv8Of(r, "2.8.1").status, "affected");
  assert.equal(nv7Of(r, "2.8.1").status, "affected");
  assert.deepEqual(compare(r, ["2.8.1"]).leftNotAffected, []);
});
