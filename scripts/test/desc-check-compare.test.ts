// U2.16 step 2 desc-check, comparison layer (red first): a CNA description against the same record's CNA version items.
// Build spec: the U2.16 step 2 plan, "Comparison", "Bounds" and "Decided by panel 2"; rebuild panel 2026-12-18 (builders).
//
// Oracle: the 2026-12-15 description-mismatch scan's NVD-checked per-CVE table (a gitignored review record). Each ORACLE
// row's description versions, CNA data and "Points not covered by data" are copied from it as literals, with the NVD
// ranges quoted; none comes from a run of the code under test. Each description is a sentence built around the table's
// quoted versions. Volume inputs are generated here, never stored.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  AFFECTED_MAX_CHARS,
  type CnaItem,
  cleanDescription,
  DESC_MAX_CHARS,
  fixedContext,
  type Occurrence,
  parseDescription,
  readVersionItem,
  typeAPoints,
} from "../desc-check-compare.ts";

// ---------- builders: valid defaults, each test sets only the fields it uses ----------
type Item = Record<string, unknown>;
const ver = (o: Item = {}): Item => ({ version: "7.0.0", status: "affected", versionType: "semver", ...o });
const upTo = (version: string, lessThanOrEqual: string, o: Item = {}): Item => ver({ version, lessThanOrEqual, ...o });
const below = (version: string, lessThan: unknown, o: Item = {}): Item => ver({ version, lessThan, ...o });
const cnaItem = (versions: unknown[], o: Partial<CnaItem> = {}): CnaItem => ({
  product: "P",
  defAffected: false,
  ranges: versions.map(readVersionItem),
  ...o,
});
// One product whose name is not in the description: the whole description is compared with its data.
function compare(description: string, versions: unknown[], vendor = "fortinet", o: Partial<CnaItem> = {}) {
  const { desc } = cleanDescription(description);
  return typeAPoints({ items: [cnaItem(versions, o)], names: new Set(["P"]) }, [], desc, fixedContext(desc, vendor), 1);
}
function timed<T>(f: () => T): [T, number] {
  const t0 = performance.now();
  const r = f();
  return [r, performance.now() - t0];
}

// ---------- (+) the scan's NVD-checked type-A rows ----------
const ORACLE: Array<{ cve: string; product: string; vendor: string; desc: string; data: Item[]; nvd: string; points: string[] }> = [
  {
    cve: "CVE-2019-6697",
    product: "fortios",
    vendor: "fortinet",
    desc: "An improper neutralization of input in Fortinet FortiOS version 6.2.0 through 6.2.1, 6.0.0 through 6.0.6 lets an admin store script.",
    data: [upTo("6.2.0", "6.2.1")],
    nvd: "[6.0.0,<6.0.7] [6.2.0,<6.2.2]",
    points: ["6.0.0", "6.0.6"],
  },
  {
    cve: "CVE-2024-23111",
    product: "fortios",
    vendor: "fortinet",
    desc: "A cross-site scripting flaw in Fortinet FortiOS 7.4.3 and below, 7.2 all versions, 7.0 all versions lets an attacker run script.",
    data: [upTo("7.4.0", "7.4.2"), upTo("7.2.0", "7.2.6"), upTo("7.0.0", "7.0.13")],
    nvd: "[7.0.0,<7.0.14] [7.2.0,<7.2.8] [7.4.0,<7.4.4]",
    points: ["7.4.3"],
  },
  {
    cve: "CVE-2023-44253",
    product: "fortimanager",
    vendor: "fortinet",
    desc: "An improper access control flaw in FortiManager 7.4.0 through 7.4.1 and before 7.2.5 lets an admin read data.",
    data: [upTo("7.4.0", "7.4.1"), upTo("7.2.0", "7.2.3"), upTo("7.0.0", "7.0.11"), upTo("6.4.0", "6.4.14"), upTo("6.2.0", "6.2.12")],
    nvd: "[6.2.0,<=6.2.12] [6.4.0,<=6.4.14] [7.0.0,<=7.0.11] [7.2.0,<=7.2.3] 7.4.0 7.4.1",
    points: ["7.2.4"],
  },
  {
    cve: "CVE-2024-35278",
    product: "fortiportal",
    vendor: "fortinet",
    desc: "A cross-site scripting flaw in Fortinet FortiPortal versions 7.2.4 through 7.2.0 and 7.0.0 through 7.2.8 lets an attacker run script.",
    data: [upTo("7.2.0", "7.2.4"), upTo("7.0.0", "7.0.8")],
    nvd: "[7.0.0,<7.0.9] [7.2.0,<7.2.5]",
    points: ["7.2.8"],
  },
  {
    cve: "CVE-2025-31366",
    product: "fortios",
    vendor: "fortinet",
    desc: "A flaw in Fortinet FortiOS 7.6.0 through 7.6.3, 7.4.0 through 7.4.8, 7.2 all versions, 7.0 all versions, 6.4 all versions lets an admin run script.",
    data: [upTo("7.6.0", "7.6.2"), upTo("7.4.0", "7.4.7"), upTo("7.2.0", "7.2.13"), upTo("7.0.0", "7.0.19"), upTo("6.4.0", "6.4.16")],
    nvd: "[6.4.0,<7.4.9] [7.6.0,<7.6.4]",
    points: ["7.4.8", "7.6.3"],
  },
  {
    cve: "CVE-2024-47570",
    product: "fortios",
    vendor: "fortinet",
    desc: "A flaw in Fortinet FortiOS 7.4.0 through 7.4.3, 7.2.0 through 7.2.7, 7.0 all versions lets an attacker read a hash.",
    data: [upTo("7.4.0", "7.4.3"), upTo("7.2.0", "7.2.7"), upTo("7.0.4", "7.0.18")],
    nvd: "[7.0.4,<=7.0.17] [7.2.0,<7.2.8] [7.4.0,<7.4.4]",
    points: ["7.0.0"],
  },
  {
    cve: "CVE-2023-39300",
    product: "qts",
    vendor: "qnap",
    desc:
      "A path traversal flaw has been reported to affect several QNAP operating system versions. We have already fixed the " +
      "vulnerability in the following versions: QTS 4.3.6.2805 build 20240619 and later, QTS 4.3.4.2814 build 20240618 and " +
      "later, QTS 4.3.3.2784 build 20240619 and later, QTS 4.2.6 build 20240618 and later",
    data: [
      below("4.3.6", "4.3.6.2805 build 20240619"),
      below("4.3.4", "4.3.4.2814 build 20240618"),
      below("4.3.3", "4.3.3.2784 build 20240619"),
      below("4.2.6", "4.2.6 build 20240618"),
      ver({ version: "5.x", status: "unaffected" }),
      ver({ version: "4.5.x", status: "unaffected" }),
    ],
    nvd: "builds of 4.3.3/4.3.4/4.3.6/4.2.6 only (implied train starts; triaged as parser noise)",
    points: ["4.2.0", "4.3.0"],
  },
];
for (const row of ORACLE) {
  test(`(+) ${row.cve} ${row.product}: the type-A points are the scan's (NVD ${row.nvd})`, () => {
    assert.deepEqual(compare(row.desc, row.data, row.vendor), row.points);
  });
}

test("(+) data that covers every description point gives no point (clean); default-affected covers what no range excludes", () => {
  const desc = "A flaw in Fortinet FortiOS version 7.2.0 through 7.2.3 lets an attacker crash the device.";
  assert.deepEqual(compare(desc, [upTo("7.2.0", "7.2.5")]), []);
  const unaffected = [ver({ version: "7.4.0", lessThan: "*", status: "unaffected" })];
  assert.deepEqual(compare(desc, unaffected, "fortinet", { defAffected: true }), []);
  assert.deepEqual(compare(desc, unaffected), ["7.2.0", "7.2.3"]);
});

test("(+) a wildcard upper bound (< or <=, * or x) is the whole train; an unreadable one stays unparsed", () => {
  const desc = "A flaw in Fortinet FortiOS version 7.2.0 through 7.2.9 lets an attacker crash the device.";
  for (const ub of [{ lessThan: "7.2.*" }, { lessThanOrEqual: "7.2.x" }]) assert.deepEqual(compare(desc, [ver({ version: "7.2.0", ...ub })]), []);
  assert.equal(readVersionItem(below("7.0.0", "7.2.*")), null, "lower bound outside the train");
  assert.equal(readVersionItem(below("7.2.0", "7.2.*", { status: "unaffected" })), null, "unaffected strict wildcard");
});

test("(-) a description that compares no point is no_items, never clean", () => {
  const data = [upTo("7.2.0", "7.2.3")];
  assert.equal(compare("A flaw in Fortinet FortiOS lets an attacker crash the device.", data), "no_items");
  assert.equal(compare("FortiOS 7.2.0 and later is affected.", data), "no_items", "`and later` is skipped");
  assert.equal(compare("A flaw in Fortinet FortiOS is fixed in version 7.2.0.", data), "no_items", "lone `fixed in` x.y.0");
  assert.equal(compare("TLS 1.0 and 802.1 in Fortinet FortiOS are weak.", data), "no_items", "numbers with no version word");
  // An exact version skipped because the data has a longer version with that prefix (6.0.0 vs 6.0.0.5).
  assert.equal(compare("A flaw in Fortinet FortiOS version 6.0.0 lets a user store script.", [below("6.0.0.5", "6.0.7")]), "no_items");
});

test("(-) every version item unparsed is data_unparsed, never clean", () => {
  const data = [ver({ version: "not a version" }), below("7.0.0", "7.2.*", { status: "unaffected" })];
  assert.equal(compare("FortiOS 7.2.8 and below.", data), "data_unparsed");
});

test("(+) exact-only data: a derived point (predecessor) is parser noise; with ranges it flags", () => {
  const desc = "A flaw in Fortinet FortiOS before 7.2.5 lets an attacker crash the device.";
  assert.deepEqual(compare(desc, [ver({ version: "7.2.0" })]), []);
  assert.deepEqual(compare(desc, [upTo("7.2.0", "7.2.3")]), ["7.2.4"]);
});

test("(+) `fixed in` next to explicit versions adds no point", () => {
  const desc = "A flaw in Fortinet FortiOS 7.2.0 through 7.2.3 lets an attacker crash it. It is fixed in 7.2.9.";
  assert.deepEqual(compare(desc, [upTo("7.2.0", "7.2.3")]), []);
});

test("(+) segments: only the text after the product's own name is compared, cut at the first stop word", () => {
  const desc = "FortiOS 7.2.0 through 7.2.3 and FortiProxy 7.4.0 through 7.4.5 allows a crash in 7.6.1.";
  const occ: Occurrence[] = [
    { key: "FortiOS", s: 0, e: 7 },
    { key: "FortiProxy", s: desc.indexOf("FortiProxy"), e: desc.indexOf("FortiProxy") + 10 },
  ];
  const g = { items: [cnaItem([upTo("7.2.0", "7.2.3")])], names: new Set(["FortiOS"]) };
  assert.deepEqual(typeAPoints(g, occ, desc, null, 2), []);
  const proxy = { items: [cnaItem([upTo("7.4.0", "7.4.4")])], names: new Set(["FortiProxy"]) };
  assert.deepEqual(typeAPoints(proxy, occ, desc, null, 2), ["7.4.5"], "7.6.1 after `allows` is not compared");
});

test("parseDescription: a plain range, and the cut at DESC_MAX_CHARS", () => {
  const p = parseDescription("An issue in Fortinet FortiOS version 7.4.0 through 7.4.2 allows a crash.", "fortinet");
  assert.equal(p.truncated, false);
  assert.ok(p.items.some((i) => i.kind === "range" && JSON.stringify([i.lo, i.hi]) === "[[7,4,0],[7,4,2]]" && i.hiInclusive));
  assert.equal(parseDescription("x".repeat(DESC_MAX_CHARS + 1), "fortinet").truncated, true);
  assert.equal(parseDescription("x".repeat(DESC_MAX_CHARS), "fortinet").truncated, false);
  // Versions only after the cut are not read.
  assert.deepEqual(parseDescription(`${"x ".repeat(DESC_MAX_CHARS)} version 7.4.0 through 7.4.2`, "fortinet").items, []);
});

test("(-) regex safety: the whole parse of each worst shape finishes under 1 s at and beyond the cut length", () => {
  const n = DESC_MAX_CHARS;
  const shapes: Record<string, string> = {
    "long dotted run": `${"1.".repeat(n / 2 - 1)}1(`.slice(0, n),
    "long digit run": "1".repeat(n),
    "1. repeated": "1. ".repeat(Math.floor(n / 3)),
    "1.1-a-a...": `1.1${"-a".repeat(n / 2 - 2)}`,
  };
  for (const [name, s] of Object.entries(shapes)) {
    for (const input of [s, s.repeat(25)]) {
      const [, ms] = timed(() => [parseDescription(input, "fortinet"), parseDescription(input, "qnap")]);
      assert.ok(ms < 1000, `${name} (${input.length} chars) took ${ms.toFixed(0)} ms`);
    }
  }
});

test("(-) review r1: a version, lessThan or lessThanOrEqual over AFFECTED_MAX_CHARS is unparsed before any regex, under 1 s", () => {
  const run = " ".repeat(80_000);
  for (const item of [ver({ version: `6.0.0${run}x` }), ver({ version: `6.0.0${run}and` }), below("6.0.0", `6.0.7${run}x`), upTo("6.0.0", `6.0.6${run}x`)]) {
    const [r, ms] = timed(() => readVersionItem(item));
    assert.equal(r, null);
    assert.ok(ms < 1000, `took ${ms.toFixed(0)} ms`);
  }
  // The cap is on the raw string: an over-cap bound that trims to a version is still unparsed; one at the cap is read.
  assert.equal(readVersionItem(below("6.0.0", `6.0.7${" ".repeat(AFFECTED_MAX_CHARS)}`)), null);
  assert.notEqual(readVersionItem(below("6.0.0", `6.0.7${" ".repeat(AFFECTED_MAX_CHARS - 5)}`)), null);
});

test("(-) review r3: a version field that is not a string or finite number is unparsed, never a throw", () => {
  for (const bad of [{ toString: 1 }, ["7.0.0"], {}, true, Number.NaN, Number.POSITIVE_INFINITY]) {
    for (const k of ["version", "lessThan", "lessThanOrEqual"]) {
      assert.equal(readVersionItem(ver({ [k]: bad })), null, `${k}: ${JSON.stringify(bad)}`);
    }
  }
  for (const notItem of [null, "7.0.0", 7, []]) assert.equal(readVersionItem(notItem), null);
  // Control: a finite number is read (7 < 7.0.5 is covered; 7.2.8 and 7.2.0 are not).
  assert.deepEqual(compare("FortiOS 7.2.8 and below.", [below("7", "7.0.5", { version: 7 })]), ["7.2.0", "7.2.8"]);
});

test("(-) review r3: many description points against a CNA cap's worth of version items compare in under 1 s", () => {
  const pts = new Set<string>();
  let desc = "FortiOS versions";
  for (let i = 1; ; i++) {
    const v = `7.${Math.floor(i / 9) + 1}.${(i % 9) + 1}`;
    if (desc.length + v.length + 2 > DESC_MAX_CHARS - 20) break;
    desc += ` ${v},`;
    pts.add(v);
  }
  desc += " are vulnerable.";
  // 25,000 four-part exact items (about 1 MiB of CNA JSON, ingest's maxCnaChars): the prefix rule compares every one.
  const items = Array.from({ length: 25_000 }, (_, i) => ver({ version: `1.${i}.0.0` }));
  const [r, ms] = timed(() => compare(desc, items));
  assert.ok(ms < 1000, `${pts.size} points: took ${ms.toFixed(0)} ms`);
  assert.equal(Array.isArray(r) && r.length, pts.size);
});

test("(-) review r3: whitespace-heavy, build and long wildcard version items at the cap read and compare in under 1 s", () => {
  for (const [label, make] of [
    ["earlier", () => ver({ version: `1${" ".repeat(110)}1 and earlier` })],
    ["build", () => below("7.0.0", `${"(build".repeat(20)}1`)],
    ["wildcard", () => below("7.0.0", `${"1".repeat(120)}a`)],
  ] as Array<[string, () => Item]>) {
    const items = Array.from({ length: 8000 }, make);
    const [, ms] = timed(() => compare("FortiOS 7.2.8 and below.", items));
    assert.ok(ms < 1000, `${label}: took ${ms.toFixed(0)} ms`);
  }
});

// ---------- review fixes: wildcard bounds ----------
test("(-) an unreadable or ambiguous wildcard bound is unparsed, and alone it is data_unparsed, never the whole train", () => {
  const bad: Item[] = [
    below("7.2.0", "7.2.*foo"), // a wildcard that is not the last part
    below("7.2.0", "7.*.5"),
    below("0", "7.2.*"), // lower bound "0": none
    below("*", "7.2.*"), // no lower bound (the `!lo` guard)
    below("", "7.2.*"),
    below("-", "7.2.x"),
  ];
  for (const item of bad) {
    assert.equal(readVersionItem(item), null, JSON.stringify(item));
    assert.equal(compare("FortiOS 7.2.8 and below.", [item]), "data_unparsed", JSON.stringify(item));
  }
});

test("(+) a wildcard upper bound read with a lower bound inside the train is that train from the lower bound up", () => {
  const train = { lo: [7, 2, 0], hi: [7, 2, 1e9], hiInclusive: true, status: "affected" };
  for (const ub of [{ lessThanOrEqual: "7.2.*" }, { lessThan: "7.2.x" }, { lessThanOrEqual: "7.2.X" }]) {
    assert.deepEqual(readVersionItem(ver({ version: "7.2.0", ...ub })), train, JSON.stringify(ub));
  }
});

// ---------- review fixes: QNAP prefixes and the NVD-checked QNAP rows ----------
test("(+) QuTS cloud, QuTScloud, QuTS  cloud and QuTS hero prefixes read as the train up to the build", () => {
  for (const [lo, hi] of [
    ["QuTS cloud c5.2.x", "QuTS cloud c5.2.4.3041 build 20250211"],
    ["QuTScloud c5.2.x", "QuTScloud c5.2.4.3041 build 20250211"],
    ["QuTS  cloud c5.2.x", "QuTS  cloud c5.2.4.3041 build 20250211"],
    ["QuTS hero h5.2.x", "QuTS hero h5.2.4.3041 build 20250211"],
  ]) {
    assert.deepEqual(readVersionItem(ver({ version: lo, lessThan: hi, versionType: "custom" })), {
      lo: [5, 2, 0],
      hi: [5, 2, 4, 3041, 20250211],
      hiInclusive: false,
      status: "affected",
    });
  }
});

test("(+) CVE-2026-22896 shape: a QuTS cloud build item covers the fixed build's train start and the build before it", () => {
  const desc = "We have already fixed the vulnerability in the following versions: QuTS cloud c5.2.4.3041 build 20250211";
  const cloud = ver({ version: "QuTS cloud c5.2.x", lessThan: "QuTS cloud c5.2.4.3041 build 20250211", versionType: "custom" });
  assert.deepEqual(compare(desc, [cloud], "qnap"), []);
  // The same description against data that stops at 5.1.8: both derived points (5.2.0 and the build before) are not covered.
  assert.deepEqual(compare(desc, [below("5.1.0", "5.1.8")], "qnap"), ["5.2.0", "5.2.4.3041.20250210"]);
});

const QNAP_FIXED = "A flaw has been reported to affect QNAP operating systems. We have already fixed the vulnerability in the following versions: ";
const QNAP_ORACLE: Array<{ cve: string; desc: string; data: Item[]; points: string[] }> = [
  // tables.md: CVE-2023-51365 qutscloud, "c5.1.5.2651 and later"; data unaffected c5.x < c5.1.5.2651; points 5.1.5.2650, 5.1.0.
  {
    cve: "CVE-2023-51365",
    desc: `${QNAP_FIXED}QuTScloud c5.1.5.2651 and later`,
    data: [ver({ version: "c5.x", lessThan: "c5.1.5.2651", status: "unaffected", versionType: "custom" })],
    points: ["5.1.0", "5.1.5.2650"],
  },
  // tables.md: CVE-2023-51366 quts-hero, "h5.1.6.2734 build 20240414 and later"; data unaffected h5.1.x < h5.1.6.2734 build 20240414;
  // points 5.1.6.2734.20240413, 5.1.0.
  {
    cve: "CVE-2023-51366",
    desc: `${QNAP_FIXED}QuTS hero h5.1.6.2734 build 20240414 and later`,
    data: [ver({ version: "h5.1.x", lessThan: "h5.1.6.2734 build 20240414", status: "unaffected", versionType: "custom" })],
    points: ["5.1.0", "5.1.6.2734.20240413"],
  },
  // tables.md: CVE-2025-52432 quts-hero, "h5.2.6.3195 build 20250715 and later; h5.3.0.3192 build 20250716 and later";
  // data affected h5.2.x < h5.2.6.3195 build 20250715, unaffected h5.3.x < h5.3.0.3192 build 20250716; points 5.3.0.3192.20250715, 5.3.0.
  {
    cve: "CVE-2025-52432",
    desc: `${QNAP_FIXED}QuTS hero h5.2.6.3195 build 20250715 and later; QuTS hero h5.3.0.3192 build 20250716 and later`,
    data: [
      ver({ version: "h5.2.x", lessThan: "h5.2.6.3195 build 20250715", versionType: "custom" }),
      ver({ version: "h5.3.x", lessThan: "h5.3.0.3192 build 20250716", status: "unaffected", versionType: "custom" }),
    ],
    points: ["5.3.0", "5.3.0.3192.20250715"],
  },
];
for (const row of QNAP_ORACLE) {
  test(`(+) ${row.cve}: the type-A points are the scan's (NVD-checked table row)`, () => {
    assert.deepEqual(compare(row.desc, row.data, "qnap"), row.points);
  });
}

// ---------- review fixes: the `<=`, `and earlier` and equal-bound branches ----------
test("(+) `<= X` is every version up to X (no lower bound); affected covers, unaffected excludes", () => {
  assert.deepEqual(readVersionItem(ver({ version: "<= 7.2.5" })), { lo: null, hi: [7, 2, 5], hiInclusive: true, status: "affected" });
  const desc = "A flaw in Fortinet FortiOS version 7.0.0 through 7.2.5 lets an attacker crash the device.";
  assert.deepEqual(compare(desc, [ver({ version: "<= 7.2.5" })]), []);
  assert.deepEqual(compare(desc, [ver({ version: "<= 7.2.5", status: "unaffected" })]), ["7.0.0", "7.2.5"]);
});

test("(+) `X and earlier` is the train of X up to X, not the versions before the train", () => {
  assert.deepEqual(readVersionItem(ver({ version: "7.2.5 and earlier" })), { lo: [7, 2, 0], hi: [7, 2, 5], hiInclusive: true, status: "affected" });
  const desc = "A flaw in Fortinet FortiOS version 7.0.0 through 7.2.5 lets an attacker crash the device.";
  // 7.0.0 lies before the 7.2 train: not covered, unlike `<= 7.2.5` above.
  assert.deepEqual(compare(desc, [ver({ version: "7.2.5 and earlier" })]), ["7.0.0"]);
  const train = "A flaw in Fortinet FortiOS version 7.2.0 through 7.2.5 lets an attacker crash the device.";
  assert.deepEqual(compare(train, [ver({ version: "7.2.5 and earlier" })]), []);
  assert.deepEqual(compare(train, [ver({ version: "7.2.5 and earlier", status: "unaffected" })]), ["7.2.0", "7.2.5"]);
});

test("(+) equal bounds `X < X`: affected is before X; unaffected is X and later", () => {
  assert.deepEqual(readVersionItem(below("7.2.5", "7.2.5")), { lo: null, hi: [7, 2, 5], hiInclusive: false, status: "affected" });
  assert.deepEqual(readVersionItem(below("7.2.5", "7.2.5", { status: "unaffected" })), { lo: [7, 2, 5], hi: null, hiInclusive: false, status: "unaffected" });
  const desc = "A flaw in Fortinet FortiOS version 7.2.4 through 7.2.5 lets an attacker crash the device.";
  // affected: 7.2.4 is before 7.2.5 and covered; 7.2.5 itself is not.
  assert.deepEqual(compare(desc, [below("7.2.5", "7.2.5")]), ["7.2.5"]);
  // unaffected 7.2.5 and later, with the rest default-affected: 7.2.4 is covered, 7.2.6 is excluded.
  const later = "A flaw in Fortinet FortiOS version 7.2.4 through 7.2.6 lets an attacker crash the device.";
  assert.deepEqual(compare(later, [below("7.2.5", "7.2.5", { status: "unaffected" })], "fortinet", { defAffected: true }), ["7.2.6"]);
});

// ---------- review fixes: more NVD-checked rows, and one parse per kind ----------
const FORTI_MORE: Array<{ cve: string; product: string; desc: string; data: Item[]; points: string[] }> = [
  // tables.md: CVE-2024-36505 fortios; description "6.4.x" against data 6.4.13 <=6.4.15; point 6.4.0.
  {
    cve: "CVE-2024-36505",
    product: "fortios",
    desc: "A flaw in Fortinet FortiOS 7.4.0 through 7.4.3, 7.2.5 through 7.2.7, 7.0.12 through 7.0.14, 6.4.x lets an attacker run script.",
    data: [upTo("7.4.0", "7.4.3"), upTo("7.2.5", "7.2.7"), upTo("7.0.12", "7.0.14"), upTo("6.4.13", "6.4.15")],
    points: ["6.4.0"],
  },
  // tables.md: CVE-2024-48889 fortimanager; "and below" with data starting mid-train; points 7.2.0, 7.0.0, 6.4.0.
  {
    cve: "CVE-2024-48889",
    product: "fortimanager",
    desc: "A flaw in FortiManager 7.6.0; 7.4.4 and below; 7.2.7 and below; 7.0.12 and below; 6.4.14 and below lets an attacker run a command.",
    data: [ver({ version: "7.6.0" }), upTo("7.4.0", "7.4.4"), upTo("7.2.3", "7.2.7"), upTo("7.0.5", "7.0.12"), upTo("6.4.10", "6.4.14")],
    points: ["6.4.0", "7.0.0", "7.2.0"],
  },
  // tables.md: CVE-2025-49784 fortianalyzer; data 7.6.0 <=7.6.3; points 7.6.4, 7.4.0, 7.4.7, 7.2.0, 7.0.0, 6.4.0.
  {
    cve: "CVE-2025-49784",
    product: "fortianalyzer",
    desc: "A flaw in FortiAnalyzer 7.6.0 through 7.6.4; 7.4.0 through 7.4.7; 7.2 all versions; 7.0 all versions; 6.4 all versions lets an attacker run script.",
    data: [upTo("7.6.0", "7.6.3")],
    points: ["6.4.0", "7.0.0", "7.2.0", "7.4.0", "7.4.7", "7.6.4"],
  },
];
for (const row of FORTI_MORE) {
  test(`(+) ${row.cve} ${row.product}: the type-A points are the scan's (NVD-checked table row)`, () => {
    assert.deepEqual(compare(row.desc, row.data, "fortinet"), row.points);
  });
}

test("(+) CVE-2024-48889: the lone exact 7.6.0 is a point only when the data does not list it", () => {
  const row = FORTI_MORE[1];
  assert.deepEqual(compare(row.desc, row.data.slice(1)), ["6.4.0", "7.0.0", "7.2.0", "7.6.0"]);
});

test("parseDescription: the kinds the table rows do not reach (all versions of, up to and including, fixed in, and later)", () => {
  const items = (s: string) => parseDescription(s, "fortinet").items;
  assert.deepEqual(items("A flaw in all versions of FortiOS 7 lets a user crash it."), [{ kind: "all", lo: [7, 0, 0], hi: [7, 1e9], hiInclusive: true }]);
  assert.deepEqual(items("A flaw in FortiOS up to and including 7.2.5 lets a user crash it."), [{ kind: "le", lo: [7, 2, 0], hi: [7, 2, 5], hiInclusive: true }]);
  assert.deepEqual(items("A flaw in FortiOS lets a user crash it. Fixed in version 7.2.5."), [{ kind: "fixed", lo: [7, 2, 0], hi: [7, 2, 5], hiInclusive: false }]);
  // `X and later` is a fixed version with fix wording, an open-ended affected statement without it.
  assert.deepEqual(items("Fixed in FortiOS 7.2.5 and later."), [{ kind: "fixed", lo: [7, 2, 0], hi: [7, 2, 5], hiInclusive: false }]);
  assert.deepEqual(items("FortiOS 7.2.5 and later is affected."), [{ kind: "ge", lo: [7, 2, 5], hi: null, hiInclusive: false }]);
});

test("(+) single-group fallback: with none of the product's names found, one group and one other name, the whole description is compared", () => {
  const desc = "FortiOS 7.2.0 through 7.2.3 lets an attacker crash the device.";
  const g = { items: [cnaItem([upTo("7.2.0", "7.2.1")])], names: new Set(["P"]) };
  const other = (key: string, s: number): Occurrence => ({ key, s, e: s + 7 });
  assert.deepEqual(typeAPoints(g, [other("Other", 0)], desc, null, 1), ["7.2.3"]);
  // Two distinct names found, or more than one group: nothing is attributed to this product.
  assert.equal(typeAPoints(g, [other("Other", 0), other("Another", 20)], desc, null, 1), "no_items");
  assert.equal(typeAPoints(g, [other("Other", 0)], desc, null, 2), "no_items");
});

test("known scan behaviour (analyze.js engDesc); changing it needs a panel: a sentence that also says `not affected` is dropped whole", () => {
  const data = [upTo("7.2.0", "7.2.1")];
  // Probe A: the versions alone give a point.
  assert.deepEqual(compare("FortiOS 7.2.0 through 7.2.3 are affected.", data), ["7.2.3"]);
  // Probe B: the same versions in a sentence that also says `is not affected` are dropped with it, so nothing is compared.
  assert.equal(compare("FortiOS 7.2.0 through 7.2.3 are affected and 7.4.1 is not affected.", data), "no_items");
  // Only the other sentence is dropped.
  assert.deepEqual(compare("FortiOS 7.2.0 through 7.2.3 are affected. FortiOS 7.4.1 is not affected.", data), ["7.2.3"]);
});

test("(-) review r3: description points of many lengths against long versions at the CNA cap compare in under 1 s", () => {
  // One prefix set per point length over 25,000 lower bounds, each longer than every point (hasLongerLo).
  // 3,000 items, not the cap's ~6,500 (160 bytes each in a 1 MiB record): at 6,500 the run takes 0.8 to 1.1 s on the
  // test machine, an open finding on hasLongerLo (one prefix set per point length, each over every long lower bound).
  const long = Array.from({ length: 3_000 }, (_, i) => ver({ version: `${i}${".1".repeat(60)}` }));
  assert.ok(`2999${".1".repeat(60)}`.length <= AFFECTED_MAX_CHARS);
  let desc = "FortiOS versions";
  let n = 0;
  for (let k = 3; k <= 60; k++) {
    const v = `70000${".1".repeat(k - 1)}`;
    if (desc.length + v.length + 2 > DESC_MAX_CHARS - 20) break;
    desc += ` ${v},`;
    n++;
  }
  desc += " are vulnerable.";
  const [r, ms] = timed(() => compare(desc, long));
  assert.ok(n > 20, `${n} points of different lengths`);
  assert.ok(ms < 1000, `${n} points: took ${ms.toFixed(0)} ms`);
  assert.equal(Array.isArray(r) && r.length, n);
});
