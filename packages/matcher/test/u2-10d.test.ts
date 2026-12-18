// U2.10d: expected behaviour, written before the change (rule 2: never not_affected or not_listed by mistake).
//   Q1. A catalog product flagged `partial_exact_lists` (Cisco ISE-PIC, Meraki MX, MR, MV, Campus Gateway): its
//       vendor-filed exact-only entries list only some releases, so every unlisted version is unverified
//       (parser "d26:partial-list"). Unflagged products keep not_listed. Plus: an exact value that does not
//       start with a letter or digit ("-16-2", ".16.6", CVE-2024-20509) is unparsed.
//   Q2. Under default `unaffected`, an affected exact with exactly two numeric parts ("2025.1", "12.0") is an
//       open start: versions above it that no other rule decides are unverified (parser "generic:open-head").
//       WatchGuard CVE-2025-12196, -13936, -13938. No cap at the train: the train after 2025.1 is 2026.x.
//   Q3. Cisco IOS XR: for a range with a three-part bound a.b.c, a version in train a.b whose third part is 10
//       or more is unverified (parser "cisco:xr-maintenance"); CVE-2020-3118 "< 6.6.3" and 6.6.25.
//   N3. In the D-26 test, an unaffected rule of kind `all` (the default written as a row) is inert. SYNTHETIC:
//       no real record has the shape (0 of 313 non-vendor mapped entries on the hosted corpus). Review r2 S1: an
//       unaffected range from an all-zero lower bound ("0.0.0", "0.0") with no upper bound is the same row.
// Each test puts its positive assertions first, so it fails by assertion on the unchanged source; the
// negative cases (behaviour that must not change) follow in the same test.
// Fixtures: fixtures/u2-10d-cves.json (provenance in fixtures/u2-10d-cves.md); N3 reuses CVE-2025-34172 from
// fixtures/u2-10b-cves.json.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry, type NormalizeOptions } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import type { CnaAffected, NormalizedEntry } from "../src/types.ts";

interface Fixture { id: string; assignerOrgId: string; affected: CnaAffected[] }
const load = (name: string): Fixture[] => JSON.parse(readFileSync(new URL(`../fixtures/${name}.json`, import.meta.url), "utf8"));
const fixtures = load("u2-10d-cves");
const record = (id: string, from: Fixture[] = fixtures): Fixture => {
  const f = from.find((x) => x.id === id);
  assert.ok(f, `${id} is in the fixtures`);
  return f;
};
const entry = (id: string, product: RegExp, from?: Fixture[]): CnaAffected => {
  const a = record(id, from).affected.find((x) => product.test(x.product ?? ""));
  assert.ok(a, `${id} has a product matching ${product}`);
  return a;
};

const VENDOR = { filedByVendor: true } as const;
const FLAGGED = { filedByVendor: true, partialList: true } as const;
const verdict = (entries: NormalizedEntry[], version: string, platform?: string) =>
  evaluate(entries, platform === undefined ? { version } : { version, platform });
const status = (a: CnaAffected, version: string, opts: NormalizeOptions = VENDOR) => verdict([normalizeEntry(a, opts)], version).status;
const parsers = (a: CnaAffected, opts: NormalizeOptions = VENDOR) => normalizeEntry(a, opts).rules.map((r) => r.parser);
// A whole record, every entry normalised the same way (the Fireware records split by platform).
const all = (id: string, opts: NormalizeOptions = VENDOR) => record(id).affected.map((a) => normalizeEntry(a, opts));
const recStatus = (id: string, version: string, platform?: string) => verdict(all(id), version, platform).status;

const PARTIAL_REASON = "the vendor's record lists only some releases for this product; check the vendor's advisory";

// ---------------------------------------------------------------------------------------------------------
// Q1. Partial exact lists, per product.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) Q1: CVE-2026-20147 ISE-PIC with the flag: listed heads affected, every other release unverified", () => {
  const pic = entry("CVE-2026-20147", /Passive Identity Connector/);
  assert.equal(status(pic, "3.5.0", FLAGGED), "unverified");
  const v = verdict([normalizeEntry(pic, FLAGGED)], "3.4 Patch 3");
  assert.equal(v.status, "unverified");
  assert.equal(v.reason, PARTIAL_REASON);
  assert.equal(v.rule?.parser, "d26:partial-list");
  assert.equal(status(pic, "3.4.0", FLAGGED), "affected");
  // Negative: the flag off pins the scope; 3.5.0 stays not_listed as today.
  assert.equal(status(pic, "3.5.0"), "not_listed");
  assert.equal(status(pic, "3.5.0", { filedByVendor: true, partialList: false }), "not_listed");
  // Negative: the unflagged sibling ISE entry keeps not_listed for a release it does not list.
  assert.equal(status(entry("CVE-2026-20147", /Identity Services Engine/), "3.5 Patch 3"), "not_listed");
});

test("(+) Q1: CVE-2026-20190 ISE-PIC lists only 3.4.0; with the flag 3.5.0 is unverified", () => {
  const pic = entry("CVE-2026-20190", /Passive Identity Connector/);
  assert.equal(status(pic, "3.5.0", FLAGGED), "unverified");
  assert.equal(status(pic, "3.4.0", FLAGGED), "affected");
});

test("(+/-) Q1: CVE-2025-20212 Meraki MX lists trains; with the flag a build is unverified, a listed train affected", () => {
  const mx = entry("CVE-2025-20212", /Meraki MX/);
  assert.equal(status(mx, "18.107.12", FLAGGED), "unverified");
  assert.equal(status(mx, "16.2", FLAGGED), "affected");
  // Negative: without the flag, today's not_listed.
  assert.equal(status(mx, "18.107.12"), "not_listed");
});

test("(+/-) Q1: CVE-2026-76463 Meraki MR with the flag: bare '33.1.2' unverified, 'MR 33.1.2' affected", () => {
  const mr = entry("CVE-2026-76463", /Meraki MR/);
  assert.equal(status(mr, "33.1.2", FLAGGED), "unverified");
  assert.equal(status(mr, "MR 33.1.2", FLAGGED), "affected");
  const cg = entry("CVE-2026-76463", /Campus Gateway/);
  assert.equal(status(cg, "CG 33.1.4", FLAGGED), "unverified");
  assert.equal(status(cg, "CG 33.1.3", FLAGGED), "affected");
});

test("(+/-) Q1 junk guard: CVE-2024-20509 MX values that start with '-' or '.' are unparsed; every version unverified", () => {
  const mx = entry("CVE-2024-20509", /Meraki MX/);
  const rules = normalizeEntry(mx, VENDOR).rules;
  assert.equal(rules.filter((r) => r.kind === "unparsed").length, 11);
  for (const opts of [VENDOR, FLAGGED]) {
    for (const v of ["18.107.12", "16.2", "16-2"]) assert.equal(status(mx, v, opts), "unverified", `${v} ${JSON.stringify(opts)}`);
  }
  // Negative: values that start with a letter or digit stay exact.
  const keep = (version: string) => normalizeEntry({ vendor: "Cisco", product: "p", versions: [{ version, status: "affected" }] }, VENDOR).rules[0];
  for (const v of ["MR 33.1.2", "CG 33.1.3", "X8.5.2", "14SU1", "3.3 Patch 2"]) assert.equal(keep(v).kind, "exact", v);
});

test("(-) Q1: the catch-all does not reach unflagged products, default affected, ranges or non-vendor entries", () => {
  // ASA exact-only, filed by Cisco, unflagged: no catch-all. An unlisted 3-part version stays not_listed; an unlisted
  // build of a listed base is unverified by U2.17's hot-fix rule (not the catch-all), as it was not_listed before.
  const asa = entry("CVE-2024-20293", /Adaptive Security Appliance/);
  assert.ok(!parsers(asa, VENDOR).includes("d26:partial-list"));
  assert.equal(status(asa, "9.19.2"), "not_listed");
  assert.match(verdict([normalizeEntry(asa, VENDOR)], "9.19.1.30").reason, /^the record lists 9\.19\.1 but not build 9\.19\.1\.30; Cisco leaves ASA and FTD hot-fix builds out/);
  // Fortinet exact-only with default unaffected, filed by Fortinet: an unlisted version stays not_affected.
  assert.equal(status(entry("CVE-2019-16149", /FortiClientEMS/), "6.2.1"), "not_affected");
  const pic = entry("CVE-2026-20147", /Passive Identity Connector/);
  // A flagged entry with default affected: no catch-all (it would weaken the default).
  assert.ok(!parsers({ ...pic, defaultStatus: "affected" }, FLAGGED).includes("d26:partial-list"));
  // A flagged entry with a range: not exact-only, so no catch-all.
  const ranged = { ...pic, versions: [...(pic.versions ?? []), { version: "3.0.0", lessThan: "3.1.0", status: "affected" }] };
  assert.ok(!parsers(ranged, FLAGGED).includes("d26:partial-list"));
  // Non-vendor with the flag: D-26 already covers it; one catch-all, the exact-only one.
  const nv = normalizeEntry(pic, { filedByVendor: false, partialList: true }).rules.filter((r) => r.kind === "all");
  assert.deepEqual(nv.map((r) => r.parser), ["d26:exact-only"]);
});

// ---------------------------------------------------------------------------------------------------------
// Q2. A two-part affected exact under default unaffected is an open start.
// ---------------------------------------------------------------------------------------------------------

for (const id of ["CVE-2025-12196", "CVE-2025-13936"]) {
  test(`(+/-) Q2: ${id} Default '2025.1' alone: later releases unverified, older trains unchanged`, () => {
    for (const v of ["2025.1.1", "2025.1.2", "2026.1", "2026.4"]) assert.equal(recStatus(id, v), "unverified", v);
    const head = all(id).flatMap((e) => e.rules).filter((r) => r.parser === "generic:open-head");
    assert.equal(head.length, 1);
    assert.equal(head[0].lo, "2025.1");
    assert.equal(recStatus(id, "2025.1"), "affected");
    assert.equal(recStatus(id, "12.11.4"), "affected");
    // Negative: below the head and decided by nothing else, the default holds.
    assert.equal(recStatus(id, "12.11.5"), "not_affected");
    assert.equal(recStatus(id, "11.12"), "not_affected");
    assert.equal(recStatus(id, "12.5.13", "T15"), "affected");
    assert.equal(recStatus(id, "12.5.14", "T15"), "not_affected");
  });
}

test("(+) Q2: CVE-2025-13938 platform-less '12.0' alone: 12.11.5 unverified (accepted cost: no end given)", () => {
  assert.equal(recStatus("CVE-2025-13938", "12.11.5"), "unverified");
  assert.equal(recStatus("CVE-2025-13938", "12.0"), "affected");
});

// r1 S1. SYNTHETIC: WatchGuard head '2025.1' plus an unaffected '0 .. < *' row (the default written as a row).
// The row opens the head like default unaffected and is made inert, so it clears nothing above the head. Below
// the head the entry's own default decides: not_affected under default unaffected (P1), not_listed with no
// default (P2), since the inert row no longer clears.
const s1Versions = [{ version: "2025.1", status: "affected" }, { version: "0", lessThan: "*", status: "unaffected" }];
const s1P1: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", versions: s1Versions };
const s1P2: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", versions: s1Versions };

test("(+/-) Q2 r1 S1: SYNTHETIC '2025.1' + unaffected '0 .. < *', default unaffected: above the head unverified, below not_affected", () => {
  for (const v of ["2025.1.2", "2026.1"]) assert.equal(status(s1P1, v), "unverified", v);
  assert.equal(status(s1P1, "2025.1"), "affected");
  assert.equal(status(s1P1, "12.11.5"), "not_affected");
});

test("(+/-) Q2 r1 S1: SYNTHETIC '2025.1' + unaffected '0 .. < *', no default: above the head unverified, below not_listed", () => {
  for (const v of ["2025.1.2", "2026.1"]) assert.equal(status(s1P2, v), "unverified", v);
  assert.equal(parsers(s1P2).filter((p) => p === "generic:open-head").length, 1);
  assert.equal(status(s1P2, "2025.1"), "affected");
  assert.equal(status(s1P2, "12.11.5"), "not_listed");
});

// r2 S1. SYNTHETIC: the same row with a zero lower bound spelled "0.0.0" or "0.0" covers every version too, so it
// is read like "0 .. < *": it opens the head, clears nothing above it, and is inert in the D-26 test.
// r3 N1: "0.0.0-0" compares equal to 0 as well.
for (const lo of ["0.0.0", "0.0", "0.0.0-0"]) {
  const rows = [{ version: "2025.1", status: "affected" }, { version: lo, lessThan: "*", status: "unaffected" }];
  test(`(+/-) Q2 r2 S1: SYNTHETIC '2025.1' + unaffected '${lo} .. < *', default unaffected: above the head unverified`, () => {
    const e: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", versions: rows };
    for (const v of ["2025.1.2", "2026.1"]) assert.equal(status(e, v), "unverified", v);
    assert.equal(status(e, "2025.1"), "affected");
    assert.equal(status(e, "12.11.5"), "not_affected");
  });
  test(`(+/-) Q2 r2 S1: SYNTHETIC '2025.1' + unaffected '${lo} .. < *', no default: above the head unverified`, () => {
    const e: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", versions: rows };
    for (const v of ["2025.1.2", "2026.1"]) assert.equal(status(e, v), "unverified", v);
    assert.equal(parsers(e).filter((p) => p === "generic:open-head").length, 1);
    assert.equal(status(e, "12.11.5"), "not_listed");
  });
  test(`(+/-) N3 r2 S1: SYNTHETIC pfSense CE '2.8.1' + unaffected '${lo} .. < *', non-vendor: 2.9.0 unverified`, () => {
    const e: CnaAffected = { vendor: "Netgate", product: "pfSense CE", defaultStatus: "unknown", versions: [{ version: "2.8.1", status: "affected" }, { version: lo, lessThan: "*", status: "unaffected" }] };
    for (const v of ["2.8.0", "2.9.0"]) assert.equal(status(e, v, { filedByVendor: false }), "unverified", v);
    assert.equal(status(e, "2.8.1", { filedByVendor: false }), "affected");
  });
}

test("(-) r2 S1: an unaffected range from a non-zero lower bound is a real statement and still clears", () => {
  const head = { version: "2025.1", status: "affected" };
  const above: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", versions: [head, { version: "0.0.1", lessThan: "*", status: "unaffected" }] };
  assert.equal(status(above, "2026.1"), "not_affected");
  const pf: CnaAffected = { vendor: "Netgate", product: "pfSense CE", versions: [{ version: "2.8.1", status: "affected" }, { version: "0.0.1", lessThan: "*", status: "unaffected" }] };
  assert.equal(status(pf, "2.9.0", { filedByVendor: false }), "not_affected");
});

test("(+) Q2 r2 N2: an open head under no stated default does not claim a default of unaffected", () => {
  const e: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", versions: s1Versions };
  const r = verdict([normalizeEntry(e, VENDOR)], "2025.1.2");
  assert.equal(r.rule?.parser, "generic:open-head");
  assert.doesNotMatch(r.reason, /default/);
  assert.match(r.reason, /2025\.1/);
});

test("(+/-) Q2 r1 S2: SYNTHETIC CVE-2025-12196 shape, an unaffected range above the head still clears", () => {
  const e: CnaAffected = {
    vendor: "WatchGuard",
    product: "Fireware OS",
    defaultStatus: "unaffected",
    versions: [{ version: "2025.1", status: "affected" }, { version: "2025.1.3", lessThan: "*", status: "unaffected" }],
  };
  assert.equal(status(e, "2025.1.2"), "unverified");
  assert.equal(status(e, "2025.1.3"), "not_affected");
  assert.equal(status(e, "2026.1"), "not_affected");
});

test("(+/-) Q2 r1 S2: SYNTHETIC QNAP qualified heads: one head per qualifier, duplicates once", () => {
  const e: CnaAffected = {
    vendor: "QNAP",
    product: "QTS",
    defaultStatus: "unaffected",
    versions: [
      { version: "QTS 5.1", status: "affected" },
      { version: "QuTS hero h5.1", status: "affected" },
      { version: "QTS 5.1", status: "affected" },
    ],
  };
  const heads = normalizeEntry(e, VENDOR).rules.filter((r) => r.parser === "generic:open-head");
  assert.equal(heads.length, 2);
  assert.equal(status(e, "QTS 5.1.3"), "unverified");
  assert.equal(status(e, "QTS 5.1"), "affected");
  assert.equal(status(e, "QTS 5.0.9"), "not_affected");
});

test("(+/-) Q2 r1 N3: an installed version that cannot be ordered gets the generic reason, not the open-head text", () => {
  const e: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", versions: [{ version: "2025.1", status: "affected" }] };
  const r = verdict([normalizeEntry(e, VENDOR)], "1.0#");
  assert.equal(r.status, "unverified");
  assert.match(r.reason, /^could not evaluate: /);
  // Negative: a version the head covers keeps the specific text.
  assert.match(verdict([normalizeEntry(e, VENDOR)], "2025.1.2").reason, /2025\.1 alone; where it ends is not stated/);
});

// Q2 r1 N2 read a one-part affected exact as written ("opens no head"); NORMALIZER_VERSION 9 (D-26 2026-12-16)
// opens its head, as for a two-part one.
test("(+/-) Q2 r1 N2, NV9: a one-part affected exact under default unaffected opens its head (24.1 unverified, 23.9 not_affected)", () => {
  const e: CnaAffected = { vendor: "Fortinet", product: "FortiSandbox Cloud", defaultStatus: "unaffected", versions: [{ version: "24", status: "affected" }] };
  assert.ok(parsers(e).includes("generic:open-head"));
  assert.equal(status(e, "24.1"), "unverified");
  assert.equal(status(e, "23.9"), "not_affected");
});

test("(-) Q2: ranges, three-part exacts and other defaults are read as written", () => {
  // CVE-2025-13937 writes the head as a range start: unchanged.
  assert.equal(recStatus("CVE-2025-13937", "2025.1.2"), "affected");
  assert.equal(recStatus("CVE-2025-13937", "2025.1.3"), "not_affected");
  assert.ok(!all("CVE-2025-13937").some((e) => e.rules.some((r) => r.parser === "generic:open-head")));
  // A three-part exact under default unaffected (Fortinet) is not an open start.
  assert.ok(!parsers(entry("CVE-2019-16149", /FortiClientEMS/)).includes("generic:open-head"));
  // Default unknown (Meraki MV lists two-part values such as 5.4): unchanged.
  assert.ok(!parsers(entry("CVE-2026-76463", /Meraki MV/)).includes("generic:open-head"));
  // An unaffected two-part exact is not an open start either.
  const unaff: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", versions: [{ version: "2025.1", status: "unaffected" }] };
  assert.ok(!parsers(unaff).includes("generic:open-head"));
});

// ---------------------------------------------------------------------------------------------------------
// Q3. IOS XR maintenance releases.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) Q3: CVE-2020-3118 IOS XR '< 6.6.3': 6.6.11, 6.6.12, 6.6.25 unverified", () => {
  const xr = entry("CVE-2020-3118", /IOS XR/);
  for (const v of ["6.6.11", "6.6.12", "6.6.25"]) {
    const r = verdict([normalizeEntry(xr, VENDOR)], v);
    assert.equal(r.status, "unverified", v);
    assert.equal(r.rule?.parser, "cisco:xr-maintenance", v);
  }
  // Negative: the stated range and the other trains are unchanged.
  for (const v of ["6.6.2", "6.5.3", "6.5.351"]) assert.equal(status(xr, v), "affected", v);
  for (const v of ["6.6.3", "6.6.4", "7.0.1", "7.0.12"]) assert.equal(status(xr, v), "not_listed", v);
});

test("(-) Q3: ASA four-part bounds, XR exact-list releases and other vendors are unchanged", () => {
  const asa = entry("CVE-2020-3452", /Adaptive Security Appliance/);
  assert.equal(status(asa, "9.8.4.15"), "affected");
  // 9.8.4.20 is below "< 9.9.2.74" and Cisco has no train scoping, so it is affected today; unchanged.
  assert.equal(status(asa, "9.8.4.20"), "affected");
  assert.equal(status(asa, "9.14.1.10"), "not_listed");
  assert.ok(!parsers(asa).includes("cisco:xr-maintenance"));
  const xrExact = entry("CVE-2022-20846", /IOS XR/);
  assert.equal(status(xrExact, "6.5.92"), "affected");
  // U2.10e: an XR exact list with no default now gets the band too (an unlisted maintenance release cannot be
  // placed between the listed ones), so the listed releases above are what stays unchanged.
  assert.ok(parsers(xrExact).includes("cisco:xr-maintenance"));
  // SYNTHETIC: a Fortinet range, where 7.0.12 > 7.0.9 is the real order.
  const fort: CnaAffected = { vendor: "Fortinet", product: "FortiOS", versions: [{ version: "7.0.0", lessThanOrEqual: "7.0.9", status: "affected" }] };
  assert.equal(status(fort, "7.0.12"), "not_listed");
  assert.ok(!parsers(fort).includes("cisco:xr-maintenance"));
});

test("(+/-) Q3 r1 N4: SYNTHETIC other IOS XR product spellings get the band", () => {
  for (const product of ["Cisco IOS-XR Software", "Cisco IOS XRv 9000 Router", "Cisco IOSXR", "Cisco IOS XRd", "Cisco IOS_XR"]) {
    const xr: CnaAffected = { vendor: "Cisco", product, versions: [{ version: "6.6.1", lessThan: "6.6.3", status: "affected" }] };
    const r = verdict([normalizeEntry(xr, VENDOR)], "6.6.25");
    assert.equal(r.status, "unverified", product);
    assert.equal(r.rule?.parser, "cisco:xr-maintenance", product);
  }
  // Negative: IOS XE and plain IOS are not IOS XR.
  for (const product of ["Cisco IOS XE Software", "Cisco IOS Software", "Cisco IOS XRAY"]) {
    const other: CnaAffected = { vendor: "Cisco", product, versions: [{ version: "6.6.1", lessThan: "6.6.3", status: "affected" }] };
    assert.ok(!parsers(other).includes("cisco:xr-maintenance"), product);
  }
});

test("(+) Q3: SYNTHETIC an IOS XR unaffected range with a three-part bound is emitted as unknown", () => {
  const xr: CnaAffected = { vendor: "Cisco", product: "Cisco IOS XR Software", versions: [{ version: "6.6.3", lessThan: "6.7.0", status: "unaffected" }] };
  const rules = normalizeEntry(xr, VENDOR).rules;
  assert.equal(rules.find((r) => r.kind === "range" && r.parser === "generic:range")?.status, "unknown");
  assert.equal(status(xr, "6.6.25"), "unverified");
});

// ---------------------------------------------------------------------------------------------------------
// N3. SYNTHETIC: an unaffected `all` row is the default written as a row; it does not clear.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) N3: SYNTHETIC CVE-2025-34172 entry plus '0 .. < *' unaffected, non-vendor: other versions unverified", () => {
  const base = entry("CVE-2025-34172", /pfSense CE/, load("u2-10b-cves"));
  const withAll = { ...base, versions: [...(base.versions ?? []), { version: "0", lessThan: "*", status: "unaffected" }] };
  const nonVendor = { filedByVendor: false } as const;
  assert.equal(status(withAll, "2.8.0", nonVendor), "unverified");
  assert.equal(status(withAll, "0.63_10", nonVendor), "affected");
  // Negative: a bounded unaffected range is a real statement and still clears what it covers.
  const bounded = { ...base, versions: [...(base.versions ?? []), { version: "2.8.2", lessThan: "*", status: "unaffected" }] };
  assert.equal(status(bounded, "2.8.2", nonVendor), "not_affected");
  // Negative: filed by the vendor, D-26 does not apply.
  assert.equal(status(withAll, "2.8.0", VENDOR), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Review r3. SYNTHETIC (0 fixture rows have an unaffected row with upper bound "*").
// S1: an every-version unaffected row that carries a platform qualifier is the default written as a row for the
// rules that apply to the same platform (qualifiers equal, or either side has none: the same test evaluate uses).
// S2: on IOS XR, such a row does not clear versions the maintenance band covers.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) r3 S1 Q2: SYNTHETIC pfSense '2.8 CE' + unaffected '0.0.0 CE .. < *', default unaffected: above the head unverified", () => {
  const e: CnaAffected = {
    vendor: "Netgate",
    product: "pfSense",
    defaultStatus: "unaffected",
    versions: [{ version: "2.8 CE", status: "affected" }, { version: "0.0.0 CE", lessThan: "*", status: "unaffected" }],
  };
  for (const v of ["2.8.1 CE", "2.9 CE"]) assert.equal(status(e, v), "unverified", v);
  assert.equal(status(e, "2.8 CE"), "affected");
  assert.equal(status(e, "2.7 CE"), "not_affected");
});

test("(+/-) r3 S1 Q1: SYNTHETIC QNAP 'QTS 5.1' + unaffected 'QTS 0.0.0 .. < *', no default: above the head unverified", () => {
  const e: CnaAffected = { vendor: "QNAP", product: "QTS", versions: [{ version: "QTS 5.1", status: "affected" }, { version: "QTS 0.0.0", lessThan: "*", status: "unaffected" }] };
  for (const v of ["QTS 5.1.2", "QTS 5.2"]) assert.equal(status(e, v), "unverified", v);
  assert.equal(status(e, "QTS 5.1"), "affected");
  assert.equal(status(e, "QTS 5.0"), "not_listed");
});

test("(-) r3 S1: SYNTHETIC a 'QuTS hero' every-version row beside a 'QTS' head: QTS stays not_listed (no head opened), hero stays not_affected", () => {
  const e: CnaAffected = {
    vendor: "QNAP",
    product: "QTS",
    versions: [{ version: "QTS 5.1", status: "affected" }, { version: "QuTS hero h0.0.0", lessThan: "*", status: "unaffected" }],
  };
  assert.ok(!parsers(e).includes("generic:open-head"));
  assert.equal(status(e, "QTS 5.1.2"), "not_listed");
  assert.equal(status(e, "QuTS hero h5.2"), "not_affected");
  assert.equal(status(e, "QTS 5.1"), "affected");
});

test("(+/-) r3 S2 X7: SYNTHETIC IOS XR '< 6.6.3' + unaffected '0 .. < *', no default: 6.6.25 unverified, the row clears nothing", () => {
  const xr: CnaAffected = {
    vendor: "Cisco",
    product: "Cisco IOS XR Software",
    versions: [{ version: "0", lessThan: "6.6.3", status: "affected" }, { version: "0", lessThan: "*", status: "unaffected" }],
  };
  const r = verdict([normalizeEntry(xr, VENDOR)], "6.6.25");
  assert.equal(r.status, "unverified");
  assert.equal(r.rule?.parser, "cisco:xr-maintenance");
  // The row is the default written as a row: made inert, so 6.6.3 falls to not_listed (no stated default).
  assert.equal(status(xr, "6.6.3"), "not_listed");
  assert.equal(status(xr, "6.6.2"), "affected");
});

test("(+/-) r3 N2 X8: SYNTHETIC IOS XR '< 6.6.3' + unaffected '0.0.0 .. < *': no band for train 0.0, other versions readable", () => {
  const xr: CnaAffected = {
    vendor: "Cisco",
    product: "Cisco IOS XR Software",
    versions: [{ version: "0", lessThan: "6.6.3", status: "affected" }, { version: "0.0.0", lessThan: "*", status: "unaffected" }],
  };
  for (const v of ["6.6.3", "7.0.1"]) assert.equal(status(xr, v), "not_listed", v);
  assert.equal(status(xr, "6.6.25"), "unverified");
  assert.ok(!normalizeEntry(xr, VENDOR).rules.some((r) => r.prefix === "0.0"));
});

test("(+/-) r4 S1 R1: SYNTHETIC IOS XR '7.1' + '< 6.6.3' + unaffected '0 .. < *', no default: the row opens the 7.1 head as on IOS XE", () => {
  const versions = [
    { version: "7.1", status: "affected" },
    { version: "0", lessThan: "6.6.3", status: "affected" },
    { version: "0", lessThan: "*", status: "unaffected" },
  ];
  const xr: CnaAffected = { vendor: "Cisco", product: "Cisco IOS XR Software", versions };
  const xe: CnaAffected = { vendor: "Cisco", product: "Cisco IOS XE Software", versions };
  for (const v of ["7.1.2", "7.2"]) {
    const r = verdict([normalizeEntry(xr, VENDOR)], v);
    assert.equal(r.status, "unverified", v);
    assert.equal(r.rule?.parser, "generic:open-head", v);
    assert.equal(status(xe, v), "unverified", `XE ${v}`);
  }
  assert.equal(verdict([normalizeEntry(xr, VENDOR)], "6.6.25").rule?.parser, "cisco:xr-maintenance");
  assert.equal(status(xr, "6.6.25"), "unverified");
  assert.equal(status(xr, "6.6.3"), "not_listed");
  assert.equal(status(xr, "6.6.2"), "affected");
  assert.equal(status(xr, "7.1"), "affected");
});

test("(+/-) r5 N1: SYNTHETIC heads '2.8 Plus' and '2.8 plus' under default unaffected add one open head, not two", () => {
  const e: CnaAffected = {
    vendor: "Netgate",
    product: "pfSense",
    defaultStatus: "unaffected",
    versions: [
      { version: "2.8 Plus", status: "affected" },
      { version: "2.8 plus", status: "affected" },
    ],
  };
  const heads = normalizeEntry(e, VENDOR).rules.filter((r) => r.parser === "generic:open-head");
  assert.equal(heads.length, 1);
  assert.equal(status(e, "2.9 Plus"), "unverified");
});
