// U2.10e: expected behaviour, written before the change (rule 2: never not_affected or not_listed by mistake).
//   Item 1. Within-train skips: in an entry with no default (or `unknown`), a version that no rule decides and
//       that orders strictly between two listed `affected` exact releases of the same train and qualifier is
//       unverified, not not_listed. Train = every token before the last number (`X8.5.2` -> `x 8 5`,
//       `2.7.0 p8` -> `2 7 0 p`, `14SU2a` -> `14 su`; `14` has none). Train ends are unchanged. Evaluation only.
//       Panel question 1 decided as option (a): outlier top-of-train peers (NX-OS `10.3(99w)`) stay in.
//   Item 2. SonicWall: a value with a digit followed by an x-run (`7.0.1-5xxx`) names no build; the statement is
//       unparsed (parser "sonicwall:placeholder"). Gen6 letter suffixes (`28n`, `92sv`) and `7.0.x` unchanged.
//   Item 3. QNAP ` build N`: the build is kept as an ordering token; builds compare only when both sides carry
//       one, and a build bound against an installed version without a build cannot be compared (unverified).
//   Item 4. A range `{version X, lessThanOrEqual X}` is unparsed (parser "generic:range"), except a lossy
//       pfSense `-RELEASE-pN` bound. CVE-2024-42028.
//   NORMALIZER_VERSION "8" is pinned in normalizer-version.test.ts.
// Each test puts its positive assertions first, so it fails by assertion on the unchanged source; the
// negative cases (behaviour that must not change) follow in the same test.
// Fixtures: fixtures/u2-10e-cves.json (provenance in fixtures/u2-10e-cves.md).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry, type NormalizeOptions } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import type { CnaAffected } from "../src/types.ts";

interface Fixture { id: string; filedBy: string; filedByVendor: boolean; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10e-cves.json", import.meta.url), "utf8"));
const record = (id: string): Fixture => {
  const f = fixtures.find((x) => x.id === id);
  assert.ok(f, `${id} is in the fixtures`);
  return f;
};
// One real entry, normalised with the record's own filer flag, as the worker does.
interface Real { a: CnaAffected; opts: NormalizeOptions }
const real = (id: string, product: RegExp): Real => {
  const r = record(id);
  const a = r.affected.find((x) => product.test(x.product ?? ""));
  assert.ok(a, `${id} has a product matching ${product}`);
  return { a, opts: { filedByVendor: r.filedByVendor } };
};
const VENDOR = { filedByVendor: true } as const;
const run = (e: Real | CnaAffected, version: string) => {
  const { a, opts } = "a" in e ? e : { a: e, opts: VENDOR };
  return evaluate([normalizeEntry(a, opts)], { version });
};
const status = (e: Real | CnaAffected, version: string) => run(e, version).status;
const rulesOf = (e: Real | CnaAffected) => {
  const { a, opts } = "a" in e ? e : { a: e, opts: VENDOR };
  return normalizeEntry(a, opts).rules;
};

// Item 1's verdict: unverified, its rule the lower listed release, and the spec's reason naming both peers.
const GAP = /^the record lists (.+) and (.+) as affected but not (.+), which falls between them; check the advisory$/;
const assertGap = (e: Real | CnaAffected, version: string) => {
  const v = run(e, version);
  assert.equal(v.status, "unverified", `${version}: ${v.reason}`);
  const m = GAP.exec(v.reason);
  assert.ok(m, `${version}: reason "${v.reason}"`);
  // The reason names the installed version after the profile's clean (same text here, case aside).
  assert.equal(m[3].toLowerCase(), version.toLowerCase());
  assert.equal(v.rule?.kind, "exact");
  assert.equal(v.rule?.status, "affected");
  assert.equal(v.rule?.value, m[1], "the verdict's rule is the lower listed release");
};

// ---------------------------------------------------------------------------------------------------------
// Item 1. Within-train skips.
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 1 cases 1, 7, 8: CVE-2024-20508 UTD Snort exact list, default unknown: 17.6.4 between 17.6.1a and 17.6.6 is unverified", () => {
  const snort = real("CVE-2024-20508", /UTD SNORT/i);
  for (const v of ["17.6.4", "17.6.3", "17.6.3a", "17.6.5"]) assertGap(snort, v);
  // Case 7: a listed release is still matched first.
  assert.equal(status(snort, "17.6.2"), "affected");
  // Case 8: above the train's top, and a train with no listed release, stay not_listed.
  assert.equal(status(snort, "17.6.7"), "not_listed");
  assert.equal(status(snort, "17.16.1"), "not_listed");
});

test("(+/-) item 1 cases 2, 9: CVE-2024-20254 VCS Expressway, no default: X8.5.2 between X8.5.1 and X8.5.3 unverified, train start X14.0.0 not_listed", () => {
  const vcs = real("CVE-2024-20254", /Video Communication Server/);
  assertGap(vcs, "X8.5.2");
  // Case 9: X14.0.0 is below X14.0.1, the lowest listed release of its train, so it is not between.
  assert.equal(status(vcs, "X14.0.0"), "not_listed");
  assert.equal(status(vcs, "X8.5.1"), "affected");
  assert.equal(status(vcs, "X8.5"), "affected");
});

test("(+/-) item 1 cases 3, 15: CVE-2024-20466 ISE ' pN' list: 2.7.0 p8 and 3.1.0 p8 unverified; CVE-2024-20417 '3.3 Patch 4' stays not_listed (T2 ordering guard)", () => {
  const ise = real("CVE-2024-20466", /Identity Services Engine/);
  assertGap(ise, "2.7.0 p8");
  assertGap(ise, "3.1.0 p8");
  assert.equal(status(ise, "2.7.0 p9"), "affected");
  // Case 15: CVE-2024-20417 lists 3.3 Patch 1, 3.3 Patch 2 and 3.3.0, no higher 3.3 Patch N. Train of
  // '3.3 Patch 4' is '3 3 patch'; 3.3.0 is another train, so there is no upper peer.
  const guard = real("CVE-2024-20417", /Identity Services Engine/);
  assert.equal(status(guard, "3.3 Patch 4"), "not_listed");
  assert.equal(status(guard, "3.3 Patch 3"), "not_listed");
  assert.equal(status(guard, "3.3 Patch 2"), "affected");
  assert.equal(status(guard, "3.3.0"), "affected");
});

test("(+/-) item 1 case 4: CVE-2024-20333 DNA Center, no default: 2.2.2.7 between 2.2.2.6 and 2.2.2.8 unverified", () => {
  const dnac = real("CVE-2024-20333", /DNA Center/);
  assertGap(dnac, "2.2.2.7");
  assert.equal(status(dnac, "2.2.2.6"), "affected");
  // Above the top listed 2.2.2.x release: unchanged.
  assert.equal(status(dnac, "2.2.2.10"), "not_listed");
});

test("(+) item 1 case 5: CVE-2025-20112 entry 2 Finesse '12.6(2)ESn' list without ES5: 12.6(2)ES5 unverified", () => {
  const finesse = real("CVE-2025-20112", /^Cisco Finesse$/);
  assertGap(finesse, "12.6(2)ES5");
});

test("(+/-) item 1 case 14: CVE-2025-20112 entry 5 CUCM '14SUn' list: 14SU2a unverified, 14SU5 not_listed, '14' is no peer", () => {
  const cucm = real("CVE-2025-20112", /^Cisco Unified Communications Manager$/);
  assertGap(cucm, "14SU2a");
  assertGap(cucm, "14SU1a");
  // Above 14SU4, the train's top: unchanged.
  assert.equal(status(cucm, "14SU5"), "not_listed");
  assert.equal(status(cucm, "14"), "affected");
  // SYNTHETIC: a value with one number has no train, so '14' and '16' are never peers of '15'.
  const bare: CnaAffected = { vendor: "Cisco", product: "Cisco Unified Communications Manager", versions: [{ version: "14", status: "affected" }, { version: "16", status: "affected" }] };
  assert.equal(status(bare, "15"), "not_listed");
});

test("(+/-) item 1 cases 6, 10: SYNTHETIC pfSense '2.7.0 CE' and '2.7.2 CE', no default: 2.7.1 CE and bare 2.7.1 unverified, 2.7.1 Plus not_listed", () => {
  const pf: CnaAffected = {
    vendor: "Netgate",
    product: "pfSense",
    versions: [
      { version: "2.7.0 CE", status: "affected" },
      { version: "2.7.2 CE", status: "affected" },
    ],
  };
  assert.equal(status(pf, "2.7.1 CE"), "unverified");
  assert.match(run(pf, "2.7.1 CE").reason, GAP);
  assert.equal(status(pf, "2.7.1"), "unverified");
  // Case 10: another qualifier excludes both peers.
  assert.equal(status(pf, "2.7.1 Plus"), "not_listed");
  assert.equal(status(pf, "2.7.2 CE"), "affected");
});

test("(+/-) item 1 cases 11, 12, 13: SYNTHETIC Acme '1.2.1' and '1.2.3': no default 1.2.2 unverified; default unaffected, an unaffected exact and default affected unchanged", () => {
  const versions = [
    { version: "1.2.1", status: "affected" },
    { version: "1.2.3", status: "affected" },
  ];
  const noDefault: CnaAffected = { vendor: "Acme", product: "Widget", versions };
  assertGap(noDefault, "1.2.2");
  assert.equal(status({ ...noDefault, defaultStatus: "unknown" }, "1.2.2"), "unverified");
  // Case 11: default unaffected is out of scope.
  assert.equal(status({ ...noDefault, defaultStatus: "unaffected" }, "1.2.2"), "not_affected");
  // Case 12: an unaffected exact covering the version wins.
  const unaffMid: CnaAffected = { vendor: "Acme", product: "Widget", versions: [versions[0], { version: "1.2.2", status: "unaffected" }, versions[1]] };
  assert.equal(status(unaffMid, "1.2.2"), "not_affected");
  // Case 13: default affected.
  assert.equal(status({ ...noDefault, defaultStatus: "affected" }, "1.2.2"), "affected");
  // Train ends: below the lowest and above the highest listed release stay not_listed.
  assert.equal(status(noDefault, "1.2.0"), "not_listed");
  assert.equal(status(noDefault, "1.2.4"), "not_listed");
  // Another train between the two numbers is not between: 1.2.1 < 1.2.2.5 < 1.2.3 is train 1.2.2.
  assert.equal(status(noDefault, "1.2.2.5"), "not_listed");
  // An `unknown` exact is no peer; it blocks only its own value.
  const unknownPeer: CnaAffected = { vendor: "Acme", product: "Widget", versions: [versions[0], { version: "1.2.3", status: "unknown" }] };
  assert.equal(status(unknownPeer, "1.2.2"), "not_listed");
  // A range is no peer.
  const rangePeer: CnaAffected = { vendor: "Acme", product: "Widget", versions: [{ version: "1.2.0", lessThan: "1.2.1", status: "affected" }, versions[1]] };
  assert.equal(status(rangePeer, "1.2.2"), "not_listed");
});

test("(+) item 1 panel question 1 (a): CVE-2024-20289 NX-OS, the outlier top-of-train '10.3(99w)' stays a peer: 10.3(5) and 10.3(9) unverified", () => {
  const nxos = real("CVE-2024-20289", /^Cisco NX-OS Software$/);
  // 10.3(4g) is the highest ordinary 10.3 release listed; 10.3(99w) is the special build above it.
  for (const v of ["10.3(5)", "10.3(9)"]) assertGap(nxos, v);
  assert.equal(status(nxos, "10.3(4g)"), "affected");
});

// ---------------------------------------------------------------------------------------------------------
// Item 2. SonicWall x-run placeholder (nits row 278). Synthetic from the nit; the corpus has none.
// ---------------------------------------------------------------------------------------------------------

const sonicos = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "SonicWall",
  product: "SonicOS",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const placeholder = (e: CnaAffected) => rulesOf(e).filter((r) => r.parser === "sonicwall:placeholder");

test("(+) item 2 case 1: SYNTHETIC SonicOS '0 .. <= 7.0.1-5xxx': 7.0.1-5035 unverified, with or without default unaffected", () => {
  const rows = [{ version: "0", status: "affected", lessThanOrEqual: "7.0.1-5xxx" }];
  for (const d of [undefined, "unaffected"]) {
    const e = sonicos(rows, d);
    assert.equal(status(e, "7.0.1-5035"), "unverified", `default ${d}`);
    const p = placeholder(e);
    assert.equal(p.length, 1, `default ${d}`);
    assert.equal(p[0].kind, "unparsed");
    assert.equal(p[0].status, "affected");
  }
});

test("(+/-) item 2 cases 2, 3, 4, 5, 6: SYNTHETIC '5xxx' prose and exact unverified; real Gen6 suffixes (CVE-2026-0516, CVE-2025-40603) and '7.0.x' unchanged", () => {
  for (const version of ["7.0.1-5xxx and older versions", "7.0.1-5xxx"]) {
    const e = sonicos([{ version, status: "affected" }]);
    assert.equal(status(e, "7.0.1-5035"), "unverified", version);
    assert.equal(placeholder(e).length, 1, version);
  }
  // Case 4: real CVE-2026-0516 entry, copied whole (train scoping reads its other bounds).
  const gen6 = real("CVE-2026-0516", /SonicOS/);
  assert.equal(status(gen6, "6.5.5.2-28n"), "affected");
  assert.equal(status(gen6, "6.5.5.2-29n"), "not_listed", "unchanged from NV7");
  assert.equal(status(gen6, "6.5.5.2-27n"), "affected");
  assert.equal(status(gen6, "7.0.1-5169"), "affected");
  assert.ok(!rulesOf(gen6).some((r) => r.parser === "sonicwall:placeholder"));
  // Case 5: real CVE-2025-40603 (SMA100) 'sv' suffix.
  const sma = real("CVE-2025-40603", /SMA100/);
  assert.equal(status(sma, "10.2.2.2-92sv"), "affected");
  assert.ok(!rulesOf(sma).some((r) => r.parser === "sonicwall:placeholder"));
  // Case 6: the '.x' train wildcard (x after a dot) is still a train.
  const train = sonicos([{ version: "7.0.x", status: "affected" }]);
  assert.equal(status(train, "7.0.1-5035"), "affected");
  assert.equal(placeholder(train).length, 0);
});

// ---------------------------------------------------------------------------------------------------------
// Item 3. QNAP ' build N' (nits row 756).
// ---------------------------------------------------------------------------------------------------------

test("(+/-) item 3 case 1: CVE-2026-22896 NVS '< QTS 5.1.8.2823 build 20240712', default unaffected: an earlier build affected, no build unverified", () => {
  const nvs = real("CVE-2026-22896", /Network & Virtual Switch/);
  assert.equal(status(nvs, "QTS 5.1.8.2823 build 20240601"), "affected");
  assert.equal(status(nvs, "QTS 5.1.8.2823"), "unverified");
  assert.equal(status(nvs, "QTS 5.1.8.2823 build 20240712"), "not_affected");
  assert.equal(status(nvs, "QTS 5.1.7.2770 build 20240520"), "affected");
});

test("(+/-) item 3 case 2: CVE-2023-39300 entry 1 QTS '4.2.6 .. < 4.2.6 build 20240618' is a range, not an empty one", () => {
  const qts = real("CVE-2023-39300", /^QTS$/);
  assert.ok(!rulesOf(qts).some((r) => r.kind === "unparsed"), "every statement parses");
  assert.equal(status(qts, "4.2.6 build 20240301"), "affected");
  assert.equal(status(qts, "4.2.6 build 20240618"), "not_affected");
  assert.equal(status(qts, "4.2.6"), "unverified");
});

test("(+/-) item 3 case 3: CVE-2024-13086 entry 1 QTS '5.x .. < QTS 5.2.0.2851 build 20240808': an earlier build of the fix affected", () => {
  const qts = real("CVE-2024-13086", /^QTS$/);
  assert.equal(status(qts, "QTS 5.2.0.2851 build 20240701"), "affected");
  assert.equal(status(qts, "QTS 5.2.0.2851 build 20240808"), "not_affected");
});

const qnap = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "QNAP",
  product: "QTS",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});

test("(+/-) item 3 cases 4, 5, 6, 8: SYNTHETIC an exact with a build against no build unverified; build-less bounds hold every build", () => {
  // Case 5: exact with build; installed without one cannot be compared, and must not be not_listed.
  const withBuild = qnap([{ version: "QTS 5.2.0.2851 build 20240808", status: "affected" }]);
  assert.equal(status(withBuild, "QTS 5.2.0.2851"), "unverified");
  assert.equal(status(withBuild, "QTS 5.2.0.2851 build 20240808"), "affected");
  // Case 4: an exact without build holds every build of it.
  assert.equal(status(qnap([{ version: "QTS 5.2.0.2851", status: "affected" }]), "QTS 5.2.0.2851 build 20240808"), "affected");
  // Case 6: '< X' without build holds no build of X.
  assert.equal(status(qnap([{ version: "5.2.x", status: "affected", lessThan: "QTS 5.2.1.2930" }], "unaffected"), "QTS 5.2.1.2930 build 20241025"), "not_affected");
  // Case 8: '<= X' without build holds every build of X.
  assert.equal(status(qnap([{ version: "5.2.x", status: "affected", lessThanOrEqual: "QTS 5.2.1.2930" }]), "QTS 5.2.1.2930 build 20241025"), "affected");
});

test("(+) item 3 case 7: SYNTHETIC an unaffected bound with a build never clears a version without a build", () => {
  const e = qnap([
    { version: "QTS 5.2.0.2851 build 20240808", status: "unaffected", lessThan: "*" },
    { version: "0", status: "affected", lessThan: "QTS 5.2.0.2851 build 20240808" },
  ]);
  assert.equal(status(e, "QTS 5.2.0.2851"), "unverified");
});

test("(+/-) item 3: CVE-2023-39300 earlier build unverified; WatchGuard '+build' values (CVE-2024-5974) keep their meaning", () => {
  // Positive first (the WatchGuard part is the negative).
  assert.equal(status(real("CVE-2023-39300", /^QTS$/), "4.2.6 build 20240301"), "affected");
  const wg = real("CVE-2024-5974", /Fireware OS/);
  const fw = { a: record("CVE-2024-5974").affected[1], opts: wg.opts };
  assert.equal(fw.a.versions?.[0]?.lessThan, "12.5.12+701324");
  assert.equal(status(fw, "12.5.11"), "affected");
  assert.equal(status(fw, "12.5.12"), "affected");
  // The NV7 verdicts, pinned: '12.5.12' with no build still orders below the bound (the follow-up nit).
  assert.equal(status(fw, "12.5.12+701323"), "affected");
  assert.equal(status(fw, "12.5.12+701324"), "not_affected");
  assert.equal(status(fw, "12.5.13"), "not_affected");
});

// ---------------------------------------------------------------------------------------------------------
// Item 4. A range {version X, lessThanOrEqual X} is one point: unparsed.
// ---------------------------------------------------------------------------------------------------------

test("(+) item 4 case 1: CVE-2024-42028 UniFi Network Application '8.4.62 .. <= 8.4.62', default unaffected: every version unverified", () => {
  const unifi = real("CVE-2024-42028", /UniFi Network Application/);
  assert.equal(record("CVE-2024-42028").filedByVendor, false);
  for (const v of ["8.3.32", "8.4.62", "8.4.63"]) assert.equal(status(unifi, v), "unverified", v);
  const rules = rulesOf(unifi);
  assert.equal(rules.length, 1);
  assert.equal(rules[0].kind, "unparsed");
  assert.equal(rules[0].parser, "generic:range");
});

test("(+/-) item 4 cases 2, 3, 4, 5, 6: SYNTHETIC single point unknown unverified, unaffected ignored; lossy pfSense, real ranges and exacts unchanged", () => {
  const point = (st: string, defaultStatus?: string): CnaAffected => ({
    vendor: "Ubiquiti Inc",
    product: "UniFi Network Application",
    ...(defaultStatus ? { defaultStatus } : {}),
    versions: [{ version: "8.4.62", status: st, lessThanOrEqual: "8.4.62" }],
  });
  // Case 2.
  assert.equal(status(point("unknown"), "8.0.0"), "unverified");
  // Case 3: the unparsed unaffected point is ignored; the default decides.
  assert.equal(status(point("unaffected", "affected"), "8.4.62"), "affected");
  // Case 4: pfSense lossy '-RELEASE-pN' bound stays the point 2.7.2.
  const pf: CnaAffected = { vendor: "Netgate", product: "pfSense", versions: [{ version: "2.7.2-RELEASE", status: "affected", lessThanOrEqual: "2.7.2-RELEASE-p1" }] };
  assert.equal(status(pf, "2.7.2"), "affected");
  // Case 5: a real range.
  const range: CnaAffected = { vendor: "Ubiquiti Inc", product: "UniFi Network Application", defaultStatus: "unaffected", versions: [{ version: "8.4.0", status: "affected", lessThanOrEqual: "8.4.62" }] };
  assert.equal(status(range, "8.4.10"), "affected");
  assert.equal(status(range, "8.4.63"), "not_affected");
  // Case 6: an exact single point.
  const exact: CnaAffected = { vendor: "Ubiquiti Inc", product: "UniFi Network Application", defaultStatus: "unaffected", versions: [{ version: "8.4.62", status: "affected" }] };
  assert.equal(status(exact, "8.4.61"), "not_affected");
  assert.equal(status(exact, "8.4.62"), "affected");
});
