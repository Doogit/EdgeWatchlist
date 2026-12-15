// Test-only: the NV7-vs-NV8 differential check's generator and comparison (used by nv7-diff.test.ts).
// NV7 is the vendored snapshot in fixtures/nv7-matcher (origin/main at NORMALIZER_VERSION "7"); NV8 is src/.
// The promise (rule 2): where NV7 says unverified or affected, NV8 never says not_affected or not_listed.
import { compareVersions, isOrderable } from "../src/compare.ts";
import { evaluate as e8 } from "../src/evaluate.ts";
import { normalizeEntry as n8 } from "../src/normalize.ts";
import { profileFor, splitBuild } from "../src/profiles.ts";
import type { CnaAffected, CnaVersion, Verdict, VerdictStatus } from "../src/types.ts";
import { evaluate as e7 } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as n7 } from "./fixtures/nv7-matcher/normalize.ts";

export interface DiffRecord {
  entries: CnaAffected[];
  filedByVendor: boolean;
  partialList: boolean;
}

export interface Violation {
  record: DiffRecord;
  version: string;
  nv7: Verdict;
  nv8: Verdict;
  shape: string;
}

const ANY = "^.+$";
const CLEARER: VerdictStatus[] = ["not_affected", "not_listed"];
const WEAKER: VerdictStatus[] = ["unverified", "affected"];

// mulberry32: a small deterministic PRNG, so a seed gives the same records on every machine.
export function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Families of real value spellings, one per vendor profile (and IOS XR, which has its own entry rules).
interface Family {
  vendor: string;
  product: string;
  values: string[];
}
export const FAMILIES: Family[] = [
  {
    vendor: "QNAP Systems Inc.",
    product: "QTS",
    values: [
      "5.1.8.2823",
      "5.1.8.2823 build 20240712",
      "QTS 5.1.8.2823 build 20240601",
      "5.1.7.2770 build 20240520",
      "5.1.x",
      "5.x",
      "5.1",
      "5.1 build 20240101",
      "5.2 build 20240808",
      "4.2.6",
      "4.2.6 build 20240618",
      "4.3.6.2805 build 20240619",
      "4.3.6",
      "QuTS hero h5.1.0.2424 build 20230609",
      "h5.1.0",
      "h5.x",
      // '_' spellings (Qsync Central, CVE-2024-50404, the one hosted record with a dated value), and '_' forms the
      // profile does not read.
      "4.4.0.16_20240819",
      "4.4.0.16_20240819 ( 2024/08/19 )",
      "4.4.0.16",
      "4.4.0.17",
      "5.1.8.2823_1",
      "5.1.8.2823_20240712",
    ],
  },
  {
    vendor: "SonicWall",
    product: "SonicOS",
    values: [
      "7.0.1-5035",
      "7.0.1-5xxx",
      "7.0.1-5XXX",
      "7.0.1-xxxx",
      "7.0.1.xxxx",
      "7.0.1-5.x",
      "7.0.x",
      "7.0.1",
      "6.5.4.4-44v",
      "6.5.4.4-44n",
      "6.5.4.4-44sv",
      "6.5.4.4-44",
      "7.0.1-5zz",
      "10.2.1.15-81sv",
      "7.1.1-7040",
      "SonicOS 7.1.1-7040",
      "7.3.3-7015 and older versions",
      // Letter suffixes other than the Gen6 ones (n, o, sv), on two-part and full values.
      "7.0a",
      "7.0",
      "8.0a",
      "7.0.1-5035a",
      "7.0.1-5035b",
    ],
  },
  {
    vendor: "Netgate",
    product: "pfSense",
    values: ["2.7.2-RELEASE", "2.7.2-RELEASE-p1", "2.7.2-RELEASE-p2", "2.7.2", "2.8.1 CE", "2.8.1", "26.07.1-RELEASE-p2", "26.07.1-RELEASE", "2.7.0"],
  },
  {
    vendor: "Cisco",
    product: "Cisco IOS XR Software",
    values: ["7.3.1", "7.3.2", "7.3.3", "7.3.10", "7.3.15", "7.4.1", "7.3", "6.5.32", "7.3.1.0", "7.3.x"],
  },
  {
    vendor: "Cisco",
    product: "Cisco Adaptive Security Appliance (ASA) Software",
    values: ["9.23.1", "9.23.1.7", "9.16.2.7", "9.16.2", "9.16.3", "11.5(4)", "11.5(4)SU2", "14SU2a", "14", "X8.5.2", "9.23"],
  },
  {
    vendor: "Ubiquiti Inc",
    product: "UniFi Network Application",
    values: ["8.4.62", "8.4", "8.4.0", "8.4.63", "8.4.61", "2025.1", "7.0.x", "7.2.0", "0", "8.4.62.0"],
  },
];

const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)];
const STATUS = ["affected", "affected", "unaffected", "unknown"] as const;
const DEFAULTS = [undefined, "affected", "unaffected", "unaffected", "unknown"] as const;

function statement(r: () => number, values: string[]): CnaVersion {
  const a = pick(r, values);
  const b = pick(r, values);
  const status = pick(r, STATUS);
  switch (Math.floor(r() * 6)) {
    case 0:
    case 1:
      return { version: a, status };
    case 2:
      return { version: a, status, lessThan: b, versionType: "custom" };
    case 3:
      return { version: a, status, lessThanOrEqual: b, versionType: "custom" };
    case 4:
      // Single point and equal-bound shapes.
      return r() < 0.5 ? { version: a, status, lessThanOrEqual: a, versionType: "custom" } : { version: a, status, lessThan: a, versionType: "custom" };
    default:
      return { version: "0", status, lessThan: b, versionType: "custom" };
  }
}

export function randomRecord(r: () => number): DiffRecord {
  const fam = pick(r, FAMILIES);
  const nEntries = r() < 0.8 ? 1 : 2;
  const entries: CnaAffected[] = [];
  for (let i = 0; i < nEntries; i++) {
    const n = 1 + Math.floor(r() * 4);
    const versions = Array.from({ length: n }, () => statement(r, fam.values));
    const d = pick(r, DEFAULTS);
    entries.push({ vendor: fam.vendor, product: fam.product, ...(d ? { defaultStatus: d } : {}), versions });
  }
  return { entries, filedByVendor: r() < 0.6, partialList: r() < 0.3 };
}

// The installed versions to try: every value the record names, and its neighbours.
export function installedFor(rec: DiffRecord): string[] {
  const out = new Set<string>();
  const add = (v: string) => {
    if (v && v.length <= 64 && !NOT_INSTALLED.test(v)) out.add(v);
  };
  for (const e of rec.entries) {
    for (const s of e.versions ?? []) {
      for (const v of [s.version, s.lessThan, s.lessThanOrEqual]) if (typeof v === "string" && /\d/.test(v)) for (const n of neighbours(v)) add(n);
    }
  }
  return [...out];
}

export function neighbours(raw: string): string[] {
  const v = raw.trim();
  const out = [v];
  // Each number, one above and one below (other build, next release, earlier release).
  for (const m of v.matchAll(/\d+/g)) {
    const i = m.index ?? 0;
    const n = Number(m[0]);
    out.push(v.slice(0, i) + String(n + 1) + v.slice(i + m[0].length));
    if (n > 0) out.push(v.slice(0, i) + String(n - 1) + v.slice(i + m[0].length));
  }
  const core = v.replace(/\s+build\s+\d+$/i, "");
  out.push(core, `${core}.0`, `${core}.10`, `${core}.11`);
  // Shorter: drop the last part (train head).
  const dot = core.lastIndexOf(".");
  if (dot > 0) out.push(core.slice(0, dot));
  // QNAP builds: add one, change it.
  out.push(`${core} build 20240101`, `${core} build 20991231`);
  // SonicWall suffixes and pfSense patch levels.
  out.push(`${core}n`, `${core}sv`, `${core}zz`, `${core}-p1`, `${core}-RELEASE-p1`, `${core}-RELEASE`);
  // Wildcards turned into real releases.
  if (/\.x$/i.test(core)) out.push(core.replace(/\.x$/i, ".0"), core.replace(/\.x$/i, ".5"), core.replace(/\.x$/i, ".12"));
  return out.filter((x) => /\d/.test(x));
}

// The checked QTS moves (CVE-2023-39300 #1 "4.2.6 .. < 4.2.6 build 20240618", CVE-2023-50358 #1 "4.2.x .. < 4.2.6
// build 20240131"; 86 hosted pairs, checked against the records, NV8 right): NV7 dropped QNAP's " build N", so it
// read such a bound as the bare release (an empty range, unparsed, or a bound equal to the installed release);
// NV8 keeps the build and orders builds of one release (U2.10e item 3). A move is that shape, and allowed, only
// when all of these hold:
//   - the record is QNAP, and the installed version names a build;
//   - some NV8 rule has a bound or value of the installed release with a build (the build decided);
//   - no affected or unknown NV8 rule could not be read or compared for this version: none is unparsed or
//     unspecified, and no exact names the installed release with another build, since then the clear verdict
//     would come from an unaffected rule or the default outranking an unreadable rule, not from build order.
// Or the move is caused only by statements of one of the shapes below (causedOnlyBy): with them removed (the first
// two shapes: replaced by the exact of their release, see standIn), NV7 itself gives a clear verdict, so NV8's clear
// verdict comes from reading them, not from another rule. Neither applies when NV7 would give an entry the D-26
// catch-all and NV8 gives none (catchAllMissing).
//   - "X .. < X build N" or "X .. <= X build N" that NV7 could not read (it read "X .. < X", empty) and so said
//     unverified for every version; NV8 reads it, and the other versions follow the record (CVE-2023-39300: QTS
//     5.x and 4.5.x not_affected under the record's default unaffected, as its second entry also states).
//   - "X build A .. < X build B", A below B, that NV7 could not read either (it read "X .. < X"): NV8 reads the
//     builds, so a version outside the window follows the record (the r10 adversary's QTS build range).
//   - an unaffected "X_YYYYMMDD" (Qsync Central's build date; see dateBuildOf) against an installed X with no build:
//     NV7 read the date as a fifth version part, so X was less precise than the bound (unverified); NV8 reads it as
//     a build, which says nothing about X with no build, so the other rules decide.
//   - the same against an installed "X build B" (datedAgainstBuild): NV8 reads the date as build D, so the statement
//     names only build D of X. Allowed only when every statement NV7 could not read is a dated one, and no NV8 rule
//     left has a bound or value of release X with a build: then NV8 gives "X build B" what it gives X (checked over
//     15,154 generated cases), so NV7 on X with the dated statements removed stands for it.
//   - an affected or unknown statement naming builds of one release X only through a date ("X_D", "X_D .. <= X build
//     D"; datedStandIn) that NV7 could not read: it stands in as the exact "X", and only for an installed release
//     above X, which no build of X covers.
const qnapClean = (s: string) => (profileFor("QNAP").clean ?? ((x: string) => ({ value: x })))(s).value;

// A statement NV7 normalises to unparsed rules only.
const nv7Unread = (e: CnaAffected, s: CnaVersion, opts: { filedByVendor: boolean; partialList: boolean }) =>
  n7({ ...e, defaultStatus: undefined, versions: [s] }, opts).rules.every((r) => r.kind === "unparsed");

function buildBoundShape(s: CnaVersion): boolean {
  const upper = s.lessThan ?? s.lessThanOrEqual;
  if (s.version === undefined || upper === undefined || (s.lessThan !== undefined && s.lessThanOrEqual !== undefined)) return false;
  const [lo, loBuild] = splitBuild(qnapClean(s.version));
  const [hi, hiBuild] = splitBuild(qnapClean(upper));
  if (hiBuild === undefined || !isOrderable(lo) || !isOrderable(hi) || compareVersions(lo, hi) !== 0) return false;
  // "X .. < X build N", "X .. <= X build N"; or the build range "X build A .. < X build B", A below B.
  return loBuild === undefined || (s.lessThan !== undefined && compareVersions(loBuild, hiBuild) < 0);
}

// An unaffected statement that names X only as "X_YYYYMMDD" (Qsync's spelling, with or without the bracketed date):
// the exact, the single point "X_D .. <= X_D", or "0 .. < X_D". Against an installed X with no build, NV8 cannot
// place X on it and skips it (an unaffected rule), so removing it is what NV8 does for that version.
// Also a range whose dated bound is the one naming X: "Y .. < X_D" (any lower bound Y) or "X_D .. <= Z": NV8 cannot
// place an installed X with no build against that bound either, so it skips the rule. With `withBuild`, an installed
// "X build B" counts as X too (the caller then checks that no other rule orders builds of X).
const DATED = /^\d[\d.]*_\d{8}(?:\s*\(\s*\d{4}\/\d{2}\/\d{2}\s*\))?$/;
const isDated = (b: string | undefined) => typeof b === "string" && DATED.test(b.trim());
const datedStatement = (s: CnaVersion) => [s.version, s.lessThan, s.lessThanOrEqual].some(isDated);
export function dateBuildOf(s: CnaVersion, version: string, withBuild = false): boolean {
  if (s.status !== "unaffected" || (s.lessThan !== undefined && s.lessThanOrEqual !== undefined)) return false;
  const upper = s.lessThan ?? s.lessThanOrEqual;
  const [vBase, vBuild] = splitBuild(qnapClean(version));
  if ((vBuild !== undefined && !(withBuild && /\sbuild\s+\d+$/i.test(version))) || version.includes("_") || !isOrderable(vBase)) return false;
  const namesX = (b: string | undefined) => {
    if (typeof b !== "string" || !DATED.test(b.trim())) return false;
    const [x] = splitBuild(qnapClean(b));
    return isOrderable(x) && compareVersions(vBase, x) === 0;
  };
  return upper === undefined ? namesX(s.version) : namesX(upper) || namesX(s.version);
}

// An affected or unknown statement NV7 could not read that names builds of one release X, one of them through a date:
// the exact "X_D", or "X_D .. <= X build D" (both bounds one release). It stands in as the exact "X" with its status.
export function datedStandIn(e: CnaAffected, s: CnaVersion, opts: { filedByVendor: boolean; partialList: boolean }): CnaVersion | undefined {
  if (s.status === "unaffected" || !datedStatement(s) || (s.lessThan !== undefined && s.lessThanOrEqual !== undefined)) return undefined;
  if (s.version === undefined || !nv7Unread(e, s, opts)) return undefined;
  const upper = s.lessThan ?? s.lessThanOrEqual;
  const [lo] = splitBuild(qnapClean(s.version));
  const hi = upper === undefined ? lo : splitBuild(qnapClean(upper))[0];
  return isOrderable(lo) && isOrderable(hi) && compareVersions(lo, hi) === 0 ? { version: lo, status: s.status } : undefined;
}

// A build-bound statement names builds of one release X only, so for D-26 it is an exact of X (review r10 adversary
// 2 S-A): it stands in as the exact "X" with its status, which NV7 can read. Removing it instead would make a
// non-vendor or partial-list entry look like more than exact-only (or empty) to NV7, so no catch-all, and the gate
// would allow a not_listed the catch-all should have blocked.
const standIn = (e: CnaAffected, s: CnaVersion, opts: { filedByVendor: boolean; partialList: boolean }): CnaVersion | undefined =>
  buildBoundShape(s) && nv7Unread(e, s, opts) ? { version: splitBuild(qnapClean(s.version as string))[0], status: s.status } : undefined;

// The D-26 catch-all NV7 gives the entry once its build-bound statements stand in as exacts: NV8 must give one too.
const catchAllOf = (rules: { kind: string; status: string }[]) => rules.some((r) => r.kind === "all" && r.status === "unknown");
export function catchAllMissing(rec: DiffRecord): boolean {
  const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList };
  return rec.entries.some((e) => {
    const versions = (e.versions ?? []).map((s) => standIn(e, s, opts) ?? datedStandIn(e, s, opts) ?? s);
    return catchAllOf(n7({ ...e, versions }, opts).rules) && !catchAllOf(n8(e, opts).rules);
  });
}

export function causedOnlyBy(rec: DiffRecord, version: string): boolean {
  const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList };
  const [vBase, vBuild] = splitBuild(qnapClean(version));
  // An installed "X build B" against unaffected dated statements (NV7's clean drops the build, so NV7 evaluates X).
  const withBuild = vBuild !== undefined && rec.entries.some((e) => (e.versions ?? []).some((s) => dateBuildOf(s, version, true)));
  const dated = (s: CnaVersion) => dateBuildOf(s, version, withBuild);
  const standing = (e: CnaAffected, s: CnaVersion) => standIn(e, s, opts) ?? datedStandIn(e, s, opts);
  if (!rec.entries.some((e) => (e.versions ?? []).some((s) => standing(e, s) !== undefined || dated(s)))) return false;
  // A dated affected or unknown statement stands for some builds of its release X only: allowed for an installed
  // release above X, never for X itself or below it.
  const above = (s: CnaVersion) => isOrderable(vBase) && compareVersions(vBase, splitBuild(qnapClean(s.version as string))[0]) > 0;
  if (rec.entries.some((e) => (e.versions ?? []).some((s) => datedStandIn(e, s, opts) !== undefined && !above(s)))) return false;
  const reduced = rec.entries
    .map((e) => ({ ...e, versions: (e.versions ?? []).filter((s) => !dated(s)).map((s) => standing(e, s) ?? s) }))
    .filter((e) => e.versions.length > 0);
  if (withBuild) {
    // Every statement NV7 could not read is a dated one, and no rule left orders builds of X.
    if (rec.entries.some((e) => (e.versions ?? []).some((s) => nv7Unread(e, s, opts) && !datedStatement(s)))) return false;
    const left = reduced.flatMap((e) => n8(e, opts).rules);
    const builtX = (b: string | undefined) => {
      if (b === undefined) return false;
      const [x, build] = splitBuild(b);
      return build !== undefined && isOrderable(x) && compareVersions(x, vBase) === 0;
    };
    if (left.some((r) => [r.lo, r.hi, r.value].some(builtX))) return false;
  }
  // Empty only when every statement is a dated one (build-bound ones stand in, never removed): NV8 skips them all for
  // this version, so its default decides. A D-26 catch-all NV8 should have given was checked first (catchAllMissing).
  if (!reduced.length) return true;
  return CLEARER.includes(e7(reduced.map((e) => n7(e, opts)), { version, versionPattern: ANY }).status);
}

export function checkedQtsMove(rec: DiffRecord, version: string, nv7: Verdict): boolean {
  if (!rec.entries.every((e) => /\bqnap\b/i.test(e.vendor ?? ""))) return false;
  if (!WEAKER.includes(nv7.status)) return false;
  if (catchAllMissing(rec)) return false;
  if (causedOnlyBy(rec, version)) return true;
  const clean = qnapClean;
  const [vBase, vBuild] = splitBuild(clean(version));
  if (vBuild === undefined) return false;
  const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList };
  const rules = rec.entries.flatMap((e) => n8(e, opts).rules);
  const ofRelease = (b: string | undefined) => b !== undefined && isOrderable(splitBuild(b)[0]) && compareVersions(splitBuild(b)[0], vBase) === 0;
  const bounds = (r: (typeof rules)[number]) => [r.lo, r.hi, r.value];
  // A bound or value of the installed release with a build decided it; or an unaffected exact of the installed release
  // with no build, which stands for every build of it (review r10 adversary 2 S-B: NV7 read Qsync's "_YYYYMMDD" as a
  // fifth part, so "4.4.0.16_20240819" missed the unaffected exact "4.4.0.16").
  const decided = (r: (typeof rules)[number]) =>
    bounds(r).some((b) => ofRelease(b) && splitBuild(b as string)[1] !== undefined) ||
    (r.kind === "exact" && r.status === "unaffected" && ofRelease(r.value) && splitBuild(r.value as string)[1] === undefined);
  if (!rules.some(decided)) return false;
  return rules.every((r) => {
    if (r.status === "unaffected") return true;
    if (r.kind === "unparsed" || r.kind === "unspecified") return false;
    // A range bound with no build stands for every build of its release, so it compares with an installed build.
    return r.kind !== "exact" || !ofRelease(r.value) || [undefined, vBuild].includes(splitBuild(r.value as string)[1]);
  });
}

// Installed versions a device never reports and the catalog pattern rejects: wildcards, placeholders, prose.
const NOT_INSTALLED = /(?:^|[.\-\d\s])(?:x+|\*+|\?+|#+)(?![a-wyz0-9])|\b(?:and|or|older|earlier|versions?)\b/i;

const attempt = <T>(f: () => T): T | Error => {
  try {
    return f();
  } catch (err) {
    return err as Error;
  }
};

// Both normalisations once per record, then both evaluates per installed version.
const verdictsFor = (rec: DiffRecord): ((version: string) => [Verdict, Verdict]) => {
  const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList };
  const p7 = attempt(() => rec.entries.map((e) => n7(e, opts)));
  const p8 = attempt(() => rec.entries.map((e) => n8(e, opts)));
  const run = (f: () => Verdict): Verdict => {
    const v = attempt(f);
    return v instanceof Error ? { status: "unverified", reason: `threw: ${v.message}` } : v;
  };
  const unwrap = <T>(p: T | Error): T => {
    if (p instanceof Error) throw p;
    return p;
  };
  return (version) => {
    const installed = { version, versionPattern: ANY };
    return [run(() => e7(unwrap(p7), installed)), run(() => e8(unwrap(p8), installed))];
  };
};

// The likely cause of a move, to group failures for the fixer (a guess from the rules; the assertion does not use it).
const causeOf = (rec: DiffRecord, version: string): string => {
  const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList };
  const installed = { version, versionPattern: ANY };
  const sonicwall = /sonicwall/i.test(rec.entries[0].vendor ?? "");
  const outranked = rec.entries.some((e) => {
    const n = n8(e, opts);
    const without = { ...n, rules: n.rules.filter((r) => r.status !== "unaffected") };
    return (
      e8([n], installed).status === "not_affected" &&
      without.rules.length > 0 &&
      without.rules.length < n.rules.length &&
      WEAKER.includes(e8([without], installed).status)
    );
  });
  if (outranked) return "A: an unaffected rule outranks an affected/unknown rule NV8 cannot read or compare";
  if (sonicwall && /\d[a-z]+$/i.test(version)) return "B: SonicWall unread letter suffix against an exact that has its own suffix";
  const ignored = rec.entries.some((e) =>
    (e.versions ?? []).some((s) => {
      const r8 = n8({ ...e, versions: [s] }, opts).rules;
      const r7 = n7({ ...e, versions: [s] }, opts).rules;
      return r8.every((r) => r.status === "unaffected" && (r.kind === "unparsed" || r.kind === "unspecified")) && r7.some((r) => r.kind !== "unparsed" && r.kind !== "unspecified");
    }),
  );
  if (ignored) return "C: a statement NV8 now ignores (unaffected, unparsed) took NV7's guard with it (bound precision, IOS XR band)";
  return "D: other";
};

// A short name for the kind of move, to group failures: cause, family, NV7 -> NV8.
const shapeOf = (rec: DiffRecord, version: string, nv7: Verdict, nv8: Verdict): string =>
  `${causeOf(rec, version)} | ${rec.entries[0].vendor}/${rec.entries[0].product}: ${nv7.status} -> ${nv8.status}`;

// "X_YYYYMMDD" is build YYYYMMDD of X: the record with every dated value respelled "X build YYYYMMDD" (the bracketed
// date dropped). NV8 must give the original no clearer verdict than the respelled one, for each installed version
// (respelled too): not not_affected or not_listed where the respelled record is weaker (affected to unverified is
// fail-safe: an installed version with the bracketed date is not read). This makes the dated-statement moves above
// safe to allow.
const RANK: Record<VerdictStatus, number> = { affected: 3, unverified: 2, not_listed: 1, not_affected: 0 };
const DATED_PARTS = /^(\d[\d.]*)_(\d{8})(?:\s*\(\s*\d{4}\/\d{2}\/\d{2}\s*\))?$/;
export const respell = <T>(v: T): T => (typeof v === "string" && DATED_PARTS.test(v.trim()) ? (v.trim().replace(DATED_PARTS, "$1 build $2") as T) : v);
export function datedEquivalence(rec: DiffRecord): ((version: string) => [Verdict, Verdict]) | undefined {
  if (!rec.entries.every((e) => /\bqnap\b/i.test(e.vendor ?? "")) || !rec.entries.some((e) => (e.versions ?? []).some(datedStatement))) return undefined;
  const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList };
  const respelled = rec.entries.map((e) => ({
    ...e,
    versions: (e.versions ?? []).map((s) => ({ ...s, version: respell(s.version), lessThan: respell(s.lessThan), lessThanOrEqual: respell(s.lessThanOrEqual) })),
  }));
  const a = attempt(() => rec.entries.map((e) => n8(e, opts)));
  const b = attempt(() => respelled.map((e) => n8(e, opts)));
  if (a instanceof Error || b instanceof Error) return undefined;
  return (version) => [e8(a, { version, versionPattern: ANY }), e8(b, { version: respell(version), versionPattern: ANY })];
}

export function compare(rec: DiffRecord, versions = installedFor(rec)): { pairs: number; violations: Violation[]; allowed: number } {
  const violations: Violation[] = [];
  let allowed = 0;
  const verdicts = verdictsFor(rec);
  const equivalence = datedEquivalence(rec);
  for (const version of versions) {
    const [nv7, nv8] = verdicts(version);
    if (equivalence) {
      const [orig, resp] = equivalence(version);
      if (CLEARER.includes(orig.status) && RANK[orig.status] < RANK[resp.status])
        violations.push({ record: rec, version, nv7: resp, nv8: orig, shape: `P: NV8 clearer on 'X_D' than on 'X build D' | ${resp.status} -> ${orig.status}` });
    }
    if (!WEAKER.includes(nv7.status) || !CLEARER.includes(nv8.status)) continue;
    if (checkedQtsMove(rec, version, nv7)) {
      allowed++;
      continue;
    }
    violations.push({ record: rec, version, nv7, nv8, shape: shapeOf(rec, version, nv7, nv8) });
  }
  return { pairs: versions.length, violations, allowed };
}
