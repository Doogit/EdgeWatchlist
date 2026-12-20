// Test-only: the NV7-vs-NV8 differential check's generator and comparison (used by nv7-diff.test.ts).
// "NV7" is the vendored snapshot in fixtures/nv7-matcher (origin/main; its README names the commit); "NV8" is src/.
// The promise (rule 2): where NV7 says unverified or affected, NV8 never says not_affected or not_listed. No move is
// allowed, not even a checked one (U2.10e review r11).
import { evaluate as e8 } from "../src/evaluate.ts";
import { normalizeEntry as n8 } from "../src/normalize.ts";
import type { CnaAffected, CnaVersion, Verdict, VerdictStatus } from "../src/types.ts";
import { evaluate as e7 } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as n7 } from "./fixtures/nv7-matcher/normalize.ts";

export interface DiffRecord {
  entries: CnaAffected[];
  filedByVendor: boolean;
  partialList: boolean;
  /** U2.16: src/ normalises every entry with a per-CVE override row; the snapshot has no such option. */
  override?: boolean;
}

// U2.16: the parser id of the rule an override row adds (OVERRIDE_PARSER in src/types.ts).
export const OVERRIDE_PARSER_ID = "u2-16:override";
// The parser id of a D-26 open head (OPEN_HEAD_PARSER in src/types.ts).
export const OPEN_HEAD_PARSER_ID = "generic:open-head";
// U2.17: the fixed text of the unlisted ASA/FTD build reason.
export const HOT_FIX_REASON = /; Cisco leaves ASA and FTD hot-fix builds out of these lists\. Check the advisory\.$/;
// The fixed text of the within-train skip reason (withinTrainSkip in src/evaluate.ts).
export const SKIP_REASON = / as affected but not .*, which falls between them; check the advisory$/;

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
      // U2.10f: a wildcard part beyond a trailing ".x" (CVE-2023-34974), and spellings the profile does not read.
      "c5.x.x",
      "c5.1.0",
      "5.2.0.2737 beta bld 20240101",
      "5.2.0.2737 build 20240101.1",
      "5.2.0.2737",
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
    // U2.10f: "X15.2.4." (trailing dot, CVE-2026-76435) and "5.1.0 (LD)" (spaced note, CVE-2022-20939).
    // U2.17: a listed base with interim builds and an unlisted hot fix (CVE-2026-20154: 9.20.4, 9.20.4.14, 9.20.4.235).
    values: ["9.23.1", "9.23.1.7", "9.16.2.7", "9.16.2", "9.16.3", "11.5(4)", "11.5(4)SU2", "14SU2a", "14", "X8.5.2", "9.23", "X15.2.4.", "X15.2.4", "5.1.0 (LD)", "5.1.0", "9.20.4", "9.20.4.14", "9.20.4.235"],
  },
  {
    // U2.10f: exacts that are lists, wildcards, range words, spaced "v" prefixes, trailing punctuation or spaced notes.
    vendor: "Fortinet",
    product: "FortiOS",
    values: [
      "7.2.1, 7.2.0, 7.0.6",
      "7.2.1; 7.2.0",
      "7.x.x",
      "7.4.x.x",
      "7.4.x",
      "upto 7.4.3",
      "7.4.3 onwards",
      "v 7.4.3",
      "v7.4.3",
      "7.0-",
      "7.0+",
      "6.2.0.",
      "7.2.0 (GA)",
      "7.4.3",
      "7.2.0",
      "7.0",
      // U2.16: the bounds of the overridden records (CVE-2025-25249, CVE-2025-49784, CVE-2025-64155).
      "7.6.0",
      "7.6.2",
      "7.6.3",
      "7.2.4",
      "7.2.11",
      "7.1.8",
      "6.4.0",
    ],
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

// Records that reach withinTrainSkip: no usable default (none or unknown), several affected exact releases of one
// train in a vendor's real spelling (some padded with zeros, some unknown or unaffected, some with a platform word),
// beside a range or two. Each train spells release n of the train; the installed versions add every n in 0..12 and its
// padded spelling, so many fall strictly between two listed releases.
const TRAINS: { vendor: string; product: string; at: (n: number) => string }[] = [
  { vendor: "Ubiquiti Inc", product: "UniFi Network Application", at: (n) => `8.4.${n}` },
  { vendor: "Fortinet", product: "FortiOS", at: (n) => `7.2.${n}` },
  { vendor: "Cisco", product: "Cisco Identity Services Engine Software", at: (n) => (n === 0 ? "3.3.0" : n % 2 ? `3.3 Patch ${n}` : `3.3.${n}`) },
  { vendor: "Cisco", product: "Cisco Adaptive Security Appliance (ASA) Software", at: (n) => (n % 3 ? `9.16.2.${n}` : `9.16.${n}`) },
  { vendor: "Cisco", product: "Cisco IOS Software", at: (n) => (n === 0 ? "15.2(4)M" : `15.2(4)M${n}`) },
  { vendor: "QNAP Systems Inc.", product: "QTS", at: (n) => (n % 2 ? `5.1.8.${2800 + n} build 202407${10 + n}` : `5.1.8.${2800 + n}`) },
  { vendor: "Netgate", product: "pfSense", at: (n) => `2.7.2-RELEASE-p${n}${n % 3 === 0 ? " CE" : n % 3 === 1 ? " Plus" : ""}` },
  { vendor: "SonicWall", product: "SonicOS", at: (n) => `7.0.1-50${10 + n}` },
  // Qualified peers: releases with a platform word beside releases with none, so the same-platform lookup is reached.
  { vendor: "QNAP Systems Inc.", product: "QTS", at: (n) => (n % 3 === 0 ? `5.1.8.${2800 + n}` : n % 3 === 1 ? `QTS 5.1.8.${2800 + n}` : `QuTS hero 5.1.8.${2800 + n}`) },
];
const SKIP_STATUS = ["affected", "affected", "affected", "affected", "unknown", "unaffected"] as const;
const padded = (v: string) => (/^[\d.]+$/.test(v) ? `${v}.0` : v);
export function trainSkipRecord(r: () => number): { rec: DiffRecord; versions: string[] } {
  const t = pick(r, TRAINS);
  const n = 2 + Math.floor(r() * 6);
  const versions: CnaVersion[] = Array.from({ length: n }, () => {
    const v = t.at(Math.floor(r() * 13));
    return { version: r() < 0.25 ? padded(v) : v, status: pick(r, SKIP_STATUS) };
  });
  const values = Array.from({ length: 13 }, (_, i) => t.at(i));
  for (let i = Math.floor(r() * 3); i > 0; i--) versions.push(statement(r, values));
  const d = pick(r, [undefined, "unknown"] as const);
  const rec: DiffRecord = { entries: [{ vendor: t.vendor, product: t.product, ...(d ? { defaultStatus: d } : {}), versions }], filedByVendor: r() < 0.6, partialList: false };
  return { rec, versions: [...new Set([...installedFor(rec), ...values, ...values.map(padded)])] };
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
  const opts8 = { ...opts, override: rec.override === true };
  const p7 = attempt(() => rec.entries.map((e) => n7(e, opts)));
  const p8 = attempt(() => rec.entries.map((e) => n8(e, opts8)));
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
  const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList, override: rec.override === true };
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
  if (ignored) return "C: a statement NV8 cannot read (unaffected, unparsed) lost NV7's guard (bound precision, IOS XR band)";
  return "D: other";
};

// A short name for the kind of move, to group failures: cause, family, NV7 -> NV8.
const shapeOf = (rec: DiffRecord, version: string, nv7: Verdict, nv8: Verdict): string =>
  `${causeOf(rec, version)} | ${rec.entries[0].vendor}/${rec.entries[0].product}: ${nv7.status} -> ${nv8.status}`;

// No allowed moves (U2.10e review r11): every pair where NV7 is weaker and NV8 clearer is a violation.
// `reached`: pairs whose NV8 verdict comes from the U2.16 override rule (so the check reaches the changed code).
// `hotFix`: pairs whose NV8 verdict is U2.17's unlisted ASA/FTD build (the same purpose).
// `newHead`: pairs whose src/ verdict comes from an open head that the snapshot's verdict does not (NV9's heads filter).
// `leftNotAffected`: src/'s status for each pair where the snapshot says not_affected and src/ does not (D-26
// 2026-12-18: a qualified unaffected rule against an unqualified install, an unknown rule beside a listed unaffected one).
// `skip`: pairs whose src/ verdict comes from the within-train skip rule (withinTrainSkip).
// `skipQualified`: the part of `skip` whose lower peer has a platform word (a qualifier) (the qualifier lookup).
export function compare(
  rec: DiffRecord,
  versions = installedFor(rec),
): {
  pairs: number;
  violations: Violation[];
  reached: number;
  hotFix: number;
  newHead: number;
  leftNotAffected: string[];
  skip: number;
  skipQualified: number;
} {
  const violations: Violation[] = [];
  const verdicts = verdictsFor(rec);
  let reached = 0;
  let hotFix = 0;
  let newHead = 0;
  let skip = 0;
  let skipQualified = 0;
  const leftNotAffected: string[] = [];
  for (const version of versions) {
    const [nv7, nv8] = verdicts(version);
    if (nv8.rule?.parser === OVERRIDE_PARSER_ID) reached++;
    if (HOT_FIX_REASON.test(nv8.reason)) hotFix++;
    if (nv8.rule?.parser === OPEN_HEAD_PARSER_ID && nv7.rule?.parser !== OPEN_HEAD_PARSER_ID) newHead++;
    if (SKIP_REASON.test(nv8.reason)) {
      skip++;
      if (nv8.rule?.qualifier !== undefined) skipQualified++;
    }
    if (nv7.status === "not_affected" && nv8.status !== "not_affected") leftNotAffected.push(nv8.status);
    if (!WEAKER.includes(nv7.status) || !CLEARER.includes(nv8.status)) continue;
    violations.push({ record: rec, version, nv7, nv8, shape: shapeOf(rec, version, nv7, nv8) });
  }
  return { pairs: versions.length, violations, reached, hotFix, newHead, leftNotAffected, skip, skipQualified };
}
