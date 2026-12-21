// Per-vendor knowledge. A profile only has to describe what is unusual about a
// vendor's version strings; everything else falls through to the generic rules.
import { compareVersions, isOrderable } from "./compare.ts";
import { CISCO_LEAD_WORDS, CISCO_SPACED_WORDS, QNAP_SPACED_WORDS } from "./exact-words.ts";
import { XR_MAINTENANCE_PARSER } from "./types.ts";
import type { Rule } from "./types.ts";

export interface Cleaned {
  value: string;
  qualifier?: string;
  wildcard?: boolean; // the string ended in ".x" / ".*"
}

export interface Profile {
  id: string;
  vendorPattern: RegExp;
  /** Strip vendor decoration from one version string. */
  clean?: (s: string) => Cleaned;
  /** Turn a single prose string ("7.3.3-7015 and older versions") into a rule. */
  prose?: (s: string) => Pick<Rule, "kind" | "lo" | "hi" | "hiInclusive" | "qualifier"> | null;
  /**
   * Several "X and older" statements in one entry are one per release train.
   * "hard": a version in another stated train is not matched; one in no stated train is unverified.
   * "soft": outside the train is reported as unverified. See scopeTrains in normalize.ts.
   */
  scopeTrains?: "hard" | "soft";
  /** True when a rule's qualifier names a platform the user must be on (QNAP OS flavours). */
  qualifierRestricts?: boolean;
  /**
   * A version that `clean` would shorten (it drops ordering information). An affected or unknown upper bound
   * reads as inclusive of the shortened value (a wildcard `<=` one as the train); an unaffected upper or lower bound
   * makes the range unparsed, and so does an unaffected single train; an unaffected exact value becomes exact
   * with status unknown.
   */
  lossyBound?: RegExp;
  /** Adjust one entry's rules after normalisation (the CNA product string and the entry's default are given). */
  entryRules?: (rules: Rule[], product: string, defaultStatus: Rule["status"]) => void;
  /** A value the profile cannot read as written ("7.0.1-5xxx" names no build); a statement with one in any bound is unparsed. */
  placeholder?: RegExp;
  /** Values may end in "+build"; a build is compared only when both sides carry one (see evaluate's contains). */
  buildAware?: boolean;
  /** An installed version ending in letters the clean keeps ("6.5.4.4-44v") is unverified against an exact of its release. */
  unreadSuffix?: boolean;
  /** An installed version this profile cannot read ("4.4.0.16_20240819" for QNAP) is unverified; an exact with one cannot be compared. */
  unreadInstalled?: RegExp;
  /** Words an exact may write alone, between spaces ("3.3 Patch 2"); with none, a word alone makes the exact unread (U2.10f). */
  spacedWords?: ReadonlySet<string>;
  /**
   * Words an exact may start with ("RoomOS 10.11.2.2"); with none, a word first, or a word glued to the first run
   * with punctuation ("da-7.0.6"), makes the exact unread (U2.10f adversary r4).
   */
  leadWords?: ReadonlySet<string>;
  /**
   * An affected "X .. < X" names X as the fixed version (Ubiquiti, U2.18): it reads as affected "< X" plus unknown
   * ">= X", since not every record says X is the fix. Without it, or for another status, the statement is unparsed.
   */
  equalBoundsFixed?: boolean;
}

/**
 * An unaffected rule covering every version: kind `all`, or a range with no upper bound from a lower bound equal
 * to 0 ("0", "0.0.0", "0.0.0-0"; review r2 S1, r3 N1). It is the default written as a row (N3, 2026-12-11).
 * A qualifier, if any, is kept; normalizeEntry decides which rules it stands for.
 */
export function everyVersionUnaffected(r: Rule): boolean {
  return (
    r.status === "unaffected" &&
    (r.kind === "all" || (r.kind === "range" && r.hi === undefined && r.prefix === undefined && isOrderable(r.lo) && compareVersions(r.lo, "0") === 0))
  );
}

/** A build-aware profile's "X+N" as [X, N]; the clean appends the build last. */
export const splitBuild = (s: string): [string, string | undefined] => {
  const i = s.lastIndexOf("+");
  return i < 0 ? [s, undefined] : [s.slice(0, i), s.slice(i + 1)];
};

/** A version less the letters a profile does not read at its end ("6.5.4.4-44vn" -> "6.5.4.4-44"). */
export const suffixHead = (s: string): string => /^(.*\d)[a-z]+$/i.exec(s)?.[1] ?? s;

/** The row turned into one evaluate ignores (unaffected and unspecified), keeping its parser and raw text. */
export const ignoredRow = (r: Rule): Rule => ({ kind: "unspecified", status: "unaffected", parser: r.parser, raw: r.raw });

// IOS XR numbers maintenance releases with a two- or three-digit third part (6.6.25 shipped before 6.6.3), and
// CNA data does not give their order (6.5.90 to 6.5.93 and 7.0.90 exist with no 6.5.9 or 7.0.9). For a range with
// a three-part bound a.b.c, a version in train a.b whose third part is 10 or more is unverified (2026-12-11,
// CVE-2020-3118). An unaffected range with such a bound could clear one of them, so it becomes unknown. An
// unaffected every-version row is the default written as a row: it adds no band and, once a band is added from a
// range, is ignored, so it cannot clear a version that band covers. A band added only from a listed affected
// three-part exact (below) leaves the row in place. In an entry with no default, an affected
// three-part exact a.b.c adds the band for train a.b too, so an unlisted maintenance release is not placed by
// numeric order between or past the listed releases (U2.10e, CVE-2024-20262); a listed release, affected or
// unaffected, still decides first, and with a default the default decides the unlisted ones, as before.
function xrMaintenance(rules: Rule[], product: string, defaultStatus: Rule["status"]): void {
  // "IOS XR", "IOS-XR", "IOS_XR", "IOSXR", "IOS XRv 9000", "IOS XRd" (review r1 N4, r2 N4).
  if (!/\bIOS[ _-]?XR[vd]?\b/i.test(product)) return;
  const threePart = (b: string | undefined): b is string => b !== undefined && /^\d+\.\d+\.\d+$/.test(b);
  const trainOf = (b: string) => b.split(".").slice(0, 2).join(".");
  const trains = new Set<string>();
  for (const [i, r] of rules.entries()) {
    // An unaffected statement read as unparsed ("7.3.1 .. <= 7.3.1") still names its versions: with a three-part
    // one it may clear a maintenance release too, so it becomes unknown, as an unaffected XR range does. No band is
    // added for it: an unknown unparsed rule already blocks every version.
    if (r.kind === "unparsed") {
      const named = [r.raw.version, r.raw.upper].some((s) => typeof s === "string" && threePart(genericClean(s).value));
      if (named && r.status === "unaffected") rules[i] = { ...r, status: "unknown" };
      continue;
    }
    if (r.kind !== "range" || everyVersionUnaffected(r)) continue;
    const bounds = [r.lo, r.hi].filter(threePart);
    if (!bounds.length) continue;
    if (r.status === "unaffected") rules[i] = { ...r, status: "unknown" };
    for (const b of bounds) trains.add(trainOf(b));
  }
  if (trains.size) for (const [i, r] of rules.entries()) if (everyVersionUnaffected(r)) rules[i] = ignoredRow(r);
  const listed = new Set<string>();
  if (defaultStatus === "unknown") for (const r of rules) if (r.kind === "exact" && r.status === "affected" && threePart(r.value)) listed.add(trainOf(r.value));
  for (const t of new Set([...trains, ...listed])) rules.push({ kind: "range", status: "unknown", lo: `${t}.10`, prefix: t, parser: XR_MAINTENANCE_PARSER, raw: {} });
}

export function genericClean(s: string): Cleaned {
  let value = s.trim();
  let wildcard = false;
  if (/^v\d/i.test(value)) value = value.slice(1);
  const m = value.match(/^(.*\d)\.[x*]$/i);
  if (m) {
    value = m[1];
    wildcard = true;
  }
  return { value, wildcard };
}

const stripSonicOs = (s: string) => s.trim().replace(/^SonicOSv?\s+/i, "");
const stripGen6 = (s: string) => s.replace(/(\d)(?:sv|n|o)$/i, "$1");

const sonicwall: Profile = {
  id: "sonicwall",
  vendorPattern: /\bsonicwall\b/i,
  // Checked against SonicWall advisories SNWLID-2026-0014 (Gen7 / Gen8) and -0017 (12.4 / 12.5).
  scopeTrains: "hard",
  // "7.0.1-5xxx", "7.0.1-5***", "7.0.1-5??" (a SonicWall placeholder build, U2.10e item 2): the clean below would read them as
  // build 5. A run of x, or of the placeholder characters * ? #, right after a digit and not followed by a letter
  // or digit. Quotes and brackets are not placeholders ('7.3.3-7015 ("Gen7")'). The ".x" and ".*" train wildcards
  // follow a dot; Gen6 suffixes ("28n") are letters. A run with no digit before it is one too: any
  // run straight after "-" ("7.0.1-xxxx", "7.0.1-x"), and after "." a run of two or more or a ? or # ("7.0.1.xxxx"),
  // since a single ".x" or ".*" is the train wildcard. A run may end in letters (a Gen6 suffix "10.2.0.8-xxsv", or
  // any other: "7.0.1-5xxxv"), and a
  // single ".x" or ".*" followed by another separator ("10.2.x.x", "7.x.x", "7.0.x-5035") is no train wildcard.
  // Nor is one on a build number ("7.0.1-5.x"): like "5xxx" it may name the 5xxx builds, not the train 7.0.1-5.
  placeholder: /(?:\d|-)(?:x+|[*?#]+)[a-z]*(?![a-z0-9])|\.(?:x{2,}|[*?#]{2,}|[?#])(?![a-z0-9])|\.[x*](?=[.-])|-\d+\.[x*](?![a-z0-9])/i,
  // Gen6 builds carry a letter suffix ("6.5.5.1-6n", "5.9.2.14-12o", "10.2.1.15-81sv"); it does not affect
  // ordering. Only these three, the ones the corpus holds, are dropped: other letters ("7.0.1-5zz") leave the
  // value unorderable, so a bound with them is unparsed.
  // Some records name the product first ("SonicOS 7.1.1-7040", CVE-2024-22394).
  clean: (s) => genericClean(stripGen6(stripSonicOs(s))),
  unreadSuffix: true,
  // "7.3.3-7015 and older versions", "12.4.3-03526 (platform-hotfix) and older versions",
  // "9.5.2 and earlier versions", "12.4.3-02804 (platform-hotfix) and earlier versions." (CVE-2025-23006),
  // "SonicOS 6.5.4.7-79n and earlier" (CVE-2020-5135)
  prose: (s) => {
    const m = stripSonicOs(s).match(/^(\d[\w.-]*?)\s*(?:\(([^)]+)\))?\s+and\s+(?:older|earlier|prior)(?:\s+versions?)?\.?$/i);
    if (!m) return null;
    // "(platform-hotfix)" names the build type, not a platform; as a qualifier it would exclude every stated platform.
    const qualifier = m[2] !== undefined && !/hotfix/i.test(m[2]) ? m[2] : undefined;
    return { kind: "range", hi: stripGen6(m[1]), hiInclusive: true, qualifier };
  },
};

const qnap: Profile = {
  id: "qnap",
  vendorPattern: /\bqnap\b/i,
  qualifierRestricts: true,
  buildAware: true,
  // The clean writes a build as "+N", so a "+" the vendor wrote would be read as a build: unparsed instead. A "_"
  // ("4.4.0.16_20240819", Qsync Central's build date; "5.1.8.2823_1") and a bracketed release date ("5.7.2 ( 2023/11/23 )")
  // are not read either: unparsed in a statement, and an installed version with one is unverified
  // (a "+" there is the clean's own build spelling). A "bld" ("5.2.0.2737 beta bld 20240101") and a dotted build
  // ("5.2.0.2737 build 20240101.1") are not read either: an installed version with one is unverified, and an exact
  // with one cannot be compared (U2.10f). The same holds for any "build" not written "build N" at the end
  // ("build20240101", "Build: N", "build N-1"), "bld" glued to digits, "bN" and a bare second number. A "beta" is
  // read last or right before "build": "5.2.0.2737 beta" matches an exact spelled so (adversary r11); a "beta" before
  // anything else ("5.2.0.2737 beta 20240101") is not read (adversary r4). The clean's "+N" stands for "build N".
  placeholder: /\+|_|\(\s*\d{4}\/\d{2}\/\d{2}\s*\)/,
  unreadInstalled: /_|\(|bld|build(?!\s+\d+\s*$)|\bb\d|\d\s+\d|\bbeta\b(?!\s*$|\s+build\b|\+)/i,
  spacedWords: QNAP_SPACED_WORDS,
  // "QuTS hero h5.2.x", "QTS 5.1.8.2823 build 20240712", "QuTS cloud c5.2.4.3041 build 20250211"
  clean: (s) => {
    let value = s.trim();
    let qualifier: string | undefined;
    const flavor = value.match(/^(QTS|QuTS hero|QuTS cloud|QuTScloud|QES)\s+/i);
    if (flavor) {
      qualifier = flavor[1];
      value = value.slice(flavor[0].length);
    }
    // "X build N" -> "X+N": "< X build N" holds the earlier builds of X (CVE-2026-22896), so the build is kept.
    value = value.replace(/\s+build\s+(\d+)$/i, "+$1");
    value = value.replace(/^[hc](?=\d)/i, ""); // h5.2.x (hero) / c5.2.x (cloud)
    const g = genericClean(value);
    return { ...g, qualifier };
  },
};

const pfsense: Profile = {
  id: "pfsense",
  vendorPattern: /\b(netgate|pfsense|rubicon)\b/i,
  // "2.8.1 CE", "2.7.2-RELEASE"
  clean: (s) => {
    let value = s.trim().replace(/-RELEASE(-p\d+)?$/i, "");
    let qualifier: string | undefined;
    const ed = value.match(/^(.*?)\s+(CE|Plus)$/i);
    if (ed) {
      value = ed[1];
      qualifier = ed[2];
    }
    return { ...genericClean(value), qualifier };
  },
  // "< 26.07.1-RELEASE-p2" read as "< 26.07.1" would call 26.07.1 not affected. Exactly what clean shortens; a
  // bare "-p2" is kept, so it is not lossy (and not orderable, so a bound with it is unparsed).
  lossyBound: /-RELEASE-p\d+$/i,
};

const plain = (id: string, vendorPattern: RegExp): Profile => ({ id, vendorPattern });

export const PROFILES: Profile[] = [
  plain("fortinet", /\bfortinet\b/i),
  sonicwall,
  // Enumerates exact versions; equality matching does the work.
  { id: "cisco", vendorPattern: /\bcisco\b/i, entryRules: xrMaintenance, spacedWords: CISCO_SPACED_WORDS, leadWords: CISCO_LEAD_WORDS },
  // "6.6.55 .. < 6.6.55" affected: "Update UniFi Access Points to Version 6.6.55 or later" (CVE-2024-22054).
  { ...plain("ubiquiti", /\b(ubiquiti|unifi)\b/i), equalBoundsFixed: true },
  plain("watchguard", /\bwatchguard\b/i),
  qnap,
  pfsense,
];

export const GENERIC: Profile = plain("generic", /.*/);

export function profileFor(vendor: string | undefined): Profile {
  return PROFILES.find((p) => p.vendorPattern.test(vendor ?? "")) ?? GENERIC;
}
