// Shapes taken from the CVE Record Format 5.x "affected" block.
export interface CnaVersion {
  version?: string;
  status?: string;
  lessThan?: string;
  lessThanOrEqual?: string;
  versionType?: string;
  changes?: { at: string; status: string }[];
}

export interface CnaAffected {
  vendor?: string;
  product?: string;
  defaultStatus?: string;
  versions?: CnaVersion[];
  cpes?: string[];
  platforms?: string[];
}

// The values this matcher knows. Published data with any other value is `unverified` ("update the CLI", D-47);
// a unit that adds a kind or status adds it here in the same PR.
export const STATUSES = ["affected", "unaffected", "unknown"] as const;

// D-26: parser id of the catch-all "unknown" rule added to an exact-only record from a non-vendor filer.
export const EXACT_ONLY_PARSER = "d26:exact-only";
// D-26 (2026-12-11): the same catch-all on a vendor-filed exact-only entry of a product flagged partial_exact_lists.
export const PARTIAL_LIST_PARSER = "d26:partial-list";
// D-26 (2026-12-11): an unknown range from a two-part affected exact under default unaffected ("2025.1" and up);
// since 2026-12-16 also from a one-part affected exact and a one- or two-part unknown exact.
export const OPEN_HEAD_PARSER = "generic:open-head";
// U2.10e item 4: the unknown range "< X" below a "X .. <= X" statement, which may mean "X and earlier".
export const SINGLE_POINT_PARSER = "generic:single-point";
// IOS XR (2026-12-11): an unknown band for maintenance releases (third part 10 or more) in a bounded train.
export const XR_MAINTENANCE_PARSER = "cisco:xr-maintenance";
// U2.16 (D-47, 2026-12-16): the unreadable rule a hand-reviewed catalog `unverified_overrides` row adds to the CNA
// entries of its products: the record leaves out versions the vendor's advisory calls affected.
export const OVERRIDE_PARSER = "u2-16:override";
export type Status = (typeof STATUSES)[number];

export const RULE_KINDS = [
  "range", // lo <= v < hi (or <= hi)
  "exact", // one enumerated version
  "all", // every version
  "unspecified", // vendor gave no usable version ("n/a")
  "unparsed", // a string we could not turn into a rule
] as const;
export type RuleKind = (typeof RULE_KINDS)[number];

// Every key a Rule may carry. Any other key in a published rule is an unknown comparison and makes the
// entry `unverified` (D-47); a unit that adds a Rule field adds it here in the same PR.
export const RULE_FIELDS = ["kind", "status", "lo", "hi", "hiInclusive", "value", "prefix", "softPrefix", "qualifier", "parser", "raw"] as const;

// Words that mean a single "version" string is really a sentence. The normaliser never emits an exact
// value that matches this; the evaluator refuses one that does.
export const PROSE = /(<|>|=|\b(and|or|prior|before|earlier|older|later|through|thru|up to|all|versions?|below|above)\b)/i;

// An exact value (as stored) that is not one release, so equality would read every version as outside it (U2.10f,
// D-21). Fail safe: one release is written with letters, digits, spaces and . _ ( ) + - only. Evaluation only: not
// part of PROSE, which the normaliser also reads. Case-insensitive.
const UNREAD_EXACT_PARTS = [
  // Any other character: a list (", ; / & |", a full-width or ideographic comma), "~", an en dash, a tab or newline, a zero-width space, "?", "#".
  String.raw`[^A-Za-z0-9 ._()+\-]`,
  // A wildcard part: only "x" letters, "*" or a lone "n" between ".", "_", "+", "-" or spaces ("7.x.x", "7.0.xx",
  // "x.2", "7.0-x", "7.0 *", "7.0.n", "7.0_x", "7.0+x"), or alone in brackets ("7.0(x)", "7.0(*)", "7.0(n)").
  // A letter glued to a digit or bracket is a release (Cisco "17.3.1x", "12.3(8)XX", "10.3(99x)"). The "*" in this
  // clause and the next is a backstop: the first clause already refuses "*".
  String.raw`(?:^|[._+\s-])(?:x+|\*|n)(?=[._+\s-]|$)`,
  String.raw`\((?:x+|\*|n)\)`,
  // A range or scope word PROSE misses ("upto 7.4.3", "7.4 series", "ver 7.4.3"). A backstop: no word here is a
  // known exact word (exact-words.ts), so hasUnknownWord also catches each one; kept should the word set grow.
  String.raw`\b(?:upto|until|untill|till|til|unto|onwards?|from|since|to|lower|higher|less|greater|newer|except|latest|pre|min|max|starting|previous|inclusive|any|every|series|branch|train|line|family|up|forward|ver)\b`,
  // "ver" or "version" glued to a digit ("version7.4.3"). A backstop, as the word clause above.
  String.raw`\bver(?:sion)?\d`,
  // A "v" prefix the clean keeps ("v 7.4.3", "v.7.4.3").
  String.raw`^v(?:\.\s*|\s+)\d`,
  // A trailing ".", "_", "-" or "+" ("X15.2.4.", "7.0_").
  "[._+-]$",
  // A parenthesised note after a space ("5.1.0 (LD)"; Cisco "15.2(4)M2" has no space).
  String.raw`\s\(`,
  // A range or list of versions: ".." anywhere ("7.0.0..7.0.6").
  String.raw`\.\.`,
  // A dotted run, a space, then a number or a spaced dash ("7.0.0 7.0.6", "7.0.0 - 7.0.6"). Nothing here reads the
  // last run's part count, so padding a value with ".0" never changes the answer.
  String.raw`\d+(?:\.\d+)+\s+(?:-\s*)?\d`,
  // A run, "-", then a run that starts with the same major: after a dotted run ("7.0.0-7.0.6"), or after a bare
  // major when the second run has a non-zero part after its major ("7-7.0.6"). SonicWall "7.0.1-5035" and Cisco
  // "18.001.3-2" are one release and build. "(?:^|[^\d.])" stands in for a lookbehind, which older browsers cannot
  // compile; UNREAD_EXACT is only tested, never used for its match, so the consumed character changes no answer.
  String.raw`(?:^|[^\d.])(?<major>\d+)(?:(?:\.\d+)+-\k<major>(?!\d)|-\k<major>(?:\.\d+)*\.0*[1-9])`,
  // A bare major, a joiner ("-", "_", "+" or spaces, spaces round one of those), then a dotted run with a non-zero
  // part after its major ("6-7.0.6", "6 - 7.0.6", "6 7.0.6", "6_7.0.6", "6+7.0.6"; PR review r1). A number after a
  // dot ("3" in "18.001.3-2.02") is not a bare major. Not caught: no dot on the right ("7 8", "7-8").
  String.raw`(?:^|[^\d.])\d+(?:\s*[-_+]\s*|\s+)\d+(?:\.\d+)*\.0*[1-9]`,
  // Two dotted runs, the second with a non-zero part after its major, joined by anything but brackets ("6.4.9-7.0.1",
  // "7.0.0_7.0.6", "7.0.0+7.0.6", "R7.0.0-R7.0.6", "7.0.1-5035-7.0.1-5050"). Padding a value with ".0" adds no
  // non-zero part, so it never changes the answer. Brackets are left out for Cisco "10.1(1.9)", "4.3(2.230207)".
  // Not caught: runs whose second run has only zero parts after its major ("7.0-8.0") or no dot ("6.4-7", "7-8").
  // The first run is written as its first "d.d"; the rest of it falls in the gap, which matches the same values
  // without the cubic backtracking of "\d+(?:\.\d+)+" before a lazy gap on a long dotted run.
  String.raw`\d\.\d[^()]*?[^\d.()]\d+(?:\.\d+)*\.0*[1-9]`,
  // Two bracketed runs: a closing bracket, an optional letter or digit suffix, then a space, " - ", "-", "_" or "+"
  // and a new run ("15.2(4)M1-15.2(4)M5", "9.3(5) 9.3(7)"). Cisco "9.3(4) 3rd Party" and "11.0.0(Ritz)-128" have no
  // dot or bracket after the number.
  String.raw`\)[A-Za-z\d]*(?:\s+(?:-\s*)?|[_+-])\d+[.(]\d`,
  // A SonicWall release, a build, then another build after "-", " - ", a space, "_" or "+" ("7.0.1-5035-5050",
  // "7.0.1-5035 5050", "10.2.1.13-72sv-80sv", "7.0.1-R5035-R5050"). At most one letter before each build: Cisco
  // "2.3.5.5-70026-HF51" is one release.
  String.raw`\.\d+-[A-Za-z]?\d+[A-Za-z]*(?:\s*-\s*|[\s_+])[A-Za-z]?\d`,
  // A second release written as its suffix only: a letter suffix and number, a joiner, and the same suffix and a
  // number, spaced or not ("15.2(4)M1-M5", "12.2(33)SXI1 SXI5", "12.0.1 SR1-SR3", "2.7.0 p1 p2",
  // "7.0(3)I7(1)-I7(9)", "3.3 Patch1 - Patch 3"); a letter range ("17.3.1a-c", "17.3.1a+c", "17.3.1a-1c"); a
  // bracket, an optional suffix, then a bracket ("9.8(4.10)-(4.40)", "15.2(4)M1-(4)M5"). Cisco "12.5(1)SU ES1",
  // "11.2.3 MSR1-1" and "11-0-1MSR1-1" are one release each. Not caught: a second release with another suffix
  // ("12.2(33)SXI1-SXJ1").
  String.raw`(?<suffix>[A-Za-z]+)\d.*?(?:\s*-\s*|[\s_+])\k<suffix>\s*\d`,
  String.raw`\d[A-Za-z](?:\s*-\s*|[_+])\d?[A-Za-z](?![A-Za-z])`,
  String.raw`\)[A-Za-z\d]*(?:\s*-\s*|[\s_+])\(`,
  // A second release after a spaced word and a number: a word, a space, a run (one letter may follow), a joiner (a
  // space, or spaces round "-", "_" or "+", one or more), then a digit, optionally after words ending in the same
  // word, spaced or glued ("3.3 Patch 1 - Patch 3", "12.1.3 Update 1-3", "3.3 Patch 1 + 3", "3.3 Patch 1 - Patch3",
  // "3.1.0 Security Update 1 - Security Update 3", "RoomOS 10 - 11", "MX 18 MX 19", "12.5(1) SU 1 - 12.5(1) SU 3",
  // "3.0 Patch 1 - 3.0 Patch 3", "RoomOS 10.0 - RoomOS 11.0"). Cisco "3.3 Patch 2", "12.5.9 Update 2",
  // "Connector 3 Jan 2023", "Connector 3-May 2023" and "21.sp1 ap375355" are one release each. It also matches
  // SonicWall "SMA 100 10.2.1.13-72", which the word rule leaves unread already. Not caught: another word on the
  // right ("3.3 Patch 1 - Update 3"); "Connector 3-May 2023" is one release.
  // The run is "\d[\d.]*", not "\d+[\d.]*", so a long digit run backtracks in linear time.
  String.raw`(?<sw>[A-Za-z]+)\s+\d[\d.]*[A-Za-z]?(?:\s*[-_+]+\s*|\s+)(?:(?:[A-Za-z]+\s+)*\k<sw>\s*)?\d`,
  // A range or a three-part run inside brackets ("7.0.(1-6)", "7.0.1(7.0.6)"). Cisco "10.1(1.9)" has two parts.
  String.raw`\([^()]*\d\s*-\s*\d[^()]*\)`,
  String.raw`\([^()]*\d\.\d+\.\d[^()]*\)`,
];
export const UNREAD_EXACT = new RegExp(UNREAD_EXACT_PARTS.join("|"), "i");

export interface Rule {
  kind: RuleKind;
  status: Status;
  lo?: string; // inclusive; undefined = from the first release
  hi?: string; // undefined = no upper bound
  hiInclusive?: boolean;
  value?: string; // for kind "exact"
  prefix?: string; // restricts a range to one release train, e.g. "5.8" from "5.8.x"; with no lo, a SonicWall statement's train (D-24)
  softPrefix?: string; // the train we *assume* an open-ended "X and older" statement refers to
  qualifier?: string; // platform or edition the vendor attached, e.g. "QuTS hero"
  parser: string; // which normalizer produced the rule
  raw: { version?: string; upper?: string };
}

export interface NormalizedEntry {
  vendor: string;
  product: string;
  defaultStatus: Status;
  rules: Rule[];
  profile: string;
  platforms?: string[]; // vendor-stated models or platforms this entry is limited to
}

// affected:      a rule with status "affected" contains the version
// not_affected:  the vendor says so (unaffected rule, or defaultStatus unaffected)
// not_listed:    outside every stated rule, and the vendor declared no default
// unverified:    we could not parse a rule or compare the version; show to the user
export type VerdictStatus = "affected" | "not_affected" | "not_listed" | "unverified";

export interface Verdict {
  status: VerdictStatus;
  reason: string;
  rule?: Rule;
  note?: string;
}
