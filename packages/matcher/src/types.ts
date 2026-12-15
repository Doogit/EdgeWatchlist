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
// D-26 (2026-12-11): an unknown range from a two-part affected exact under default unaffected ("2025.1" and up).
export const OPEN_HEAD_PARSER = "generic:open-head";
// U2.10e item 4: the unknown range "< X" below a "X .. <= X" statement, which may mean "X and earlier".
export const SINGLE_POINT_PARSER = "generic:single-point";
// IOS XR (2026-12-11): an unknown band for maintenance releases (third part 10 or more) in a bounded train.
export const XR_MAINTENANCE_PARSER = "cisco:xr-maintenance";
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
// D-21): a list ("7.2.1, 7.2.0"); a wildcard part other than a single trailing ".x" ("7.x.x", "x.2", "7.0-x"); a
// range word PROSE misses ("upto 7.4.3"); a "v" prefix the clean keeps ("v 7.4.3", "v.7.4.3"); a trailing ".", "-" or
// "+" ("X15.2.4."); a parenthesised note after a space ("5.1.0 (LD)"; Cisco "15.2(4)M2" has no space). Evaluation
// only: not part of PROSE, which the normaliser also reads.
export const UNREAD_EXACT =
  /[,;]|(?:^|[.\s-])[x*](?=[.\s-])|(?:^|[\s-])[x*]$|\b(?:upto|until|till|onwards?|from|since|to|lower|higher|less|greater|newer|except|latest)\b|^v(?:\.\s*|\s+)\d|[.+-]$|\s\(/i;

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
