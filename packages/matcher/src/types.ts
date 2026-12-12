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
