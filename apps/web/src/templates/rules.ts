// U6.9: the published rules of one CVE in words. The page has no device version, so it gives no verdict
// (rule 1): it describes each rule, decides per product whether the rules can be read at all (spec Q2), derives
// one scoped fix line per affected rule (Q7, through the checker's own `fixOf` probe, which can only drop a line),
// and names the trains the rules state, for end-of-life (Q3). Every fetched string is escaped and cut (Q12) and
// returned as text for React to render as a text node.
import { unknownIn } from "../../../../packages/matcher/src/evaluate.ts";
import { OVERRIDE_PARSER, RULE_KINDS, type NormalizedEntry, type Rule } from "../../../../packages/matcher/src/types.ts";
import { escapeVisible, ROUTE_MAX } from "./escape.ts";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const t = (v: unknown): string => (typeof v === "string" ? escapeVisible(v, ROUTE_MAX) : "?");

/** A published vendor-file entry as the matcher reads it (the checker's mapping, check.ts). */
export const asEntry = (e: Obj, vendor: string, profile: string): NormalizedEntry =>
  ({ ...e, vendor, defaultStatus: e.default_status, profile }) as unknown as NormalizedEntry;

const READ_KINDS: readonly string[] = RULE_KINDS.filter((k) => k !== "unparsed" && k !== "unspecified");
const READ_STATUSES = ["affected", "unaffected"];

/** The most rules one product of one CVE may have for the page to list them (page size); over it, unverified. */
export const MAX_PRODUCT_RULES = 5000;


/**
 * Why a product's published entries cannot be described: more than MAX_PRODUCT_RULES rules, the matcher's own
 * data check (`unknownIn`), a rule kind that is not a version statement, a status other than affected or
 * unaffected, the hand-review override, or `has_unparsed`. Null when every entry can be read. The caller adds the
 * record-level and vendor-level triggers (unread state, files disagree, vendor unverified, unmapped product
 * strings, rules format newer).
 */
export function unreadableReason(entries: Obj[], vendor: string, profile: string): string | null {
  if (entries.length === 0) return "the record has no entry for this product";
  let rules = 0;
  for (const e of entries) rules += Array.isArray(e.rules) ? e.rules.length : 1;
  if (rules > MAX_PRODUCT_RULES) return `the record lists more than ${MAX_PRODUCT_RULES} rules for this product`;
  for (const e of entries) {
    const why = unknownIn(asEntry(e, vendor, profile));
    if (why) return why;
    if (e.has_unparsed !== false) return "a rule could not be read";
    for (const r of e.rules as Obj[]) {
      if (!READ_KINDS.includes(r.kind as string)) return "a rule is not a version statement";
      if (!READ_STATUSES.includes(r.status as string)) return "a rule's status is not stated";
      if (r.parser === OVERRIDE_PARSER) return "the record was marked for review by hand";
    }
  }
  return null;
}

/** One rule as a phrase: "7.4.0 to 7.4.7 inclusive", "from 7.2.0 up to but not including 7.2.11", "version 8.0.0". */
export function ruleSentence(r: Rule): string {
  let s: string;
  if (r.kind === "exact") s = `version ${t(r.value)}`;
  else if (r.kind === "all") s = "every version";
  else if (r.kind === "range") {
    if (r.lo !== undefined && r.hi !== undefined) s = r.hiInclusive ? `${t(r.lo)} to ${t(r.hi)} inclusive` : `from ${t(r.lo)} up to but not including ${t(r.hi)}`;
    else if (r.lo !== undefined) s = `${t(r.lo)} and later`;
    else if (r.hi !== undefined) s = r.hiInclusive ? `up to and including ${t(r.hi)}` : `before ${t(r.hi)}`;
    else s = "a range with no bounds";
  } else s = `a statement that could not be read: ${t(r.raw?.version)}`;
  if (r.prefix !== undefined) s += ` in the ${t(r.prefix)} train`;
  if (r.softPrefix !== undefined) s += ` (read as the ${t(r.softPrefix)} train)`;
  if (r.qualifier !== undefined) s += ` (${t(r.qualifier)})`;
  if (r.status === "unaffected") s = `not affected: ${s}`;
  return s;
}


/**
 * The versions whose train the rules name (Q3): `lo`, `value`, `prefix`, and `hi` only when the range includes
 * it. An exclusive `hi` opens its train, so it is not named; trains between two bounds are not named either.
 */
export function namedVersions(entries: NormalizedEntry[]): string[] {
  const out = new Set<string>();
  for (const e of entries) {
    for (const r of e.rules) {
      if (r.status !== "affected") continue;
      for (const v of [r.lo, r.value, r.prefix, r.hiInclusive ? r.hi : undefined]) if (typeof v === "string") out.add(v);
    }
  }
  return [...out];
}

export const isEntryList = (v: unknown): v is Obj[] => Array.isArray(v) && v.every(isObj);
