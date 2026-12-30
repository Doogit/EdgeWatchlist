// U6.9: the published rules of one CVE in words. The page has no device version, so it gives no verdict
// (rule 1): it describes each rule, decides per product whether the rules can be read at all (spec Q2), derives
// one scoped fix line per affected rule (Q7, through the checker's own `fixOf` probe, which can only drop a line),
// and names the trains the rules state, for end-of-life (Q3). Every fetched string is escaped and cut (Q12) and
// returned as text for React to render as a text node.
import { evaluate, unknownIn, unreadExact } from "../../../../packages/matcher/src/evaluate.ts";
import { GENERIC, PROFILES } from "../../../../packages/matcher/src/profiles.ts";
import { RULE_KINDS, type NormalizedEntry, type Rule, type Verdict } from "../../../../packages/matcher/src/types.ts";
import { ANY_VERSION, bump, type CheckFix, fixOf, listedUpTo } from "../check.ts";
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
 * The most fix-probe work the whole page may do: each distinct upper bound is probed once against every rule of
 * its product (probeWork). Over it, every product on the page is shown as unverified.
 */
export const MAX_PROBE_WORK = 90_000;

/** The probe a fix line shares with other rules of the same upper bound; null when the rule gets no probe. */
const probeKey = (r: Rule): string | null => (r.status === "affected" && r.kind === "range" && typeof r.hi === "string" ? `${r.hiInclusive === true}\0${r.hi}` : null);

/** The fix-probe work of one readable product: its distinct upper bounds times its rules. */
export function probeWork(entries: NormalizedEntry[]): number {
  const keys = new Set<string>();
  let rules = 0;
  for (const e of entries) {
    rules += e.rules.length;
    for (const r of e.rules) {
      const k = probeKey(r);
      if (k !== null) keys.add(k);
    }
  }
  return keys.size * rules;
}

/**
 * Why a product's published entries cannot be described: more than MAX_PRODUCT_RULES rules, the matcher's own
 * data check (`unknownIn`), a rule kind that is not a version statement (the rule a per-CVE override adds is one of
 * these), a status other than affected or unaffected, an exact value the matcher does not read as one release
 * (`unreadExact`), or `has_unparsed`. Null when every entry can be read. The caller adds the
 * record-level and vendor-level triggers (unread state, files disagree, vendor unverified, unmapped product
 * strings, rules format newer).
 */
export function unreadableReason(entries: Obj[], vendor: string, profile: string): string | null {
  if (entries.length === 0) return "the record has no entry for this product";
  let rules = 0;
  for (const e of entries) rules += Array.isArray(e.rules) ? e.rules.length : 1;
  if (rules > MAX_PRODUCT_RULES) return `the record lists more than ${MAX_PRODUCT_RULES} rules for this product`;
  const read = PROFILES.find((p) => p.id === profile) ?? GENERIC;
  for (const e of entries) {
    const why = unknownIn(asEntry(e, vendor, profile));
    if (why) return why;
    if (e.has_unparsed !== false) return "a rule could not be read";
    for (const r of e.rules as Obj[]) {
      if (!READ_KINDS.includes(r.kind as string)) return "a rule is not a version statement";
      if (!READ_STATUSES.includes(r.status as string)) return "a rule's status is not stated";
      if (r.kind === "exact" && unreadExact(r.value as string, read)) return "a version is not one release";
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
 * The scope a fix line keeps, with the train and edition the affected sentence names (Q7):
 * "For versions from 7.2.0 in the 7.2 train (QTS)". Platforms go at the end of the line, as in section 2.
 */
function scopeOf(r: Rule): string {
  let s: string;
  if (r.kind === "exact") s = `For version ${t(r.value)}`;
  else if (r.kind === "range" && r.lo !== undefined) s = `For versions from ${t(r.lo)}`;
  else if (r.kind === "range" && r.hi !== undefined) s = r.hiInclusive ? `For versions up to and including ${t(r.hi)}` : `For versions before ${t(r.hi)}`;
  else s = "For every version";
  if (r.prefix !== undefined) s += ` in the ${t(r.prefix)} train`;
  if (r.softPrefix !== undefined) s += ` (read as the ${t(r.softPrefix)} train)`;
  if (r.qualifier !== undefined) s += ` (${t(r.qualifier)})`;
  return s;
}

export const NO_FIX = "No fixed version listed";

/**
 * The checker's fix hint, kept only when its probe version is `not_affected` under every entry of the product:
 * a version the record leaves unknown is not a fix (D-21).
 */
function pageFix(r: Rule, entries: NormalizedEntry[], pattern: string | null): CheckFix | null {
  const fix = fixOf({ status: "affected", reason: "", rule: r } satisfies Verdict, entries, pattern);
  if (!fix) return null;
  const probe = fix.kind === "first_fixed" ? fix.version : bump(fix.version);
  if (probe === null) return null;
  try {
    let s = evaluate(entries, { version: probe, versionPattern: pattern }).status;
    if (s === "unverified" && fix.kind === "later_than" && pattern !== null) s = evaluate(entries, { version: probe, versionPattern: ANY_VERSION }).status;
    return s === "not_affected" ? fix : null;
  } catch {
    return null;
  }
}

/**
 * One line per affected rule of a readable product (ARCHITECTURE 5.1): a range with an upper bound gives
 * "fixed in <hi>" (exclusive) or "listed up to <hi>; check the advisory for a fixed version" (inclusive) when the
 * probe version (<hi>, or the one after an inclusive <hi>) is not affected under every entry of the product; any
 * other affected rule, or a dropped line, gives "No fixed version listed". A product with no affected rule gives
 * exactly that one line.
 */
export function fixLines(entries: NormalizedEntry[], pattern: string | null): string[] {
  const out: string[] = [];
  // Rules with the same upper bound share one probe.
  const probed = new Map<string, CheckFix | null>();
  const fixFor = (r: Rule, key: string): CheckFix | null => {
    if (!probed.has(key)) probed.set(key, pageFix(r, entries, pattern));
    return probed.get(key) ?? null;
  };
  for (const e of entries) {
    for (const r of e.rules) {
      if (r.status !== "affected") continue;
      const key = probeKey(r);
      const fix = key === null ? null : fixFor(r, key);
      const what = fix ? (fix.kind === "first_fixed" ? `fixed in ${t(fix.version)}` : listedUpTo(t(fix.version))) : NO_FIX;
      const platforms = e.platforms && e.platforms.length > 0 ? ` (platforms: ${e.platforms.map(t).join(", ")})` : "";
      out.push(`${scopeOf(r)}: ${what}${platforms}`);
    }
  }
  return out.length > 0 ? out : [NO_FIX];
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
