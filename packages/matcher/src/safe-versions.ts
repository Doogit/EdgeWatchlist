// Safe-version table (U3.6, D-39 (1), ARCHITECTURE 4.2): per product and release train, the lowest version with no
// listed CVE, or null with the reason. Pure: no DB, no IO, no clock (one test-only call counter aside). U3.5's publish_safe_versions calls it with
// data from the database.
//
// A wrong version here is a silent miss (CLAUDE.md rule 2), so any doubt gives null. Status precedence (first wins):
// unmapped, pattern_not_set, no_data_in_window, unparsed, no_fix, enumerated_only, then clear_from. Before a version
// is given, the matcher's own evaluate() checks it against every CVE, with no platform and with a platform no entry
// names, and with each qualifier the rules name (see check() for the probes); affected, or not_listed from a CVE that
// mentions the train (D-21), makes the row no_fix, unverified makes it unparsed. Rows exist only
// for trains a bound names and for knownTrains: a train with no row is unknown, never clear.
import { compareVersions, normalizeForEquality, startsWithTokens, tokenize } from "./compare.ts";
import { evaluate, unreadExact } from "./evaluate.ts";
import { profileFor } from "./profiles.ts";
import { trainKey, trainOf } from "./train.ts";
import { EXACT_ONLY_PARSER, RULE_KINDS, STATUSES } from "./types.ts";
import type { NormalizedEntry, Rule } from "./types.ts";

export const SAFE_VERSION_STATUSES = [
  "clear_from",
  "no_fix",
  "enumerated_only",
  "unparsed",
  "unmapped",
  "no_data_in_window",
  "pattern_not_set",
] as const;
export type SafeVersionStatus = (typeof SAFE_VERSION_STATUSES)[number];

export interface SafeVersionCoverage {
  since: string;
  plus_kev: boolean;
}

export interface SafeVersionInput {
  /** Catalog product: slug, vendor name or slug (picks the profile), version_pattern. */
  product: { id: string; vendor: string; versionPattern?: string | null };
  /** Published (not withdrawn) CVEs in the window, each with its normalized entries for this product only. */
  cves: { id: string; entries: NormalizedEntry[] }[];
  /** The vendor's unmapped product strings in the window (D-13). Anything but 0 makes every row unmapped. */
  unmappedCount: number;
  /** Optional train names known from elsewhere (e.g. catalog lifecycle rows); a train no CVE mentions is no_data_in_window. */
  knownTrains?: string[];
  asOf: string;
  coverage: SafeVersionCoverage;
}

export interface SafeVersionRow {
  product: string;
  train: string;
  lowest_clear: string | null;
  lowest_clear_kind: "first_fixed" | "later_than" | null;
  status: SafeVersionStatus;
  cves: number;
  not_listed: number;
  as_of: string;
  coverage: SafeVersionCoverage;
}

type Kind = "first_fixed" | "later_than";
interface Fix {
  version: string;
  kind: Kind;
}
// What one CVE says about a train. Within a CVE: unparsed > no_fix > exact_only > fix (its highest) > enumerated.
// exact_only is the D-26 catch-all of a non-vendor exact-only entry: it blocks every version, so a fix does not hide it.
type Cause = { cause: "unparsed" | "no_fix" | "exact_only" | "enumerated" } | { cause: "fix"; fix: Fix };
const CVE_RANK = { unparsed: 0, no_fix: 1, exact_only: 2, fix: 3, enumerated: 4 } as const;

// A train's versions as an interval [lo, next): "7.10" is 7.10 up to (not including) 7.11.
interface Train {
  name: string;
  lo: string;
  next: string;
}

function trainRange(name: string): Train | undefined {
  const m = /^(\d+)\.(\d+)$/.exec(name);
  return m ? { name, lo: name, next: `${m[1]}.${Number(m[2]) + 1}` } : undefined;
}

const has = (list: readonly string[], value: unknown): boolean => typeof value === "string" && list.includes(value);
const cmpTrain = (a: string, b: string): number => compareVersions(a, b) || (a < b ? -1 : a > b ? 1 : 0);
const inTrain = (v: string, t: Train): boolean => compareVersions(v, t.lo) >= 0 && compareVersions(v, t.next) < 0;
// At an equal version, later_than (that version is affected) is the higher fix; ties broken by string for determinism.
const cmpFix = (a: Fix, b: Fix): number =>
  compareVersions(a.version, b.version) || (a.kind === b.kind ? 0 : a.kind === "later_than" ? 1 : -1) || (a.version < b.version ? -1 : a.version > b.version ? 1 : 0);

// Can a range rule hold a version of train t? Bounds are compared literally; a prefix restricts as evaluate does.
// Returns the rule's cause in t, or undefined when it holds no version of t. `stated` is true when one of the entry's
// stated trains (train-scoped prefixes of at most two parts) holds t.
function rangeCause(rule: Rule, t: Train, stated: boolean): Cause | undefined {
  const overlaps =
    (rule.lo === undefined || compareVersions(rule.lo, t.next) < 0) &&
    (rule.hi === undefined || (rule.hiInclusive ? compareVersions(rule.hi, t.lo) >= 0 : compareVersions(rule.hi, t.lo) > 0));
  if (!overlaps) return undefined;
  if (rule.prefix !== undefined) {
    if (rule.lo === undefined) {
      // A train-scoped statement (D-24, hard mode): it covers its own train; a version of another stated train
      // is not matched; one in no stated train is unverified in evaluate.
      const own = tokenize(rule.prefix).length <= 2 && startsWithTokens(t.lo, rule.prefix);
      // Not own, so a stated train that holds t is another train (the rule's own prefix would make it own).
      if (!own) return stated ? undefined : { cause: "unparsed" };
    } else if (!startsWithTokens(t.lo, rule.prefix) && !startsWithTokens(rule.prefix, t.lo)) {
      return undefined;
    }
  }
  // Soft mode (D-24): a train wholly outside the statement's assumed train is unverified in evaluate.
  if (rule.softPrefix !== undefined && !startsWithTokens(t.lo, rule.softPrefix) && !startsWithTokens(rule.softPrefix, t.lo)) return { cause: "unparsed" };
  if (rule.status !== "affected") return { cause: "unparsed" }; // status unknown
  if (rule.hi === undefined || compareVersions(rule.hi, t.next) >= 0) return { cause: "no_fix" };
  // "<= 26.07" in train 26.07 may mean the whole line as written.
  if (rule.hiInclusive && tokenize(rule.hi).length <= 2) return { cause: "no_fix" };
  return { cause: "fix", fix: { version: rule.hi, kind: rule.hiInclusive ? "later_than" : "first_fixed" } };
}

const unread = (rule: Rule, vendor: string): boolean =>
  rule?.kind === "exact" && typeof rule.value === "string" && unreadExact(rule.value, profileFor(vendor));

// TEST-ONLY export (no production reader): ruleCause calls since the module loaded, so a test bounds a build's work by a count, not a timer.
// Nothing outside tests reads it; it changes no row.
let ruleCauseCalls = 0;
export const ruleCauseCallCount = (): number => ruleCauseCalls;
// TEST-ONLY export, as above: work units (see MAX_SAFE_VERSION_WORK) whose evaluate loop in check() ran.
let checkWork = 0;
export const checkWorkCount = (): number => checkWork;
// TEST-ONLY export, as above: builds that passed MAX_SAFE_VERSION_WORK.
let overBudgetBuilds = 0;
export const overBudgetBuildCount = (): number => overBudgetBuilds;

function ruleCause(rule: Rule, t: Train, vendor: string, stated: boolean): Cause | undefined {
  ruleCauseCalls++;
  if (typeof rule !== "object" || rule === null || !has(RULE_KINDS, rule.kind) || !has(STATUSES, rule.status)) return { cause: "unparsed" };
  // An exact that is not one release blocks every version of its entry in evaluate, whatever its status (U2.10f).
  if (unread(rule, vendor)) return { cause: "unparsed" };
  if (rule.status === "unaffected") return undefined;
  switch (rule.kind) {
    case "unspecified":
    case "unparsed":
      return { cause: "unparsed" };
    case "all":
      if (rule.status === "unknown" && rule.parser === EXACT_ONLY_PARSER) return { cause: "exact_only" };
      return { cause: rule.status === "affected" ? "no_fix" : "unparsed" };
    case "exact": {
      const v = rule.value;
      if (typeof v !== "string") return { cause: "unparsed" };
      if (!inTrain(v, t) && trainKey(vendor, v) !== t.name) return undefined;
      return { cause: rule.status === "affected" ? "enumerated" : "unparsed" };
    }
    default:
      if ([rule.lo, rule.hi, rule.prefix, rule.softPrefix].some((x) => x !== undefined && typeof x !== "string")) return { cause: "unparsed" };
      return rangeCause(rule, t, stated);
  }
}

const worse = (a: Cause | undefined, b: Cause | undefined): Cause | undefined => {
  if (!a || !b) return a ?? b;
  if (a.cause === "fix" && b.cause === "fix") return cmpFix(a.fix, b.fix) >= 0 ? a : b;
  return CVE_RANK[a.cause] <= CVE_RANK[b.cause] ? a : b;
};

// One train's exact-rule causes in one build: status -> value -> cause. An exact rule's cause depends only on its
// status, its value, the train and the vendor (ruleCause never reads `stated` for it), and a vendor that lists
// every affected release repeats the same values across its CVEs, so each is worked out once per train, not once
// per rule (2 s CPU limit, Cisco IOS XE). Nested maps: a lookup builds no key string.
type ExactCauses = Map<string, Map<string, Cause | undefined>>;

function cachedCause(rule: Rule, t: Train, vendor: string, stated: boolean, exact: ExactCauses): Cause | undefined {
  if (typeof rule !== "object" || rule === null || rule.kind !== "exact" || typeof rule.value !== "string" || typeof rule.status !== "string") {
    return ruleCause(rule, t, vendor, stated);
  }
  let byValue = exact.get(rule.status);
  if (!byValue) {
    byValue = new Map();
    exact.set(rule.status, byValue);
  }
  if (byValue.has(rule.value)) return byValue.get(rule.value);
  const c = ruleCause(rule, t, vendor, stated);
  byValue.set(rule.value, c);
  return c;
}

// What one CVE says about train t; undefined when it gives no cause there (D-21: never read as clear). A CVE that
// names t only in an unaffected rule gives no cause, but still mentions t (see `mentioning` in the builder).
function cveCause(entries: NormalizedEntry[], t: Train | undefined, vendor: string, exact: ExactCauses): Cause | undefined {
  if (!Array.isArray(entries) || entries.length === 0 || !t) return { cause: "unparsed" };
  let out: Cause | undefined;
  for (const e of entries) {
    if (typeof e !== "object" || e === null || !Array.isArray(e.rules) || e.rules.length === 0 || !has(STATUSES, e.defaultStatus)) {
      return { cause: "unparsed" };
    }
    if (e.defaultStatus === "affected") out = worse(out, { cause: "no_fix" });
    // Worked out once per entry and train, not per rule (asking per rule was trains x rules x statements, about cubic
    // in "X and older" statements).
    const stated = e.rules.some((r) => {
      const p = r?.kind === "range" && r.lo === undefined ? r.prefix : undefined;
      return typeof p === "string" && tokenize(p).length <= 2 && startsWithTokens(t.lo, p);
    });
    for (const r of e.rules) out = worse(out, cachedCause(r, t, vendor, stated, exact));
  }
  // A CVE's own cause is its worst: an exact listing only counts when it has no fix in the train.
  return out;
}

// The next version: the last digit run plus one, zero-padded to its width ("7.4.3" -> "7.4.4", "26.07" -> "26.08").
const succ = (v: string): string => v.replace(/(\d+)(?!.*\d)/, (d) => String(Number(d) + 1).padStart(d.length, "0"));
// A bound's shorter forms, as an installed version might write them. evaluate() compares tokens, not strings, so
// "7.0.6-1" and "7.0.6.1" are both shorter forms of "7.0.6.1-100". Each prefix is given as written and with its
// digit and letter runs (as written) joined by "." or "-" (or nothing where digits meet letters). Only prefixes that
// evaluate() could call less precise (a non-zero tail) and that `keep` accepts are listed. Digits are not re-padded:
// a bound written "26.7.9.5" fails a pattern that needs "26.07", and a bound failing the pattern blocks the train.
// undefined when there would be more than MAX_FORMS forms (the caller then gives no version).
const MAX_FORMS = 4096;
function shorterForms(b: string, keep: (prefix: string) => boolean): string[] | undefined {
  const runs = [...b.matchAll(/\d+|[a-z]+/gi)];
  const out: string[] = [];
  let forms = [""];
  for (let k = 1; k < runs.length; k++) {
    const run = runs[k - 1][0];
    const prev = runs[k - 2]?.[0];
    const seps = prev === undefined ? [""] : /\d/.test(prev[0]) === /\d/.test(run[0]) ? [".", "-"] : [".", "-", ""];
    forms = forms.flatMap((f) => seps.map((s) => f + s + run));
    if (forms.length > MAX_FORMS) return undefined;
    const end = (runs[k - 1].index ?? 0) + run.length;
    const asWritten = b.slice(0, end);
    if (tokenize(b.slice(end)).every((t) => t === 0) || !keep(asWritten)) continue;
    out.push(asWritten, ...forms);
  }
  return out;
}
// Versions just above b: "7.2.6" -> "7.2.6.1", "7.2.7", "7.2.6-1", the lowest above b in the dotted and dashed
// forms the catalog patterns take; and the next version at each position from the third, alone and with b's later
// parts as zeros ("9.18.4.999" -> "9.18.5", "9.18.5.000", "9.18.4.1000"), for a bound at a part's digit limit.
// evaluate()'s answer does not change between two points (bounds, wildcard starts and ends), so the lowest of
// these that passes the pattern stands for the gap above b.
export function justAbove(b: string): string[] {
  const out = [`${b}.1`, succ(b), `${b}-1`];
  const runs = [...b.matchAll(/\d+/g)];
  for (let k = 2; k < runs.length; k++) {
    const end = (runs[k].index ?? 0) + runs[k][0].length;
    const next = succ(b.slice(0, end));
    out.push(next, next + b.slice(end).replace(/\d/g, "0"));
  }
  return out;
}
// A platform no entry names: evaluate() splits an entry's platform names on "/" and ",", so none can be "/".
// With platform-split entries whose answers differ, such a device is unverified (D-25).
const NO_ENTRY_PLATFORM = "/";

// The safety net: undefined when the version may be given, else the status the row takes instead. `mentioning`
// holds the CVEs that mention the train (the row's cves); a probe one of them leaves not_listed is not stated
// clear (D-21), so the row gets no version. A CVE that does not mention the train is the row's not_listed count.
// `budget.left` is the build's remaining work (MAX_SAFE_VERSION_WORK); "over_budget" when this check would pass it.
function check(
  input: SafeVersionInput,
  train: string,
  fix: Fix,
  mentioning: Set<SafeVersionInput["cves"][number]>,
  rules: number,
  budget: { left: number },
): "no_fix" | "unparsed" | "over_budget" | undefined {
  const { product, cves } = input;
  const range = trainRange(train);
  if (!range || trainOf(product, fix.version) !== train) return "unparsed";
  // An entry read with another vendor profile cleans versions another way: a form the pattern admits
  // ("26.07.2-RELEASE") may not be ordered there, and the probes below are plain forms.
  const profile = profileFor(product.vendor).id;
  if (cves.some((c) => c.entries.some((e) => e.profile !== profile))) return "unparsed";
  const probes = new Set([fix.kind === "first_fixed" ? fix.version : succ(fix.version)]);
  // Bounds are picked by position, not by the pattern: "7.0.7.0" fails the FortiOS pattern but equals the
  // installed 7.0.7, so it is probed (and, failing the pattern, makes the row unparsed). A wildcard's start and
  // end ("9.18.3.x" holds 9.18.3 up to 9.18.4) are points where an answer changes too, but no listed version, so
  // they are probed only through the forms below.
  const bounds = new Set([fix.version]);
  const points = new Set<string>();
  const qualifiers = new Set<string>();
  for (const c of cves)
    for (const e of c.entries)
      for (const r of e.rules) {
        if (typeof r.qualifier === "string") qualifiers.add(r.qualifier);
        const wild = [r.prefix, r.softPrefix].flatMap((p) => (typeof p === "string" ? [p, succ(p)] : []));
        for (const [b, isPoint] of [...[r.lo, r.hi, r.value].map((x) => [x, false] as const), ...wild.map((x) => [x, true] as const)]) {
          if (typeof b !== "string" || !(inTrain(b, range) || trainKey(product.vendor, b) === train)) continue;
          const c = compareVersions(b, fix.version);
          // "7.04.6" is in train 7.4 by value, but its forms keep another train's spelling and would not be probed.
          if (c >= 0 && trainKey(product.vendor, b) !== train) return "unparsed";
          if (c <= 0) continue;
          if (isPoint) points.add(b);
          else {
            bounds.add(b);
            probes.add(b);
          }
        }
      }
  // Also probed, when they pass the pattern, lie in the train and are not below the given version (for later_than,
  // above it): the points, the versions just above the fix, each bound and each point, where an entry's answer can
  // fall back to its default (platform-split entries can then differ), and the shorter forms of each bound, since
  // evaluate() calls an installed version less precise than a bound unverified ("9.18.6" against "9.18.6.2",
  // "7.0.6-1" against "7.0.6.1-100"; the fix "9.18.5.0" equals an installed "9.18.5").
  const covered = (s: string): boolean => {
    const c = compareVersions(s, fix.version);
    return (fix.kind === "first_fixed" ? c >= 0 : c > 0) && trainOf(product, s) === train;
  };
  for (const b of [...bounds, ...points]) {
    const forms = bounds.has(b) ? shorterForms(b, (s) => compareVersions(s, fix.version) >= 0) : [b];
    if (!forms) return "unparsed";
    for (const s of [...justAbove(b), ...forms]) if (!probes.has(s) && covered(s)) probes.add(s);
  }
  // A device may state a qualifier (QNAP "QTS 5.1.7.3000"): then a rule for its flavour hits directly, and one
  // for another flavour not at all. Probed with none, each one a rule names, and one no rule names.
  let otherQualifier = "/";
  while ([...qualifiers].some((q) => normalizeForEquality(q) === otherQualifier)) otherQualifier += "/";
  const qualifierProbes = qualifiers.size ? [undefined, ...[...qualifiers].sort(), otherQualifier] : [undefined];
  // Work units proportional to rule reads: each evaluate() below is linear in the rules of its CVE, so summed over the
  // CVEs one probe reads every rule of the input a constant number of times.
  const work = probes.size * 2 * qualifierProbes.length * rules;
  if (work > budget.left) return "over_budget";
  budget.left -= work;
  checkWork += work;
  let noFix = false;
  for (const p of probes) {
    for (const c of cves) {
      // No platform covers every entry; a platform no entry names catches entries whose answers differ.
      for (const platform of [undefined, NO_ENTRY_PLATFORM])
        for (const qualifier of qualifierProbes) {
          const s = evaluate(c.entries, { version: p, versionPattern: product.versionPattern, platform, qualifier }).status;
          if (s === "unverified") return "unparsed";
          if (s === "affected" || (s === "not_listed" && mentioning.has(c))) noFix = true;
        }
    }
  }
  if (noFix) return "no_fix";
  // later_than: the inclusive bound must really cover the version itself. One evaluate() per CVE, so its work is
  // bounded by the rule cap and is not counted in the budget.
  if (fix.kind === "later_than" && !cves.some((c) => evaluate(c.entries, { version: fix.version, versionPattern: product.versionPattern }).status === "affected")) {
    return "unparsed";
  }
  return undefined;
}

// The most rules one product may have, over all CVEs of the input, for its table to be built (panel, 2026-12-21).
// The build passes over every rule for every train, and trains grow with rules, so its work is about rules squared:
// a few hundred statements in distinct trains passed the worker's 2 s CPU limit. Over it, no train gets a cause:
// unmapped and pattern_not_set keep their precedence, every other row is unparsed with no version, and every CVE
// counts as mentioning every train (cves), so not_listed is 0.
export const MAX_SAFE_VERSION_RULES = 300;
// The most work one build may do in check() (panel, 2026-12-21): the sum, over its trains, of probes x 2 platforms x
// qualifier probes x rules, counted before each evaluate loop. Rules alone do not bound it: a record can give each rule
// its own qualifier (SonicWall prose). Over it the product's rows are those of the rule cap, whatever the train order.
export const MAX_SAFE_VERSION_WORK = 20_000;

export function buildSafeVersionTable(input: SafeVersionInput): SafeVersionRow[] {
  const { product, cves } = input;
  let ruleCount = 0;
  for (const c of cves) for (const e of Array.isArray(c.entries) ? c.entries : [undefined]) ruleCount += Array.isArray(e?.rules) ? e.rules.length : 1;
  const overCap = ruleCount > MAX_SAFE_VERSION_RULES;
  const names = new Set<string>(input.knownTrains ?? []);
  for (const c of cves)
    for (const e of Array.isArray(c.entries) ? c.entries : [])
      for (const r of Array.isArray(e?.rules) ? e.rules : [])
        // An exact that is not one release names no train of its own.
        for (const b of unread(r, product.vendor) ? [] : [r?.lo, r?.hi, r?.value]) {
          const t = typeof b === "string" ? trainKey(product.vendor, b) : null;
          if (t !== null) names.add(t);
        }
  const vp = product.versionPattern;
  const noPattern = typeof vp !== "string" || vp === "";

  const cappedRow = (train: string): SafeVersionRow => ({
    product: product.id,
    train,
    lowest_clear: null,
    lowest_clear_kind: null,
    status: input.unmappedCount !== 0 ? "unmapped" : noPattern ? "pattern_not_set" : "unparsed",
    cves: cves.length,
    not_listed: 0,
    as_of: input.asOf,
    coverage: { ...input.coverage },
  });
  const trains = [...names].sort(cmpTrain);
  if (overCap) return trains.map(cappedRow);
  const budget = { left: MAX_SAFE_VERSION_WORK };
  let overBudget = false;
  const rows = trains.map((train): SafeVersionRow => {
    if (overBudget) return cappedRow(train);
    const range = trainRange(train);
    const exact: ExactCauses = new Map(); // this train only, so nothing outlives the build
    const all = cves.map((c) => cveCause(c.entries, range, product.vendor, exact));
    const causes = all.filter((c): c is Cause => c !== undefined);
    // D-21: a CVE mentions the train when it gives a cause there, or when any rule of any status names a version in
    // it (an unaffected "7.0.2" gives no cause, but the record speaks about 7.0). These are the row's cves.
    const inThis = (b: unknown): boolean => typeof b === "string" && range !== undefined && (inTrain(b, range) || trainKey(product.vendor, b) === train);
    const mentioning = new Set(
      cves.filter(
        (c, i) =>
          all[i] !== undefined || (Array.isArray(c.entries) && c.entries.some((e) => Array.isArray(e?.rules) && e.rules.some((r) => [r?.lo, r?.hi, r?.value, r?.prefix].some(inThis)))),
      ),
    );
    let status: SafeVersionStatus;
    let fix: Fix | undefined;
    if (input.unmappedCount !== 0) status = "unmapped";
    else if (noPattern) status = "pattern_not_set";
    else if (causes.length === 0) status = "no_data_in_window";
    else if (causes.some((c) => c.cause === "unparsed")) status = "unparsed";
    else if (causes.some((c) => c.cause === "no_fix")) status = "no_fix";
    else if (causes.some((c) => c.cause === "enumerated" || c.cause === "exact_only")) status = "enumerated_only";
    else {
      for (const c of causes) if (c.cause === "fix" && (!fix || cmpFix(c.fix, fix) > 0)) fix = c.fix;
      const blocked = fix ? check(input, train, fix, mentioning, ruleCount, budget) : "unparsed";
      if (blocked === "over_budget") {
        overBudget = true;
        overBudgetBuilds++;
        return cappedRow(train);
      }
      if (blocked) {
        status = blocked;
        fix = undefined;
      } else status = "clear_from";
    }
    return {
      product: product.id,
      train,
      lowest_clear: fix?.version ?? null,
      lowest_clear_kind: fix?.kind ?? null,
      status,
      cves: mentioning.size,
      not_listed: cves.length - mentioning.size,
      as_of: input.asOf,
      coverage: { ...input.coverage },
    };
  });
  // Over the budget every train takes the capped row, also those checked before it was passed.
  return overBudget ? trains.map(cappedRow) : rows;
}
