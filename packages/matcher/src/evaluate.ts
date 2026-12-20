// Decide whether one installed version is affected, given normalized rules.
// No model is involved anywhere in this path.
import { compareVersions, isOrderable, normalizeForEquality, startsWithTokens, type Token, tokenize } from "./compare.ts";
import { hasGluedLeadWord, hasUnknownSpacedWord, hasUnknownWord } from "./exact-words.ts";
import { everyVersionUnaffected, genericClean, PROFILES, GENERIC, splitBuild, suffixHead, type Profile } from "./profiles.ts";
import {
  EXACT_ONLY_PARSER,
  OPEN_HEAD_PARSER,
  OVERRIDE_PARSER,
  PARTIAL_LIST_PARSER,
  PROSE,
  RULE_FIELDS,
  RULE_KINDS,
  SINGLE_POINT_PARSER,
  STATUSES,
  UNREAD_EXACT,
  XR_MAINTENANCE_PARSER,
} from "./types.ts";
import type { NormalizedEntry, Rule, Verdict, VerdictStatus } from "./types.ts";

// "off-train": inside a train-scoped statement's bound, but in no train the entry states (hard mode)
// or outside the statement's assumed train (soft mode) (D-24).
type Hit = true | false | "incomparable" | "off-train";

export interface Installed {
  version: string;
  qualifier?: string; // e.g. "QuTS hero"; only needed when the vendor's rules carry one
  platform?: string; // hardware model or platform, e.g. "T35"; picks between model-specific entries
  /** The catalog `version_pattern` for the device's product (D-22), supplied by the caller. Unset, null or empty: the verdict is unverified. */
  versionPattern?: string | null;
}

// A prefix on a range with no lower bound comes only from scopeTrains (hard mode): the statement's train.
const isTrainScoped = (rule: Rule): boolean => rule.kind === "range" && rule.lo === undefined && rule.prefix !== undefined;

// A build-aware profile (QNAP "X build N", cleaned to "X+N", U2.10e) compares builds only when both sides carry
// one: a value without a build stands for every build of it. An installed X with no build against a bound X+N
// cannot be placed. The version is compared before the build, so "5.1" and "5.1.0" stay equal.
function compareBuilds(v: string, b: string, buildAware: boolean): number | "incomparable" {
  if (!buildAware) return compareVersions(v, b);
  const [vBase, vBuild] = splitBuild(v);
  const [bBase, bBuild] = splitBuild(b);
  const c = compareVersions(vBase, bBase);
  if (bBuild === undefined) return c;
  // "5.1.8.2823 build M" against "5.1.8 build N": the same release spelled with more parts, so only the builds
  // could place it, and the extra part says nothing about them.
  if (c !== 0 && tokenize(vBase).length > tokenize(bBase).length && startsWithTokens(vBase, bBase)) return "incomparable";
  if (c !== 0) return c;
  if (vBuild === undefined) return "incomparable";
  return compareVersions(vBuild, bBuild);
}

export const MAX_VERSION = 64;

/**
 * An exact value that is not one release (UNREAD_EXACT, a word outside KNOWN_EXACT_WORDS, or a word standing alone
 * outside the profile's spaced words, or first outside its lead words), a word glued to the first run where the
 * profile has no lead words, or a spelling the profile does not read (U2.10f). A value over 64 characters, the
 * installed-version limit (D-22), is unread before any pattern runs, so a long value costs no backtracking.
 */
export const unreadExact = (value: string, profile: Profile): boolean =>
  value.length > MAX_VERSION ||
  UNREAD_EXACT.test(value) ||
  hasUnknownWord(value) ||
  hasUnknownSpacedWord(value, profile.spacedWords, profile.leadWords) ||
  hasGluedLeadWord(value, profile.leadWords) ||
  profile.unreadInstalled?.test(value) === true;

// Whether a version sits in any of the entry's stated trains. Asked by every train-scoped rule that places the version
// outside its own train, so the answer is kept per version: one pass over the trains, not one per rule.
type InAnyTrain = (version: string) => boolean;
function inAnyTrain(trains: string[]): InAnyTrain {
  const known = new Map<string, boolean>();
  return (version) => {
    let answer = known.get(version);
    if (answer === undefined) {
      answer = trains.some((prefix) => startsWithTokens(version, prefix));
      known.set(version, answer);
    }
    return answer;
  };
}

function contains(rule: Rule, v: string, qualifier: string | undefined, inTrains: InAnyTrain, buildAware: boolean, unreadSuffix = false, profile = GENERIC): Hit {
  if (rule.kind === "all") return true;
  if (rule.kind === "unspecified" || rule.kind === "unparsed") return "incomparable";
  // An exact that is not one release: equality would place every version outside it; it blocks the entry's clear
  // verdicts under rule (a). Checked before the qualifier, which the clean takes from the value's first flavour only
  // ("QuTS hero h5.1.x.x, QTS 5.1.x.x").
  if (rule.kind === "exact" && rule.value !== undefined && unreadExact(rule.value, profile)) return "incomparable";
  if (rule.qualifier && qualifier && normalizeForEquality(rule.qualifier) !== normalizeForEquality(qualifier)) return false;
  if (rule.kind === "exact") {
    const value = rule.value;
    if (value === undefined) throw new Error("unreachable: an exact rule carries a value");
    if (isOrderable(v) && isOrderable(value)) {
      const c = compareBuilds(v, value, buildAware);
      // Another build of a listed release (a beta, a re-spin) is not named by the record: neither in nor out
      // (U2.10e). A range bound orders builds; an exact names one.
      if (c === "incomparable") return c;
      if (c === 0) return true;
      return buildAware && compareVersions(splitBuild(v)[0], splitBuild(value)[0]) === 0 ? "incomparable" : false;
    }
    if (normalizeForEquality(v) === normalizeForEquality(value)) return true;
    // An exact that cannot be ordered ("5.2.0.2737 beta") against the same release with a build: another build of
    // a listed release, neither in nor out.
    if (buildAware && splitBuild(v)[1] !== undefined && normalizeForEquality(splitBuild(v)[0]) === normalizeForEquality(value)) return "incomparable";
    // SonicWall: a letter suffix the clean does not drop ("6.5.4.4-44v") on the listed release may name that
    // release: neither in nor out, as against a range.
    // The exact may carry such letters too ("7.0.1-5035a" against "7.0.1-5035b"): the heads are compared, by
    // order when both can be ordered, else as text ("7.0.1-R5035v" against "7.0.1-R5035").
    if (unreadSuffix) {
      const head = suffixHead(v);
      const valueHead = suffixHead(value);
      const same = isOrderable(head) && isOrderable(valueHead) ? compareVersions(head, valueHead) === 0 : normalizeForEquality(head) === normalizeForEquality(valueHead);
      if ((head !== v || valueHead !== value) && same) return "incomparable";
    }
    return false;
  }
  // range
  if (!isOrderable(v)) return "incomparable";
  // A build is no part of the release train ("5.1+20240712" is in the 5.1.0 train).
  const release = buildAware ? splitBuild(v)[0] : v;
  const inTrain = (prefix: string) => startsWithTokens(release, prefix);
  const scoped = isTrainScoped(rule);
  if (rule.prefix && !scoped && !inTrain(rule.prefix)) return false;
  if (rule.lo !== undefined) {
    const c = compareBuilds(v, rule.lo, buildAware);
    if (c === "incomparable") return c;
    if (c < 0) return false;
  }
  if (rule.hi !== undefined) {
    const c = compareBuilds(v, rule.hi, buildAware);
    if (c === "incomparable") return c;
    if (rule.hiInclusive ? c > 0 : c >= 0) return false;
  }
  // Inside the bound, outside the statement's train: another stated train's version is not matched
  // here; a version in no stated train was not mentioned by the vendor.
  if (scoped && rule.prefix !== undefined && !inTrain(rule.prefix)) return inTrains(release) ? false : "off-train";
  if (rule.softPrefix && !inTrain(rule.softPrefix)) return "off-train";
  return true;
}

const has = (list: readonly string[], value: unknown): boolean => typeof value === "string" && list.includes(value);
const PROFILE_IDS = [...PROFILES.map((p) => p.id), GENERIC.id];
const STRING_FIELDS = ["lo", "hi", "value", "prefix", "softPrefix", "qualifier"] as const;
const BOUNDS = ["lo", "hi", "prefix"] as const;
const show = (value: unknown): string => `"${safe(typeof value === "string" ? value : JSON.stringify(value) ?? String(value))}"`;
const isObject = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const FORM = "is not in a form this version reads";

// Published data is checked before use: a value this version does not know, or a field in a form it
// does not read, makes the whole entry `unverified` for every device (D-47). The generic-profile
// fallback is server-side only (normalizeEntry); here an unknown profile id is not guessed.
export function unknownIn(entry: unknown): string | undefined {
  if (!isObject(entry)) return `a published entry ${FORM}`;
  if (!has(PROFILE_IDS, entry.profile)) return `vendor profile ${show(entry.profile)} is not known to this version`;
  if (!has(STATUSES, entry.defaultStatus)) return `default status ${show(entry.defaultStatus)} is not known to this version`;
  if (entry.platforms !== undefined && !(Array.isArray(entry.platforms) && entry.platforms.every((p) => typeof p === "string"))) {
    return `the published platforms list ${FORM}`;
  }
  if (!Array.isArray(entry.rules) || entry.rules.length === 0) return `the published rules list ${FORM}`;
  for (const r of entry.rules as unknown[]) {
    if (!isObject(r)) return `a published rule ${FORM}`;
    if (!has(RULE_KINDS, r.kind)) return `rule kind ${show(r.kind)} is not known to this version`;
    if (!has(STATUSES, r.status)) return `rule status ${show(r.status)} is not known to this version`;
    // A rule key this version does not know may change how a bound compares (loExclusive, versionType).
    const key = Object.keys(r).find((k) => !(RULE_FIELDS as readonly string[]).includes(k));
    if (key !== undefined) return `rule field ${show(key)} is not known to this version`;
    if (r.hiInclusive !== undefined && typeof r.hiInclusive !== "boolean") return `bound comparison ${show(r.hiInclusive)} is not known to this version`;
    const bad = STRING_FIELDS.find((f) => r[f] !== undefined && typeof r[f] !== "string");
    if (bad) return `rule field ${bad} ${FORM}`;
    if (!isObject(r.raw) || [r.raw.version, r.raw.upper].some((x) => x !== undefined && typeof x !== "string")) {
      return `a published rule's vendor text ${FORM}`;
    }
    // The normaliser never emits these; reading them would default towards "not affected".
    if (r.kind === "exact" && !/\d/.test((r.value as string | undefined) ?? "")) return `an exact rule with no version number ${FORM}`;
    // Prose ("before 5.0") compared by equality would read every version as outside the rule.
    if (r.kind === "exact" && PROSE.test(r.value as string)) return `an exact rule whose value is a sentence ${FORM}`;
    if (r.kind === "range") {
      if (r.lo === undefined && r.hi === undefined) return `a range with no bound ${FORM}`;
      const bound = BOUNDS.find((f) => r[f] !== undefined && !isOrderable(r[f] as string));
      if (bound) return `range bound ${show(r[bound])} ${FORM}`;
    }
  }
  return undefined;
}

const unverifiedData = (why: string): Verdict => ({ status: "unverified", reason: `${why}; update the CLI` });

// D-22: the product's catalog pattern gates the verdict. No pattern, a pattern that does not compile,
// or a version that does not match it is unverified; there is no way to skip the check.
const BAD_FORMAT = "version format not recognised";

// Above this many backtracking choices a pattern is refused (D-22). Worst case is about choices x 64 steps.
export const MAX_BACKTRACK_CHOICES = 10_000;
const MAX_PATTERN_LENGTH = 200;

// Bounds a pattern's backtracking: the number of ways it can match one string, as a product of quantifier and
// alternation choices. ? gives 1 + the atom's choices, {n,m} gives m-n+1, and +, * and {n,} give 65 (a version
// has at most 64 characters); a group gives the sum of its alternatives' products; lazy ? adds nothing. Infinity
// for a group that holds a quantifier or a | and is itself quantified with +, * or { (as in ^(\d+)+$ or
// ^(\d|\d)+$), and for lookarounds and backreferences. Escapes and character classes count as one atom.
// Conservative: it also refuses harmless cases such as ^(\d+\.)+$. Twin: backtrackChoices in scripts/check-catalog.ts.
export function backtrackChoices(src: string): number {
  // Per open group: [sum of finished alternatives, product of the current one, holds a quantifier or |].
  const stack: [number, number, boolean][] = [[0, 1, false]];
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    let atom = 1;
    let inner = false;
    if (c === "(") {
      if (/^\(\?<?[=!]/.test(src.slice(i))) return Number.POSITIVE_INFINITY; // lookaround
      stack.push([0, 1, false]);
      if (src[i + 1] === "?") i++; // group prefix (?: or (?<n>: not a quantifier
      continue;
    }
    if (c === "|") {
      const top = stack[stack.length - 1];
      top[0] += top[1];
      top[1] = 1;
      top[2] = true;
      continue;
    }
    if (c === ")") {
      if (stack.length === 1) return Number.POSITIVE_INFINITY; // unbalanced: does not compile anyway
      const g = stack.pop() as [number, number, boolean];
      atom = g[0] + g[1];
      inner = g[2];
    } else if (c === "\\") {
      if (/[1-9k]/.test(src[i + 1] ?? "")) return Number.POSITIVE_INFINITY; // backreference
      i++;
    } else if (c === "[") {
      for (i++; i < src.length && src[i] !== "]"; i++) if (src[i] === "\\") i++;
    }
    const top = stack[stack.length - 1];
    const q = /^(?:[?*+]|\{(\d+)(,(\d*))?\})\??/.exec(src.slice(i + 1));
    if (q) {
      if (inner && q[0][0] !== "?") return Number.POSITIVE_INFINITY; // quantified group holding a quantifier or |
      if (q[0][0] === "?") atom += 1;
      else if (q[1] === undefined || q[3] === "") atom *= 65; // +, *, {n,}
      else if (q[2] !== undefined) atom *= Number(q[3]) - Number(q[1]) + 1; // {n,m}
      i += q[0].length;
    }
    if (q || inner) top[2] = true;
    top[1] *= atom;
  }
  const root = stack[0];
  return stack.length === 1 ? root[0] + root[1] : Number.POSITIVE_INFINITY;
}

// One compiled RegExp per pattern string; null means the pattern could not be read. One entry per catalog
// pattern: callers must pass catalog patterns, never row data, or this grows without limit.
const compiled = new Map<string, RegExp | null>();
export function compile(pattern: string): RegExp | null {
  let re = compiled.get(pattern);
  if (re === undefined) {
    try {
      // !(x <= max), not x > max: a NaN score (from {huge,huge}) must be refused. Same length limit as the catalog lint.
      re = pattern.length > MAX_PATTERN_LENGTH || !(backtrackChoices(pattern) <= MAX_BACKTRACK_CHOICES) ? null : new RegExp(pattern);
    } catch {
      re = null;
    }
    compiled.set(pattern, re);
  }
  return re;
}

function patternVerdict(installed: Installed): Verdict | undefined {
  const pattern = installed.versionPattern;
  if (typeof pattern !== "string" || pattern === "") return { status: "unverified", reason: "version pattern not set" };
  const re = compile(pattern);
  if (!re) return { status: "unverified", reason: "version pattern could not be read" };
  if (typeof installed.version !== "string") return { status: "unverified", reason: "installed version has no version number" };
  const version = installed.version.trim();
  return version.length <= MAX_VERSION && re.test(version) ? undefined : { status: "unverified", reason: BAD_FORMAT };
}

// A version with fewer parts than a rule bound it is compared to (7.4 against 7.4.3) cannot be placed. A QNAP
// build is no version part: "5.1.8 build N" is less precise than 5.1.8.2823.
// An unparsed statement needs no check here: it blocks every clear verdict for its entry.
// A profile with unread letter suffixes ("6.5.4.4-44v") counts both sides without them.
function lessPreciseThanBound(entry: NormalizedEntry, v: string, profile: Profile): boolean {
  const buildAware = profile.buildAware === true;
  const base = (s: string) => {
    const b = buildAware ? splitBuild(s)[0] : s;
    return profile.unreadSuffix ? suffixHead(b) : b;
  };
  const tv = tokenize(base(v));
  return entry.rules.some((r) =>
    [r.lo, r.hi, r.value].some((b) => {
      if (b === undefined) return false;
      const tb = tokenize(base(b));
      // Missing parts count as zero: the bound is more precise only if its extra tokens are not all numeric zero.
      return tv.length < tb.length && tv.every((t, i) => t === tb[i]) && !tb.slice(tv.length).every((t) => t === 0);
    }),
  );
}

export function evaluateEntry(entry: NormalizedEntry, installed: Installed): Verdict {
  const unknown = unknownIn(entry);
  if (unknown) return unverifiedData(unknown);
  const bad = patternVerdict(installed);
  if (bad) return bad;
  const declined = { hit: false };
  const verdict = evaluateRules(entry, installed, declined);
  if (declined.hit && verdict.status === "not_listed") WITHHELD.add(verdict);
  // A short version can only hide a miss when it lands outside; affected and unverified stand (owner, 2026-12-08, D-22).
  if (verdict.status === "not_affected" || verdict.status === "not_listed") {
    const profile = PROFILES.find((p) => p.id === entry.profile) ?? GENERIC;
    if (lessPreciseThanBound(entry, (profile.clean ?? genericClean)(installed.version).value, profile)) return { status: "unverified", reason: BAD_FORMAT };
  }
  return verdict;
}

// Why a rule the normaliser added blocks a verdict. A Map: the parser string is published data.
const BLOCK_REASON = new Map<unknown, (rule: Rule, buildAware: boolean) => string>([
  [EXACT_ONLY_PARSER, () => "this record was filed by someone other than the vendor and lists only exact versions; check the vendor's advisory"],
  [PARTIAL_LIST_PARSER, () => "the vendor's record lists only some releases for this product; check the vendor's advisory"],
  [OPEN_HEAD_PARSER, (r, b) => `the vendor lists ${safe(showBuild(r.lo ?? "", b))} alone; where it ends is not stated. Check the advisory.`],
  [
    SINGLE_POINT_PARSER,
    (r, b) => {
      const x = safe(showBuild(r.hi ?? "", b));
      return `the record gives ${x} as both the start and the end of a range, which may mean ${x} and earlier; check the advisory`;
    },
  ],
  [XR_MAINTENANCE_PARSER, (r) => `IOS XR maintenance releases in the ${safe(r.prefix ?? "")} train cannot be ordered against the versions the record names; check the advisory`],
  [OVERRIDE_PARSER, () => "the vendor's advisory names affected versions that this record leaves out; check the advisory"],
]);

// An entry's not_listed that a qualified unaffected rule would have made not_affected before D-26 2026-12-18. Across
// entries for a platform no entry names it still counts as a differing answer, so that check stays unverified (review r3).
const WITHHELD = new WeakSet<Verdict>();

function evaluateRules(entry: NormalizedEntry, installed: Installed, declined: { hit: boolean }): Verdict {
  const profile = PROFILES.find((p) => p.id === entry.profile) ?? GENERIC;
  const cleaned = (profile.clean ?? genericClean)(installed.version);
  const v = cleaned.value;
  // A blank qualifier states no platform yet is not absent: unverified, never a guess (review r3, 2026-12-19).
  if (installed.qualifier !== undefined && !installed.qualifier.trim()) return { status: "unverified", reason: "the installed qualifier is blank; state the platform or leave it out" };
  const qualifier = installed.qualifier ?? cleaned.qualifier;
  const buildAware = profile.buildAware === true;
  if (!/\d/.test(v)) return { status: "unverified", reason: "installed version has no version number" };
  // A spelling the profile cannot read in a statement ("4.4.0.16_20240819" for QNAP) cannot be placed when installed either.
  if (profile.unreadInstalled?.test(installed.version)) return { status: "unverified", reason: BAD_FORMAT };

  // A statement for another platform ("7.3.3-7015 (TZ)" for an NSa user) says nothing about the user's train.
  const excluded = (r: Rule) => r.qualifier !== undefined && qualifier !== undefined && normalizeForEquality(r.qualifier) !== normalizeForEquality(qualifier);
  const trains = inAnyTrain(entry.rules.filter((r) => isTrainScoped(r) && !excluded(r)).flatMap((r) => (r.prefix === undefined ? [] : [r.prefix])));
  let unaffectedHit: Rule | undefined;
  let blocker: Verdict | undefined;
  // Not_affected and not_listed come only from statements read and placed (rule 2). A rule this
  // version cannot read or place for the installed version (unparsed, or not comparable), whatever its status, may
  // cover it or clear it, so the entry gives no clear verdict (CVE-2024-32771: QTS "5.0.x" unaffected beside an
  // affected "5.1.x .. < 5.2.0.2782 build N" that cannot be read). A rule with no version (unspecified) is not one:
  // the vendor named no version for it. A comparison a QNAP build decides (buildDecides) may say affected, never clear.
  let unread: Verdict | undefined;
  let offTrain: Rule | undefined;
  // The added rules' reasons hold only when the rule covers the version, not when the version cannot be ordered;
  // the override rule (U2.16) covers no version and marks the whole record, so its reason holds for every version.
  const block = (rule: Rule, covers = true): Verdict => ({
    status: "unverified",
    reason: ((covers || rule.parser === OVERRIDE_PARSER) && BLOCK_REASON.get(rule.parser)?.(rule, buildAware)) || `could not evaluate: ${describeRule(rule, buildAware)}`,
    rule,
  });
  const clear = (verdict: Verdict): Verdict => unread ?? verdict;
  // An every-version unaffected row with no qualifier is the default written as a row (N3). Normalisation leaves it
  // in place beside a one-platform version 9 head ("QTS 5", "2.8 CE") for the other platforms; it clears nothing an
  // open head covers (D-26 2026-12-16, review r2 S1).
  let otherHit: Rule | undefined;
  let headHit = false;
  let unknownBlocker: Verdict | undefined;
  for (const rule of entry.rules) {
    const placed = contains(rule, v, qualifier, trains, buildAware, profile.unreadSuffix === true, profile);
    // With no qualifier stated, a qualified unaffected rule is another platform's statement: it clears only its own
    // platform (D-26 2026-12-18). Only its match is dropped: one that cannot place the version still blocks.
    const drop = placed === true && rule.status === "unaffected" && !!rule.qualifier && !qualifier;
    if (drop) declined.hit = true;
    const hit = drop ? false : placed;
    const unplaced = (hit === "incomparable" && rule.kind !== "unspecified") || (buildAware && buildDecides(rule, v, placed, qualifier, trains, profile));
    if (unplaced && !(hit === true && rule.status === "affected")) unread ??= block(rule, false);
    if (hit === true && rule.status === "affected") {
      // A qualifier on the rule that the user did not state means we cannot be sure it is their platform;
      // on qualifierRestricts profiles (QNAP), this blocks a listed unaffected match too (unverified).
      if (rule.qualifier && !qualifier && profile.qualifierRestricts) {
        const b = block(rule);
        blocker ??= b;
        unknownBlocker ??= b;
        continue;
      }
      return { status: "affected", reason: describeRule(rule, buildAware), rule };
    }
    if (hit === true && rule.status === "unaffected") {
      unaffectedHit ??= rule;
      if (rule.qualifier !== undefined || !everyVersionUnaffected(rule)) otherHit ??= rule;
    }
    if (hit === true && rule.parser === OPEN_HEAD_PARSER) headHit = true;
    // The vendor says nothing about this version's status: show it, do not guess. Any parsed unknown rule that
    // contains the version (from a CNA unknown statement or a CNA unaffected statement rewritten to unknown, such as
    // a lossy pfSense exact or an IOS XR three-part range) outranks a listed unaffected match (unverified), as an
    // unreadable or unplaceable rule does (D-26 2026-12-18). The rules the normaliser adds (the six BLOCK_REASON
    // parsers: open head, both D-26 catch-alls (exact-only, partial-list), single point, IOS XR band, override) keep
    // their existing precedence (an open head still outranks an unqualified every-version unaffected row via headHit
    // below; the override contains no version and blocks through `unread`).
    if (hit === true && rule.status === "unknown") {
      blocker ??= block(rule);
      unknownBlocker ??= BLOCK_REASON.has(rule.parser)
        ? undefined
        : { status: "unverified", reason: `the record lists this version as unaffected, but another of its statements could not be read as unaffected: ${describeRule(rule, buildAware)}; check the advisory`, rule };
    }
    // The override rule (U2.16) only blocks a clear verdict (through `unread`): default affected still stands.
    if (hit === "incomparable" && rule.status !== "unaffected" && rule.parser !== OVERRIDE_PARSER) blocker ??= block(rule, false);
    if (hit === "off-train") offTrain ??= rule;
  }
  if (headHit) unaffectedHit = otherHit;
  if (unaffectedHit) return unknownBlocker ?? clear({ status: "not_affected", reason: "vendor lists this version as unaffected", rule: unaffectedHit });
  if (blocker) return blocker;
  if (offTrain) {
    // The statement literally covers this version and the vendor default covers a train it did not
    // mention, so with default affected both readings agree (D-24).
    if (entry.defaultStatus === "affected") return { status: "affected", reason: `${quoteBound(offTrain)} literally covers ${v}, and the vendor default is affected`, rule: offTrain };
    const why = offTrain.softPrefix
      ? "we cannot tell which release train each statement covers"
      : "the vendor writes one statement per release train and did not state this version's train";
    return {
      status: "unverified",
      reason: `${quoteBound(offTrain)} literally covers ${v}, but ${why}. Check the advisory.`,
      rule: offTrain,
    };
  }
  if (entry.defaultStatus === "affected") return { status: "affected", reason: "vendor default is affected and no fixed version matched" };
  const read = entry.rules.filter((r) => !excluded(r));
  if (entry.defaultStatus === "unaffected") return clear(unlistedHotFix(entry, read, v) ?? { status: "not_affected", reason: "outside every affected range; vendor default is unaffected" });
  const skip = withinTrainSkip(read, v, buildAware);
  if (skip) return skip;
  return clear(unlistedHotFix(entry, read, v) ?? { status: "not_listed", reason: "outside every stated version; vendor declared no default" });
}

// A QNAP build decides a rule's answer for v when the answer differs with every build removed (the reading before
// U2.10e, which dropped " build N"), or when the bounds name one release ("X .. < X build N", "X build A .. < X build B",
// read as empty before). Such an answer may make v affected; it never clears v.
function buildDecides(rule: Rule, v: string, hit: Hit, qualifier: string | undefined, trains: InAnyTrain, profile: Profile): boolean {
  if (rule.kind !== "range" && rule.kind !== "exact") return false;
  if (![rule.lo, rule.hi, rule.value].some((b) => b !== undefined && splitBuild(b)[1] !== undefined)) return false;
  const bare = (b: string | undefined) => (b === undefined ? undefined : splitBuild(b)[0]);
  const [lo, hi] = [bare(rule.lo), bare(rule.hi)];
  if (lo !== undefined && hi !== undefined && compareVersions(lo, hi) === 0) return true;
  // The same profile as the first comparison, so a word only the profile reads ("beta") is read here too.
  return contains({ ...rule, lo, hi, value: bare(rule.value) }, splitBuild(v)[0], qualifier, trains, false, false, profile) !== hit;
}

// Release train for item 1 of U2.10e: every token before the last number ("X8.5.2" -> x 8 5, "2.7.0 p8" ->
// 2 7 0 p, "14SU2a" -> 14 su), so only the last number varies within it. No number left ("14"): no train.
function trainHead(t: Token[]): Token[] | undefined {
  let i = t.length - 1;
  while (i >= 0 && typeof t[i] !== "number") i--;
  const head = t.slice(0, Math.max(i, 0));
  return head.some((x) => typeof x === "number") ? head : undefined;
}

// A listed release's trains: its own; for a release padded with zeros ("7.3.1.0") that of its shorter spelling
// ("7.3.1", train 7 3); and for a release ending in a number ("9.23.1") that of its padded spelling ("9.23.1.0",
// train 9 23 1), which is its own tokens. compareVersions makes each pair of spellings equal (CVE-2026-20023).
// Zeros are dropped only down to three parts: "6.4.0" stays the 6.4 train, so listed 6.4.0 and 6.6.0 do not make
// one 6 train. The padded train is narrower than the release's own, so it joins nothing across trains.
function trainsOf(value: string): Token[][] {
  const t = tokenize(value);
  let n = t.length;
  while (n > 3 && t[n - 1] === 0) n--;
  const padded = typeof t[t.length - 1] === "number" ? t : undefined;
  return [trainHead(t), n < t.length ? trainHead(t.slice(0, n)) : undefined, padded].filter((x): x is Token[] => x !== undefined);
}

// A version strictly between two listed affected exact releases of one train (same platform) is likely a
// skipped release in the vendor's list, not a clear one (D-26, U2.10e). The version is in a train when its tokens
// start with the train's and go on ("7.3.2.0" and "9.16.2.7" are in 7.3 and 9.16). A build is no part of a
// train and orders as in contains. Train ends stay not_listed.
function withinTrainSkip(rules: Rule[], v: string, buildAware: boolean): Verdict | undefined {
  const base = (s: string) => (buildAware ? splitBuild(s)[0] : s);
  const tv = tokenize(base(v));
  const holds = (t: Token[]) => tv.length > t.length && t.every((x, i) => tv[i] === x);
  // Below (-1) or above (1) v, or equal (0). A word where a peer has a number ("3.5 Patch 3" against "3.5.0")
  // orders below every number, so such a version is never above that peer, and never between it and a later one.
  // Builds are not compared: an orderable version with the base of an affected exact peer never gets here, since
  // contains calls it affected (same build) or incomparable (another build, or a build on one side only). An
  // unorderable spelling of a peer ("9.3.5a" for "9.3(5a)") is equal to no peer here; the pattern gate rejects it.
  const side = (value: string) => {
    const c = compareVersions(base(v), base(value));
    return c === 0 ? 0 : c > 0 ? -1 : 1;
  };
  // A release padded with zeros past two parts ("3.3.0") is also read as its short spelling ("3.3"), with the same
  // rule, qualifier and trains, so "3.3 Patch N" falls between "3.3.0" and a later "3.3" patch or "3.3.x" as it does
  // for a record that writes "3.3" (Cisco ISE). The reason keeps the record's spelling (`shown`).
  const peers = rules.flatMap((rule) => {
    if (rule.kind !== "exact" || rule.status !== "affected" || rule.value === undefined) return [];
    const held = trainsOf(base(rule.value)).filter(holds);
    if (!held.length) return [];
    const trains = held.map((t) => t.join(" "));
    const q = normalizeForEquality(rule.qualifier ?? "");
    const shown = rule.value;
    const short = /^(\d+(?:\.\d+)*?\.\d+)(?:\.0+)+$/.exec(shown)?.[1];
    return [shown, ...(short ? [short] : [])].map((value) => ({ rule, value, shown, q, trains, held, own: tokenize(base(value)), side: side(value) }));
  });
  // A base release starts its suffix series ("11.5(4)" before "11.5(4)SU2", CVE-2024-20352; "15.2(4)M" before
  // "15.2(4)M2"; "3.3" before "3.3 Patch 3"): its tokens are the series' train, or that train less its final words.
  const same = (a: Token[], b: Token[]) => a.length === b.length && a.every((x, i) => x === b[i]);
  const starts = (own: Token[], t: Token[]) => {
    let n = t.length;
    while (n > own.length && typeof t[n - 1] === "string") n--;
    return same(own, t.slice(0, n));
  };
  const order = (a: string, b: string) => {
    const c = compareBuilds(a, b, buildAware);
    return c === "incomparable" ? 0 : c;
  };
  // Two peers that tie (one release listed with and without a build): prefer the spelling with the build, then the
  // first in string order, so the reason does not depend on the record's order.
  const preferred = (a: string, b: string) => {
    const ha = buildAware && splitBuild(a)[1] !== undefined;
    const hb = buildAware && splitBuild(b)[1] !== undefined;
    return ha !== hb ? ha : a < b;
  };
  type Peer = (typeof peers)[number];
  // The nearest pair around v: the highest release below it with a release above it in a shared train, on the same
  // platform: equal qualifiers, or one with none (a release with no qualifier applies to every platform, as in
  // contains). Two different qualifiers (CE and Plus) never pair, nor a short spelling with any spelling of its own
  // release, from its own rule or another ("3.3.0" twice, or "3.3.0" and "3.3.0.0"). Two record spellings pair as they
  // always did.
  const samePlatform = (a: string, b: string) => a === b || a === "" || b === "";
  const sameRelease = (a: Peer, b: Peer) => (a.value !== a.shown || b.value !== b.shown) && compareVersions(base(a.shown), base(b.shown)) === 0;
  const above = (lo: Peer) =>
    peers.filter((h) => h.side === 1 && !sameRelease(lo, h) && samePlatform(h.q, lo.q) && (h.trains.some((t) => lo.trains.includes(t)) || h.held.some((t) => starts(lo.own, t))));
  // A published entry may list thousands of releases in one train, so whether some peer is above lo is asked of an
  // index, not of every peer (linear, not quadratic). A peer above v is filed under each train it has ("t ...") and
  // each series start it has ("s ...": a held train less none or some of its final words), per qualifier and under
  // every qualifier (null). sameRelease is equality of the shown spellings under compareVersions (their tokens less
  // trailing zeros, `rel`), so a bucket keeps its first peer, its first of another release, and its first record
  // spelling: some peer of the bucket is not lo's release with a short spelling on either side iff one of these is not.
  const tok = (x: Token) => (typeof x === "number" ? `n${x}` : `s${x}`);
  const rel = new Map<Peer, string>();
  const relOf = (p: Peer) => {
    let r = rel.get(p);
    if (r === undefined) {
      const t = tokenize(base(p.shown));
      let n = t.length;
      while (n > 0 && t[n - 1] === 0) n--;
      r = t.slice(0, n).map(tok).join(".");
      rel.set(p, r);
    }
    return r;
  };
  const buckets = new Map<string, { first: Peer; other?: Peer; full?: Peer }>();
  const put = (key: string, h: Peer) => {
    const b = buckets.get(key);
    if (!b) buckets.set(key, { first: h, full: h.value === h.shown ? h : undefined });
    else {
      if (!b.other && relOf(h) !== relOf(b.first)) b.other = h;
      if (!b.full && h.value === h.shown) b.full = h;
    }
  };
  for (const h of peers) {
    if (h.side !== 1) continue;
    const keys = h.trains.map((t) => `t ${t}`);
    for (const t of h.held) {
      let n = t.length;
      while (n > 0 && typeof t[n - 1] === "string") n--;
      let k = t.slice(0, n).map(tok).join(".");
      keys.push(`s ${k}`);
      for (; n < t.length; n++) {
        k = k === "" ? tok(t[n]) : `${k}.${tok(t[n])}`;
        keys.push(`s ${k}`);
      }
    }
    for (const k of keys) {
      put(JSON.stringify([k, h.q]), h);
      put(JSON.stringify([k, null]), h);
    }
  }
  const hasAbove = (lo: Peer) => {
    const qs = lo.q === "" ? [null] : [lo.q, ""];
    return [...lo.trains.map((t) => `t ${t}`), `s ${lo.own.map(tok).join(".")}`].some((k) =>
      qs.some((q) => {
        const b = buckets.get(JSON.stringify([k, q]));
        return b !== undefined && [b.first, b.other, b.full].some((h) => h !== undefined && !sameRelease(lo, h));
      }),
    );
  };
  let lo: Peer | undefined;
  for (const p of peers) {
    if (p.side !== -1) continue;
    if (lo) {
      const c = order(p.value, lo.value);
      if (c < 0 || (c === 0 && !preferred(p.shown, lo.shown))) continue;
    }
    if (hasAbove(p)) lo = p;
  }
  if (!lo) return undefined;
  // hasAbove(lo) holds, so the list is not empty.
  const hi = above(lo).reduce((a, b) => (order(b.value, a.value) < 0 || (order(b.value, a.value) === 0 && preferred(b.shown, a.shown)) ? b : a));
  return {
    status: "unverified",
    reason: `the record lists ${safe(showBuild(lo.shown, buildAware))} and ${safe(showBuild(hi.shown, buildAware))} as affected but not ${safe(showBuild(v, buildAware))}, which falls between them; check the advisory`,
    rule: lo.rule,
  };
}

// Cisco's ASA and FTD records list releases (9.20.4) and interim builds (9.20.4.14) but leave hot-fix builds out
// (CVE-2026-20154: the advisory names 9.20.4.235). A 4-part build that matched no rule, whose 3-part base is listed
// affected, is unverified (U2.17). The product is the CNA string or, in a published entry, the catalog slug.
const ASA_FTD = /\b(?:adaptive[\s-]security[\s-]appliance|threat[\s-]defense)\b/i;
function unlistedHotFix(entry: NormalizedEntry, rules: Rule[], v: string): Verdict | undefined {
  if (entry.profile !== "cisco" || typeof entry.product !== "string" || !ASA_FTD.test(entry.product)) return undefined;
  const parts = /^(\d+)\.(\d+)\.(\d+)\.\d+$/.exec(v)?.slice(1).map(Number);
  if (!parts) return undefined;
  const base = rules.find(
    (r) => r.kind === "exact" && r.status === "affected" && /^\d+\.\d+\.\d+$/.test(r.value ?? "") && (r.value ?? "").split(".").every((x, i) => Number(x) === parts[i]),
  );
  if (!base?.value) return undefined;
  return {
    status: "unverified",
    reason: `the record lists ${safe(base.value)} but not build ${safe(v)}; Cisco leaves ASA and FTD hot-fix builds out of these lists. Check the advisory.`,
    rule: base,
  };
}

const RANK: Record<VerdictStatus, number> = { affected: 3, unverified: 2, not_listed: 1, not_affected: 0 };

/** A CVE can carry several entries for the same product; the most serious verdict wins. */
export function evaluate(published: NormalizedEntry[], installed: Installed): Verdict {
  // Any entry this version cannot read makes the answer at least unverified (D-47); an applicable entry
  // that says affected still wins. If an entry or its platforms cannot be read, we cannot tell which
  // entry applies to the device, so no other entry decides. Otherwise every entry takes part in
  // platform selection, so an unreadable "Default" entry cannot hand a device to another model's entry.
  if (!Array.isArray(published)) return unverifiedData(`the published entries list ${FORM}`);
  const problem = published.map(unknownIn).find((p) => p !== undefined);
  // A version the product's pattern rejects is unverified whatever the entries say; an unreadable
  // entry keeps its "update the CLI" reason (D-47).
  if (problem === undefined) {
    const bad = patternVerdict(installed);
    if (bad) return bad;
  }
  const readable = (e: unknown) =>
    isObject(e) && (e.platforms === undefined || (Array.isArray(e.platforms) && e.platforms.every((p) => typeof p === "string")));
  if (problem !== undefined && !published.every(readable)) {
    // Only an entry that certainly applies may still say affected: any entry when no platform is
    // given (as below), else one that names the device's platform or is product-wide.
    const ok = (published as unknown[]).filter(readable) as NormalizedEntry[];
    const want = platformKey(installed.platform);
    const own = want === undefined ? [] : ok.filter((e) => platformNames(e).includes(want));
    const applies = want === undefined ? ok : [...own, ...ok.filter(isWide)];
    const verdicts = applies.map((e) => evaluateEntry(e, installed));
    const hit = verdicts.find((v) => v.status === "affected");
    // The unreadable entry may be another model's, so say so as below.
    const models = `${ok.map(modelLabel).join(" vs ")} vs an entry this version cannot read`;
    // With no readable entry there is no model to name, so no note.
    const unnamed = want !== undefined && !own.length && ok.length > 0 ? `${noEntry(installed.platform)}; answer depends on the model: ${models}` : undefined;
    if (!hit) return unnamed ? { ...unverifiedData(problem), note: unnamed } : unverifiedData(problem);
    if (want === undefined) hit.note = `answer depends on the model: ${models}`;
    else if (unnamed) hit.note = unnamed;
    else if (new Set(verdicts.map((v) => v.status)).size > 1) hit.note = differ(installed.platform);
    return hit;
  }
  const all = published;
  const want = platformKey(installed.platform);
  const specific = want === undefined ? [] : all.filter((e) => platformNames(e).includes(want));
  // An entry with no platform names is product-wide: it applies to every model, named or not.
  const wide = all.filter(isWide);
  const entries = specific.length ? [...specific, ...wide] : all;
  // A platform no entry names while model-specific entries exist: we cannot tell which entry is the
  // device's, so every entry takes part and a differing answer is unverified (D-25, review C3).
  const unnamed = want !== undefined && !specific.length && all.some((e) => !isWide(e) && !platformNames(e).includes("default"));
  const split = want === undefined && new Set(all.map((e) => platformNames(e).filter(Boolean).sort().join("|"))).size > 1;
  let best: Verdict | undefined = problem === undefined ? undefined : unverifiedData(problem);
  const seen = new Set<string>();
  for (const e of entries) {
    const verdict = evaluateEntry(e, installed);
    seen.add(WITHHELD.has(verdict) ? "withheld" : verdict.status);
    if (!best || RANK[verdict.status] > RANK[best.status]) best = verdict;
  }
  const models = all.map(modelLabel).join(" vs ");
  if (specific.length) {
    // The model's own entries and any product-wide entry all apply, so the most serious answer stands.
    if (best && seen.size > 1) best.note = differ(installed.platform);
  } else if (want !== undefined) {
    const named = noEntry(installed.platform);
    const note = `${named}; answer depends on the model: ${models}`;
    if (unnamed && seen.size > 1) {
      // A product-wide entry certainly applies to the device, so its affected answer stands.
      const hit = wide.map((e) => evaluateEntry(e, installed)).find((v) => v.status === "affected");
      if (hit) return { ...hit, note };
      // An entry this version cannot read keeps its "update the CLI" reason (D-47).
      if (problem !== undefined) return { ...unverifiedData(problem), note };
      return { status: "unverified", reason: `${named} and the entries' answers differ. Check the advisory.`, note };
    }
    // With only product-wide entries, every entry applies to the device: no doubt about the model.
    if (best && seen.size > 1 && !all.every(isWide)) best.note = note;
    else if (best && unnamed) best.note = `${named}; every entry (${models}) gives this answer`;
  } else if (best && split && seen.size > 1) {
    best.note = `answer depends on the model: ${models}`;
  }
  return best ?? { status: "unverified", reason: "no affected data for this product" };
}

// Vendors sometimes publish one entry per hardware family ("Default" vs "T15/T35").
// The device's platform is one name from the catalog's closed list (no "/" or ","); blank means none.
const platformKey = (platform: string | undefined): string | undefined => platform?.trim().toLowerCase() || undefined;
const platformNames = (e: NormalizedEntry) => (e.platforms ?? []).flatMap((p) => p.toLowerCase().split(/[/,]/).map((s) => s.trim()));
// No platforms, an empty list, or only blank names: the entry is product-wide.
const isWide = (e: NormalizedEntry): boolean => platformNames(e).every((n) => n === "");
const modelLabel = (e: NormalizedEntry): string => (isWide(e) ? "any" : (e.platforms ?? []).filter((p) => p.trim()).map(safe).join("/"));
const noEntry = (platform: string | undefined): string => `platform "${safe(platform ?? "")}" matches no entry`;
const differ = (platform: string | undefined): string => `the entries that apply to platform "${safe(platform ?? "")}" give different answers`;

// The vendor's own words for a bound: the prose it wrote, or the structured upper bound.
function quoteBound(rule: Rule): string {
  const text = rule.raw.upper !== undefined ? `${rule.hiInclusive ? "<=" : "<"} ${rule.raw.upper}` : (rule.raw.version ?? describe(rule));
  return `The vendor says "${safe(text)}"; that`;
}

// Fetched text is data: one line with no control, format (bidi, zero-width), separator or lone
// surrogate characters, no `"` that could end a quotation, at most 120 code points.
function safe(text: string): string {
  const clean = text
    .replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu, " ")
    .replace(/"/g, "'")
    .replace(/\s+/g, " ")
    .trim();
  const points = Array.from(clean);
  return points.length > 120 ? `${points.slice(0, 119).join("")}…` : clean;
}

// A range that reads well but was blocked on purpose says why; other unparsed text speaks for itself.
// A Map, not an object: the parser string is published data ("constructor" must not hit a prototype key).
const UNPARSED_WHY = new Map<unknown, string>([
  ["generic:changes", " (status changes inside the range)"],
  ["generic:versionType", " (version type not supported)"],
]);

// A build-aware profile's "X+N" (the clean's spelling) is shown as the vendor writes it, "X build N".
const showBuild = (s: string, buildAware: boolean): string => (buildAware ? s.replace(/\+(\d+)$/, " build $1") : s);

export const describe = (rule: Rule): string => describeRule(rule, false);

function describeRule(rule: Rule, buildAware: boolean): string {
  switch (rule.kind) {
    case "all":
      return "all versions";
    case "exact":
      return `version ${safe(showBuild(rule.value ?? "", buildAware))}`;
    case "range": {
      const lo = rule.lo !== undefined ? `>= ${safe(showBuild(rule.lo, buildAware))}` : "";
      const hi = rule.hi !== undefined ? `${rule.hiInclusive ? "<=" : "<"} ${safe(showBuild(rule.hi, buildAware))}` : "";
      const q = rule.qualifier ? ` (${safe(rule.qualifier)})` : "";
      return [lo, hi].filter(Boolean).join(" and ") + q || `the ${safe(rule.prefix ?? "")} train`;
    }
    case "unspecified":
      return "vendor gave no version";
    default:
      return `unparsed "${safe(rule.raw.version ?? "")}${rule.raw.upper ? ` .. ${safe(rule.raw.upper)}` : ""}"${UNPARSED_WHY.get(rule.parser) ?? ""}`;
  }
}
