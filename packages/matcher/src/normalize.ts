// CNA "affected" entry  ->  rules we can evaluate deterministically.
import { compareVersions, isOrderable, normalizeForEquality, startsWithTokens, type Token, tokenize } from "./compare.ts";
import { MAX_VERSION } from "./evaluate.ts";
import { everyVersionUnaffected, genericClean, ignoredRow, profileFor, splitBuild, suffixHead, type Profile } from "./profiles.ts";
import { EXACT_ONLY_PARSER, OPEN_HEAD_PARSER, OVERRIDE_PARSER, PARTIAL_LIST_PARSER, PROSE, SINGLE_POINT_PARSER, STATUSES } from "./types.ts";
import type { CnaAffected, CnaVersion, NormalizedEntry, Rule, Status } from "./types.ts";

// The "no value" strings. Exported for ingest's own-filer gate and the catalog lint's pin (D-48, 2026-12-14).
export const NA: ReadonlySet<string> = new Set(["", "n/a", "na", "unspecified", "unknown", "-", "none", "not applicable"]);

const isNA = (s: string | undefined) => s === undefined || NA.has(s.trim().toLowerCase());

function toStatus(s: string | undefined, fallback: Status): Status {
  return (STATUSES as readonly (string | undefined)[]).includes(s) ? (s as Status) : fallback;
}

// "-RELEASE-p2" -> 2; no "-pN" is p0.
const pLevel = (s: string): number => Number(/-RELEASE-p(\d+)$/i.exec(s.trim())?.[1] ?? 0);

// Two bounds of a build-aware profile ("X+N"): the releases, then the builds; no build sorts below any build.
function compareBounds(a: string, b: string): number {
  const [aBase, aBuild] = splitBuild(a);
  const [bBase, bBuild] = splitBuild(b);
  const c = compareVersions(aBase, bBase);
  if (c !== 0 || aBuild === bBuild) return c;
  if (aBuild === undefined) return -1;
  if (bBuild === undefined) return 1;
  return compareVersions(aBuild, bBuild);
}

// One CNA version statement -> its rules: one, except "X .. <= X" (item 4 below), which gives two.
export function normalizeVersion(v: CnaVersion, profile: Profile): Rule[] {
  return [normalizeStatement(v, profile)].flat();
}

function normalizeStatement(v: CnaVersion, profile: Profile): Rule | [Rule, Rule] {
  const status = toStatus(v.status, "affected");
  const rawVer = (v.version ?? "").trim();
  const rawUpper = v.lessThan ?? v.lessThanOrEqual;
  const hiInclusive = v.lessThan === undefined && v.lessThanOrEqual !== undefined;
  const raw = { version: v.version, upper: rawUpper };
  const clean = profile.clean ?? genericClean;
  const fail = (parser: string): Rule => ({ kind: "unparsed", status, parser, raw });

  // 0. Shapes we do not interpret.
  // "changes" can flip the status partway through a range. Status "unknown" (not the stated one) makes the
  // rule block even when it says "unaffected", for every reader that checks unknown hits (all since U2.7b;
  // no older CLI has shipped). Fetched data is untrusted: a "changes" that is not an array (an object, null,
  // a string) is not understood either, so it blocks too.
  // Only an absent key or an empty array means "no changes". This check runs first, so a rule with both
  // "changes" and a foreign versionType still blocks.
  const changes: unknown = v.changes;
  if (changes !== undefined && !(Array.isArray(changes) && changes.length === 0)) return { ...fail("generic:changes"), status: status === "unaffected" ? "unknown" : status };
  // A version scheme other than semver/custom has its own ordering.
  if (v.versionType !== undefined && v.versionType !== "semver" && v.versionType !== "custom") return fail("generic:versionType");
  // "< 2.0" and "<= 2.5" on one statement disagree about where the range ends; reading either would hide the other.
  if (v.lessThan !== undefined && v.lessThanOrEqual !== undefined) return fail("generic:range");
  // A placeholder build ("7.0.1-5xxx") names no build: kept as a bound or an exact value it would place nothing right.
  const placeholder = profile.placeholder;
  if (placeholder && [v.version, v.lessThan, v.lessThanOrEqual].some((s) => typeof s === "string" && placeholder.test(s))) return fail(`${profile.id}:placeholder`);

  // 1. One string, no upper bound.
  if (rawUpper === undefined) {
    if (isNA(rawVer) || rawVer === "0") return { kind: "unspecified", status, parser: "generic", raw };
    const p = profile.prose?.(rawVer);
    if (p) {
      // A prose bound over MAX_VERSION is not read, as for a range bound (step 2).
      if ([p.lo, p.hi].some((b) => b !== undefined && (b.length > MAX_VERSION || !isOrderable(b)))) return fail(`${profile.id}:prose`);
      return { ...p, status, parser: `${profile.id}:prose`, raw };
    }
    const c = clean(rawVer);
    if (c.wildcard) {
      // "5.8.x" on its own: the whole release train
      if (!isOrderable(c.value)) return fail("generic:train");
      // "unaffected 26.07.x-RELEASE-p2" read as the 26.07 train would clear the vulnerable p0.
      if (status === "unaffected" && profile.lossyBound?.test(rawVer)) return fail(`${profile.id}:train`);
      return { kind: "range", status, lo: c.value, prefix: c.value, qualifier: c.qualifier, parser: "generic:train", raw };
    }
    // A value that does not start with a letter or digit ("-16-2", ".16.6", CVE-2024-20509) names no build (D-26, 2026-12-11).
    // A train wildcard followed by a word ("8.x firmware", CVE-2021-20028) names a train, which equality would not match.
    if (PROSE.test(c.value) || !/\d/.test(c.value) || !/^[\p{L}\p{N}]/u.test(c.value) || /\.[x*]\s/i.test(c.value)) return fail("generic:exact");
    // "unaffected 26.07.1-RELEASE-p2" read as "unaffected 26.07.1" would clear the vulnerable p0. The
    // shortened version is named but its status is not known, so it is unverified.
    const lossy = status === "unaffected" && profile.lossyBound?.test(rawVer);
    return { kind: "exact", status: lossy ? "unknown" : status, value: c.value, qualifier: c.qualifier, parser: lossy ? `${profile.id}:exact` : "generic:exact", raw };
  }

  // 2. A range.
  const upperTrim = rawUpper.trim();
  // A bound longer than an installed version may be (D-22, extended to range bounds by R2-1) is not read: train
  // scoping pads every bound to the longest one's width, so one huge bound costs the size of every other.
  if (rawVer.length > MAX_VERSION || upperTrim.length > MAX_VERSION) return fail("generic:range");
  const lo = isNA(rawVer) || rawVer === "0" ? undefined : clean(rawVer);
  const hi = upperTrim === "*" || isNA(upperTrim) ? undefined : clean(upperTrim);
  if (!lo && !hi) return { kind: "all", status, parser: "generic", raw };
  if ((lo && !isOrderable(lo.value)) || (hi && !isOrderable(hi.value))) return fail("generic:range");
  // "QTS 5.1.0 .. < QuTS hero h5.1.8" spans two platforms; neither qualifier alone describes it.
  if (lo?.qualifier && hi?.qualifier && normalizeForEquality(lo.qualifier) !== normalizeForEquality(hi.qualifier)) return fail("generic:range");
  // "4.1.13 .. < 4.1.13" (Ubiquiti's way of naming one version) is empty as written, and so is a reversed
  // "4.1.13 .. <= 4.1.11"; reading either as empty would call every version not affected. A bound the profile
  // cleans with loss ("-RELEASE-p2") cannot be compared exactly. An affected or unknown upper bound
  // "< X-RELEASE-p2" reads as "<= X", which only over-reports (affected) or over-blocks (unknown) X; an
  // unaffected lossy upper or lower bound is unparsed (an affected lower bound shortened only over-reports).
  const lossyHi = hi !== undefined && profile.lossyBound?.test(upperTrim) === true;
  const readLossyHi = lossyHi && status !== "unaffected";
  const inclusive = hiInclusive || readLossyHi;
  if (lo && hi && !hi.wildcard) {
    // A QNAP build is no version part: the releases are compared first, and the builds only within one release, where
    // a release with no build is below its builds. "5.1.7.2770 .. < 5.1 build N" is reversed, not a range.
    const c = profile.buildAware ? compareBounds(lo.value, hi.value) : compareVersions(lo.value, hi.value);
    // Ubiquiti's affected "6.6.55 .. < 6.6.55" names the fixed version (CVE-2024-22054; U2.18 panel 2026-12-20):
    // affected below X, and unknown from X up, since most such records do not say X is the fix. Read either way
    // alone, it would clear affected builds (X the last affected) or hide them ("only X").
    if (profile.equalBoundsFixed && status === "affected" && !inclusive && c === 0 && !lo.wildcard && compareVersions(hi.value, "0") > 0) {
      const parser = `${profile.id}:fixed-at`;
      return [
        { kind: "range", status, hi: hi.value, hiInclusive: false, qualifier: lo.qualifier ?? hi.qualifier, parser, raw },
        { kind: "range", status: "unknown", lo: hi.value, qualifier: lo.qualifier ?? hi.qualifier, parser, raw },
      ];
    }
    if (inclusive ? c > 0 : c >= 0) return fail("generic:range");
    // QNAP "X build N .. <= X build N" and "X .. <= X build N" name one release, as below, but an exact would
    // block X's later builds: the range as written, plus the unknown "< X build N" below it ("< X" for
    // "X .. <= X build N"). "X build N .. <= X build M"
    // with N below M is a real range between two builds, read as written.
    if (
      profile.buildAware &&
      hiInclusive &&
      !lo.wildcard &&
      (c === 0 || !lo.value.includes("+")) &&
      hi.value.includes("+") &&
      compareVersions(splitBuild(lo.value)[0], splitBuild(hi.value)[0]) === 0
    ) {
      if (status === "unaffected") return fail("generic:range");
      const qualifier = lo.qualifier ?? hi.qualifier;
      return [
        { kind: "range", status, lo: lo.value, hi: hi.value, hiInclusive: true, qualifier, parser: "generic:range", raw },
        { kind: "range", status: "unknown", hi: lo.value, hiInclusive: false, qualifier, parser: SINGLE_POINT_PARSER, raw },
      ];
    }
    // "8.4.62 .. <= 8.4.62" (CVE-2024-42028) may mean "only 8.4.62" or "8.4.62 and earlier", as "X .. < X" above.
    // Both readings give X the statement's status, and say nothing above X; below X only the second applies, so
    // the versions below X are unknown. An unaffected one would clear X under one reading and earlier versions
    // under the other: unparsed. A lossy "2.7.2-RELEASE .. <= 2.7.2-RELEASE-p1" is a real p0..p1 range when the
    // upper bound's -pN is above the lower bound's, a single point when they are equal, and reversed (unparsed)
    // when it is below, whichever side carries the -pN ("2.7.2-RELEASE-p2 .. <= 2.7.2-RELEASE" too). "0.0 .. <= 0.0" stays "<= 0", as "0 .. <= 0" does (a lone "0" lower bound is no bound), so
    // padding a bound never changes a verdict. A wildcard lower bound ("7.0.x .. <= 7.0") is no single point; it is
    // handled below.
    if (hiInclusive && c === 0 && (lossyHi || profile.lossyBound?.test(rawVer)) && pLevel(rawVer) > pLevel(upperTrim)) return fail(`${profile.id}:range`);
    if (hiInclusive && !lo.wildcard && c === 0 && compareVersions(lo.value, "0") !== 0 && (!lossyHi || pLevel(rawVer) === pLevel(upperTrim))) {
      if (status === "unaffected") return fail("generic:range");
      const qualifier = lo.qualifier ?? hi.qualifier;
      // The bounds compare equal; the shorter spelling is the value, so "8.4.0 .. <= 8.4" is two-part, as
      // "8.4 .. <= 8.4.0" is (D-26 open head).
      const value = tokenize(hi.value).length < tokenize(lo.value).length ? hi.value : lo.value;
      return [
        { kind: "exact", status, value, qualifier, parser: "generic:range", raw },
        { kind: "range", status: "unknown", hi: value, hiInclusive: false, qualifier, parser: SINGLE_POINT_PARSER, raw },
      ];
    }
  }
  // "0 .. < 0" (no lower bound) is empty in the same way: nothing is below 0.
  if (!lo && hi && !hi.wildcard && !inclusive && compareVersions(hi.value, "0") <= 0) return fail("generic:range");
  if (lossyHi && !readLossyHi) return fail(`${profile.id}:range`);
  if (lo && status === "unaffected" && profile.lossyBound?.test(rawVer)) return fail(`${profile.id}:range`);
  if (hi?.wildcard) {
    // "7.0.0 .. <= 7.0.*" is the 7.0 train from the lower bound up. Fortinet writes the same as "7.4.0 .. < 7.4.*"
    // (CVE-2021-26091 lists "6.2.0 .. <= 6.2.9" beside "6.2.0 .. < 6.2.*"); for an affected or unknown statement
    // the train reading only over-reports. An unaffected strict one, a lower bound outside the train, or no
    // lower bound is ambiguous.
    if ((!hiInclusive && status === "unaffected") || !lo || !startsWithTokens(lo.value, hi.value)) return fail("generic:range");
    return {
      kind: "range",
      status,
      lo: lo.value,
      prefix: hi.value,
      qualifier: lo.qualifier ?? hi.qualifier,
      parser: "generic:range",
      raw,
    };
  }
  // "6.x .. < 7.0.5": the train prefix would cut off 7.0.0 to 7.0.4, which are inside the stated range.
  // A wildcard lower bound is only understood when the upper bound is in its train and past its start
  // ("7.0.x .. <= 7.0" names the train but bounds it at 7.0, which would clear 7.0.5). With no upper bound,
  // "7.0.x .. *" could mean the 7.0 train or 7.0 onward. A QNAP build on the upper bound is no part of it:
  // "5.1.x .. <= 5.1 build N" bounds the train at 5.1 as well.
  const hiBase = hi && (profile.buildAware ? splitBuild(hi.value)[0] : hi.value);
  if (lo?.wildcard && (!hiBase || !startsWithTokens(hiBase, lo.value) || compareVersions(hiBase, lo.value) <= 0)) return fail("generic:range");
  return {
    kind: "range",
    status,
    lo: lo?.value,
    hi: hi?.value,
    hiInclusive: hi ? inclusive : undefined,
    prefix: lo?.wildcard ? lo.value : undefined,
    qualifier: lo?.qualifier ?? hi?.qualifier,
    parser: "generic:range",
    raw,
  };
}

// D-26: a record filed by someone other than the vendor that lists only exact versions does not say the
// other versions are safe. The catch-all "unknown" rule makes every other version unverified.
export { EXACT_ONLY_PARSER };

export interface NormalizeOptions {
  filedByVendor?: boolean;
  /** The catalog product is flagged partial_exact_lists: its vendor-filed exact-only entries list only some releases. */
  partialList?: boolean;
  /** A catalog `unverified_overrides` row lists this entry's CVE and product (U2.16): append the override rule. */
  override?: boolean;
}

// "2025.1", "12.0", "24": one or two numeric parts (D-26 2026-12-16; three or more are read as written).
const shortValue = (value: string | undefined): value is string => {
  if (value === undefined || !isOrderable(value)) return false;
  const t = tokenize(value);
  return (t.length === 1 || t.length === 2) && t.every((x) => typeof x === "number");
};

// Statements that are no exact or single point but still name one version or one release, so they count as an exact
// for D-26 exact-only and partial lists (ingest-cves' exact_only uses this too):
// - an unaffected statement that could not be read and names one version: no upper bound (QNAP "5.1.8.2823_1",
//   SonicWall "7.0.1-5xxx"), or two bounds of one release once cleaned (the unaffected single point
//   "8.4.62 .. <= 8.4.62", the equal-bound "X .. < X", QNAP "X build N .. <= X build N", "X .. <= X_YYYYMMDD").
//   Only an unaffected one needs to: an affected or unknown unparsed rule already makes every version it does not
//   name unverified.
// - a QNAP range whose two bounds are one release with a build on either ("4.2.6 .. < 4.2.6 build N", "4.2.6 build A
//   .. < 4.2.6 build B", and the "<=" forms): it names builds of that release only, as the point "X .. <= X build N"
//   does.
export function namesOneVersion(r: Rule, profile: Pick<Profile, "buildAware" | "clean">): boolean {
  if (r.kind === "unparsed") {
    if (r.status !== "unaffected") return false;
    if (r.raw.upper === undefined) return true;
    const release = (s: string | undefined) => {
      if (typeof s !== "string") return undefined;
      const v = (profile.clean ?? genericClean)(s).value;
      return profile.buildAware ? splitBuild(v)[0] : v;
    };
    const [lo, hi] = [release(r.raw.version), release(r.raw.upper)];
    return isOrderable(lo) && isOrderable(hi) && compareVersions(lo, hi) === 0;
  }
  if (r.kind !== "range" || !profile.buildAware || r.lo === undefined || r.hi === undefined || r.prefix !== undefined) return false;
  const [lo, loBuild] = splitBuild(r.lo);
  const [hi, hiBuild] = splitBuild(r.hi);
  return (loBuild !== undefined || hiBuild !== undefined) && isOrderable(lo) && isOrderable(hi) && compareVersions(lo, hi) === 0;
}

// The overloads keep `.map(normalizeEntry)` type-valid: map's index argument is not an options object.
// Only an explicit `filedByVendor === false` triggers the D-26 rule, so a stray number is harmless.
export function normalizeEntry(entry: CnaAffected): NormalizedEntry;
export function normalizeEntry(entry: CnaAffected, opts: NormalizeOptions | undefined): NormalizedEntry;
export function normalizeEntry(entry: CnaAffected, opts?: NormalizeOptions): NormalizedEntry {
  const profile = profileFor(entry.vendor);
  const versions = entry.versions ?? [];
  let rules = versions.flatMap((v) => normalizeVersion(v, profile));
  if (profile.scopeTrains) scopeTrains(rules, profile.scopeTrains);
  const defaultStatus = toStatus(entry.defaultStatus, "unknown");
  // Under default affected, the versions below an affected "X .. <= X" are affected under both readings, so its
  // unknown "< X" is dropped. The two rules share one raw object (the first is an exact, or a QNAP range).
  const singlePoints = rules.filter((r) => r.parser === SINGLE_POINT_PARSER);
  const fromPoint = (r: Rule) => singlePoints.some((s) => s !== r && s.raw === r.raw);
  if (defaultStatus === "affected") {
    rules = rules.filter((r) => !(r.parser === SINGLE_POINT_PARSER && rules.some((x) => x !== r && x.status === "affected" && x.raw === r.raw)));
  }
  // Whatever the filer's default (D-26, 2026-12-09), except "affected", which a catch-all unknown would weaken.
  // An unaffected unparsed or unspecified rule is ignored by evaluate, so it does not make the entry more than
  // exact-only; at least one real exact rule is still needed. An unaffected rule covering every version is the
  // default written as a row (N3, 2026-12-11): inert too, and turned into an ignored row below so it clears nothing.
  // "0.0.0 .. < *" and "0.0 .. < *" cover every version too (review r2 S1). A row with a qualifier ("0.0.0 CE .. < *")
  // is the default row only for rules that apply to the same platform: qualifiers equal, or either has none, as in
  // evaluate (review r3 S1).
  const samePlatform = (a: Rule, b: Rule) =>
    a.qualifier === undefined || b.qualifier === undefined || normalizeForEquality(a.qualifier) === normalizeForEquality(b.qualifier);
  const allRow = (r: Rule) => everyVersionUnaffected(r) && (r.qualifier === undefined || rules.some((x) => x.kind === "exact" && samePlatform(x, r)));
  const inert = (r: Rule) => ((r.kind === "unparsed" || r.kind === "unspecified") && r.status === "unaffected") || allRow(r);
  // A single point ("X .. <= X": X and the unknown "< X") names one version and nothing above it, so it counts as
  // an exact here: a non-vendor single point clears no other version (CVE-2024-42028).
  const point = (r: Rule) => r.parser === SINGLE_POINT_PARSER || fromPoint(r);
  // So do the statements namesOneVersion picks out (unreadable unaffected one-version statements, QNAP one-release ranges).
  const exactLike = (r: Rule) => r.kind === "exact" || point(r) || namesOneVersion(r, profile);
  const exactOnly = defaultStatus !== "affected" && rules.some(exactLike) && rules.every((r) => exactLike(r) || inert(r));
  // Non-vendor filer (D-26), or the vendor on a product the catalog flags partial_exact_lists (D-26, 2026-12-11).
  // filedByVendor undefined (a vendor with no own_filer_org_ids) gives neither; the normalizer-version tripwire
  // refuses a vendor file without the array, so callers always pass true or false.
  const catchAll = !exactOnly
    ? undefined
    : opts?.filedByVendor === false
      ? EXACT_ONLY_PARSER
      : opts?.filedByVendor === true && opts.partialList === true
        ? PARTIAL_LIST_PARSER
        : undefined;
  if (catchAll) {
    for (const [i, r] of rules.entries()) if (allRow(r)) rules[i] = ignoredRow(r);
    rules.push({ kind: "all", status: "unknown", parser: catchAll, raw: {} });
  }
  // A two-part affected exact under default unaffected ("2025.1", CVE-2025-12196) does not say where it ends;
  // WatchGuard writes the same value as a range start. Versions above it that no other rule decides are
  // unverified (D-26, 2026-12-11). So does a one-part affected exact ("24"), and an unknown exact of one or two
  // parts the CNA wrote as unknown (D-26, 2026-12-16), or as an unknown single point (D-26, 2026-12-20): the lossy
  // pfSense unaffected rewrite carries the parser "pfsense:exact", not "generic:exact", so it opens none. Exacts with
  // three or more parts are read as written.
  // An unaffected row covering every version is the default written as a row (N3): it opens heads like default
  // unaffected and clears nothing above the head: a head makes it inert, except an unqualified row beside a version 9
  // head on one platform, which stays and is stopped in evaluate (see `neutralises` below). A qualified row does this
  // only for heads on its platform.
  if (defaultStatus === "unaffected" || (defaultStatus === "unknown" && rules.some(allRow))) {
    // A QNAP build is no version part: "5.2 build N" is two-part, as "5.2" is. A QNAP single point with a build
    // is a range ("5.2 build N .. <= 5.2 build N"); its head starts at its upper bound. A letter the SonicWall clean
    // keeps ("7.0a") is no version part either: "7.0a" is two-part and its head starts at 7.0, as version 7 read it;
    // headLo has already dropped the letter.
    const base = (s: string) => (profile.buildAware ? splitBuild(s)[0] : s);
    const headLo = (r: Rule): string | undefined => {
      const lo = r.kind === "exact" ? r.value : profile.buildAware && r.kind === "range" && fromPoint(r) && r.hiInclusive ? r.hi : undefined;
      return lo !== undefined && profile.unreadSuffix ? suffixHead(lo) : lo;
    };
    const heads = rules.filter((r) => {
      const lo = headLo(r);
      return (
        lo !== undefined &&
        (r.status === "affected" || (r.status === "unknown" && (r.parser === "generic:exact" || (r.parser === "generic:range" && fromPoint(r))))) &&
        // A single point ("8.4 .. <= 8.4"), affected or unknown, names the same value, which may be the whole 8.4
        // line, so it opens its head too; never safer than the plain exact (D-26, 2026-12-20).
        shortValue(base(lo)) &&
        (defaultStatus === "unaffected" || rules.some((a) => allRow(a) && samePlatform(a, r)))
      );
    });
    // A version 7 head (an affected exact of exactly two parts) makes every row on its platform inert, as before. A
    // version 9 head on one platform ("QTS 5", "2.8 CE") leaves a row with no qualifier in place, so the row still
    // clears, or cannot place, other platforms' versions (D-26 2026-12-16, review r1); evaluate does not let it clear
    // a version the head covers (review r2 S1), so on the head's platform it still clears only below the head.
    const v7Head = (h: Rule) => h.status === "affected" && tokenize(base(headLo(h) ?? "")).length === 2;
    const neutralises = (h: Rule, r: Rule) => samePlatform(h, r) && (h.qualifier === undefined || r.qualifier !== undefined || v7Head(h));
    for (const [i, r] of rules.entries()) if (allRow(r) && heads.some((h) => neutralises(h, r))) rules[i] = ignoredRow(r);
    for (const h of heads) {
      const lo = headLo(h);
      const sameQualifier = (r: Rule) =>
        r.qualifier === h.qualifier || (r.qualifier !== undefined && h.qualifier !== undefined && normalizeForEquality(r.qualifier) === normalizeForEquality(h.qualifier));
      if (rules.some((r) => r.parser === OPEN_HEAD_PARSER && r.lo === lo && sameQualifier(r))) continue;
      rules.push({ kind: "range", status: "unknown", lo, qualifier: h.qualifier, parser: OPEN_HEAD_PARSER, raw: h.raw });
    }
  }
  // An every-version unaffected row would clear the versions below a single point before its unknown "< X"
  // blocks them, so on the point's platform the row is ignored, as for open heads. Under default
  // affected the "< X" may be gone, but the row still stands for a default the entry contradicts: ignored too.
  for (const [i, r] of rules.entries()) if (everyVersionUnaffected(r) && singlePoints.some((s) => samePlatform(s, r))) rules[i] = ignoredRow(r);
  // Profile hooks run last, so an every-version row has opened its heads before a hook (the IOS XR band) makes it
  // inert. A hook's rules are not CNA statements, so exact-only is decided before it runs.
  profile.entryRules?.(rules, (entry.product ?? "").trim(), defaultStatus);
  if (!rules.length) rules.push({ kind: "unspecified", status: "affected", parser: "generic", raw: {} });
  // U2.16: an unreadable rule last, so the entry gives no clear verdict; an affected hit and default affected stand.
  // `unparsed`, not `all`/`unknown`: an unaffected statement's hit would clear before an unknown `all` blocks.
  if (opts?.override === true) rules.push({ kind: "unparsed", status: "unknown", parser: OVERRIDE_PARSER, raw: {} });
  return {
    vendor: (entry.vendor ?? "").trim(),
    product: (entry.product ?? "").trim(),
    defaultStatus,
    rules,
    profile: profile.id,
    platforms: entry.platforms?.length ? entry.platforms : undefined,
  };
}

// "7.3.3-7015 and older versions" + "8.2.2-8015 and older versions" in one entry almost
// certainly means one statement per release train, but the text does not say so (D-24).
// Bounds that compare equal are one bound, and a single bound is not scoped. With two or more, each
// statement is tied to the shortest prefix that tells it apart from the others, worked out on bounds
// padded with zeros to one length ("2" beside "2.3" gives the trains "2.0" and "2.3").
// "hard" mode (advisories confirm the vendor's habit) sets `prefix`: evaluate does not match a version
// that sits in another stated train, and reports one in no stated train as unverified.
// "soft" mode sets `softPrefix`: every version inside the bound but outside its train is unverified.
// Hard mode applies only to the confirmed shape (D-24, 2026-12-05): every bound, trailing zeros dropped, is a
// full build of four components or more ("7.3.3-7015", "12.4.3-03526"). A shorter bound ("6", "6.5",
// "12.4", "7.3.3") may mean the whole line, and hard mode would hide the rest of it. Any other shape is soft.
// Full builds are still soft when a train needs more than two components ("7.3.2-7010" beside "7.3.3-7015",
// or one build a prefix of another): advisories confirm only major and major.minor trains. And they are soft
// when a bound is exclusive: "< 7.4.0" gives the train "7.4", which the bound itself leaves out.
function scopeTrains(rules: Rule[], mode: "hard" | "soft"): void {
  const open = rules.filter((r) => r.kind === "range" && r.lo === undefined && r.hi !== undefined && r.status === "affected");
  // Bounds that compare equal share one key (compareVersions treats only trailing zeros as missing), so each statement
  // finds its bound in one lookup; the first spelling stands for the others.
  const sameBound = (v: string) => {
    const t = tokenize(v);
    let n = t.length;
    while (n > 0 && t[n - 1] === 0) n--;
    return t
      .slice(0, n)
      .map((x) => (typeof x === "number" ? `#${x}` : x))
      .join(" ");
  };
  const index = new Map<string, number>();
  const bounds: string[] = [];
  for (const r of open) {
    const hi = r.hi;
    if (hi === undefined) continue;
    const key = sameBound(hi);
    if (!index.has(key)) index.set(key, bounds.push(hi) - 1);
  }
  if (bounds.length < 2) return;
  const toks = bounds.map((b) => tokenize(b));
  const width = Math.max(...toks.map((t) => t.length));
  const fullBuilds = toks.every((t) => {
    let n = t.length;
    while (n > 0 && t[n - 1] === 0) n--;
    return n >= 4;
  });
  // A bound's train is its shortest padded prefix that no other bound shares, or the whole padded bound when each
  // shorter prefix is shared. Bounds are split into groups by one component at a time, and only groups of two or more
  // go one component deeper, so the work is the length of the trains, and padding is read, never built.
  const at = (t: Token[], k: number): Token => (k < t.length ? t[k] : 0);
  const trains: Token[][] = [];
  let groups = [toks.map((_, i) => i)];
  for (let k = 0; groups.length; k++) {
    const deeper: number[][] = [];
    for (const group of groups) {
      const split = new Map<string, number[]>();
      for (const i of group) {
        const key = String(at(toks[i], k));
        const same = split.get(key);
        if (same) same.push(i);
        else split.set(key, [i]);
      }
      for (const same of split.values()) {
        if (same.length > 1 && k + 1 < width) deeper.push(same);
        else for (const i of same) trains[i] = Array.from({ length: k + 1 }, (_, j) => at(toks[i], j));
      }
    }
    groups = deeper;
  }
  const deep = trains.some((t) => t.length > 2);
  const exclusive = open.some((r) => !r.hiInclusive);
  const soft = mode === "soft" || !fullBuilds || deep || exclusive;
  for (const r of open) {
    const hi = r.hi;
    if (hi === undefined) continue;
    const train = trains[index.get(sameBound(hi)) as number].join(".");
    if (soft) r.softPrefix = train;
    else r.prefix = train;
  }
}
