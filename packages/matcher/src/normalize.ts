// CNA "affected" entry  ->  rules we can evaluate deterministically.
import { compareVersions, isOrderable, normalizeForEquality, startsWithTokens, type Token, tokenize } from "./compare.ts";
import { genericClean, profileFor, type Profile } from "./profiles.ts";
import type { CnaAffected, CnaVersion, NormalizedEntry, Rule, Status } from "./types.ts";

const NA = new Set(["", "n/a", "na", "unspecified", "unknown", "-", "none", "not applicable"]);
// Words that mean a single "version" string is really a sentence.
const PROSE = /(<|>|=|\b(and|or|prior|before|earlier|older|later|through|thru|up to|all|versions?|below|above)\b)/i;

const isNA = (s: string | undefined) => s === undefined || NA.has(s.trim().toLowerCase());

function toStatus(s: string | undefined, fallback: Status): Status {
  return s === "affected" || s === "unaffected" || s === "unknown" ? s : fallback;
}

export function normalizeVersion(v: CnaVersion, profile: Profile): Rule {
  const status = toStatus(v.status, "affected");
  const rawVer = (v.version ?? "").trim();
  const rawUpper = v.lessThan ?? v.lessThanOrEqual;
  const hiInclusive = v.lessThan === undefined && v.lessThanOrEqual !== undefined;
  const raw = { version: v.version, upper: rawUpper };
  const clean = profile.clean ?? genericClean;
  const fail = (parser: string): Rule => ({ kind: "unparsed", status, parser, raw });

  // 0. Shapes we do not interpret.
  // "changes" can flip the status partway through a range. Status "unknown" (not the stated one) makes the
  // rule block even when it says "unaffected", for every reader, old or new. Fetched data is untrusted: a
  // "changes" that is not an array (an object, null, a string) is not understood either, so it blocks too.
  // Only an absent key or an empty array means "no changes". This check runs first, so a rule with both
  // "changes" and a foreign versionType still blocks.
  const changes: unknown = v.changes;
  if (changes !== undefined && !(Array.isArray(changes) && changes.length === 0)) return { ...fail("generic:changes"), status: status === "unaffected" ? "unknown" : status };
  // A version scheme other than semver/custom has its own ordering.
  if (v.versionType !== undefined && v.versionType !== "semver" && v.versionType !== "custom") return fail("generic:versionType");

  // 1. One string, no upper bound.
  if (rawUpper === undefined) {
    if (isNA(rawVer) || rawVer === "0") return { kind: "unspecified", status, parser: "generic", raw };
    const p = profile.prose?.(rawVer);
    if (p) {
      if ((p.lo && !isOrderable(p.lo)) || (p.hi && !isOrderable(p.hi))) return fail(profile.id + ":prose");
      return { ...p, status, parser: profile.id + ":prose", raw };
    }
    const c = clean(rawVer);
    if (c.wildcard) {
      // "5.8.x" on its own: the whole release train
      if (!isOrderable(c.value)) return fail("generic:train");
      return { kind: "range", status, lo: c.value, prefix: c.value, qualifier: c.qualifier, parser: "generic:train", raw };
    }
    if (PROSE.test(c.value) || !/\d/.test(c.value)) return fail("generic:exact");
    return { kind: "exact", status, value: c.value, qualifier: c.qualifier, parser: "generic:exact", raw };
  }

  // 2. A range.
  const upperTrim = rawUpper.trim();
  const lo = isNA(rawVer) || rawVer === "0" ? undefined : clean(rawVer);
  const hi = upperTrim === "*" || isNA(upperTrim) ? undefined : clean(upperTrim);
  if (!lo && !hi) return { kind: "all", status, parser: "generic", raw };
  if ((lo && !isOrderable(lo.value)) || (hi && !isOrderable(hi.value))) return fail("generic:range");
  // "QTS 5.1.0 .. < QuTS hero h5.1.8" spans two platforms; neither qualifier alone describes it.
  if (lo?.qualifier && hi?.qualifier && normalizeForEquality(lo.qualifier) !== normalizeForEquality(hi.qualifier)) return fail("generic:range");
  if (hi?.wildcard) {
    // "7.0.0 .. <= 7.0.*" is the 7.0 train from the lower bound up. A strict bound on a wildcard, a lower
    // bound outside the train, or no lower bound is ambiguous.
    if (!hiInclusive || !lo || !startsWithTokens(lo.value, hi.value)) return fail("generic:range");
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
  // A wildcard lower bound is only understood when the upper bound is in its train. With no upper bound,
  // "7.0.x .. *" could mean the 7.0 train or 7.0 onward.
  if (lo?.wildcard && (!hi || !startsWithTokens(hi.value, lo.value))) return fail("generic:range");
  return {
    kind: "range",
    status,
    lo: lo?.value,
    hi: hi?.value,
    hiInclusive: hi ? hiInclusive : undefined,
    prefix: lo?.wildcard ? lo.value : undefined,
    qualifier: lo?.qualifier ?? hi?.qualifier,
    parser: "generic:range",
    raw,
  };
}

export function normalizeEntry(entry: CnaAffected): NormalizedEntry {
  const profile = profileFor(entry.vendor);
  const versions = entry.versions ?? [];
  const rules = versions.map((v) => normalizeVersion(v, profile));
  if (profile.scopeTrains) scopeTrains(rules, profile.scopeTrains);
  return {
    vendor: (entry.vendor ?? "").trim(),
    product: (entry.product ?? "").trim(),
    defaultStatus: toStatus(entry.defaultStatus, "unknown"),
    rules: rules.length ? rules : [{ kind: "unspecified", status: "affected", parser: "generic", raw: {} }],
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
// An entry where one bound, trailing zeros dropped, is a token prefix of another ("2" or "2.0" beside
// "2.3") is always soft: no advisory shows that shape (D-24, 2026-12-05). So is an entry where a train
// needs more than two components ("7.3.2" beside "7.3.3"): advisories confirm only major and major.minor trains.
// So is an entry with an exclusive bound: "< 7.4.0" gives the train "7.4", which the bound itself leaves out.
// So is an entry where a bound, trailing zeros dropped, is no longer than its train ("6" or "12.4.0" beside
// "12.5.0-02952"): the bound is the train's first version, and hard mode would hide the rest of that train.
function scopeTrains(rules: Rule[], mode: "hard" | "soft"): void {
  const open = rules.filter((r) => r.kind === "range" && r.lo === undefined && r.hi !== undefined && r.status === "affected");
  const bounds: string[] = [];
  for (const r of open) if (!bounds.some((b) => compareVersions(b, r.hi!) === 0)) bounds.push(r.hi!);
  if (bounds.length < 2) return;
  const width = Math.max(...bounds.map((b) => tokenize(b).length));
  const toks = bounds.map((b) => {
    const t = tokenize(b);
    return [...t, ...Array<number>(width - t.length).fill(0)];
  });
  const trimmed = toks.map((t) => {
    let n = t.length;
    while (n > 0 && t[n - 1] === 0) n--;
    return t.slice(0, n);
  });
  const isPrefix = (a: Token[], b: Token[]) => a.length < b.length && a.every((t, k) => t === b[k]);
  const trains = toks.map((mine, i) => {
    for (let k = 1; k < width; k++) {
      const p = mine.slice(0, k);
      if (toks.every((t, j) => j === i || t.slice(0, k).join(".") !== p.join("."))) return p;
    }
    return mine;
  });
  const collision = trimmed.some((a) => trimmed.some((b) => isPrefix(a, b)));
  const deep = trains.some((t) => t.length > 2);
  const exclusive = open.some((r) => !r.hiInclusive);
  const trainStart = trimmed.some((t, i) => t.length <= trains[i].length);
  const soft = mode === "soft" || collision || deep || exclusive || trainStart;
  for (const r of open) {
    const train = trains[bounds.findIndex((b) => compareVersions(b, r.hi!) === 0)].join(".");
    if (soft) r.softPrefix = train;
    else r.prefix = train;
  }
}
