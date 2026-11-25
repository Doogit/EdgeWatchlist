// CNA "affected" entry  ->  rules we can evaluate deterministically.
import { compareVersions, isOrderable, tokenize } from "./compare.ts";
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
// certainly means one statement per release train, but the text does not say so.
// Each statement is tied to the shortest version prefix that tells it apart from the others.
// In "soft" mode a version inside the bound but outside that train is reported as unverified;
// in "hard" mode (used once advisories confirm the vendor's habit) it is simply not matched.
function scopeTrains(rules: Rule[], mode: "hard" | "soft"): void {
  const open = rules.filter((r) => r.kind === "range" && r.lo === undefined && r.hi !== undefined && r.status === "affected");
  const distinct = [...new Set(open.map((r) => r.hi!))].sort(compareVersions);
  if (distinct.length < 2) return;
  const toks = distinct.map((h) => tokenize(h));
  for (const r of open) {
    const i = distinct.indexOf(r.hi!);
    for (let k = 1; k <= toks[i].length; k++) {
      const mine = toks[i].slice(0, k).join(".");
      if (toks.every((t, j) => j === i || t.slice(0, k).join(".") !== mine)) {
        if (mode === "hard") r.prefix = mine;
        else r.softPrefix = mine;
        break;
      }
    }
  }
}
