// Decide whether one installed version is affected, given normalized rules.
// No model is involved anywhere in this path.
import { compareVersions, isOrderable, normalizeForEquality, startsWithTokens } from "./compare.ts";
import { genericClean, PROFILES, GENERIC } from "./profiles.ts";
import type { NormalizedEntry, Rule, Verdict, VerdictStatus } from "./types.ts";

type Hit = true | false | "incomparable";

export interface Installed {
  version: string;
  qualifier?: string; // e.g. "QuTS hero"; only needed when the vendor's rules carry one
  platform?: string; // hardware model or platform, e.g. "T35"; picks between model-specific entries
}

function contains(rule: Rule, v: string, qualifier: string | undefined): Hit {
  if (rule.kind === "all") return true;
  if (rule.kind === "unspecified" || rule.kind === "unparsed") return "incomparable";
  if (rule.qualifier && qualifier && normalizeForEquality(rule.qualifier) !== normalizeForEquality(qualifier)) return false;
  if (rule.kind === "exact") {
    const value = rule.value!;
    if (isOrderable(v) && isOrderable(value)) return compareVersions(v, value) === 0;
    return normalizeForEquality(v) === normalizeForEquality(value);
  }
  // range
  if (!isOrderable(v)) return "incomparable";
  if (rule.prefix && !startsWithTokens(v, rule.prefix)) return false;
  if (rule.lo !== undefined && compareVersions(v, rule.lo) < 0) return false;
  if (rule.hi !== undefined) {
    const c = compareVersions(v, rule.hi);
    if (rule.hiInclusive ? c > 0 : c >= 0) return false;
  }
  if (rule.softPrefix && !startsWithTokens(v, rule.softPrefix)) return "incomparable";
  return true;
}

export function evaluateEntry(entry: NormalizedEntry, installed: Installed): Verdict {
  const profile = PROFILES.find((p) => p.id === entry.profile) ?? GENERIC;
  const cleaned = (profile.clean ?? genericClean)(installed.version);
  const v = cleaned.value;
  const qualifier = installed.qualifier ?? cleaned.qualifier;
  if (!/\d/.test(v)) return { status: "unverified", reason: "installed version has no version number" };

  let unaffectedHit: Rule | undefined;
  let blocker: Rule | undefined;
  for (const rule of entry.rules) {
    const hit = contains(rule, v, qualifier);
    if (hit === true && rule.status === "affected") {
      // A qualifier on the rule that the user did not state means we cannot be sure it is their platform.
      if (rule.qualifier && !qualifier && profile.qualifierRestricts) {
        blocker ??= rule;
        continue;
      }
      return { status: "affected", reason: describe(rule), rule };
    }
    if (hit === true && rule.status === "unaffected") unaffectedHit ??= rule;
    // The vendor says nothing about this version's status: show it, do not guess.
    if (hit === true && rule.status === "unknown") blocker ??= rule;
    if (hit === "incomparable" && rule.status !== "unaffected") blocker ??= rule;
  }
  if (unaffectedHit) return { status: "not_affected", reason: "vendor lists this version as unaffected", rule: unaffectedHit };
  if (blocker) return { status: "unverified", reason: `could not evaluate: ${describe(blocker)}`, rule: blocker };
  if (entry.defaultStatus === "affected") return { status: "affected", reason: "vendor default is affected and no fixed version matched" };
  if (entry.defaultStatus === "unaffected") return { status: "not_affected", reason: "outside every affected range; vendor default is unaffected" };
  return { status: "not_listed", reason: "outside every stated version; vendor declared no default" };
}

const RANK: Record<VerdictStatus, number> = { affected: 3, unverified: 2, not_listed: 1, not_affected: 0 };

/** A CVE can carry several entries for the same product; the most serious verdict wins. */
export function evaluate(all: NormalizedEntry[], installed: Installed): Verdict {
  const entries = selectByPlatform(all, installed.platform);
  const split = !installed.platform && new Set(all.map((e) => (e.platforms ?? []).join("|"))).size > 1;
  let best: Verdict | undefined;
  const seen = new Set<string>();
  for (const e of entries) {
    seen.add(evaluateEntry(e, installed).status);
    const verdict = evaluateEntry(e, installed);
    if (!best || RANK[verdict.status] > RANK[best.status]) best = verdict;
  }
  if (best && split && seen.size > 1) {
    best.note = `answer depends on the model: ${all.map((e) => (e.platforms ?? ["any"]).join("/")).join(" vs ")}`;
  }
  return best ?? { status: "unverified", reason: "no affected data for this product" };
}

// Vendors sometimes publish one entry per hardware family ("Default" vs "T15/T35").
function selectByPlatform(entries: NormalizedEntry[], platform: string | undefined): NormalizedEntry[] {
  if (!platform) return entries;
  const want = platform.toLowerCase();
  const names = (e: NormalizedEntry) => (e.platforms ?? []).flatMap((p) => p.toLowerCase().split(/[/,]/).map((s) => s.trim()));
  const specific = entries.filter((e) => names(e).includes(want));
  if (specific.length) return specific;
  const generic = entries.filter((e) => !e.platforms || names(e).includes("default"));
  return generic.length ? generic : entries;
}

export function describe(rule: Rule): string {
  switch (rule.kind) {
    case "all":
      return "all versions";
    case "exact":
      return `version ${rule.value}`;
    case "range": {
      const lo = rule.lo !== undefined ? `>= ${rule.lo}` : "";
      const hi = rule.hi !== undefined ? `${rule.hiInclusive ? "<=" : "<"} ${rule.hi}` : "";
      const q = (rule.qualifier ? ` (${rule.qualifier})` : "") + (rule.softPrefix ? ` [assumed ${rule.softPrefix}.x only]` : "");
      return [lo, hi].filter(Boolean).join(" and ") + q || `the ${rule.prefix} train`;
    }
    case "unspecified":
      return "vendor gave no version";
    default:
      return `unparsed "${rule.raw.version ?? ""}${rule.raw.upper ? " .. " + rule.raw.upper : ""}"`;
  }
}
