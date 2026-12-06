// Decide whether one installed version is affected, given normalized rules.
// No model is involved anywhere in this path.
import { compareVersions, isOrderable, normalizeForEquality, startsWithTokens } from "./compare.ts";
import { genericClean, PROFILES, GENERIC } from "./profiles.ts";
import type { NormalizedEntry, Rule, Verdict, VerdictStatus } from "./types.ts";

// "off-train": inside a train-scoped statement's bound, but in no train the entry states (hard mode)
// or outside the statement's assumed train (soft mode) (D-24).
type Hit = true | false | "incomparable" | "off-train";

export interface Installed {
  version: string;
  qualifier?: string; // e.g. "QuTS hero"; only needed when the vendor's rules carry one
  platform?: string; // hardware model or platform, e.g. "T35"; picks between model-specific entries
}

// A prefix on a range with no lower bound comes only from scopeTrains (hard mode): the statement's train.
const isTrainScoped = (rule: Rule): boolean => rule.kind === "range" && rule.lo === undefined && rule.prefix !== undefined;

function contains(rule: Rule, v: string, qualifier: string | undefined, trains: string[]): Hit {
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
  const scoped = isTrainScoped(rule);
  if (rule.prefix && !scoped && !startsWithTokens(v, rule.prefix)) return false;
  if (rule.lo !== undefined && compareVersions(v, rule.lo) < 0) return false;
  if (rule.hi !== undefined) {
    const c = compareVersions(v, rule.hi);
    if (rule.hiInclusive ? c > 0 : c >= 0) return false;
  }
  // Inside the bound, outside the statement's train: another stated train's version is not matched
  // here; a version in no stated train was not mentioned by the vendor.
  if (scoped && !startsWithTokens(v, rule.prefix!)) return trains.some((t) => startsWithTokens(v, t)) ? false : "off-train";
  if (rule.softPrefix && !startsWithTokens(v, rule.softPrefix)) return "off-train";
  return true;
}

export function evaluateEntry(entry: NormalizedEntry, installed: Installed): Verdict {
  const profile = PROFILES.find((p) => p.id === entry.profile) ?? GENERIC;
  const cleaned = (profile.clean ?? genericClean)(installed.version);
  const v = cleaned.value;
  const qualifier = installed.qualifier ?? cleaned.qualifier;
  if (!/\d/.test(v)) return { status: "unverified", reason: "installed version has no version number" };

  const trains = entry.rules.filter(isTrainScoped).map((r) => r.prefix!);
  let unaffectedHit: Rule | undefined;
  let blocker: Verdict | undefined;
  let offTrain: Rule | undefined;
  const block = (rule: Rule): Verdict => ({ status: "unverified", reason: `could not evaluate: ${describe(rule)}`, rule });
  for (const rule of entry.rules) {
    const hit = contains(rule, v, qualifier, trains);
    if (hit === true && rule.status === "affected") {
      // A qualifier on the rule that the user did not state means we cannot be sure it is their platform.
      if (rule.qualifier && !qualifier && profile.qualifierRestricts) {
        blocker ??= block(rule);
        continue;
      }
      return { status: "affected", reason: describe(rule), rule };
    }
    if (hit === true && rule.status === "unaffected") unaffectedHit ??= rule;
    // The vendor says nothing about this version's status: show it, do not guess.
    if (hit === true && rule.status === "unknown") blocker ??= block(rule);
    if (hit === "incomparable" && rule.status !== "unaffected") blocker ??= block(rule);
    if (hit === "off-train") offTrain ??= rule;
  }
  if (unaffectedHit) return { status: "not_affected", reason: "vendor lists this version as unaffected", rule: unaffectedHit };
  if (blocker) return blocker;
  if (offTrain) {
    // The statement literally covers this version and the vendor default covers a train it did not
    // mention, so with default affected both readings agree (D-24).
    if (entry.defaultStatus === "affected") return { status: "affected", reason: `${quoteBound(offTrain)} literally covers ${v}, and the vendor default is affected`, rule: offTrain };
    const why = offTrain.softPrefix
      ? "the vendor's statements are not full builds, so we cannot tell which train each covers"
      : "the vendor writes one statement per release train and did not state this version's train";
    return {
      status: "unverified",
      reason: `${quoteBound(offTrain)} literally covers ${v}, but ${why}. Check the advisory.`,
      rule: offTrain,
    };
  }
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

// The vendor's own words for a bound: the prose it wrote, or the structured upper bound.
function quoteBound(rule: Rule): string {
  const text = rule.raw.upper !== undefined ? `${rule.hiInclusive ? "<=" : "<"} ${rule.raw.upper}` : (rule.raw.version ?? describe(rule));
  // Fetched text is data: one line, no control characters, bounded length.
  const noControls = Array.from(text, (c) => ((c.codePointAt(0) ?? 0) < 0x20 || ((c.codePointAt(0) ?? 0) >= 0x7f && (c.codePointAt(0) ?? 0) <= 0x9f) ? " " : c)).join("");
  const clean = noControls.replace(/\s+/g, " ").trim();
  const capped = clean.length > 120 ? `${clean.slice(0, 119)}…` : clean;
  return `The vendor says "${capped}"; that`;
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
      const q = rule.qualifier ? ` (${rule.qualifier})` : "";
      return [lo, hi].filter(Boolean).join(" and ") + q || `the ${rule.prefix} train`;
    }
    case "unspecified":
      return "vendor gave no version";
    default:
      return `unparsed "${rule.raw.version ?? ""}${rule.raw.upper ? " .. " + rule.raw.upper : ""}"`;
  }
}
