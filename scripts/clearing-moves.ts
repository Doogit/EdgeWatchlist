// U7.3g: pure clearing-move diff between two published states (U7.3 spec section 3 "Clearing move", shared with
// U7.3b). Moves are counted per (vendor, CVE, product) item as the CLI shows it; pattern moves per spelling; safe-version
// moves per (product, train). The count is an alarm sample, not a re-derivation; the matcher stays verdict-only (rule 1).
import { createHash } from "node:crypto";
import { compareVersions, isOrderable } from "../packages/matcher/src/compare.ts";
import { compile, evaluate, MAX_VERSION } from "../packages/matcher/src/evaluate.ts";
import { justAbove } from "../packages/matcher/src/safe-versions.ts";
import type { NormalizedEntry, VerdictStatus } from "../packages/matcher/src/types.ts";

export type ClearingMoveKind =
  | "verdict-clear"
  | "pattern-clear"
  | "entry-removed"
  | "lowest-clear-added"
  | "lowest-clear-lowered"
  | "untestable-entry-cleared"
  | "vendor-cleared";

export interface ClearingMove {
  kind: ClearingMoveKind;
  vendor: string;
  cve: string;
  product: string;
  train?: string;
  version?: string;
  from?: string;
  to?: string;
}

export interface DiffRule {
  kind: string;
  status: string;
  lo?: string;
  hi?: string;
  hiInclusive?: boolean;
  value?: string;
  prefix?: string;
  softPrefix?: string;
  qualifier?: string;
  parser?: string;
  raw?: Record<string, unknown>;
}

export interface DiffEntry {
  product: string;
  default_status: string;
  platforms: string[];
  rules: DiffRule[];
  has_unparsed: boolean;
  exact_only: boolean;
}

export interface DiffCve {
  id: string;
  state: string;
  entries: DiffEntry[];
}

/** A published vendor file (parts joined), as the CLI reads it (packages/cli/src/check.ts loadVendor). */
export interface DiffVendor {
  vendor: string;
  cves: DiffCve[];
  unmapped_products: { product_raw: string; cves?: string[] }[];
}

export interface SafeVersionRow {
  product: string;
  train: string;
  lowest_clear: string | null;
  lowest_clear_kind?: string | null;
}

export interface CatalogProductMeta {
  vendor: string;
  slug: string;
  profile: string;
  version_pattern: string | null;
  version_hint?: string | null;
}

/** One published state. A vendor key that is absent means its file is missing: the CLI shows its devices unverified. */
export interface DiffState {
  vendors: Record<string, DiffVendor>;
  safeVersions: SafeVersionRow[];
  catalog: CatalogProductMeta[];
}

/** `version_examples` per `vendor/product`, from `main` at the run's commit (not published). */
export type VersionExamples = Record<string, string[]>;

/** The calibrated cap (section 3): both are required, finite and positive; over either the run fails, it never passes. */
export interface DiffLimits {
  maxMs: number;
  maxRssBytes: number;
}

export interface DiffMetrics {
  elapsedMs: number;
  /** Peak resident set size of the process so far. */
  rssBytes: number;
}

export type DiffResult = { ok: true; moves: ClearingMove[]; hash: string; metrics: DiffMetrics } | { ok: false; reason: string; metrics: DiffMetrics };

// "not_shown": the CLI lists no item for this (CVE, product).
type Shown = VerdictStatus | "not_shown";
const CLEAR = new Set<Shown>(["not_affected", "not_listed", "not_shown"]);
const OPEN = new Set<Shown>(["affected", "unverified"]);
// An item with no version to test is run on one probe that the pattern admits; the rules it can hold
// (all, unspecified, unparsed) and an unmapped or missing item do not depend on the version.
const PROBE = "0";
const PROBE_PATTERN = "^0$";

// The pattern a group is tested under when the catalog pattern admits none of its bound spellings (QTS needs a
// "QTS " prefix the CNA bounds lack): every bound is then a version, which may over-count (fails safe).
const ADMIT_ALL = "^[\\s\\S]*$";

type Group = { entries: NormalizedEntry[]; bounds: string[]; defaults: string[]; unparsed: boolean };
type VendorView = { withdrawn: Set<string>; unmapped: Set<string>; unlisted: boolean };
type View = {
  vendors: Map<string, VendorView>;
  groups: Map<string, Group>;
  meta: Map<string, CatalogProductMeta>;
  products: Map<string, string[]>;
};

const keyOf = (vendor: string, cve: string, product: string) => JSON.stringify([vendor, cve, product]);

function view(state: DiffState): View {
  const meta = new Map(state.catalog.map((p) => [`${p.vendor}/${p.slug}`, p]));
  const products = new Map<string, string[]>();
  for (const p of state.catalog) {
    const list = products.get(p.vendor) ?? [];
    products.set(p.vendor, list);
    list.push(p.slug);
  }
  const vendors = new Map<string, VendorView>();
  const groups = new Map<string, Group>();
  for (const v of Object.values(state.vendors)) {
    // D-13 as the CLI reads it: a string with a CVE list makes those CVEs unverified; one with no or an empty list
    // leaves every device of the vendor unverified.
    const unmapped = new Set<string>();
    let unlisted = false;
    for (const u of v.unmapped_products) {
      for (const c of u.cves ?? []) unmapped.add(c);
      if (!u.cves?.length) unlisted = true;
    }
    const withdrawn = new Set<string>();
    for (const c of v.cves) {
      if (c.state === "withdrawn") {
        withdrawn.add(c.id);
        continue;
      }
      for (const e of c.entries) {
        const key = keyOf(v.vendor, c.id, e.product);
        const g = groups.get(key) ?? { entries: [], bounds: [], defaults: [], unparsed: false };
        groups.set(key, g);
        const profile = meta.get(`${v.vendor}/${e.product}`)?.profile ?? "";
        // The CLI's own mapping from a published entry to the matcher's (packages/cli/src/check.ts).
        g.entries.push({ ...e, vendor: v.vendor, defaultStatus: e.default_status, profile } as unknown as NormalizedEntry);
        g.defaults.push(e.default_status);
        if (e.rules.some((r) => r.kind === "unparsed")) g.unparsed = true;
        for (const r of e.rules) for (const x of [r.lo, r.hi, r.value]) if (x !== undefined) g.bounds.push(x);
      }
    }
    vendors.set(v.vendor, { withdrawn, unmapped, unlisted });
  }
  return { vendors, groups, meta, products };
}

// What the CLI shows for (vendor, CVE, product) at a version.
function shown(w: View, vendor: string, cve: string, g: Group | undefined, version: string, pattern: string | null): Shown {
  const v = w.vendors.get(vendor);
  if (!v) return "unverified";
  if (v.withdrawn.has(cve)) return "not_shown";
  const unmapped = v.unmapped.has(cve);
  if (!g) return unmapped ? "unverified" : "not_shown";
  let s: VerdictStatus;
  try {
    s = evaluate(g.entries, { version, versionPattern: pattern }).status;
  } catch {
    s = "unverified";
  }
  return CLEAR.has(s) && (unmapped || v.unlisted) ? "unverified" : s;
}

const admits = (pattern: string | null | undefined, v: string): boolean => {
  const t = v.trim();
  return typeof pattern === "string" && t.length <= MAX_VERSION && compile(pattern)?.test(t) === true;
};

const sortStrings = (vs: Iterable<string>): string[] => [...new Set(vs)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

const peakRss = (): number => process.resourceUsage().maxRSS * 1024;
const metrics = (start: number): DiffMetrics => ({ elapsedMs: performance.now() - start, rssBytes: peakRss() });

function overLimit(start: number, limits: DiffLimits): { reason: string; metrics: DiffMetrics } | null {
  const m = metrics(start);
  if (m.rssBytes > limits.maxRssBytes) return { reason: `memory cap exceeded: ${m.rssBytes} > ${limits.maxRssBytes} bytes`, metrics: m };
  if (m.elapsedMs > limits.maxMs) return { reason: `time cap exceeded: ${Math.round(m.elapsedMs)} > ${limits.maxMs} ms`, metrics: m };
  return null;
}

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const isStr = (x: unknown): x is string => typeof x === "string";
const optStr = (x: unknown) => x === undefined || x === null || isStr(x);
const strArray = (x: unknown) => Array.isArray(x) && x.every(isStr);
const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;

// The published files are fetched data: any shape outside what this module reads fails the run (never a pass).
function formProblem(state: unknown, examples: unknown): string | null {
  if (!isObj(examples) || !Object.values(examples).every(strArray)) return "version_examples";
  if (!isObj(state) || !isObj(state.vendors) || !Array.isArray(state.safeVersions) || !Array.isArray(state.catalog)) return "state";
  for (const [key, v] of Object.entries(state.vendors)) {
    if (!isObj(v) || v.vendor !== key || !Array.isArray(v.cves) || !Array.isArray(v.unmapped_products)) return `vendor ${key}`;
    // As the CLI's loadVendor (packages/cli/src/check.ts): a malformed or duplicate CVE id makes the file invalid.
    const cveIds = (x: unknown) => Array.isArray(x) && x.every((c) => isStr(c) && CVE_ID.test(c));
    if (!v.unmapped_products.every((u) => isObj(u) && isStr(u.product_raw) && (u.cves === undefined || cveIds(u.cves)))) return `vendor ${key} unmapped_products`;
    const ids = new Set<string>();
    for (const c of v.cves) {
      if (!isObj(c) || !isStr(c.id) || !CVE_ID.test(c.id) || ids.has(c.id) || !isStr(c.state)) return `vendor ${key} CVE`;
      ids.add(c.id);
      if (c.state === "withdrawn") continue;
      if (!Array.isArray(c.entries)) return `${c.id} entries`;
      for (const e of c.entries) {
        if (!isObj(e) || !isStr(e.product) || !isStr(e.default_status) || !Array.isArray(e.rules)) return `${c.id} entry`;
        if (e.platforms !== undefined && !strArray(e.platforms)) return `${c.id} platforms`;
        if (!e.rules.every((r) => isObj(r) && isStr(r.kind) && isStr(r.status) && [r.lo, r.hi, r.value].every((x) => x === undefined || isStr(x)))) return `${c.id} rule`;
      }
    }
  }
  if (!state.safeVersions.every((r) => isObj(r) && isStr(r.product) && isStr(r.train) && optStr(r.lowest_clear) && optStr(r.lowest_clear_kind))) return "safe-versions row";
  if (!state.catalog.every((p) => isObj(p) && isStr(p.vendor) && isStr(p.slug) && isStr(p.profile) && optStr(p.version_pattern) && optStr(p.version_hint))) return "catalog row";
  return null;
}

export function diffStates(oldState: DiffState, newState: DiffState, versionExamples: VersionExamples, limits: DiffLimits): DiffResult {
  const start = performance.now();
  const fail = (reason: string): DiffResult => ({ ok: false, reason, metrics: metrics(start) });
  const lim = limits as Partial<DiffLimits> | undefined;
  if (!lim || !(Number.isFinite(lim.maxMs) && (lim.maxMs as number) > 0 && Number.isFinite(lim.maxRssBytes) && (lim.maxRssBytes as number) > 0))
    return fail("limits not valid: maxMs and maxRssBytes must be finite and positive");
  for (const [name, s] of [["old", oldState], ["new", newState]] as const) {
    const p = formProblem(s, versionExamples);
    if (p) return fail(`input not in the expected form: ${name} state, ${p}`);
  }
  try {
    return diff(oldState, newState, versionExamples, limits, start);
  } catch (e) {
    return fail(`input not in the expected form: ${e instanceof Error ? e.message : String(e)}`);
  }
}

function diff(oldState: DiffState, newState: DiffState, examplesOf: VersionExamples, limits: DiffLimits, start: number): DiffResult {
  const o = view(oldState);
  const n = view(newState);
  const moves: ClearingMove[] = [];

  // Every item either state can show: entries, plus each catalog product of a vendor for an unmapped CVE.
  // The key set and the safe-versions loop grow with the fetched files, so they check the caps as they go.
  let ticks = 0;
  const tick = () => (++ticks % 16 === 0 ? overLimit(start, limits) : null);
  const keys = new Set([...o.groups.keys(), ...n.groups.keys()]);
  for (const w of [o, n])
    for (const [vendor, v] of w.vendors)
      for (const cve of v.unmapped)
        for (const product of w.products.get(vendor) ?? []) {
          const over = tick();
          if (over) return { ok: false, ...over };
          keys.add(keyOf(vendor, cve, product));
        }
  const overKeys = overLimit(start, limits);
  if (overKeys) return { ok: false, ...overKeys };

  for (const key of sortStrings(keys)) {
    const over = overLimit(start, limits);
    if (over) return { ok: false, ...over };
    const [vendor, cve, product] = JSON.parse(key) as [string, string, string];
    const at = { vendor, cve, product };
    const og = o.groups.get(key);
    const ng = n.groups.get(key);
    const nv = n.vendors.get(vendor);
    // A withdrawn CVE is published as withdrawn (rule 6): not a move.
    if (nv?.withdrawn.has(cve)) continue;
    if (og && !ng && nv && !nv.unmapped.has(cve)) {
      moves.push({ kind: "entry-removed", ...at });
      continue;
    }
    const pk = `${vendor}/${product}`;
    const oldP = o.meta.get(pk);
    const newP = n.meta.get(pk);
    const newPattern = newP?.version_pattern ?? null;
    const examples = examplesOf[pk] ?? [];
    const bounds = [...(og?.bounds ?? []), ...(ng?.bounds ?? [])];
    // Bounds, the versions just above and below each (where an answer can change), and the examples. Below a bound:
    // keep its first k digit runs and zero the rest, k = 0 .. runs - 1 (7.2.0 gives 0.0.0 and 7.0.0), so a pattern
    // that fixes the leading part still admits one. A bound longer than MAX_VERSION gives no clear answer, and
    // justAbove costs O(length²) on it, so it gets no neighbours.
    const near = bounds.filter((b) => b.length <= MAX_VERSION);
    const below = (b: string) =>
      Array.from({ length: b.match(/\d+/g)?.length ?? 0 }, (_, k) => {
        let i = 0;
        return b.replace(/\d+/g, (d) => (i++ < k ? d : "0"));
      });
    const check = (i: number) => (i % 16 === 0 ? overLimit(start, limits) : null);
    const raw = new Set([...bounds, ...examples]);
    for (const [i, b] of near.entries()) {
      const over = check(i);
      if (over) return { ok: false, ...over };
      for (const p of [...justAbove(b), ...below(b)]) raw.add(p);
    }
    const overBuild = overLimit(start, limits);
    if (overBuild) return { ok: false, ...overBuild };
    const probes = sortStrings(raw);
    const admitted = probes.some((v) => admits(newPattern, v));

    // No bound and no version the new pattern admits: the rules it can hold (all, unspecified, unparsed) are tested on one probe.
    if (!admitted && (bounds.length === 0 || newPattern === null)) {
      const p = newPattern === null ? null : PROBE_PATTERN;
      const from = shown(o, vendor, cve, og, PROBE, p);
      const to = shown(n, vendor, cve, ng, PROBE, p);
      if ((from === "unverified" && to !== "unverified") || (from === "affected" && CLEAR.has(to)))
        moves.push({ kind: og || ng ? "untestable-entry-cleared" : "verdict-clear", ...at, from, to });
    } else {
      // Rule changes alone: both states under the new pattern, or under ADMIT_ALL when it admits no probe.
      const p = admitted ? newPattern : ADMIT_ALL;
      let found = false;
      for (const [i, v] of probes.entries()) {
        const over = check(i);
        if (over) return { ok: false, ...over };
        const from = shown(o, vendor, cve, og, v, p);
        const to = shown(n, vendor, cve, ng, v, p);
        if (OPEN.has(from) && CLEAR.has(to)) {
          moves.push({ kind: "verdict-clear", ...at, version: v, from, to });
          found = true;
          break;
        }
      }
      // A default that leaves affected clears every version outside the rules, which no probe may reach; not when an
      // unparsed rule keeps every new verdict unverified.
      if (!found && og && ng && !ng.unparsed && og.defaults.includes("affected") && !ng.defaults.includes("affected"))
        moves.push({ kind: "verdict-clear", ...at, from: "affected", to: ng.defaults[0] === "unaffected" ? "not_affected" : "not_listed" });
    }

    // Pattern or hint changes alone: the new rules under the old and the new pattern.
    if (ng && ((oldP?.version_pattern ?? null) !== newPattern || (oldP?.version_hint ?? null) !== (newP?.version_hint ?? null))) {
      if (newPattern !== null && !examples.some((x) => admits(newPattern, x))) {
        moves.push({ kind: "pattern-clear", ...at });
      } else {
        for (const [i, v] of probes.entries()) {
          const over = check(i);
          if (over) return { ok: false, ...over };
          const from = shown(n, vendor, cve, ng, v, oldP?.version_pattern ?? null);
          const to = shown(n, vendor, cve, ng, v, newPattern);
          if (from === "unverified" && CLEAR.has(to)) moves.push({ kind: "pattern-clear", ...at, version: v, from, to });
        }
      }
    }
  }

  // A vendor whose devices were unverified as a whole (file missing, or an unmapped string with no CVE list) and now are not.
  for (const [vendor, v] of n.vendors) {
    const was = o.vendors.get(vendor);
    if ((!was || was.unlisted) && !v.unlisted) for (const product of n.products.get(vendor) ?? []) moves.push({ kind: "vendor-cleared", vendor, cve: "", product });
  }

  // Safe versions: a lowest_clear added, or lowered (a lower or unorderable version, or later_than X to first_fixed X).
  const vendorOf = (slug: string) => newState.catalog.find((p) => p.slug === slug)?.vendor ?? oldState.catalog.find((p) => p.slug === slug)?.vendor ?? "";
  const oldRows = new Map(oldState.safeVersions.map((r) => [JSON.stringify([r.product, r.train]), r]));
  for (const r of newState.safeVersions) {
    const over = tick();
    if (over) return { ok: false, ...over };
    if (r.lowest_clear === null) continue;
    const at = { vendor: vendorOf(r.product), cve: "", product: r.product, train: r.train };
    const prev = oldRows.get(JSON.stringify([r.product, r.train]));
    const kind = r.lowest_clear_kind ?? null;
    const prevKind = prev?.lowest_clear_kind ?? null;
    const known = (k: string | null) => k === "first_fixed" || k === "later_than";
    // Named with their kind: later_than X leaves X itself open, so an approval of it must not cover first_fixed X.
    const to = `${kind} ${r.lowest_clear}`;
    const from = `${prevKind} ${prev?.lowest_clear}`;
    if (!prev || prev.lowest_clear === null) {
      moves.push({ kind: "lowest-clear-added", ...at, to });
    } else if (prev.lowest_clear !== r.lowest_clear) {
      if (!known(prevKind) || !known(kind) || !isOrderable(prev.lowest_clear) || !isOrderable(r.lowest_clear) || compareVersions(r.lowest_clear, prev.lowest_clear) < 0)
        moves.push({ kind: "lowest-clear-lowered", ...at, from, to });
    } else if (prevKind !== kind) {
      if (!known(prevKind) || !known(kind) || (prevKind === "later_than" && kind === "first_fixed"))
        moves.push({ kind: "lowest-clear-lowered", ...at, from, to });
    }
  }

  const over = overLimit(start, limits);
  if (over) return { ok: false, ...over };
  const sorted = sortMoves(moves);
  return { ok: true, moves: sorted, hash: hashMoves(sorted), metrics: metrics(start) };
}

const FIELDS = ["vendor", "cve", "product", "kind", "train", "version", "from", "to"] as const;
const tuple = (m: ClearingMove): string[] => FIELDS.map((f) => m[f] ?? "");
const cmp = (a: string[], b: string[]): number => {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return 0;
};
const sortMoves = (moves: readonly ClearingMove[]): ClearingMove[] => [...moves].sort((a, b) => cmp(tuple(a), tuple(b)));

/** sha256 of the canonical move list, independent of input order: the ack names it (U7.3g). */
export function hashMoves(moves: readonly ClearingMove[]): string {
  return createHash("sha256")
    .update(JSON.stringify(sortMoves(moves).map(tuple)))
    .digest("hex");
}
