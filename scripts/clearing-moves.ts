// U7.3g: pure clearing-move diff between two published states (U7.3 spec section 3 "Clearing move", shared with
// U7.3b). A move is counted per (CVE, product) entry; pattern moves per (entry, spelling); safe-version moves per
// (product, train). The count is an alarm sample, not a re-derivation; the matcher stays verdict-only (rule 1).
import { createHash } from "node:crypto";
import { compareVersions, isOrderable } from "../packages/matcher/src/compare.ts";
import { evaluate } from "../packages/matcher/src/evaluate.ts";
import type { NormalizedEntry, VerdictStatus } from "../packages/matcher/src/types.ts";

export type ClearingMoveKind =
  | "verdict-clear"
  | "pattern-clear"
  | "entry-removed"
  | "lowest-clear-added"
  | "lowest-clear-lowered"
  | "untestable-entry-cleared";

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

export interface DiffVendor {
  vendor: string;
  cves: DiffCve[];
}

export interface SafeVersionRow {
  product: string;
  train: string;
  lowest_clear: string | null;
}

export interface CatalogProductMeta {
  vendor: string;
  slug: string;
  profile: string;
  version_pattern: string | null;
  version_hint?: string | null;
}

/** One published state: vendor files (parts joined) keyed by vendor, safe-versions rows, and the catalog's products. */
export interface DiffState {
  vendors: Record<string, DiffVendor>;
  safeVersions: SafeVersionRow[];
  catalog: CatalogProductMeta[];
}

/** `version_examples` per product slug, from `main` at the run's commit (not published). */
export type VersionExamples = Record<string, string[]>;

/** The calibrated cap (section 3): over either limit the run fails, it never passes. */
export interface DiffLimits {
  maxMs?: number;
  maxRssBytes?: number;
}

export interface DiffMetrics {
  elapsedMs: number;
  rssBytes: number;
}

export type DiffResult = { ok: true; moves: ClearingMove[]; hash: string; metrics: DiffMetrics } | { ok: false; reason: string; metrics: DiffMetrics };

const CLEAR = new Set<VerdictStatus>(["not_affected", "not_listed"]);
// An entry with no version to test is run on one probe that its pattern admits; the rules it can hold
// (all, unspecified, unparsed) do not depend on the version.
const PROBE = "0";
const PROBE_PATTERN = "^0$";

type Group = { vendor: string; cve: string; product: string; entries: NormalizedEntry[]; versions: string[] };

// Published entries grouped per (vendor, CVE, product). A withdrawn CVE is published, not deleted (rule 6), and the
// CLI drops it, so it contributes no entries and its removal is not a move.
function groups(state: DiffState, meta: Map<string, CatalogProductMeta>): Map<string, Group> {
  const out = new Map<string, Group>();
  for (const v of Object.values(state.vendors)) {
    for (const c of v.cves) {
      if (c.state === "withdrawn") continue;
      for (const e of c.entries) {
        const key = JSON.stringify([v.vendor, c.id, e.product]);
        let g = out.get(key);
        if (!g) {
          g = { vendor: v.vendor, cve: c.id, product: e.product, entries: [], versions: [] };
          out.set(key, g);
        }
        // The CLI's own mapping from a published entry to the matcher's (packages/cli/src/check.ts).
        g.entries.push({ ...e, vendor: v.vendor, defaultStatus: e.default_status, profile: meta.get(e.product)?.profile ?? "" } as unknown as NormalizedEntry);
        for (const r of e.rules) for (const x of [r.lo, r.hi, r.value]) if (typeof x === "string") g.versions.push(x);
      }
    }
  }
  return out;
}

const withdrawnKeys = (state: DiffState): Set<string> => {
  const out = new Set<string>();
  for (const v of Object.values(state.vendors)) for (const c of v.cves) if (c.state === "withdrawn") out.add(JSON.stringify([v.vendor, c.id]));
  return out;
};

const metaOf = (state: DiffState): Map<string, CatalogProductMeta> => new Map(state.catalog.map((p) => [p.slug, p]));

const verdict = (entries: NormalizedEntry[], version: string, pattern: string | null | undefined): VerdictStatus =>
  evaluate(entries, { version, versionPattern: pattern ?? null }).status;

// Versions run on, sorted so the reported version is stable.
const sortVersions = (vs: Iterable<string>): string[] => [...new Set(vs)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

const metrics = (start: number): DiffMetrics => ({ elapsedMs: performance.now() - start, rssBytes: process.memoryUsage.rss() });

function overLimit(start: number, limits: DiffLimits | undefined): { reason: string; metrics: DiffMetrics } | null {
  if (!limits) return null;
  const m = metrics(start);
  if (limits.maxRssBytes !== undefined && m.rssBytes > limits.maxRssBytes) return { reason: `memory cap exceeded: ${m.rssBytes} > ${limits.maxRssBytes} bytes`, metrics: m };
  if (limits.maxMs !== undefined && m.elapsedMs > limits.maxMs) return { reason: `time cap exceeded: ${Math.round(m.elapsedMs)} > ${limits.maxMs} ms`, metrics: m };
  return null;
}

export function diffStates(oldState: DiffState, newState: DiffState, versionExamples: VersionExamples, limits?: DiffLimits): DiffResult {
  const start = performance.now();
  const oldMeta = metaOf(oldState);
  const newMeta = metaOf(newState);
  const oldGroups = groups(oldState, oldMeta);
  const newGroups = groups(newState, newMeta);
  const newWithdrawn = withdrawnKeys(newState);
  const moves: ClearingMove[] = [];

  for (const [key, o] of oldGroups) {
    const over = overLimit(start, limits);
    if (over) return { ok: false, ...over };
    const at = { vendor: o.vendor, cve: o.cve, product: o.product };
    const n = newGroups.get(key);
    if (!n) {
      if (!newWithdrawn.has(JSON.stringify([o.vendor, o.cve]))) moves.push({ kind: "entry-removed", ...at });
      continue;
    }
    const oldPattern = oldMeta.get(o.product)?.version_pattern;
    const newP = newMeta.get(o.product);
    const newPattern = newP?.version_pattern;
    const examples = versionExamples[o.product] ?? [];
    const versions = sortVersions([...o.versions, ...n.versions, ...examples]);

    if (versions.length === 0) {
      // No testable version: one probe under the new pattern for both states (the pattern change is counted below).
      // Unpatterned in the new state means every answer is unverified, so nothing clears.
      if (newPattern) {
        const from = verdict(o.entries, PROBE, PROBE_PATTERN);
        const to = verdict(n.entries, PROBE, PROBE_PATTERN);
        if ((from === "unverified" && to !== "unverified") || (from === "affected" && CLEAR.has(to))) moves.push({ kind: "untestable-entry-cleared", ...at, from, to });
      }
    } else {
      // Rule changes alone: both states' rules under the new pattern.
      for (const v of versions) {
        const from = verdict(o.entries, v, newPattern);
        const to = verdict(n.entries, v, newPattern);
        if ((from === "affected" || from === "unverified") && CLEAR.has(to)) {
          moves.push({ kind: "verdict-clear", ...at, version: v, from, to });
          break;
        }
      }
    }

    // Pattern or hint changes alone: the new rules under the old and the new pattern, over version_examples.
    const oldP = oldMeta.get(o.product);
    if ((oldP?.version_pattern ?? null) !== (newPattern ?? null) || (oldP?.version_hint ?? null) !== (newP?.version_hint ?? null)) {
      if (examples.length === 0) {
        moves.push({ kind: "pattern-clear", ...at });
      } else {
        for (const v of sortVersions(examples)) {
          const from = verdict(n.entries, v, oldPattern);
          const to = verdict(n.entries, v, newPattern);
          if (from === "unverified" && CLEAR.has(to)) moves.push({ kind: "pattern-clear", ...at, version: v, from, to });
        }
      }
    }
  }

  // Safe versions: a lowest_clear added, or changed to a lower or unorderable value. Raised or removed is not a move.
  const oldRows = new Map(oldState.safeVersions.map((r) => [JSON.stringify([r.product, r.train]), r]));
  for (const r of newState.safeVersions) {
    if (r.lowest_clear === null) continue;
    const at = { vendor: newMeta.get(r.product)?.vendor ?? oldMeta.get(r.product)?.vendor ?? "", cve: "", product: r.product, train: r.train };
    const prev = oldRows.get(JSON.stringify([r.product, r.train]))?.lowest_clear ?? null;
    if (prev === null) moves.push({ kind: "lowest-clear-added", ...at, to: r.lowest_clear });
    else if (prev !== r.lowest_clear && (!isOrderable(prev) || !isOrderable(r.lowest_clear) || compareVersions(r.lowest_clear, prev) < 0))
      moves.push({ kind: "lowest-clear-lowered", ...at, from: prev, to: r.lowest_clear });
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
