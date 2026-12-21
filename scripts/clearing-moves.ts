// U7.3g PR 2: pure clearing-move diff module (spec §3 "Clearing move", shared with U7.3b).
// Stub for tests-first commit; replaced by the implementation commit.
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

export interface DiffState {
  vendors: Record<string, DiffVendor>;
  safeVersions: SafeVersionRow[];
  catalog: CatalogProductMeta[];
}

export type VersionExamples = Record<string, string[]>;

export interface DiffLimits {
  maxMs?: number;
  maxRssBytes?: number;
}

export interface DiffMetrics {
  elapsedMs: number;
  rssBytes: number;
}

export type DiffResult = { ok: true; moves: ClearingMove[]; hash: string; metrics: DiffMetrics } | { ok: false; reason: string; metrics: DiffMetrics };

export function diffStates(_oldState: DiffState, _newState: DiffState, _versionExamples: VersionExamples, _limits?: DiffLimits): DiffResult {
  throw new Error("not implemented");
}

export function hashMoves(_moves: readonly ClearingMove[]): string {
  throw new Error("not implemented");
}
