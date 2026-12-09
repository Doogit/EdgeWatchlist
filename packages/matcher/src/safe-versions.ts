// Safe-version table (U3.6, D-39 (1), ARCHITECTURE 4.2): per product and release train, the lowest version with no
// listed CVE, or null with the reason. Pure: no DB, no IO, no clock. U3.5's publish_safe_versions calls it with
// data from the database. Stub: the build stage fills in the body.
import type { NormalizedEntry } from "./types.ts";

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

export function buildSafeVersionTable(_input: SafeVersionInput): SafeVersionRow[] {
  throw new Error("not implemented");
}
