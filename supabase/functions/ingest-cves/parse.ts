// U1.4 ingest-cves: pure parsing and classification (no network, no DB).
// STUB from the test stage: signatures only; every function throws until the
// build stage fills it in. Fetched data is untrusted (rule 5): validate shapes
// and lengths; a record that fails becomes an invalid_record issue, never a
// silent drop. Only CNA `affected` data decides anything (rule 6).

import type { Rule } from "../../../packages/matcher/src/types.ts";

// cvelistV5 on main. Records are fetched only from recordUrl(), never from a
// githubLink or any other URL text found in the deltaLog.
export const RAW_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/";
export const DELTALOG_URL = `${RAW_BASE}deltaLog.json`;

// Provisional: the matcher has no exported version yet (open question).
export const NORMALIZER_VERSION = "1";

export const LIMITS = {
  maxRecordChars: 1_048_576, // a fetched record longer than this is invalid_record
  maxRefUrlChars: 2048, // a longer reference URL is dropped
  maxTitleChars: 500, // clipped; raw keeps the full text
  maxDescriptionChars: 10_000, // clipped; raw keeps the full text
  maxAffectedEntries: 1000, // more CNA + ADP entries than this is invalid_record
  maxIssueText: 1000, // vendor_raw / product_raw / raw_value clipped to this
  maxErrorText: 4000, // ingest_runs.error clipped to this
};

export class DeltaLogError extends Error {}

// ---------------------------------------------------------------- catalog

export interface CatalogVendor {
  id: number;
  slug: string;
  name: string;
  vendorStrings: string[]; // distinct product_aliases.vendor_string (source cna) for this vendor
  ownFilers: string[]; // vendors.own_filers (compared with assignerShortName, case ignored)
  ownFilerOrgIds: string[]; // vendors.own_filer_org_ids (compared with assignerOrgId)
}

export interface CatalogAlias {
  vendorId: number;
  vendorString: string;
  productString: string;
  productId: number | null; // null when outOfScope
  outOfScope: boolean;
}

export interface Catalog {
  vendors: CatalogVendor[];
  aliases: CatalogAlias[]; // source 'cna' only
}

export type VendorClass =
  | { kind: "match"; vendorId: number }
  | { kind: "near_miss"; vendorId: number; pattern: string } // pattern: the catalog string it was close to
  | { kind: "none" };

// ---------------------------------------------------------------- deltaLog

export interface DeltaItem {
  cveId: string;
  upstreamAt: string; // normalizeUpstreamAt(item.dateUpdated): ISO 8601 UTC with Z
}

export interface InvalidItem {
  invalid: IssueRow; // kind invalid_record
}

export interface DeltaEntry {
  fetchTime: string;
  items: Array<DeltaItem | InvalidItem>; // `new` items then `updated` items, upstream order
  errors: unknown[]; // the entry's `error` list, untouched
}

export interface Cursor {
  fetchTime: string;
  offset: number | null; // null: entry fetchTime fully applied; k: its first k items applied
}

export interface Change {
  cve_id: string;
  upstream_at: string;
}

export interface Batch {
  fetch: DeltaItem[]; // distinct cveIds, each with its latest upstreamAt
  changes: Change[]; // distinct (cve_id, upstream_at) pairs of every valid item
  invalid: IssueRow[]; // invalid items in the batch
  cursorTo: string | null; // "F" or "F#k"; null when there is nothing pending
}

// ---------------------------------------------------------------- rows (RPC payload)

export type IssueKind = "unparsed_version" | "unmapped_product" | "vendor_near_miss" | "invalid_record";

export interface IssueRow {
  kind: IssueKind;
  cve_id: string;
  vendor_raw: string;
  product_raw: string;
  raw_value: string;
}

export interface Ref {
  url: string;
  name?: string;
  tags?: string[];
}

export interface EntryRow {
  container: string; // "cna" or the ADP providerMetadata.shortName
  vendor_raw: string;
  product_raw: string;
  vendor_id: number | null;
  product_id: number | null;
  default_status: "affected" | "unaffected" | "unknown";
  platforms: string[];
  rules: Rule[];
  has_unparsed: boolean;
  exact_only: boolean;
  normalizer_version: string;
  entry_sha256: string; // sha256 hex of JSON.stringify(the raw affected entry)
}

export interface RecordRow {
  cve_id: string;
  state: "published" | "withdrawn";
  window: "since_2024" | "before_2024"; // from datePublished (else the id's year)
  withdrawn_at: string | null; // dateRejected (else dateUpdated), UTC
  filed_by: string | null;
  filed_by_org_id: string | null;
  title: string | null;
  description: string | null;
  published_at: string | null;
  record_updated_at: string | null; // the record's own cveMetadata.dateUpdated
  cvss_version: string | null;
  cvss_score: number | null;
  cvss_severity: string | null;
  cvss_vector: string | null;
  cvss_source: string | null; // "cna" or the ADP shortName
  refs: Ref[];
  raw: unknown;
  raw_sha256: string; // sha256 hex of the fetched text
  entries: EntryRow[]; // [] for a withdrawn record
}

export type ParseOutcome =
  | { kind: "record"; row: RecordRow; issues: IssueRow[]; refsDropped: number }
  | { kind: "out_of_scope"; issues: IssueRow[] }
  | { kind: "invalid"; issues: IssueRow[] };

// ---------------------------------------------------------------- functions

const NI = "not implemented";

/** Raw URL of a record on cvelistV5 main, or null if cveId is not a CVE id. */
export function recordUrl(_cveId: string): string | null {
  throw new Error(NI);
}

/** ISO 8601 UTC with Z; a value with no zone is read as UTC; null if unparseable. */
export function normalizeUpstreamAt(_value: unknown): string | null {
  throw new Error(NI);
}

/** "F" or "F#k" -> Cursor; throws DeltaLogError on anything else. */
export function parseCursor(_cursor: string): Cursor {
  throw new Error(NI);
}

/**
 * Entries newer than the cursor (and the cursor's own entry when it is
 * partial), oldest first. The log is newest first; the scan stops at the
 * cursor, so older entries are never parsed. Throws DeltaLogError when the log
 * or a pending entry has the wrong shape. A bad item becomes an InvalidItem.
 */
export function pendingEntries(_log: unknown, _cursor: string | null): DeltaEntry[] {
  throw new Error(NI);
}

/** Text of every pending error item (clipped to LIMITS.maxErrorText), or null. */
export function deltaErrors(_entries: DeltaEntry[]): string | null {
  throw new Error(NI);
}

/** Up to maxItems items from the pending entries, whole entries where they fit. */
export function planBatch(_entries: DeltaEntry[], _cursor: string | null, _maxItems: number): Batch {
  throw new Error(NI);
}

/** Loose match of a CNA vendor string against the catalog (D-13). */
export function classifyVendor(_vendor: string, _catalog: Catalog): VendorClass {
  throw new Error(NI);
}

/** Keeps only http/https references (review C23). */
export function filterRefs(_refs: unknown): { kept: Ref[]; dropped: number } {
  throw new Error(NI);
}

/** Parses one fetched record for one deltaLog item. */
export function parseRecord(_text: string, _item: DeltaItem, _catalog: Catalog): Promise<ParseOutcome> {
  return Promise.reject(new Error(NI));
}
