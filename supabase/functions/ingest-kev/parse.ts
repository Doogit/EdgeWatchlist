// U1.6 ingest-kev: pure parsing and planning (no network, no DB). STUB: the
// test stage fixed the interface; every body throws until the build stage.
// The KEV feed is untrusted data (rule 5): validate shapes, formats and
// lengths; a bad row becomes an ingest_issues row ('invalid_signal'), never a
// silent drop and never a crash of the whole run.

import type { Catalog, IssueKind, IssueRow } from "../ingest-cves/parse.ts";

// Fetched only from this constant (no redirects, no URL taken from the feed).
export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

// 0008 widens ingest_issues.kind with 'invalid_signal' (a KEV, EPSS or SSVC
// value that failed validation). ingest-cves/parse.ts cannot be edited, so the
// wider type lives here and ingest-epss imports it.
export type SignalIssueKind = IssueKind | "invalid_signal";
export interface SignalIssue extends Omit<IssueRow, "kind"> {
  kind: SignalIssueKind;
}

export const KEV_LIMITS = {
  maxFeedChars: 16 * 1024 * 1024, // the live file is about 1.9 MB (2026-12-03, 1811 entries)
  maxEntries: 20_000, // more entries than this fails the run
  maxTextChars: 255, // vendorProject, product, catalogVersion
};

export class KevFeedError extends Error {}

export interface KevEntry {
  cve_id: string; // ^CVE-[0-9]{4}-[0-9]{4,}$
  vendor: string; // vendorProject, clipped to maxTextChars
  product: string; // product, clipped to maxTextChars
  date_added: string; // YYYY-MM-DD, a real calendar date
  due_date: string; // YYYY-MM-DD, a real calendar date
  ransomware: boolean; // knownRansomwareCampaignUse: "Known" is true, "Unknown" is false
}

export interface KevFeed {
  catalogVersion: string; // e.g. "2026.12.03"
  count: number; // the feed's own count, equal to the length of vulnerabilities
  entries: KevEntry[]; // valid rows, in feed order, duplicates of one cveID removed (first wins)
  issues: SignalIssue[]; // one 'invalid_signal' per rejected row (cve_id = its cveID or "", raw_value = why)
}

/**
 * Parses and validates the feed text. Throws KevFeedError when the whole file
 * cannot be trusted: not JSON, not an object, no `vulnerabilities` array,
 * `count` not equal to the array length, a missing or non-string
 * `catalogVersion`, more than maxEntries rows, or text longer than
 * maxFeedChars. A bad row (bad cveID, a date that is not a real YYYY-MM-DD
 * date, an unknown knownRansomwareCampaignUse value, a non-object row) is
 * skipped and reported in `issues`. Unknown fields are ignored.
 */
export function parseKevFeed(_text: string): KevFeed {
  throw new Error("not implemented");
}

/** "<catalogVersion>|<count>": what the stored cursor remembers of the last feed. */
export function kevFingerprint(_feed: Pick<KevFeed, "catalogVersion" | "count">): string {
  throw new Error("not implemented");
}

/**
 * ingest_state('kev').cursor is null, or "<fingerprint>|complete" or
 * "<fingerprint>|pending" (pull-ins were deferred by the cap). null gives
 * {fingerprint: null, complete: false}. Anything else throws KevFeedError.
 */
export function parseKevCursor(_cursor: string | null): { fingerprint: string | null; complete: boolean } {
  throw new Error("not implemented");
}

export function formatKevCursor(_fingerprint: string, _complete: boolean): string {
  throw new Error("not implemented");
}

/**
 * Which KEV entries to pull in. `held` maps cve_id to its stored in_scope
 * ('since_2024' | 'kev' | 'none'); an id that is not stored is absent. A
 * candidate is an entry that is not held, or is held as 'none', whose vendor
 * classifyVendor() (ingest-cves/parse.ts) calls a "match". A near_miss adds one
 * 'vendor_near_miss' issue (cve_id, vendor_raw = the KEV vendorProject,
 * product_raw = the KEV product, raw_value = the catalog pattern) and is not a
 * candidate. Candidates keep feed order.
 */
export function planPullIns(
  _entries: readonly KevEntry[],
  _held: ReadonlyMap<string, string>,
  _catalog: Catalog,
): { candidates: KevEntry[]; issues: SignalIssue[] } {
  throw new Error("not implemented");
}
