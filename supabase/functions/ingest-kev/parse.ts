// U1.6 ingest-kev: pure parsing and planning (no network, no DB).
// The KEV feed is untrusted data (rule 5): validate shapes, formats and
// lengths; a bad row becomes an ingest_issues row ('invalid_signal'), never a
// silent drop and never a crash of the whole run. Free text of the feed
// (shortDescription, notes, requiredAction) is never read or kept.

import { type Catalog, classifyVendor, clip, type IssueKind, type IssueRow } from "../ingest-cves/parse.ts";

// Fetched only from this constant (no redirects, no URL taken from the feed).
export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

// 0010 widens ingest_issues.kind with 'invalid_signal' (a KEV, EPSS or SSVC
// value that failed validation). ingest-cves/parse.ts cannot be edited, so the
// wider type lives here and ingest-epss imports it.
export type SignalIssueKind = IssueKind | "invalid_signal" | "record_fetch_failed";
export interface SignalIssue extends Omit<IssueRow, "kind"> {
  kind: SignalIssueKind;
}

export const KEV_LIMITS = {
  maxFeedChars: 16 * 1024 * 1024, // the live file is about 1.9 MB (2026-12-03, 1811 entries)
  maxEntries: 20_000, // more entries than this fails the run
  maxTextChars: 255, // vendorProject, product, catalogVersion
};

const MAX_ISSUE_TEXT = 1000; // ingest_issues text columns are clipped to this

export class KevFeedError extends Error {}

export interface KevEntry {
  cve_id: string; // ^CVE-[0-9]{4}-[0-9]{4,}$
  vendor: string; // vendorProject, clipped to maxTextChars
  product: string; // product, clipped to maxTextChars
  date_added: string; // YYYY-MM-DD, a real calendar date
  due_date?: string; // YYYY-MM-DD, a real calendar date; absent when the feed's value is not one
  ransomware?: boolean; // knownRansomwareCampaignUse: "Known" is true, "Unknown" is false; absent for any other value
}

export interface KevFeed {
  catalogVersion: string; // e.g. "2026.12.03"
  count: number; // the feed's own count, equal to the length of vulnerabilities
  entries: KevEntry[]; // valid rows, in feed order, duplicates of one cveID removed (first wins)
  issues: SignalIssue[]; // one 'invalid_signal' per rejected row (cve_id = its cveID or "", raw_value = why)
  unidentified: number; // rejected rows whose cveID cannot be recovered as an exact CVE id (trim, upper case)
  keep: string[]; // cveIDs of rejected rows that name a valid CVE and have no valid row: the database must not clear their KEV fields
}

const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;
const DATE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const VERSION = /^[A-Za-z0-9._ -]{1,255}$/; // no "|": the cursor is split on it; the live value is "2026.12.03"
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

// biome-ignore lint/suspicious/noExplicitAny: fetched JSON of unknown shape, checked field by field
type Json = any;
const isObject = (x: unknown): x is Record<string, Json> => typeof x === "object" && x !== null && !Array.isArray(x);

/** A real calendar date, YYYY-MM-DD, from 1900 on (Postgres has no year 0). */
function isRealDate(s: unknown): s is string {
  if (typeof s !== "string" || !DATE.test(s) || s < "1900-01-01") return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

/** Clipped text that Postgres jsonb accepts: U+0000 and unpaired surrogates become U+FFFD. */
function cleanText(x: unknown, n: number): string {
  if (typeof x !== "string") return "";
  return clip(x, n).split("\u0000").join("�").replace(LONE_SURROGATE, "�");
}

function badRow(i: number, cveId: unknown, why: string): SignalIssue {
  const id = typeof cveId === "string" && CVE_ID.test(cveId) ? cveId : "";
  return { kind: "invalid_signal", cve_id: id, vendor_raw: "", product_raw: "", raw_value: clip(`KEV row ${i}: ${why}`, MAX_ISSUE_TEXT) };
}

/**
 * Parses and validates the feed text. Throws KevFeedError when the whole file
 * cannot be trusted: not JSON, not an object, no `vulnerabilities` array,
 * `count` not equal to the array length, a missing or non-string
 * `catalogVersion`, more than maxEntries rows, or text longer than
 * maxFeedChars. A bad row (bad cveID, a dateAdded that is not a real
 * YYYY-MM-DD date, a repeated cveID, a non-object row) is skipped and reported
 * in `issues`. A bad dueDate or knownRansomwareCampaignUse keeps the row with
 * that field absent and one issue per field. Unknown fields are ignored.
 */
export function parseKevFeed(text: string): KevFeed {
  if (typeof text !== "string") throw new KevFeedError("KEV feed is not text");
  if (text.length > KEV_LIMITS.maxFeedChars) throw new KevFeedError(`KEV feed is longer than ${KEV_LIMITS.maxFeedChars} characters`);
  let root: Json;
  try {
    root = JSON.parse(text);
  } catch {
    throw new KevFeedError("KEV feed is not JSON");
  }
  if (!isObject(root)) throw new KevFeedError("KEV feed is not a JSON object");
  const rows = root.vulnerabilities;
  if (!Array.isArray(rows)) throw new KevFeedError("KEV feed has no vulnerabilities list");
  if (typeof root.catalogVersion !== "string" || !VERSION.test(root.catalogVersion)) {
    throw new KevFeedError("KEV feed catalogVersion is missing or malformed");
  }
  if (!Number.isInteger(root.count) || root.count !== rows.length) {
    throw new KevFeedError(`KEV feed count ${JSON.stringify(root.count)} does not match its ${rows.length} rows`);
  }
  if (rows.length > KEV_LIMITS.maxEntries) throw new KevFeedError(`KEV feed has more than ${KEV_LIMITS.maxEntries} rows`);

  const entries: KevEntry[] = [];
  const issues: SignalIssue[] = [];
  const seen = new Set<string>();
  // Ids of rejected rows, normalised (trim, upper case) so a formatting slip of
  // a real id ("cve-2021-44228", a trailing or non-breaking space) still keeps
  // that CVE's KEV fields from being cleared. Any other id is counted in
  // `unidentified`: the handler then clears no KEV fields this run.
  const rejected: string[] = [];
  let unidentified = 0;
  const reject = (i: number, id: unknown, why: string): void => {
    issues.push(badRow(i, id, why));
    const n = typeof id === "string" ? id.trim().toUpperCase() : "";
    if (CVE_ID.test(n)) rejected.push(n);
    else unidentified++;
  };
  rows.forEach((row: Json, i: number) => {
    if (!isObject(row)) {
      reject(i, null, "row is not an object");
      return;
    }
    const id = row.cveID;
    if (typeof id !== "string" || !CVE_ID.test(id)) {
      reject(i, id, "cveID is not a CVE id");
      return;
    }
    if (!isRealDate(row.dateAdded)) {
      reject(i, id, "dateAdded is not a YYYY-MM-DD date");
      return;
    }
    if (seen.has(id)) {
      reject(i, id, "CVE listed more than once; the first row is used");
      return;
    }
    seen.add(id);
    // Secondary fields never reject the row (K3): a bad one is left out of the
    // entry (the database keeps what it stored, or null for a new row) and
    // reported once, naming the CVE and the field.
    const entry: KevEntry = {
      cve_id: id,
      vendor: cleanText(row.vendorProject, KEV_LIMITS.maxTextChars),
      product: cleanText(row.product, KEV_LIMITS.maxTextChars),
      date_added: row.dateAdded,
    };
    if (isRealDate(row.dueDate)) entry.due_date = row.dueDate;
    else issues.push(badRow(i, id, "dueDate is not a YYYY-MM-DD date; sent as unknown"));
    const r = row.knownRansomwareCampaignUse;
    if (r === "Known" || r === "Unknown") entry.ransomware = r === "Known";
    else issues.push(badRow(i, id, "knownRansomwareCampaignUse is neither Known nor Unknown; sent as unknown"));
    entries.push(entry);
  });
  const keep = [...new Set(rejected.filter((id) => !seen.has(id)))];
  return { catalogVersion: root.catalogVersion, count: root.count, entries, issues, keep, unidentified };
}

/** "<catalogVersion>|<count>": what the stored cursor remembers of the last feed. */
export function kevFingerprint(feed: Pick<KevFeed, "catalogVersion" | "count">): string {
  return `${feed.catalogVersion}|${feed.count}`;
}

/**
 * ingest_state('kev').cursor is null, or "<fingerprint>|complete" or
 * "<fingerprint>|pending" (pull-ins were deferred by the cap). null gives
 * {fingerprint: null, complete: false}. Anything else throws KevFeedError.
 */
export function parseKevCursor(cursor: string | null): { fingerprint: string | null; complete: boolean } {
  if (cursor === null) return { fingerprint: null, complete: false };
  const parts = typeof cursor === "string" ? cursor.split("|") : [];
  if (parts.length !== 3 || !VERSION.test(parts[0]) || !/^[0-9]+$/.test(parts[1]) || (parts[2] !== "complete" && parts[2] !== "pending")) {
    throw new KevFeedError("the stored KEV cursor is not <catalogVersion>|<count>|complete or pending");
  }
  return { fingerprint: `${parts[0]}|${parts[1]}`, complete: parts[2] === "complete" };
}

// A feed whose count is more than this below the stored count is refused (K2).
export const MAX_COUNT_DROP = 10;
const DOTTED_DATE = /^[0-9]{4}\.[0-9]{2}\.[0-9]{2}$/;

/**
 * Why a fetched feed must not be applied over the stored fingerprint, or null
 * when it may. Refused: a catalogVersion that sorts before the stored one (both
 * YYYY.MM.DD; other formats are not compared), or a count more than
 * MAX_COUNT_DROP below the stored count. A stale CDN copy or a truncated feed
 * would otherwise clear the KEV fields of the newest entries (K2). A real large
 * CISA removal is refused too, every run, until a maintainer steps in (see the
 * header of handler.ts).
 */
export function kevRegression(stored: string | null, feed: Pick<KevFeed, "catalogVersion" | "count">): string | null {
  if (stored === null) return null;
  const cut = stored.lastIndexOf("|");
  const version = stored.slice(0, cut);
  const count = Number(stored.slice(cut + 1));
  if (kevVersionsComparable(stored, feed.catalogVersion) && feed.catalogVersion < version) {
    return `KEV feed catalogVersion ${feed.catalogVersion} (count ${feed.count}) is older than the stored ${version} (count ${count}); not applied`;
  }
  if (feed.count < count - MAX_COUNT_DROP) {
    return `KEV feed count ${feed.count} (catalogVersion ${feed.catalogVersion}) is more than ${MAX_COUNT_DROP} below the stored ${count} (catalogVersion ${version}); not applied`;
  }
  return null;
}

/**
 * Whether kevRegression can compare the stored fingerprint's catalogVersion
 * with a fetched one: both are YYYY.MM.DD. When not, only the count guard
 * holds, and the handler says so (stats.version_unchecked and a log line).
 */
export function kevVersionsComparable(stored: string, catalogVersion: string): boolean {
  return DOTTED_DATE.test(stored.slice(0, stored.lastIndexOf("|"))) && DOTTED_DATE.test(catalogVersion);
}

export function formatKevCursor(fingerprint: string, complete: boolean): string {
  return `${fingerprint}|${complete ? "complete" : "pending"}`;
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
  entries: readonly KevEntry[],
  held: ReadonlyMap<string, string>,
  catalog: Catalog,
): { candidates: KevEntry[]; issues: SignalIssue[] } {
  const candidates: KevEntry[] = [];
  const issues: SignalIssue[] = [];
  for (const e of entries) {
    const h = held.get(e.cve_id);
    if (h !== undefined && h !== "none") continue;
    const cls = classifyVendor(e.vendor, catalog);
    if (cls.kind === "match") {
      candidates.push(e);
    } else if (cls.kind === "near_miss") {
      issues.push({
        kind: "vendor_near_miss",
        cve_id: e.cve_id,
        vendor_raw: clip(e.vendor, MAX_ISSUE_TEXT),
        product_raw: clip(e.product, MAX_ISSUE_TEXT),
        raw_value: clip(cls.pattern, MAX_ISSUE_TEXT),
      });
    }
  }
  return { candidates, issues };
}
