// U1.4 ingest-cves: pure parsing and classification (no network, no DB).
// Fetched data is untrusted (rule 5): validate shapes and lengths; a record
// that fails becomes an invalid_record issue, never a silent drop. Only CNA
// `affected` data decides anything (rule 6).

import { MAX_VERSION, unreadExact } from "../../../packages/matcher/src/evaluate.ts";
import { NA, namesOneVersion, normalizeEntry } from "../../../packages/matcher/src/normalize.ts";
import { profileFor } from "../../../packages/matcher/src/profiles.ts";
import { EXACT_ONLY_PARSER, OPEN_HEAD_PARSER, OVERRIDE_PARSER, PARTIAL_LIST_PARSER, SINGLE_POINT_PARSER, XR_MAINTENANCE_PARSER } from "../../../packages/matcher/src/types.ts";
import type { CnaAffected, CnaVersion, Rule } from "../../../packages/matcher/src/types.ts";
import { NORMALIZER_VERSION } from "../../../packages/matcher/src/version.ts";

// cvelistV5 on main. Records are fetched only from recordUrl(), never from a
// githubLink or any other URL text found in the deltaLog.
export const RAW_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/";
export const DELTALOG_URL = `${RAW_BASE}deltaLog.json`;

// The deltaLog is about 27 MB (docs/research/deltalog-schema.md); refuse
// anything far larger rather than parse it.
export const MAX_DELTALOG_CHARS = 128 * 1024 * 1024;

export const LIMITS = {
  // Hard cap: a fetched record longer than this is invalid_record, before JSON.parse. The
  // largest real record seen is 2,293,524 chars raw (CVE-2024-20481: indentation and a
  // CISA-ADP block of 948,740 chars minified).
  maxRecordChars: 4_194_304,
  maxCnaChars: 1_048_576, // a CNA container longer than this, minified, is invalid_record
  maxRefUrlChars: 2048, // a longer reference URL is dropped
  maxTitleChars: 500, // clipped; raw keeps the full text
  maxDescriptionChars: 10_000, // clipped; raw keeps the full text
  // More CNA entries than this is invalid_record. An ADP container over it, or one that would take the kept ADP
  // entries over it in all, loses its notes (D-47, 2026-12-13).
  maxAffectedEntries: 1000,
  // Objects and arrays nested deeper than this are invalid_record, or drop the ADP container they are in (real records reach 10).
  maxDepth: 64,
  maxIssueText: 1000, // vendor_raw / product_raw / raw_value clipped to this
  maxErrorText: 4000, // ingest_runs.error clipped to this
};

export const TEXT_LIMITS = {
  maxDescriptionChars: LIMITS.maxDescriptionChars,
  maxTextItemChars: 4_096,
  maxTextItems: 10,
  maxTextScanItems: 1_000,
} as const;

export interface CnaTexts {
  description: string | null;
  solutions: string[];
  workarounds: string[];
  configurations: string[];
  truncated: boolean;
  truncated_fields?: string[];
}

const MAX_DELTA_ITEMS = 100_000; // items in one deltaLog entry (largest seen: 3024)
const MAX_SHORT_TEXT = 255; // CVSS fields, ADP short names, ids from the record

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

/**
 * A kev_attributions row of a vendor file (D-13, 2026-12-14): a KEV record whose CNA vendor names no catalog
 * vendor, put on the listed products by hand. Pinned to the record's assigner org id and its exact CNA strings.
 */
export interface CatalogAttribution {
  vendorId: number; // the vendor file the row sits in
  cveId: string;
  assignerOrgId: string; // compared with cveMetadata.assignerOrgId, case ignored
  cnaVendor: string; // compared exactly with affected[].vendor
  cnaProduct: string; // compared exactly with affected[].product
  productIds: number[]; // one entry per product, in this order
}

export interface CatalogMultiAlias {
  vendorId: number;
  cnaVendor: string;
  cnaProduct: string;
  productIds: number[];
}

export interface Catalog {
  vendors: CatalogVendor[];
  aliases: CatalogAlias[]; // source 'cna' only
  partialListProductIds: number[]; // products.partial_exact_lists = true (D-26, 2026-12-11)
  // CVE ids on KEV. Absent means none: the own-filer gate and the attribution rows are then off.
  kevIds?: ReadonlySet<string>;
  kevAttributions?: CatalogAttribution[]; // every vendor file's kev_attributions; absent means none
  // catalog_kev()'s rev: a hash of the attribution rows read. Every write built from a parse sends it back, and
  // the database refuses it with 40001 if a seed changed the rows since (0024), so the write is retried. Always
  // set by catalogFromRows (a catalog_kev result without one throws); absent only in a hand-built test Catalog.
  kevRev?: string;
  // The unverified_overrides rows (U2.16, 0026; vendor id since 0031): CVE id -> the row's vendor id and the product
  // ids whose CNA entries of that CVE are normalised with the matcher's override option, and which get an
  // override-only entry when they have none (D-47, 2026-12-21). Absent means none (a hand-built test Catalog); catalogFromRows
  // always sets it (a catalog_kev result without "overrides" throws). catalog_kev()'s rev covers these rows too.
  overrides?: ReadonlyMap<string, CatalogOverride>;
  // Multi-product aliases (0033, D-13/D-47 2026-12-21): one CNA product string mapped to >=2 catalog products
  // of the same vendor, only while every CNA rule on the entry passes the conservative unreadability gate.
  multiProductAliases?: CatalogMultiAlias[];
}

/** One unverified_overrides row as parse reads it. */
export interface CatalogOverride {
  vendorId: number; // the vendor file the row sits in
  productIds: ReadonlySet<number>;
}

// A CNA vendor that is one of the matcher's "no value" strings (NA) names no vendor; only the own-filer gate can
// put its entry in scope.
export const STALE_ATTRIBUTION = "attribution no longer matches CNA data";
export const INERT_MULTI_ALIAS = "multi-product alias did not apply";

/**
 * The KEV part of a Catalog from the catalog_kev() RPC (0024, 0026, 0033): the ids of stored records on KEV,
 * every attribution row, every override row, and every multi-product alias row. Throws on any other shape.
 */
export function kevCatalogFrom(
  v: unknown,
): Pick<Catalog, "kevIds" | "kevAttributions" | "kevRev" | "overrides" | "multiProductAliases"> {
  const bad = (what: string): never => {
    throw new Error(`catalog_kev returned ${what}`);
  };
  if (!isObject(v) || !Array.isArray(v.kev_ids) || !Array.isArray(v.attributions)) return bad("no kev_ids and attributions lists");
  if (!v.kev_ids.every((x: unknown) => typeof x === "string")) bad("a kev id that is not text");
  const kevAttributions = v.attributions.map((r: unknown): CatalogAttribution => {
    if (
      !isObject(r) ||
      typeof r.vendor_id !== "number" ||
      typeof r.cve_id !== "string" ||
      typeof r.assigner_org_id !== "string" ||
      typeof r.cna_vendor !== "string" ||
      typeof r.cna_product !== "string" ||
      !Array.isArray(r.product_ids) ||
      !r.product_ids.every((p: unknown) => typeof p === "number")
    ) {
      return bad("a malformed attribution row");
    }
    return { vendorId: r.vendor_id, cveId: r.cve_id, assignerOrgId: r.assigner_org_id, cnaVendor: r.cna_vendor, cnaProduct: r.cna_product, productIds: r.product_ids };
  });
  // Required: a result without it would drop every override with no error (U2.16).
  if (!Array.isArray(v.overrides)) return bad("no overrides list");
  const overrides = new Map<string, CatalogOverride>();
  for (const r of v.overrides as unknown[]) {
    // vendor_id is required (0031): a database without it would drop the override-only entries with no error.
    if (
      !isObject(r) ||
      typeof r.cve_id !== "string" ||
      typeof r.vendor_id !== "number" ||
      !Array.isArray(r.product_ids) ||
      !r.product_ids.every((p: unknown) => typeof p === "number")
    ) {
      return bad("a malformed override row");
    }
    overrides.set(r.cve_id, { vendorId: r.vendor_id, productIds: new Set(r.product_ids as number[]) });
  }
  let multiProductAliases: CatalogMultiAlias[] = [];
  if (v.multi_product_aliases !== undefined) {
    if (!Array.isArray(v.multi_product_aliases)) return bad("a malformed multi_product_aliases list");
    multiProductAliases = (v.multi_product_aliases as unknown[]).map((r: unknown): CatalogMultiAlias => {
      if (
        !isObject(r) ||
        typeof r.vendor_id !== "number" ||
        typeof r.cna_vendor !== "string" ||
        typeof r.cna_product !== "string" ||
        !Array.isArray(r.product_ids) ||
        r.product_ids.length < 2 ||
        !r.product_ids.every((p: unknown) => typeof p === "number")
      ) {
        return bad("a malformed multi_product_aliases row");
      }
      return {
        vendorId: r.vendor_id,
        cnaVendor: r.cna_vendor,
        cnaProduct: r.cna_product,
        productIds: r.product_ids,
      };
    });
  }
  // Required (review r4 N2): ingest sends kev_rev only when it has one, and the database checks only a batch
  // that carries it, so a result without a rev would turn the ingest check off with no error.
  if (typeof v.rev !== "string") return bad("no rev, or a rev that is not text");
  return { kevIds: new Set(v.kev_ids as string[]), kevAttributions, kevRev: v.rev, overrides, multiProductAliases };
}

/** The rows ingest-cves, ingest-kev and the worker read for the catalog, as fetched. */
export interface CatalogRows {
  vendors: Record<string, unknown>[]; // vendors: id, slug, name, own_filers, own_filer_org_ids
  aliases: Record<string, unknown>[]; // product_aliases (source cna): vendor_id, vendor_string, product_string, product_id, out_of_scope_reason
  partial: Record<string, unknown>[]; // products with partial_exact_lists: id
  kev: unknown; // catalog_kev()
}

/** The one mapping from the catalog reads to a Catalog, shared by every reader, KEV part included. */
export function catalogFromRows(r: CatalogRows): Catalog {
  return {
    ...kevCatalogFrom(r.kev),
    vendors: r.vendors.map((v) => ({
      id: v.id as number,
      slug: v.slug as string,
      name: v.name as string,
      vendorStrings: [...new Set(r.aliases.filter((a) => a.vendor_id === v.id).map((a) => a.vendor_string as string))],
      ownFilers: v.own_filers as string[],
      ownFilerOrgIds: v.own_filer_org_ids as string[],
    })),
    aliases: r.aliases.map((a) => ({
      vendorId: a.vendor_id as number,
      vendorString: a.vendor_string as string,
      productString: a.product_string as string,
      productId: (a.product_id as number | null) ?? null,
      outOfScope: a.out_of_scope_reason !== null,
    })),
    partialListProductIds: r.partial.map((p) => p.id as number),
  };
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
  entries: number; // deltaLog entries the batch drew items from
  items: number; // items in the batch, valid and invalid
  slots: Slot[]; // every item in order, with the cursor after it (for cutBatch)
}

export interface Slot {
  item: DeltaItem | InvalidItem;
  cursorAfter: string; // "F" or "F#k"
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
  entry_sha256: string; // sha256 hex of canonicalJson(the raw affected entry): key order does not count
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

// An out-of-scope record, sent so a stored older version loses its entries (R4).
export interface DescopedRow {
  cve_id: string;
  date_updated: string; // the record's cveMetadata.dateUpdated (else the item's), UTC
  raw_sha256: string; // sha256 hex of the fetched text
}

export type ParseOutcome =
  | { kind: "record"; row: RecordRow; issues: IssueRow[]; refsDropped: number }
  | { kind: "out_of_scope"; issues: IssueRow[]; descoped: DescopedRow; dateMissing?: true } // dateMissing: descoped.date_updated is the item's date
  | { kind: "invalid"; issues: IssueRow[]; staleAt?: string }; // staleAt: the record's dateUpdated, when older than the item's

// ---------------------------------------------------------------- helpers

const CVE_ID = /^CVE-(\d{4})-(\d{4,12})$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// biome-ignore lint/suspicious/noExplicitAny: fetched JSON of unknown shape, checked field by field
type Json = any;

const isObject = (x: unknown): x is Record<string, Json> => typeof x === "object" && x !== null && !Array.isArray(x);
/** Cuts s to at most n code units, never between the two halves of a surrogate pair. */
export function clip(s: string, n: number): string {
  if (s.length <= n) return s;
  const last = s.charCodeAt(n - 1);
  return s.slice(0, last >= 0xd800 && last <= 0xdbff ? n - 1 : n);
}
const str = (x: unknown, n: number): string | null => (typeof x === "string" ? clip(x, n) : null);

function issue(kind: IssueKind, cveId: string, vendorRaw: string, productRaw: string, rawValue: string): IssueRow {
  const n = LIMITS.maxIssueText;
  return { kind, cve_id: clip(cveId, n), vendor_raw: clip(vendorRaw, n), product_raw: clip(productRaw, n), raw_value: clip(rawValue, n) };
}

async function sha256(text: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * JSON text with object keys sorted at every level (array order kept). The
 * worker re-parses cve_records.raw, a jsonb value whose keys come back in
 * another order than the fetched text, so entry_sha256 hashes this form: the
 * same entry then has one hash on both paths (U2.12 review r1).
 */
export function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

// ---------------------------------------------------------------- functions

/** Raw URL of a record on cvelistV5 main, or null if cveId is not a CVE id. */
export function recordUrl(cveId: string): string | null {
  const m = typeof cveId === "string" ? CVE_ID.exec(cveId) : null;
  if (!m) return null;
  return `${RAW_BASE}${m[1]}/${Math.floor(Number(m[2]) / 1000)}xxx/${cveId}.json`;
}

const TS = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:?\d{2})?$/i;

/** ISO 8601 UTC with Z; a value with no zone is read as UTC; null if unparseable. */
export function normalizeUpstreamAt(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 40) return null;
  const m = TS.exec(value.trim());
  if (!m) return null;
  const [, y, mo, d, h, mi, s = "00", frac = "", zone = "Z"] = m;
  const year = Number(y);
  const month = Number(mo);
  const day = Number(d);
  const daysInMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (month < 1 || month > 12 || day < 1 || day > daysInMonth) return null;
  if (Number(h) > 23 || Number(mi) > 59 || Number(s) > 59) return null;
  let z = zone.toUpperCase();
  if (z !== "Z" && !z.includes(":")) z = `${z.slice(0, 3)}:${z.slice(3)}`;
  if (z !== "Z" && (Number(z.slice(1, 3)) > 23 || Number(z.slice(4, 6)) > 59)) return null;
  const ms = Date.parse(`${y}-${mo}-${d}T${h}:${mi}:${s}.${frac.padEnd(3, "0").slice(0, 3)}${z}`);
  return Number.isNaN(ms) ? null : new Date(ms).toISOString();
}

/** "F" or "F#k" -> Cursor; throws DeltaLogError on anything else. */
export function parseCursor(cursor: string): Cursor {
  if (typeof cursor !== "string" || cursor.length > 64) throw new DeltaLogError("malformed cursor");
  const hash = cursor.indexOf("#");
  const fetchTime = hash < 0 ? cursor : cursor.slice(0, hash);
  if (normalizeUpstreamAt(fetchTime) === null) throw new DeltaLogError("malformed cursor");
  if (hash < 0) return { fetchTime, offset: null };
  const k = cursor.slice(hash + 1);
  if (!/^[1-9]\d{0,8}$/.test(k)) throw new DeltaLogError("malformed cursor");
  return { fetchTime, offset: Number(k) };
}

const timeOf = (t: string): number => Date.parse(normalizeUpstreamAt(t) as string);

function parseItem(x: unknown): DeltaItem | InvalidItem {
  const id = isObject(x) && typeof x.cveId === "string" ? x.cveId : "";
  const at = isObject(x) ? normalizeUpstreamAt(x.dateUpdated) : null;
  if (CVE_ID.test(id) && at !== null) return { cveId: id, upstreamAt: at };
  let text: string;
  try {
    text = JSON.stringify(x) ?? String(x);
  } catch {
    text = String(x);
  }
  const why = !CVE_ID.test(id) ? "deltaLog item has no valid cveId" : "deltaLog item has no valid dateUpdated";
  return { invalid: issue("invalid_record", badText(id) ? "" : id, "", "", `${why}: ${text}`) };
}

function parseEntry(x: unknown, i: number): DeltaEntry {
  if (!isObject(x)) throw new DeltaLogError(`deltaLog entry ${i} is not an object`);
  if (normalizeUpstreamAt(x.fetchTime) === null) throw new DeltaLogError(`deltaLog entry ${i} has no valid fetchTime`);
  for (const key of ["new", "updated", "error"]) {
    if (!Array.isArray(x[key])) throw new DeltaLogError(`deltaLog entry ${i}: ${key} is not an array`);
  }
  const raw = [...x.new, ...x.updated];
  if (raw.length > MAX_DELTA_ITEMS) throw new DeltaLogError(`deltaLog entry ${i} has too many items`);
  return { fetchTime: x.fetchTime, items: raw.map(parseItem), errors: x.error };
}

/**
 * Entries newer than the cursor (and the cursor's own entry when it is
 * partial), oldest first. The log is newest first; the scan stops at the
 * cursor, so older entries are never parsed. Throws DeltaLogError when the log
 * or a pending entry has the wrong shape, when the cursor is older than the
 * whole log (a gap: the backfill must run), or when a pending entry, or the
 * one at the cursor, shares its fetchTime with another (the cursor assumes
 * fetchTime is unique). A bad item becomes an InvalidItem.
 */
export function pendingEntries(log: unknown, cursor: string | null): DeltaEntry[] {
  if (!Array.isArray(log)) throw new DeltaLogError("deltaLog is not an array");
  const c = cursor === null ? null : parseCursor(cursor);
  const cTime = c === null ? null : timeOf(c.fetchTime);
  const out: DeltaEntry[] = [];
  const seen = new Set<number>();
  const dup = (t: number, fetchTime: string): void => {
    if (seen.has(t)) {
      throw new DeltaLogError(`duplicate deltaLog fetchTime ${new Date(t).toISOString()} (${fetchTime}); the cursor cannot tell the entries apart`);
    }
    seen.add(t);
  };
  let stopped = false;
  for (let i = 0; i < log.length; i++) {
    const e = parseEntry(log[i], i);
    const t = timeOf(e.fetchTime);
    if (cTime !== null && (t < cTime || (t === cTime && c?.offset === null))) {
      if (c?.offset !== null && t < cTime) {
        throw new DeltaLogError(`the cursor's deltaLog entry ${c?.fetchTime} is not in the log`);
      }
      // The entry at the cursor boundary, and the one after it, must not share a fetchTime.
      dup(t, e.fetchTime);
      const next: unknown = log[i + 1];
      if (isObject(next) && normalizeUpstreamAt(next.fetchTime) !== null) dup(timeOf(next.fetchTime), next.fetchTime);
      stopped = true;
      break;
    }
    dup(t, e.fetchTime);
    out.push(e);
    if (cTime !== null && t === cTime) {
      const next: unknown = log[i + 1];
      if (isObject(next) && normalizeUpstreamAt(next.fetchTime) !== null) dup(timeOf(next.fetchTime), next.fetchTime);
      stopped = true;
      break;
    }
  }
  if (c !== null && !stopped) {
    const oldest = out.length > 0 ? out[out.length - 1].fetchTime : "none";
    throw new DeltaLogError(
      `gap: the cursor ${cursor} is older than the oldest deltaLog entry (${oldest}); changes in between have aged out of the log, run the backfill`,
    );
  }
  return out.reverse();
}

/** Text of every pending error item (clipped to LIMITS.maxErrorText), or null. */
export function deltaErrors(entries: DeltaEntry[]): string | null {
  const errs = entries.filter((e) => e.errors.length > 0).map((e) => ({ fetchTime: e.fetchTime, error: e.errors }));
  if (errs.length === 0) return null;
  return clip(`deltaLog error: ${JSON.stringify(errs)}`, LIMITS.maxErrorText);
}

/** Up to maxItems items from the pending entries, whole entries where they fit. */
export function planBatch(entries: DeltaEntry[], cursor: string | null, maxItems: number): Batch {
  const c = cursor === null ? null : parseCursor(cursor);
  const cTime = c === null ? null : timeOf(c.fetchTime);
  const max = Math.max(1, Math.floor(maxItems));
  const slots: Slot[] = [];
  let cursorTo: string | null = null;
  let used = 0;
  for (const e of entries) {
    const start = c?.offset && timeOf(e.fetchTime) === cTime ? c.offset : 0;
    const rest = e.items.slice(start);
    const room = max - slots.length;
    if (rest.length > room && slots.length > 0) break;
    const n = Math.min(rest.length, room);
    for (let j = 0; j < n; j++) {
      const k = start + j + 1;
      slots.push({ item: rest[j], cursorAfter: k === e.items.length ? e.fetchTime : `${e.fetchTime}#${k}` });
    }
    used++;
    cursorTo = n === rest.length ? e.fetchTime : `${e.fetchTime}#${start + n}`;
    if (n < rest.length) break;
  }
  // An entry with no items still moves the cursor past it.
  return { ...summarize(slots), cursorTo, entries: used };
}

/**
 * The longest prefix of the batch whose valid items were all fetched (the
 * fetch list is in first-seen order, so the first k fetched ids give a clean
 * cut at an item boundary), with the cursor after its last item. Null when the
 * prefix is empty.
 */
export function cutBatch(batch: Batch, fetchedIds: ReadonlySet<string>): Batch | null {
  let n = 0;
  while (n < batch.slots.length) {
    const it = batch.slots[n].item;
    if (!("invalid" in it) && !fetchedIds.has(it.cveId)) break;
    n++;
  }
  return n === 0 ? null : summarize(batch.slots.slice(0, n));
}

function summarize(slots: Slot[]): Batch {
  const taken = slots.map((s) => s.item);
  const cursorTo = slots.length > 0 ? slots[slots.length - 1].cursorAfter : null;
  const used = new Set(slots.map((s) => s.cursorAfter.split("#")[0])).size;

  const fetch = new Map<string, DeltaItem>();
  const changes = new Map<string, Change>();
  const invalid: IssueRow[] = [];
  for (const it of taken) {
    if ("invalid" in it) {
      invalid.push(it.invalid);
      continue;
    }
    const seen = fetch.get(it.cveId);
    if (!seen || Date.parse(it.upstreamAt) > Date.parse(seen.upstreamAt)) fetch.set(it.cveId, it);
    changes.set(`${it.cveId} ${it.upstreamAt}`, { cve_id: it.cveId, upstream_at: it.upstreamAt });
  }
  // Keep first-seen order for the fetch list (Map keeps insertion order on update).
  return { fetch: [...fetch.values()], changes: [...changes.values()], invalid, cursorTo, entries: used, items: taken.length, slots };
}

// Lowercase, punctuation to spaces, trailing company suffixes removed.
const SUFFIX = /\s+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|sa|bv|plc)$/;
function looseName(s: string): string {
  let t = s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
  for (let prev = ""; prev !== t; ) {
    prev = t;
    t = t.replace(SUFFIX, "").trim();
  }
  return t;
}

function editDistance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[b.length];
}

/** Loose match of a CNA vendor string against the catalog (D-13). */
export function classifyVendor(vendor: string, catalog: Catalog): VendorClass {
  const v = typeof vendor === "string" ? looseName(clip(vendor, LIMITS.maxIssueText)) : "";
  if (v === "") return { kind: "none" };
  const vCompact = v.replace(/ /g, "");
  const candidates = catalog.vendors.flatMap((cv) =>
    [...cv.vendorStrings, cv.slug].map((pattern) => ({ id: cv.id, pattern, loose: looseName(pattern) })).filter((c) => c.loose !== ""),
  );
  for (const c of candidates) {
    if (v === c.loose || vCompact === c.loose.replace(/ /g, "")) return { kind: "match", vendorId: c.id };
  }
  // Near miss: a small typo, or the catalog name as a whole word inside a longer string.
  for (const c of candidates) {
    const compact = c.loose.replace(/ /g, "");
    const limit = compact.length >= 5 ? 2 : 1;
    if (compact.length >= 4 && editDistance(vCompact, compact) <= limit) return { kind: "near_miss", vendorId: c.id, pattern: c.pattern };
    if (` ${v} `.includes(` ${c.loose} `)) return { kind: "near_miss", vendorId: c.id, pattern: c.pattern };
  }
  return { kind: "none" };
}

/** Keeps only http/https references (review C23). */
export function filterRefs(refs: unknown): { kept: Ref[]; dropped: number } {
  if (!Array.isArray(refs)) return { kept: [], dropped: 0 };
  const kept: Ref[] = [];
  let dropped = 0;
  for (const r of refs) {
    const url = isObject(r) ? r.url : undefined;
    if (typeof url !== "string" || url.length > LIMITS.maxRefUrlChars || !/^https?:\/\/[^\s]/i.test(url)) {
      dropped++;
      continue;
    }
    const ref: Ref = { url };
    const name = str(r.name, LIMITS.maxTitleChars);
    if (name !== null) ref.name = name;
    if (Array.isArray(r.tags)) ref.tags = r.tags.filter((t: unknown) => typeof t === "string").map((t: string) => clip(t, MAX_SHORT_TEXT));
    kept.push(ref);
  }
  return { kept, dropped };
}

class InvalidRecord extends Error {}

function checkAffected(list: unknown, where: string): Json[] {
  if (list === undefined) return [];
  if (!Array.isArray(list)) throw new InvalidRecord(`${where}.affected is not an array`);
  for (const a of list) {
    if (!isObject(a)) throw new InvalidRecord(`${where}.affected has a non-object entry`);
    for (const k of ["vendor", "product", "defaultStatus"]) {
      if (a[k] !== undefined && typeof a[k] !== "string") throw new InvalidRecord(`${where}.affected ${k} is not a string`);
    }
    if (a.versions !== undefined) {
      if (!Array.isArray(a.versions)) throw new InvalidRecord(`${where}.affected versions is not an array`);
      for (const v of a.versions) {
        if (!isObject(v)) throw new InvalidRecord(`${where}.affected has a non-object version`);
        for (const k of ["version", "status", "lessThan", "lessThanOrEqual", "versionType"]) {
          if (v[k] !== undefined && typeof v[k] !== "string") throw new InvalidRecord(`${where}.affected version ${k} is not a string`);
        }
      }
    }
    if (a.platforms !== undefined && !(Array.isArray(a.platforms) && a.platforms.every((p: unknown) => typeof p === "string"))) {
      throw new InvalidRecord(`${where}.affected platforms is not a list of strings`);
    }
  }
  return list;
}

// Only the fields the matcher reads, so nothing else from the record reaches it.
function cnaAffected(a: Json): CnaAffected {
  const versions: CnaVersion[] | undefined = a.versions?.map((v: Json) => ({
    version: v.version,
    status: v.status,
    lessThan: v.lessThan,
    lessThanOrEqual: v.lessThanOrEqual,
    versionType: v.versionType,
    // Passed as-is: the matcher blocks on any changes value that is not an empty array.
    changes: v.changes,
  }));
  return { vendor: a.vendor, product: a.product, defaultStatus: a.defaultStatus, versions, platforms: a.platforms };
}

async function entryRow(
  normalize: typeof normalizeEntry,
  a: Json,
  container: string,
  vendorId: number | null,
  productId: number | null,
  filedByVendor?: boolean,
  partialList?: boolean,
  override?: boolean,
): Promise<EntryRow> {
  // A catalog unverified_overrides row lists this entry's CVE and product (U2.16): the matcher appends its override
  // rule. It is no CNA statement, so has_unparsed and exact_only below are read from the other rules.
  const n = normalize(cnaAffected(a), { filedByVendor, partialList, override });
  const cnaRules = n.rules.filter((r) => r.parser !== OVERRIDE_PARSER);
  // A single point ("X .. <= X": its unknown "< X" and the rule it was split from, which share one raw object)
  // counts as an exact, as in normalizeEntry. Under default affected the "< X" is dropped, and a QNAP point
  // with a build is a range, so the points are found in the entry normalised without its default, and matched
  // by their statement's text. The text does not say "<" or "<=", so only the rules a point gives (an exact, or a
  // QNAP range that includes its upper bound) count: an empty "X .. < X" (unparsed) or "X .. < X build N" (the
  // earlier builds) with the same text is no point.
  const statement = (r: Rule) => JSON.stringify([r.raw?.version, r.raw?.upper]);
  const pointRules = n.defaultStatus === "affected" ? normalize({ ...cnaAffected(a), defaultStatus: undefined }, { filedByVendor, partialList }).rules : cnaRules;
  const points = new Set(pointRules.filter((r) => r.parser === SINGLE_POINT_PARSER).map(statement));
  const point = (r: Rule) =>
    r.parser === SINGLE_POINT_PARSER || (points.has(statement(r)) && (r.kind === "exact" || (r.kind === "range" && r.hiInclusive === true)));
  const profile = profileFor(a.vendor ?? "");
  return {
    container,
    vendor_raw: clip(a.vendor ?? "", LIMITS.maxIssueText),
    product_raw: clip(a.product ?? "", LIMITS.maxIssueText),
    vendor_id: vendorId,
    product_id: productId,
    default_status: n.defaultStatus,
    platforms: n.platforms ?? [],
    rules: n.rules,
    has_unparsed: cnaRules.some((r) => r.kind === "unparsed"),
    // At least one exact rule, single point, or statement naming one version or release (namesOneVersion: an
    // unreadable unaffected exact, a QNAP range of builds of one release); the rest are those, the D-26 rule, the IOS
    // XR maintenance band (a profile rule, not a CNA statement), or inert (unaffected unparsed/unspecified, ignored by
    // evaluate), as in normalizeEntry.
    exact_only:
      cnaRules.some((r) => r.kind === "exact" || point(r) || namesOneVersion(r, profile)) &&
      cnaRules.every(
        (r) =>
          r.kind === "exact" ||
          point(r) ||
          namesOneVersion(r, profile) ||
          r.parser === EXACT_ONLY_PARSER ||
          r.parser === PARTIAL_LIST_PARSER ||
          r.parser === OPEN_HEAD_PARSER ||
          r.parser === XR_MAINTENANCE_PARSER ||
          ((r.kind === "unparsed" || r.kind === "unspecified") && r.status === "unaffected"),
      ),
    normalizer_version: NORMALIZER_VERSION,
    entry_sha256: await sha256(canonicalJson(a)),
  };
}

// The override-only entry of a listed product with no CNA entry on the CVE (D-47, 2026-12-21). The literal rule is the one
// normalize appends for the override option; normalize itself is not called, because with no versions it would
// put an affected catch-all first. has_unparsed and exact_only are read from CNA rules only, and it has none.
async function overrideOnlyEntry(vendorId: number, productId: number): Promise<EntryRow> {
  return {
    container: "cna",
    vendor_raw: "",
    product_raw: "",
    vendor_id: vendorId,
    product_id: productId,
    default_status: "unknown",
    platforms: [],
    rules: [{ kind: "unparsed", status: "unknown", parser: OVERRIDE_PARSER, raw: {} }],
    has_unparsed: false,
    exact_only: false,
    normalizer_version: NORMALIZER_VERSION,
    // Differs per product, so adding or removing one changes ingest's "unchanged" set; no CNA text is hashed.
    entry_sha256: await sha256(canonicalJson({ parser: OVERRIDE_PARSER, product_id: productId })),
  };
}

/**
 * An override-only entry (D-47, 2026-12-21): a CNA entry whose only rule is the override rule. Normalize never gives a real
 * CNA entry that shape (an overridden entry has at least one CNA rule before the override rule).
 */
export function isOverrideOnly(e: { container: string; rules: readonly { parser?: string }[] }): boolean {
  return e.container === "cna" && e.rules.length === 1 && e.rules[0].parser === OVERRIDE_PARSER;
}

const CVSS_KEYS: [string, string][] = [
  ["cvssV4_0", "4.0"],
  ["cvssV3_1", "3.1"],
  ["cvssV3_0", "3.0"],
  ["cvssV2_0", "2.0"],
];

function cvssOf(metrics: unknown): Pick<RecordRow, "cvss_version" | "cvss_score" | "cvss_severity" | "cvss_vector"> | null {
  if (!Array.isArray(metrics)) return null;
  for (const [key, version] of CVSS_KEYS) {
    for (const m of metrics) {
      const c = isObject(m) ? m[key] : undefined;
      if (!isObject(c) || typeof c.baseScore !== "number" || !(c.baseScore >= 0 && c.baseScore <= 10)) continue;
      return {
        cvss_version: version,
        cvss_score: Math.round(c.baseScore * 10) / 10,
        cvss_severity: str(c.baseSeverity, MAX_SHORT_TEXT),
        cvss_vector: str(c.vectorString, MAX_SHORT_TEXT),
      };
    }
  }
  return null;
}

function englishText(list: unknown, n: number): string | null {
  if (!Array.isArray(list)) return null;
  const items = list.filter((d) => isObject(d) && typeof d.value === "string");
  const en = items.find((d) => typeof d.lang === "string" && d.lang.toLowerCase().startsWith("en")) ?? items[0];
  return en ? clip(en.value, n) : null;
}

const EN_LANG = /^en([-_]|$)/i;
function isEnglishLang(lang: unknown): boolean {
  if (lang === undefined || lang === null) return true;
  if (typeof lang !== "string") return false;
  const trimmed = lang.trim();
  return trimmed === "" || EN_LANG.test(trimmed);
}

function extractDescription(list: unknown): { description: string | null; truncated: boolean } {
  if (!Array.isArray(list)) return { description: null, truncated: false };
  const cap = TEXT_LIMITS.maxDescriptionChars;
  let truncated = list.length > TEXT_LIMITS.maxTextScanItems;
  const scan = Math.min(list.length, TEXT_LIMITS.maxTextScanItems);
  const parts: string[] = [];
  let combinedLen = 0;
  for (let i = 0; i < scan; i++) {
    const item = list[i];
    if (!isObject(item) || typeof item.value !== "string" || item.value.trim() === "" || !isEnglishLang(item.lang)) continue;
    const sep = parts.length > 0 ? 2 : 0;
    const nextLen = combinedLen + sep + item.value.length;
    if (nextLen > cap) {
      truncated = true;
      parts.push(item.value.slice(0, Math.max(1, cap - combinedLen + 2)));
      break;
    }
    parts.push(item.value);
    combinedLen = nextLen;
  }
  return { description: parts.length === 0 ? null : clip(parts.join("\n\n"), cap), truncated };
}

function extractTextList(list: unknown): { items: string[]; truncated: boolean } {
  if (!Array.isArray(list)) return { items: [], truncated: false };
  let truncated = list.length > TEXT_LIMITS.maxTextScanItems;
  const scan = Math.min(list.length, TEXT_LIMITS.maxTextScanItems);
  const items: string[] = [];
  for (let i = 0; i < scan; i++) {
    const item = list[i];
    if (!isObject(item) || typeof item.value !== "string" || item.value.trim() === "") continue;
    if (!isEnglishLang(item.lang)) {
      truncated = true; // a left-out non-English item means the list is incomplete (S2 panel, 2026-12-21)
      continue;
    }
    if (items.length >= TEXT_LIMITS.maxTextItems) {
      truncated = true;
      break;
    }
    if (item.value.length > TEXT_LIMITS.maxTextItemChars) {
      truncated = true;
      items.push(clip(item.value, TEXT_LIMITS.maxTextItemChars));
    } else {
      items.push(item.value);
    }
  }
  return { items, truncated };
}

/** Extracts capped plain-text CNA fields for `v1/texts.<sha>.json` (U6.11, D-72). Pure; ignores supportingMedia. */
export function extractCnaTexts(cna: unknown): CnaTexts {
  if (!isObject(cna)) return { description: null, solutions: [], workarounds: [], configurations: [], truncated: false };
  const desc = extractDescription(cna.descriptions);
  const sol = extractTextList(cna.solutions);
  const wa = extractTextList(cna.workarounds);
  const cfg = extractTextList(cna.configurations);
  const truncatedFields: string[] = [];
  if (desc.truncated) truncatedFields.push("description");
  if (sol.truncated) truncatedFields.push("solutions");
  if (wa.truncated) truncatedFields.push("workarounds");
  if (cfg.truncated) truncatedFields.push("configurations");
  const base = { description: desc.description, solutions: sol.items, workarounds: wa.items, configurations: cfg.items };
  return truncatedFields.length === 0
    ? { ...base, truncated: false }
    : { ...base, truncated: true, truncated_fields: truncatedFields };
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const badText = (s: string): boolean => s.includes("\u0000") || LONE_SURROGATE.test(s);

function hasBadText(x: unknown): boolean {
  if (typeof x === "string") return badText(x);
  if (Array.isArray(x)) return x.some(hasBadText);
  if (isObject(x)) return Object.entries(x).some(([k, v]) => badText(k) || hasBadText(v));
  return false;
}

// Iterative, so a hostile record cannot overflow the stack here. The record itself is level 1.
function tooDeep(root: unknown, max: number): boolean {
  const stack: [unknown, number][] = [[root, 1]];
  while (stack.length > 0) {
    const [x, level] = stack.pop() as [unknown, number];
    if (x === null || typeof x !== "object") continue;
    if (level > max) return true;
    for (const v of Array.isArray(x) ? x : Object.values(x)) if (v !== null && typeof v === "object") stack.push([v, level + 1]);
  }
  return false;
}

// An ADP container sits at level 4 of the record (record, containers, adp list, container).
const ADP_CONTAINER_LEVEL = 4;

/**
 * Why one ADP container fails, else its `affected` list. Excess depth or bad text would fail the jsonb insert,
 * so the container leaves raw (`remove`); an entry count or shape failure drops only its notes (`notes`).
 */
function adpProblem(c: Json): { remove: string } | { notes: string } | { list: Json[] } {
  if (tooDeep(c, LIMITS.maxDepth - ADP_CONTAINER_LEVEL + 1)) return { remove: `nested deeper than ${LIMITS.maxDepth} levels` };
  if (hasBadText(c)) return { remove: "holds U+0000 or an unpaired surrogate" };
  let list: Json[];
  try {
    list = checkAffected(c.affected, "adp");
  } catch (e) {
    if (e instanceof InvalidRecord) return { notes: e.message };
    throw e;
  }
  if (list.length > LIMITS.maxAffectedEntries) return { notes: `has more than ${LIMITS.maxAffectedEntries} affected entries` };
  return { list };
}

// Bounds on a hostile record with very many ADP containers (real ones hold a few): only the first
// MAX_ADP_CONTAINERS are examined, and at most MAX_ADP_ISSUES of them get their own issue row.
export const MAX_ADP_CONTAINERS = 100;
export const MAX_ADP_ISSUES = 10;

/** The container's providerMetadata.shortName when it is usable, non-blank text, else null. */
function adpShortName(c: Json): string | null {
  const s = isObject(c.providerMetadata) ? c.providerMetadata.shortName : undefined;
  return typeof s === "string" && s.trim() !== "" && !badText(s) ? clip(s, MAX_SHORT_TEXT) : null;
}

/** A copy of v with anything nested past `levels` replaced by a marker, so canonicalJson stays shallow. */
function capDepth(v: unknown, levels: number): unknown {
  if (v === null || typeof v !== "object") return v;
  if (levels <= 0) return "…";
  if (Array.isArray(v)) return v.map((x) => capDepth(x, levels - 1));
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, capDepth(x, levels - 1)]));
}

/**
 * Names a container in an issue row: its shortName and a hash of its sorted-key JSON, never its index. A re-parse
 * of the stored raw (jsonb reorders keys, and the removed containers are gone) gives the same name, and two
 * containers with one shortName get different ones.
 */
async function adpIssueName(c: Json): Promise<string> {
  const sn = adpShortName(c);
  const h = (await sha256(canonicalJson(capDepth(c, LIMITS.maxDepth)))).slice(0, 12);
  return sn === null ? `#${h}` : `${sn} #${h}`;
}

interface KeptAdp {
  container: Json;
  name: string; // the shortName, else adp<index in the stored raw>, so a re-parse of raw gives the same label
  list: Json[]; // [] when only its notes were dropped
}

/**
 * Checks each ADP container on its own (D-47, 2026-12-13): only CNA data decides a verdict, so ADP data must not
 * make the record invalid. A container nested too deep or holding bad text is dropped from the notes and from raw.
 * One over maxAffectedEntries, with a malformed `affected` list, or that would take the kept ADP notes over
 * maxAffectedEntries in all (record order) loses only its notes: it holds no bad text, so it stays in raw as a
 * CVSS and SSVC source. Each gets an issue named by adpIssueName. Rows for kept containers come first: a re-parse
 * of raw sees exactly those again, so it opens no row ingest did not. Past MAX_ADP_ISSUES rows, and for
 * containers past MAX_ADP_CONTAINERS (dropped unexamined), one row with no count stands for the rest.
 */
async function checkAdps(adps: Json[], cveId: string): Promise<{ kept: KeptAdp[]; issues: IssueRow[] }> {
  const kept: KeptAdp[] = [];
  const notesDropped: [Json, string][] = [];
  const removed: [Json, string][] = [];
  let total = 0;
  for (let i = 0; i < Math.min(adps.length, MAX_ADP_CONTAINERS); i++) {
    const c = adps[i];
    const p = adpProblem(c);
    if ("remove" in p) {
      removed.push([c, `dropped, record kept: ${p.remove}`]);
      continue;
    }
    let list: Json[] = [];
    if ("notes" in p) notesDropped.push([c, `notes dropped, container and record kept: ${p.notes}`]);
    else if (total + p.list.length > LIMITS.maxAffectedEntries) {
      notesDropped.push([c, `notes dropped, container and record kept: would take the record's ADP notes over ${LIMITS.maxAffectedEntries}`]);
    } else list = p.list;
    total += list.length;
    kept.push({ container: c, name: adpShortName(c) ?? `adp${kept.length}`, list });
  }
  const issues: IssueRow[] = [];
  const seen = new Set<string>(); // identical containers share one row
  let unlisted = adps.length > MAX_ADP_CONTAINERS;
  for (const [c, what] of [...notesDropped, ...removed]) {
    const row = issue("invalid_record", cveId, "", "", `ADP container ${await adpIssueName(c)} ${what}`);
    if (seen.has(row.raw_value)) continue;
    if (issues.length >= MAX_ADP_ISSUES) {
      unlisted = true;
      break;
    }
    seen.add(row.raw_value);
    issues.push(row);
  }
  if (unlisted) {
    const why = `past ${MAX_ADP_ISSUES} rows or the first ${MAX_ADP_CONTAINERS} containers`;
    issues.push(issue("invalid_record", cveId, "", "", `More ADP containers dropped or without notes, record kept (${why})`));
  }
  return { kept, issues };
}

/** Test seams for parseRecord; the handler passes none, so the real functions run. */
export interface ParseHooks {
  normalizeEntry?: typeof normalizeEntry;
  classifyVendor?: typeof classifyVendor;
}

/** Parses one fetched record for one deltaLog item. */
export async function parseRecord(text: string, item: DeltaItem, catalog: Catalog, hooks: ParseHooks = {}): Promise<ParseOutcome> {
  let date: string | null = null;
  const invalid = (why: string): ParseOutcome => ({
    kind: "invalid",
    issues: [issue("invalid_record", item.cveId, "", "", why)],
    ...(date !== null && Date.parse(date) < Date.parse(item.upstreamAt) && { staleAt: date }),
  });
  if (typeof text !== "string") return invalid("record is not text");
  if (text.length > LIMITS.maxRecordChars) return invalid(`record is longer than ${LIMITS.maxRecordChars} characters`);
  let rec: Json;
  try {
    rec = JSON.parse(text);
  } catch {
    return invalid("record is not JSON");
  }
  if (isObject(rec) && isObject(rec.cveMetadata)) date = normalizeUpstreamAt(rec.cveMetadata.dateUpdated);
  // ADP containers are checked one by one in parseChecked (adpProblem); these checks cover the rest of the record.
  const core = isObject(rec) && isObject(rec.containers) ? { ...rec, containers: { ...rec.containers, adp: undefined } } : rec;
  // A record nested deeper than any real one could parse here and then fail its apply batch.
  if (tooDeep(core, LIMITS.maxDepth)) return invalid(`record is nested deeper than ${LIMITS.maxDepth} levels`);
  try {
    // Postgres jsonb refuses U+0000 and unpaired surrogates in any key or string.
    if (hasBadText(core)) return invalid("record holds U+0000 or an unpaired surrogate");
    return await parseChecked(rec, text, item, catalog, hooks.normalizeEntry ?? normalizeEntry, hooks.classifyVendor ?? classifyVendor);
  } catch (e) {
    if (e instanceof InvalidRecord) return invalid(e.message);
    return invalid(`record could not be parsed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

async function parseChecked(
  rec: Json,
  text: string,
  item: DeltaItem,
  catalog: Catalog,
  normalize: typeof normalizeEntry,
  classify: typeof classifyVendor,
): Promise<ParseOutcome> {
  if (!isObject(rec)) throw new InvalidRecord("record is not a JSON object");
  if (rec.dataType !== "CVE_RECORD") throw new InvalidRecord("record dataType is not CVE_RECORD");
  const meta = rec.cveMetadata;
  if (!isObject(meta)) throw new InvalidRecord("record has no cveMetadata");
  if (meta.cveId !== item.cveId) throw new InvalidRecord("record cveId does not match the deltaLog item");
  if (meta.state !== "PUBLISHED" && meta.state !== "REJECTED") throw new InvalidRecord("record state is neither PUBLISHED nor REJECTED");
  if (!isObject(rec.containers) || !isObject(rec.containers.cna)) throw new InvalidRecord("record has no CNA container");
  const cna = rec.containers.cna;
  // Only CNA data decides a verdict, so the size limit is on the CNA part, not the raw text.
  // Each ADP container is checked on its own (checkAdps): one that fails is dropped, or loses
  // its notes, with an issue, never the record. ADP size is bounded by the hard cap and maxAffectedEntries.
  // Known gap: ADP data still counts toward the whole-text hard cap (maxRecordChars), and
  // an adp value that is not a list of objects still makes the record invalid_record.
  if (JSON.stringify(cna).length > LIMITS.maxCnaChars) throw new InvalidRecord(`record CNA container is longer than ${LIMITS.maxCnaChars} characters`);
  const adps: Json[] = rec.containers.adp === undefined ? [] : rec.containers.adp;
  if (!Array.isArray(adps) || !adps.every(isObject)) throw new InvalidRecord("record adp is not a list of objects");
  const adp = await checkAdps(adps, item.cveId);
  // A container dropped for depth or bad text leaves the stored raw too (it would fail the jsonb insert);
  // raw_sha256 stays the hash of the fetched text.
  const raw = adp.kept.length === adps.length ? rec : { ...rec, containers: { ...rec.containers, adp: adp.kept.map((k) => k.container) } };

  const publishedAt = normalizeUpstreamAt(meta.datePublished);
  const updatedAt = normalizeUpstreamAt(meta.dateUpdated);
  const year = publishedAt ? Number(publishedAt.slice(0, 4)) : Number(item.cveId.slice(4, 8));
  const orgId = typeof meta.assignerOrgId === "string" && UUID.test(meta.assignerOrgId) ? meta.assignerOrgId : null;
  const base = {
    cve_id: item.cveId,
    window: (year < 2024 ? "before_2024" : "since_2024") as RecordRow["window"],
    filed_by: str(meta.assignerShortName, MAX_SHORT_TEXT),
    filed_by_org_id: orgId,
    published_at: publishedAt,
    record_updated_at: updatedAt,
    raw,
    raw_sha256: await sha256(text),
  };
  const noCvss = { cvss_version: null, cvss_score: null, cvss_severity: null, cvss_vector: null, cvss_source: null };

  if (meta.state === "REJECTED") {
    const withdrawnAt = normalizeUpstreamAt(meta.dateRejected) ?? updatedAt;
    if (withdrawnAt === null) throw new InvalidRecord("REJECTED record has no valid dateRejected or dateUpdated");
    const row: RecordRow = {
      ...base,
      state: "withdrawn",
      withdrawn_at: withdrawnAt,
      title: null,
      description: englishText(cna.rejectedReasons, LIMITS.maxDescriptionChars),
      ...noCvss,
      refs: [],
      entries: [],
    };
    return { kind: "record", row, issues: adp.issues, refsDropped: 0 };
  }

  if (!Array.isArray(cna.affected)) throw new InvalidRecord("CNA container has no affected list");
  const cnaList = checkAffected(cna.affected, "cna");
  if (cnaList.length > LIMITS.maxAffectedEntries) {
    throw new InvalidRecord(`record has more than ${LIMITS.maxAffectedEntries} affected entries`);
  }

  // Classify every CNA vendor first (D1, trace option 3): most records are out of
  // scope, and those need no normalisation or entry hashes. The near-miss scan is
  // costly, so each distinct vendor string is classified once per record.
  const seen = new Map<string, VendorClass>();
  const classes = cnaList.map((a) => {
    const vendorRaw: string = a.vendor ?? "";
    let cls = seen.get(vendorRaw);
    if (cls === undefined) {
      cls = classify(vendorRaw, catalog);
      seen.set(vendorRaw, cls);
    }
    return cls;
  });
  // KEV records whose CNA vendor names no catalog vendor (D-13, 2026-12-14). Both paths need the CVE on KEV;
  // no KEV text is read. (1) A kev_attributions row puts the one CNA entry it pins on its listed products, only
  // while the org id and both CNA strings match exactly and every rule from the entry blocks (unspecified or
  // unparsed, not all "unaffected"), so hand data can only ever give unverified. Otherwise the row is inert and
  // an issue says so. (2) The own-filer gate: an empty or "n/a" CNA vendor of a record filed by exactly one
  // catalog vendor's org id takes that vendor; the product comes from the normal alias lookup.
  const onKev = catalog.kevIds?.has(item.cveId) === true;
  const orgIs = (o: string): boolean => orgId !== null && o.toLowerCase() === orgId.toLowerCase();
  const filedByVendorOf = (vendorId: number): boolean | undefined => {
    const own = catalog.vendors.find((cv) => cv.id === vendorId)?.ownFilerOrgIds;
    return own === undefined ? undefined : own.some(orgIs);
  };
  const owners = onKev && orgId !== null ? catalog.vendors.filter((cv) => cv.ownFilerOrgIds.some(orgIs)) : [];
  const gateVendorId = owners.length === 1 ? owners[0].id : null;
  const gated = (a: Json): boolean => gateVendorId !== null && NA.has(String(a.vendor ?? "").trim().toLowerCase());
  // A catalog unverified_overrides row lists this CVE and product (U2.16, 0026).
  const overrideRow = catalog.overrides?.get(item.cveId);
  const overridden = (productId: number | null): boolean => productId !== null && overrideRow?.productIds.has(productId) === true;
  const stale: IssueRow[] = [];
  const staleIssue = (r: CatalogAttribution, why: string): void => {
    const row = issue("unmapped_product", item.cveId, r.cnaVendor, r.cnaProduct, `${STALE_ATTRIBUTION}: ${why}`);
    if (!stale.some((s) => s.raw_value === row.raw_value && s.product_raw === row.product_raw)) stale.push(row);
  };
  const attributed: (EntryRow[] | undefined)[] = [];
  const applied: CatalogAttribution[] = [];
  // Rows are read only for a record on KEV. When an upstream update brings a stored attributed record whose CVE left
  // KEV back through ingest, it is descoped here with no issue; only the worker's re-normalisation writes the
  // "not on KEV" stale issue (renormalize.ts).
  for (const r of onKev ? (catalog.kevAttributions ?? []).filter((x) => x.cveId === item.cveId) : []) {
    if (!orgIs(r.assignerOrgId)) staleIssue(r, "assigner org id");
    // An entry with no vendor key has vendor_raw "" (as stored), so it matches a row with cna_vendor "".
    else if (!cnaList.some((a) => (a.vendor ?? "") === r.cnaVendor)) staleIssue(r, "cna_vendor");
    else if (!cnaList.some((a) => (a.vendor ?? "") === r.cnaVendor && a.product === r.cnaProduct)) staleIssue(r, "cna_product");
    else {
      for (const [i, a] of cnaList.entries()) {
        if (attributed[i] !== undefined || (a.vendor ?? "") !== r.cnaVendor || a.product !== r.cnaProduct) continue;
        const partial = r.productIds.some((p) => catalog.partialListProductIds.includes(p));
        const e = await entryRow(normalize, a, "cna", r.vendorId, r.productIds[0] ?? null, filedByVendorOf(r.vendorId), partial);
        const blocks =
          e.rules.length > 0 &&
          e.rules.every((x) => x.kind === "unspecified" || x.kind === "unparsed") &&
          e.rules.some((x) => x.status !== "unaffected");
        if (!blocks || r.productIds.length === 0) staleIssue(r, "rules parse");
        else {
          // The gate above reads the entry without the override rule; a copy on a listed product carries it (U2.16).
          const eo = r.productIds.some(overridden)
            ? await entryRow(normalize, a, "cna", r.vendorId, r.productIds[0] ?? null, filedByVendorOf(r.vendorId), partial, true)
            : e;
          attributed[i] = r.productIds.map((p) => ({ ...(overridden(p) ? eo : e), product_id: p }));
          if (!applied.includes(r)) applied.push(r);
        }
      }
    }
  }
  // A row pins one CNA entry. Any other entry whose vendor is an NA string or the row's own vendor string, and that
  // neither the gate nor a catalog vendor takes, would be stored with no vendor and no issue (review r5 S1). It
  // raises a stale issue under the row's vendor string instead, so publish_unmapped lists it beside the attributed
  // entries (every device of the vendor unverified on the CVE) and a person sees it.
  for (const r of applied) {
    for (const [i, a] of cnaList.entries()) {
      // Folded like the NA check, so a case or space variant of the row's vendor string is caught too.
      const v: string = (a.vendor ?? "").trim().toLowerCase();
      if (attributed[i] !== undefined || gated(a) || classes[i].kind === "match") continue;
      if (v === r.cnaVendor.trim().toLowerCase() || NA.has(v)) staleIssue({ ...r, cnaProduct: a.product ?? "" }, "a CNA entry the row does not pin");
    }
  }

  if (!classes.some((c) => c.kind === "match") && !attributed.some((x) => x !== undefined) && !cnaList.some(gated)) {
    // Out of scope: the only issues are near misses, in entry order, as before, then stale attribution rows.
    // Nothing of the record is stored, so a dropped ADP container raises no issue.
    const issues = cnaList.flatMap((a, i) => {
      const cls = classes[i];
      return cls.kind === "near_miss" ? [issue("vendor_near_miss", item.cveId, a.vendor ?? "", a.product ?? "", cls.pattern)] : [];
    });
    issues.push(...stale);
    const descoped = { cve_id: item.cveId, date_updated: updatedAt ?? item.upstreamAt, raw_sha256: base.raw_sha256 };
    return { kind: "out_of_scope", issues, descoped, ...(updatedAt === null && { dateMissing: true as const }) };
  }

  const issues: IssueRow[] = [...stale];
  const entries: EntryRow[] = [];
  for (const [i, a] of cnaList.entries()) {
    const vendorRaw: string = a.vendor ?? "";
    const productRaw: string = a.product ?? "";
    const copies = attributed[i];
    if (copies !== undefined) {
      // One entry per attributed product; its unparsed rules are reported once.
      entries.push(...copies);
      for (const r of copies[0].rules) {
        if (r.kind !== "unparsed" || r.parser === OVERRIDE_PARSER) continue;
        issues.push(issue("unparsed_version", item.cveId, vendorRaw, productRaw, [r.raw.version, r.raw.upper].filter((x) => x !== undefined).join(" .. ")));
      }
      continue;
    }
    const cls: VendorClass = gated(a) ? { kind: "match", vendorId: gateVendorId as number } : classes[i];
    let vendorId: number | null = null;
    let productId: number | null = null;
    if (cls.kind === "near_miss") {
      issues.push(issue("vendor_near_miss", item.cveId, vendorRaw, productRaw, cls.pattern));
    } else if (cls.kind === "match") {
      vendorId = cls.vendorId;
      const p = productRaw.trim().toLowerCase();
      const alias = catalog.aliases.find((al) => al.vendorId === cls.vendorId && al.productString.trim().toLowerCase() === p);
      if (alias) {
        productId = alias.outOfScope ? null : alias.productId;
      } else {
        const multi = (catalog.multiProductAliases ?? []).find(
          (m) => m.vendorId === cls.vendorId && m.cnaProduct.trim().toLowerCase() === p,
        );
        if (multi) {
          const ownM = catalog.vendors.find((cv) => cv.id === cls.vendorId)?.ownFilerOrgIds;
          const filedByVendorM = ownM === undefined ? undefined : orgId !== null && ownM.some((o) => o.toLowerCase() === orgId.toLowerCase());
          const partialM = multi.productIds.some((pid) => catalog.partialListProductIds.includes(pid));
          const baseRow = await entryRow(normalize, a, "cna", cls.vendorId, null, filedByVendorM, partialM, false);
          const prof = profileFor(vendorRaw);
          // Condition 3 (conservative gate): every rule must be unspecified, unparsed, or an exact that
          // BOTH exceeds MAX_VERSION (64) AND returns true from unreadExact(value, profileFor(vendor)),
          // and not all rules may be unaffected (D-13/D-47).
          const gateOk =
            multi.productIds.length >= 2 &&
            baseRow.rules.length > 0 &&
            baseRow.rules.some((r) => r.status !== "unaffected") &&
            baseRow.rules.every(
              (r) =>
                r.kind === "unspecified" ||
                r.kind === "unparsed" ||
                (r.kind === "exact" && r.value !== undefined && r.value.length > MAX_VERSION && unreadExact(r.value, prof)),
            );
          if (gateOk) {
            const ovRow = multi.productIds.some(overridden)
              ? await entryRow(normalize, a, "cna", cls.vendorId, null, filedByVendorM, partialM, true)
              : baseRow;
            const copies = multi.productIds.map((pid) => ({ ...(overridden(pid) ? ovRow : baseRow), product_id: pid }));
            entries.push(...copies);
            for (const r of copies[0].rules) {
              if (r.kind !== "unparsed" || r.parser === OVERRIDE_PARSER) continue;
              const value = [r.raw.version, r.raw.upper].filter((x) => x !== undefined).join(" .. ");
              issues.push(issue("unparsed_version", item.cveId, vendorRaw, productRaw, value));
            }
            continue;
          }
          // Gate failed: row is inert; emit single unmapped entry and one INERT_MULTI_ALIAS issue.
          issues.push(issue("unmapped_product", item.cveId, vendorRaw, productRaw, `${INERT_MULTI_ALIAS}: gate not met`));
          for (const r of baseRow.rules) {
            if (r.kind !== "unparsed" || r.parser === OVERRIDE_PARSER) continue;
            const value = [r.raw.version, r.raw.upper].filter((x) => x !== undefined).join(" .. ");
            issues.push(issue("unparsed_version", item.cveId, vendorRaw, productRaw, value));
          }
          entries.push(baseRow);
          continue;
        }
        issues.push(issue("unmapped_product", item.cveId, vendorRaw, productRaw, ""));
      }
    }
    const own = vendorId === null ? undefined : catalog.vendors.find((cv) => cv.id === vendorId)?.ownFilerOrgIds;
    const filedByVendor = own === undefined ? undefined : orgId !== null && own.some((o) => o.toLowerCase() === orgId.toLowerCase());
    const partialList = productId !== null && catalog.partialListProductIds.includes(productId);
    const row = await entryRow(normalize, a, "cna", vendorId, productId, filedByVendor, partialList, overridden(productId));
    if (vendorId !== null) {
      for (const r of row.rules) {
        if (r.kind !== "unparsed" || r.parser === OVERRIDE_PARSER) continue;
        const value = [r.raw.version, r.raw.upper].filter((x) => x !== undefined).join(" .. ");
        issues.push(issue("unparsed_version", item.cveId, vendorRaw, productRaw, value));
      }
    }
    entries.push(row);
  }

  // Override reach (rule 6, D-47 2026-12-21): when some CNA entry built above (a vendor match, the gate or
  // an attributed copy) carries the row's vendor id, each listed product with no CNA entry on the CVE gets one
  // override-only entry. Built here, never through normalize, so it holds only the override rule: every version is
  // unverified and every safe-version train unparsed. It copies no CNA string and hashes no CNA text.
  if (overrideRow !== undefined && entries.some((e) => e.container === "cna" && e.vendor_id === overrideRow.vendorId)) {
    const listed = [...overrideRow.productIds].filter((p) => !entries.some((e) => e.container === "cna" && e.product_id === p));
    for (const p of listed) entries.push(await overrideOnlyEntry(overrideRow.vendorId, p));
  }

  // Kept ADP entries are stored as notes only: no vendor or product match, no issues.
  for (const k of adp.kept) {
    for (const a of k.list) entries.push(await entryRow(normalize, a, k.name, null, null));
  }
  for (const x of adp.issues) issues.push(x);

  // CVSS from the CNA, else from the first kept ADP container that has one.
  const cnaCvss = cvssOf(cna.metrics);
  let cvss = cnaCvss ? { ...cnaCvss, cvss_source: "cna" } : null;
  for (let i = 0; cvss === null && i < adp.kept.length; i++) {
    const c = cvssOf(adp.kept[i].container.metrics);
    if (c) cvss = { ...c, cvss_source: adp.kept[i].name };
  }
  const { kept, dropped } = filterRefs(cna.references);
  const row: RecordRow = {
    ...base,
    state: "published",
    withdrawn_at: null,
    title: str(cna.title, LIMITS.maxTitleChars),
    description: englishText(cna.descriptions, LIMITS.maxDescriptionChars),
    ...noCvss,
    ...(cvss ?? {}),
    refs: kept,
    entries,
  };
  return { kind: "record", row, issues, refsDropped: dropped };
}
