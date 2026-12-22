// U3.5 publish handlers (ARCHITECTURE 3.5, 4.1, 4.2; D-47, D-50, D-53, D-54). Pure logic: the database and
// Storage are injected (PublishDb, PublishStorage), so it runs in Deno tests and under Node (tsx) with fakes.
// Runtime-neutral: no npm:/jsr: imports and no Deno globals.
//
// One file per job (D-53), so each invocation stays inside the CPU limit:
//   publish_vendor {vendor}          the vendor file; stamps publish_log; queues safe-versions per product, catalog, signals.
//                                    A vendor in VENDOR_PARTS instead queues one publish_vendor_part per part (U3.12)
//   publish_vendor_part {vendor, part}  part n of the vendor's N part files (kind vendor-part); stamps and queues as above
//   publish_signals {}               the signals file
//   publish_catalog {}               the catalog file
//   publish_safe_versions {product}  one buildSafeVersionTable call; stores the rows; writes the safe-versions file
//   publish_texts {}                 the site-only CVE texts file (v1/texts.<sha16>.json; U6.11, D-53)
//   publish_index {}                 v1/index.json, always last, naming the newest file of each (kind, name); none
//                                    until catalog, signals and safe-versions are each current
//   collect_old_files {}             deletes data files no live or recent index names
// A data job that writes a new file queues publish_index. A data file is written only when its bytes change; it
// is content-addressed (v1/<kind>.<sha16>.json), immutable, never overwritten, and carries no generated_at, so
// the same data gives the same bytes whatever the clock or the database's row order.
import { isValidCvssMetric, pickContainerCvss } from "../../../packages/display/src/cvss.ts";
import { profileFor } from "../../../packages/matcher/src/profiles.ts";
import {
  buildSafeVersionTable,
  type SafeVersionInput,
  type SafeVersionRow,
} from "../../../packages/matcher/src/safe-versions.ts";
import type { NormalizedEntry, Rule } from "../../../packages/matcher/src/types.ts";
import { RULES_FORMAT } from "../../../packages/matcher/src/version.ts";
import { extractCnaTexts, isOverrideOnly, type Ref } from "../ingest-cves/parse.ts";
import type { Handler, Job, RunLock } from "./loop.ts";

// ------------------------------------------------------------------ contract types

export interface PutOptions {
  contentType: string;
  cacheControl: string;
  upsert: boolean;
}

export interface StoredObject {
  path: string;
  created_at: string;
}

export interface PublishStorage {
  put(path: string, body: Uint8Array, opts: PutOptions): Promise<void>;
  list(prefix: string): Promise<StoredObject[]>; // every object under prefix, at any depth
  remove(paths: string[]): Promise<void>;
}

/** One published data file, as index.json lists it (ARCHITECTURE 4.1). */
export interface FileRef {
  kind: string;
  name: string;
  path: string;
  sha256: string;
  bytes: number;
  /** A vendor-part file's part count N (0025 ops.publish_files.parts); null or absent for every other kind. */
  parts?: number | null;
}

export interface IndexRecord {
  seq: number;
  at: string;
  paths: string[];
}

export interface StoredCve {
  cve_id: string;
  state: "published" | "withdrawn";
  withdrawn_at: string | null;
  title: string | null;
  published_at: string | null;
  record_updated_at: string | null;
  filed_by: string | null;
  filed_by_org_id: string | null;
  cvss_version: string | null;
  cvss_score: number | null;
  cvss_severity: string | null;
  cvss_vector: string | null;
  cvss_source: string | null;
  refs: Ref[];
  raw: unknown; // the CVE JSON 5 record; only its containers' metrics are read (D-54)
}

export interface StoredEntry {
  id: number;
  cve_id: string;
  container: string;
  vendor_raw: string;
  product_raw: string;
  vendor_id: number | null;
  product_id: number | null;
  default_status: "affected" | "unaffected" | "unknown";
  platforms: string[];
  rules: Rule[];
  has_unparsed: boolean;
  exact_only: boolean;
}

export interface VendorSource {
  vendor: { id: number; slug: string; own_filer_org_ids: string[] };
  products: { id: number; slug: string; retired: boolean }[];
  records: StoredCve[]; // withdrawn ones included (D-47: never dropped)
  entries: StoredEntry[]; // every affected_entries row of those records, any container
  unmapped: { product_raw: string; cve_id: string }[]; // open unmapped_product issues of this vendor (D-13)
  log_ids: number[]; // unstamped publish_log rows of those records, read with them (stamped after the upload)
}

export interface SignalRow {
  cve_id: string;
  kev_added: string | null;
  kev_due: string | null;
  kev_ransomware: boolean | null;
  epss: number | null;
  epss_percentile: number | null;
  epss_date: string | null;
  ssvc_exploitation: string | null;
  ssvc_automatable: string | null;
  ssvc_technical_impact: string | null;
}

export interface TextSourceRow {
  cve_id: string;
  cna: unknown;
}

/** A catalog lifecycle row (D-67; products.trains, 0020). Display only, never a verdict input. */
export interface TrainRow {
  train: string;
  eol_date: string | null;
  status: string;
  source_url: string | null;
  as_of: string;
}

/** A safe-versions row's `eol` (safe-versions 1.1): the train's catalog row without its key. */
export interface Eol {
  status: string;
  eol_date: string | null;
  source_url: string | null;
  as_of: string;
}

/** A safe-versions row as stored and published: the matcher's row, plus `eol` when a catalog row applies. */
export type PublishedSafeVersionRow = SafeVersionRow & { eol?: Eol };

// The U3.11 fields (0023) are null, or absent from an older source, when not recorded.
export interface CatalogSource {
  vendors: {
    slug: string;
    name: string;
    profile: string;
    hosts?: string[] | null;
    hardware_eol_url?: string | null;
    products: {
      slug: string;
      name: string;
      kind: string | null;
      version_pattern: string | null;
      version_hint?: string;
      platforms: string[];
      aliases: { source: string; vendor: string; product: string }[];
      trains?: TrainRow[] | null;
      upgrade_url?: string | null;
    }[];
    out_of_scope: { source: string; vendor: string; product: string; reason: string }[];
  }[];
}

export interface SafeVersionSource {
  product: { slug: string; vendor: string; version_pattern: string | null };
  cves: { cve_id: string; state: "published" | "withdrawn"; entries: StoredEntry[] }[];
  unmapped_count: number;
  known_trains: string[];
  as_of: string;
  trains?: TrainRow[] | null; // the product's catalog lifecycle rows (0023)
}

export interface PublishDb {
  /** The records of part `part` of `parts` (0025 publish_vendor_source); the defaults give every record. */
  loadVendor(slug: string, part?: number, parts?: number): Promise<VendorSource | null>;
  loadSignals(): Promise<SignalRow[]>;
  loadTexts(): Promise<TextSourceRow[]>;
  loadCatalog(): Promise<CatalogSource>;
  loadSafeVersionSource(product: string): Promise<SafeVersionSource | null>;
  saveSafeVersionRows(product: string, rows: PublishedSafeVersionRow[]): Promise<void>;
  loadSafeVersionRows(): Promise<PublishedSafeVersionRow[]>;
  currentFiles(): Promise<FileRef[]>;
  /** Compare-and-set: fails when the current sha is neither expectedSha256 (null: none) nor f's own (review r3). */
  setCurrentFile(f: FileRef, expectedSha256: string | null): Promise<void>;
  nextSeq(): Promise<number>;
  recordIndex(r: IndexRecord): Promise<void>;
  liveIndex(): Promise<IndexRecord | null>;
  indexesSince(cutoff: string): Promise<IndexRecord[]>;
  ingestStatus(): Promise<{ last_ingest_at: string; ingest_lag_minutes: number }>;
  stampPublished(logIds: number[], at: string): Promise<number>;
  queue(kind: string, payload: Record<string, unknown>, dedupKey: string): Promise<void>;
}

export interface PublishDeps {
  storage: PublishStorage;
  db: PublishDb;
  now: () => Date;
  latestCliVersion: string;
  buildSafeVersionTable?: (input: SafeVersionInput) => SafeVersionRow[];
  /** Where a size warning goes; default console.warn (the function logs). */
  warn?: (message: string) => void;
  /** The vendors published as part sets, and N for each; default VENDOR_PARTS (tests inject others). */
  vendorParts?: Readonly<Record<string, number>>;
}

// ------------------------------------------------------------------ constants

/**
 * Whether the worker registers the publish handlers (index.ts, registeredPublishHandlers). It was false until U3.7
 * released the held publish jobs, so a routine worker deploy claimed no publish kind before then (review r1).
 */
export const PUBLISH_RELEASED = true;

export const PUBLISH_KINDS: readonly string[] = [
  "publish_vendor",
  "publish_vendor_part",
  "publish_signals",
  "publish_catalog",
  "publish_safe_versions",
  "publish_texts",
  "publish_index",
  "collect_old_files",
];

/**
 * Kinds after which a worker run claims nothing more (index.ts stopAfter): one product's safe-version table, one
 * large vendor file (or vendor part), or the full texts file can take most of the 2 s CPU limit on its own.
 */
export const HEAVY_KINDS: readonly string[] = ["publish_vendor", "publish_vendor_part", "publish_safe_versions", "publish_texts"];
/**
 * Kinds a run claims only when no other handled kind is pending (index.ts claimLast). A vendor publish queues one
 * safe-versions job per product (cisco has 29) and a run handles one, so in queue order they would hold the index
 * and every vendor job queued after them for about a minute each, against D-11's 60-minute p95 (review r2).
 */
export const CLAIM_LAST_KINDS: readonly string[] = ["publish_safe_versions"];
/**
 * Kinds a run claims ahead of every other kind (index.ts claimFirst). During a re-normalisation drain the vendor
 * files are published from the new rules, not the old ones (U3.7, nit 1012); signals and the index also wait until
 * the drain ends (about 50 jobs a minute).
 */
export const CLAIM_FIRST_KINDS: readonly string[] = ["renormalize_cve"];
/**
 * The publish lock's time to live (0022 ops.publish_lock): longer than the 400 s Pro wall clock of the run that
 * holds it and at least the job lease (loop.ts LEASE_SECONDS, 420), so a live run never loses it. A crashed run's
 * lock is taken over once the TTL passes, 450 s after it was taken. The lock is never renewed, so this holds only while
 * the platform stops a run before the TTL, which the Pro wall clock does. Invariant: lease > wall clock, lock TTL >=
 * lease; the 0022 RPC accepts 1 to 3600 s.
 */
export const PUBLISH_LOCK_TTL_SECONDS = 450;

export const DATA_CACHE_CONTROL = "public, max-age=31536000, immutable";
export const INDEX_CACHE_CONTROL = "public, max-age=60";
export const SCHEMA_VERSION = "1.0";
/** texts 1.0 (U6.11, D-53): site-only plain-text CNA fields. */
export const TEXTS_SCHEMA_VERSION = "1.0";
/** catalog 1.1 and safe-versions 1.1 add the end-of-life fields (U3.11, D-67); signals stays 1.0. */
export const CATALOG_SCHEMA_VERSION = "1.1";
export const SAFE_VERSIONS_SCHEMA_VERSION = "1.1";
/** vendor-part 1.0 (U3.12): the vendor 1.1 body (vendorFileBody) plus `part {n, of}`. index 1.1 adds `vendor`, `part`, `parts` to part entries. */
export const VENDOR_PART_SCHEMA_VERSION = "1.0";
export const INDEX_SCHEMA_VERSION = "1.1";
/**
 * Vendors published as N part files instead of one vendor file (D-53, 2026-12-16; U3.12), by CVE number:
 * ops.vendor_part (0025) decides a CVE's part, nowhere else. N is 2 to 64. Raising N leaves the vendor unlisted
 * until every new part is written (docs/ops/publish-release.md).
 */
export const VENDOR_PARTS: Readonly<Record<string, number>> = { cisco: 8 };
/** vendor 1.1 adds cvss_cna_invalid / cvss_adp_invalid (nit #169 U4.18 r1). */
export const VENDOR_SCHEMA_VERSION = "1.1";
export const COVERAGE = { since: "2024-01-01", plus_kev: true };
export const ATTRIBUTION =
  "CVE data from the CVE Program (cve.org); KEV from CISA; EPSS from FIRST (first.org/epss); SSVC from CISA ADP Vulnrichment.";
export const INDEX_PATH = "v1/index.json";
/** 70% of the bucket's 10 MiB file_size_limit (0018): a data file past it logs a warning, never a failure. */
export const SIZE_WARN_BYTES = Math.floor(0.7 * 10 * 1024 * 1024);
/** Data files published under v1/ (ARCHITECTURE 4.1); collect_old_files deletes nothing else. */
export const DATA_PATH =
  /^v1\/(vendors\/[a-z0-9-]+|vendor-parts\/[a-z0-9-]+\.p[1-9][0-9]?|catalog|signals|safe-versions|texts)\.[0-9a-f]{16}\.json$/;
/** A vendor-part file's name, <slug>.p<n> (0025 ops.publish_files). */
const PART_NAME = /^([a-z0-9-]+)\.p([1-9][0-9]?)$/;
/** The kinds every index names exactly once (ARCHITECTURE 4.1); publish_index waits until each is current. */
const SINGLE_KINDS = ["catalog", "signals", "safe-versions"];
const KEEP_MS = 7 * 86_400_000;
const SLUG = /^[a-z0-9-]+$/;
const CONTENT_TYPE = "application/json";

// ------------------------------------------------------------------ helpers

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const enc = new TextEncoder();

async function sha256Hex(b: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", b as unknown as ArrayBuffer);
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function slugPayload(job: Job, key: string): string {
  const p = job.payload;
  const v = isObj(p) ? p[key] : undefined;
  if (typeof v !== "string" || !SLUG.test(v)) throw new Error(`${job.kind} payload must be {${key}: <slug>}`);
  return v;
}

// CVE ids in numeric order (year, then number), so CVE-2026-9999 sorts before CVE-2026-10000.
function cmpCve(a: string, b: string): number {
  const pa = a.split("-");
  const pb = b.split("-");
  return Number(pa[1]) - Number(pb[1]) || Number(pa[2]) - Number(pb[2]) || (a < b ? -1 : a > b ? 1 : 0);
}
const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
// Dotted names with numeric parts compared as numbers ("7.10" after "7.9").
function cmpDotted(a: string, b: string): number {
  const pa = a.split(".");
  const pb = b.split(".");
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? "";
    const y = pb[i] ?? "";
    const c = /^\d+$/.test(x) && /^\d+$/.test(y) ? Number(x) - Number(y) : cmpStr(x, y);
    if (c !== 0) return c;
  }
  return 0;
}

const KIND_ORDER = ["catalog", "vendor", "vendor-part", "signals", "safe-versions", "texts"];
// vendor-part files by vendor, then part number as a number (p2 before p10).
function cmpFile(a: FileRef, b: FileRef): number {
  const ka = KIND_ORDER.indexOf(a.kind);
  const kb = KIND_ORDER.indexOf(b.kind);
  const c = (ka === -1 ? 99 : ka) - (kb === -1 ? 99 : kb) || cmpStr(a.kind, b.kind);
  if (c !== 0) return c;
  const pa = a.kind === "vendor-part" ? PART_NAME.exec(a.name) : null;
  const pb = b.kind === "vendor-part" ? PART_NAME.exec(b.name) : null;
  if (pa && pb) return cmpStr(pa[1], pb[1]) || Number(pa[2]) - Number(pb[2]);
  return cmpStr(a.name, b.name);
}

const METRIC_KEY: Record<string, string> = { "3.1": "cvssV3_1", "3.0": "cvssV3_0", "4.0": "cvssV4_0", "2.0": "cvssV2_0" };

// { score, version, vector } from a container's metrics: P1's version pick (packages/display cvss.ts), then the
// first metric of that version that P1's isValidCvssMetric accepts (a 0..10 number score and a vector that parses
// for that version), so a malformed first metric does not hide a valid later one (U3.7, nit 1061). When none of
// that version is valid, the first one schema 1.0 can hold (finite 0..10 score, non-empty vector) is published as
// filed, so the CLI marks the CVE's signals invalid rather than ranking it as having no CVSS. "invalid" when none
// of that version can be held (published as cvss_<container>_invalid: true, vendor 1.1, never a schema-invalid
// object); undefined when the container has no metric.
function cvssOf(metrics: unknown): { score: number; version: string; vector: string } | "invalid" | undefined {
  const picked = pickContainerCvss(metrics);
  if (!picked || !Array.isArray(metrics)) return undefined;
  const key = METRIC_KEY[picked.version];
  let holdable: { score: number; version: string; vector: string } | undefined;
  for (const m of metrics) {
    if (!isObj(m) || !isObj(m[key])) continue;
    // P1's pick over this one metric reads it as P1 does (av and pr from the parsed vector).
    const one = pickContainerCvss([{ [key]: m[key] }]);
    if (!one) continue;
    const out = { score: one.score, version: one.version, vector: one.vector };
    if (isValidCvssMetric(one)) return out;
    if (!holdable && Number.isFinite(out.score) && out.score >= 0 && out.score <= 10 && out.vector !== "") holdable = out;
  }
  return holdable ?? "invalid";
}

function containerMetrics(raw: unknown): { cna: unknown; adp: unknown } {
  const containers = isObj(raw) && isObj(raw.containers) ? raw.containers : {};
  const cna = isObj(containers.cna) ? containers.cna.metrics : undefined;
  const adpList = Array.isArray(containers.adp) ? containers.adp : [];
  const cisa = adpList.find((a) => isObj(a) && isObj(a.providerMetadata) && a.providerMetadata.shortName === "CISA-ADP");
  return { cna, adp: isObj(cisa) ? cisa.metrics : undefined };
}

// ------------------------------------------------------------------ file bodies

export function vendorFileBody(src: VendorSource): Obj {
  const vendorId = src.vendor.id;
  const own = new Set(src.vendor.own_filer_org_ids.map((s) => s.toLowerCase()));
  const slugOf = new Map(src.products.map((p) => [p.id, p.slug]));
  const byCve = new Map<string, StoredEntry[]>();
  for (const e of [...src.entries].sort((a, b) => a.id - b.id)) {
    const list = byCve.get(e.cve_id) ?? [];
    list.push(e);
    byCve.set(e.cve_id, list);
  }

  const cves = [...src.records]
    .sort((a, b) => cmpCve(a.cve_id, b.cve_id))
    .map((r): Obj => {
      const withdrawn = r.state === "withdrawn";
      const es = withdrawn ? [] : (byCve.get(r.cve_id) ?? []);
      const entries = es
        .filter((e) => e.container === "cna" && e.vendor_id === vendorId && e.product_id !== null)
        .map((e) => {
          const product = slugOf.get(e.product_id as number);
          // Never a silent drop: an entry whose product this vendor does not hold fails the job.
          if (product === undefined) throw new Error(`${r.cve_id}: entry ${e.id} names product ${e.product_id}, not a ${src.vendor.slug} product`);
          return {
            product,
            default_status: e.default_status,
            platforms: e.platforms ?? [],
            rules: e.rules,
            has_unparsed: e.has_unparsed,
            exact_only: e.exact_only,
          };
        });
      // Ingest stores ADP entries with no vendor id (notes only, never matched), so an ADP entry belongs to this
      // file when its vendor string is one this record's CNA entries for the vendor use (as publish_unmapped
      // decides an issue's vendor), compared trimmed and without case (review r2). scripts/schema-samples.ts
      // adpNotesFor copies this filter for the contract samples: change both together. An override-only entry
      // (D-47, 2026-12-21) has vendor_raw "" and names no CNA vendor string, so it credits no ADP entry.
      const key = (s: string) => s.trim().toLowerCase();
      const vendorRaws = new Set(es.filter((e) => e.container === "cna" && e.vendor_id === vendorId && !isOverrideOnly(e)).map((e) => key(e.vendor_raw)));
      const adpNotes = es
        .filter((e) => e.container !== "cna" && vendorRaws.has(key(e.vendor_raw)))
        .map((e) => ({ container: e.container, vendor_raw: e.vendor_raw, product_raw: e.product_raw, default_status: e.default_status, rules: e.rules }));
      // A withdrawn record's raw is the REJECTED record (0007), which has no metrics; its stored single CVSS set is
      // from before the withdrawal, so neither view is published (review r2).
      const m = containerMetrics(r.raw);
      const cvssCna = withdrawn ? undefined : cvssOf(m.cna);
      const cvssAdp = withdrawn ? undefined : cvssOf(m.adp);
      return {
        id: r.cve_id,
        state: r.state,
        ...(withdrawn ? { withdrawn_at: r.withdrawn_at } : {}),
        title: r.title,
        published_at: r.published_at,
        updated_at: r.record_updated_at,
        filed_by: r.filed_by,
        filed_by_vendor: r.filed_by_org_id !== null && own.has(r.filed_by_org_id.toLowerCase()),
        cvss_version: withdrawn ? null : r.cvss_version,
        cvss_score: withdrawn ? null : r.cvss_score,
        cvss_severity: withdrawn ? null : r.cvss_severity,
        cvss_vector: withdrawn ? null : r.cvss_vector,
        cvss_source: withdrawn ? null : r.cvss_source,
        ...(cvssCna === "invalid" ? { cvss_cna_invalid: true } : cvssCna ? { cvss_cna: cvssCna } : {}),
        ...(cvssAdp === "invalid" ? { cvss_adp_invalid: true } : cvssAdp ? { cvss_adp: cvssAdp } : {}),
        references: (r.refs ?? []).map((x) => ({
          url: x.url,
          ...(x.name !== undefined ? { name: x.name } : {}),
          ...(x.tags !== undefined ? { tags: x.tags } : {}),
        })),
        entries,
        adp_notes: adpNotes,
      };
    });

  const unmapped = new Map<string, Set<string>>();
  for (const u of src.unmapped) unmapped.set(u.product_raw, (unmapped.get(u.product_raw) ?? new Set()).add(u.cve_id));
  return {
    schema_version: VENDOR_SCHEMA_VERSION,
    vendor: src.vendor.slug,
    coverage: COVERAGE,
    cves,
    unmapped_products: [...unmapped.keys()].sort(cmpStr).map((p) => ({
      product_raw: p,
      cves: [...(unmapped.get(p) as Set<string>)].sort(cmpCve),
    })),
  };
}

export function signalsFileBody(rows: SignalRow[]): Obj {
  const cves = [...rows]
    .sort((a, b) => cmpCve(a.cve_id, b.cve_id))
    .map((s) => {
      const ssvc = [s.ssvc_exploitation, s.ssvc_automatable, s.ssvc_technical_impact].some((x) => x !== null);
      return {
        id: s.cve_id,
        ...(s.kev_added !== null ? { kev: { date_added: s.kev_added, due_date: s.kev_due, ransomware: s.kev_ransomware } } : {}),
        ...(s.epss !== null && s.epss_percentile !== null && s.epss_date !== null
          ? { epss: { score: s.epss, percentile: s.epss_percentile, date: s.epss_date } }
          : {}),
        ...(ssvc
          ? { ssvc: { exploitation: s.ssvc_exploitation, automatable: s.ssvc_automatable, technical_impact: s.ssvc_technical_impact } }
          : {}),
      };
    });
  return { schema_version: SCHEMA_VERSION, coverage: COVERAGE, cves };
}

// A lifecycle row with exactly its five keys in a fixed order (jsonb reorders keys). A row the catalog 1.1 schema
// would refuse fails the job, so no schema-invalid file is published; the catalog lint checks the values.
function trainRow(r: unknown, where: string): TrainRow {
  const strOrNull = (x: unknown) => x === null || typeof x === "string";
  if (!isObj(r) || typeof r.train !== "string" || typeof r.status !== "string" || typeof r.as_of !== "string" ||
      !strOrNull(r.eol_date) || !strOrNull(r.source_url)) {
    throw new Error(`${where}: malformed train row ${JSON.stringify(r)}`);
  }
  return { train: r.train, eol_date: r.eol_date as string | null, status: r.status, source_url: r.source_url as string | null, as_of: r.as_of };
}

/**
 * Each row plus `eol` from the product's catalog row for its train, else from the product's "*" row (it applies to
 * every train); no key when neither exists, which a reader shows as unknown. Never changes any other field (D-67).
 */
export function withEol(rows: SafeVersionRow[], trains: TrainRow[] | null | undefined): PublishedSafeVersionRow[] {
  const list = Array.isArray(trains) ? trains : [];
  return rows.map((r) => {
    const t = list.find((x) => x.train === r.train) ?? list.find((x) => x.train === "*");
    return t ? { ...r, eol: { status: t.status, eol_date: t.eol_date, source_url: t.source_url, as_of: t.as_of } } : { ...r };
  });
}

export function catalogFileBody(src: CatalogSource): Obj {
  const alias = (a: { source: string; vendor: string; product: string }) => ({ source: a.source, vendor: a.vendor, product: a.product });
  const cmpAlias = (a: { source: string; vendor: string; product: string }, b: typeof a) =>
    cmpStr(a.source, b.source) || cmpStr(a.vendor, b.vendor) || cmpStr(a.product, b.product);
  return {
    schema_version: CATALOG_SCHEMA_VERSION,
    coverage: COVERAGE,
    vendors: [...src.vendors]
      .sort((a, b) => cmpStr(a.slug, b.slug))
      .map((v) => ({
        slug: v.slug,
        name: v.name,
        profile: v.profile,
        // An empty array means "not recorded" too (0020); publish one spelling, null (review r2).
        hosts: Array.isArray(v.hosts) && v.hosts.length > 0 ? [...v.hosts] : null,
        hardware_eol_url: v.hardware_eol_url ?? null,
        products: [...v.products]
          .sort((a, b) => cmpStr(a.slug, b.slug))
          .map((p) => ({
            slug: p.slug,
            name: p.name,
            kind: p.kind,
            version_pattern: p.version_pattern,
            ...(typeof p.version_hint === "string" ? { version_hint: p.version_hint } : {}),
            platforms: [...p.platforms],
            aliases: [...p.aliases].sort(cmpAlias).map(alias),
            trains: Array.isArray(p.trains) && p.trains.length > 0 ? p.trains.map((r) => trainRow(r, `${v.slug}/${p.slug}`)) : null,
            upgrade_url: p.upgrade_url ?? null,
          })),
        out_of_scope: [...v.out_of_scope].sort(cmpAlias).map((a) => ({ ...alias(a), reason: a.reason })),
      })),
  };
}

// Rows with the key order buildSafeVersionTable gives, whatever order the database stored the keys in.
export function safeVersionsFileBody(rows: PublishedSafeVersionRow[]): Obj {
  return {
    schema_version: SAFE_VERSIONS_SCHEMA_VERSION,
    coverage: COVERAGE,
    rows: [...rows]
      .sort((a, b) => cmpStr(a.product, b.product) || cmpDotted(a.train, b.train))
      .map((r) => ({
        product: r.product,
        train: r.train,
        lowest_clear: r.lowest_clear,
        lowest_clear_kind: r.lowest_clear_kind,
        status: r.status,
        cves: r.cves,
        not_listed: r.not_listed,
        as_of: r.as_of,
        coverage: { since: r.coverage.since, plus_kev: r.coverage.plus_kev },
        ...(r.eol ? { eol: { status: r.eol.status, eol_date: r.eol.eol_date, source_url: r.eol.source_url, as_of: r.eol.as_of } } : {}),
      })),
  };
}

/**
 * Page through publish_texts_source (0029) by cve_id keyset so no single RPC exceeds PostgREST's 8 s statement timeout.
 * Guards against non-array responses and non-advancing cursors.
 */
export const TEXTS_PAGE_SIZE = 500;

export async function loadAllTexts(
  fetchPage: (after: string | undefined, limit: number) => Promise<TextSourceRow[]>,
  pageSize = TEXTS_PAGE_SIZE,
): Promise<TextSourceRow[]> {
  if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 5000) {
    throw new Error(`loadAllTexts: pageSize must be an integer from 1 to 5000, got ${pageSize}`);
  }
  const out: TextSourceRow[] = [];
  let after: string | undefined;
  for (;;) {
    const page = await fetchPage(after, pageSize);
    if (!Array.isArray(page)) throw new Error("publish_texts_source returned a non-array");
    for (const row of page) {
      if (typeof row?.cve_id !== "string" || (after !== undefined && row.cve_id <= after)) {
        throw new Error(`publish_texts_source cursor did not advance (after=${after ?? "null"}, got=${String(row?.cve_id)})`);
      }
      after = row.cve_id;
    }
    out.push(...page);
    if (page.length < pageSize) break;
  }
  return out;
}

export function textsFileBody(rows: TextSourceRow[]): Obj {
  const cves = [...rows]
    .sort((a, b) => cmpCve(a.cve_id, b.cve_id))
    .map((r) => ({ id: r.cve_id, ...extractCnaTexts(r.cna) }));
  return { schema_version: TEXTS_SCHEMA_VERSION, coverage: COVERAGE, cves };
}

// A stored entry as the matcher's NormalizedEntry: the profile from the raw vendor string, as normalizeEntry
// picks it; no platforms key when none are stored (product-wide).
function toNormalized(e: StoredEntry): NormalizedEntry {
  return {
    vendor: e.vendor_raw,
    product: e.product_raw,
    defaultStatus: e.default_status,
    rules: e.rules,
    profile: profileFor(e.vendor_raw).id,
    ...(e.platforms?.length ? { platforms: e.platforms } : {}),
  };
}

// ------------------------------------------------------------------ handlers

export function makePublishHandlers(deps: PublishDeps): Record<string, Handler> {
  const { db, storage } = deps;
  const build = deps.buildSafeVersionTable ?? buildSafeVersionTable;
  const vendorParts = deps.vendorParts ?? VENDOR_PARTS;
  for (const [slug, n] of Object.entries(vendorParts)) {
    if (!SLUG.test(slug) || !Number.isInteger(n) || n < 2 || n > 64) throw new Error(`vendorParts ${slug}: ${n} is not 2 to 64`);
  }
  const partsOf = (slug: string): number | undefined => (Object.hasOwn(vendorParts, slug) ? vendorParts[slug] : undefined);

  // The files the index names (U3.12): a split vendor's parts only when every part 1..N has a row with parts N;
  // otherwise nothing for it. Its vendor row is never named: publish_vendor no longer writes it, so it holds old
  // rules (review r1). Part rows of a vendor not split, or with a part over N or another parts value, are never named.
  function listedFiles(files: FileRef[]): FileRef[] {
    const complete = new Map<string, FileRef[]>();
    for (const [slug, n] of Object.entries(vendorParts)) {
      const set: FileRef[] = [];
      for (let part = 1; part <= n; part++) {
        const f = files.find((x) => x.kind === "vendor-part" && x.name === `${slug}.p${part}` && x.parts === n);
        if (f) set.push(f);
      }
      if (set.length === n) complete.set(slug, set);
    }
    return [
      ...files.filter((f) => f.kind !== "vendor-part" && !(f.kind === "vendor" && Object.hasOwn(vendorParts, f.name))),
      ...[...complete.values()].flat(),
    ].sort(cmpFile);
  }

  // Uploads one data file unless the newest file of (kind, name) has these bytes. Records it only after the
  // upload succeeded, so an index never names a file that is not there, then queues the index. When the bytes
  // are already current but the live index does not name that file (an earlier attempt died before its index
  // queue), it queues the index again (review r1); the pending-key dedup makes a repeat free.
  // `current` is read before the job reads its source, and the record is a compare-and-set on it: a file another
  // job made current since (two overlapping safe-versions jobs for different products, each having read the rows
  // before the other saved) is never replaced by this one; the job fails and its retry reads fresh data (review r3).
  async function currentOf(kind: string, name: string): Promise<FileRef | undefined> {
    return (await db.currentFiles()).find((f) => f.kind === kind && f.name === name);
  }

  async function writeData(kind: string, name: string, current: FileRef | undefined, body: Obj, parts?: number): Promise<boolean> {
    const bytes = enc.encode(JSON.stringify(body));
    const sha = await sha256Hex(bytes);
    if (current?.sha256 === sha) {
      const live = await db.liveIndex();
      if (live === null || !live.paths.includes(current.path)) await db.queue("publish_index", {}, "index");
      return false;
    }
    const dir = kind === "vendor" ? "vendors/" : kind === "vendor-part" ? "vendor-parts/" : "";
    const path = `v1/${dir}${dir === "" ? kind : name}.${sha.slice(0, 16)}.json`;
    if (!DATA_PATH.test(path)) throw new Error(`refusing to publish to ${path}`);
    await storage.put(path, bytes, { contentType: CONTENT_TYPE, cacheControl: DATA_CACHE_CONTROL, upsert: false });
    if (bytes.length > SIZE_WARN_BYTES) {
      (deps.warn ?? console.warn)(`${path} is ${bytes.length} bytes, past 70% of the 10 MiB bucket limit (${SIZE_WARN_BYTES})`);
    }
    const f: FileRef = { kind, name, path, sha256: sha, bytes: bytes.length, ...(parts !== undefined ? { parts } : {}) };
    await db.setCurrentFile(f, current?.sha256 ?? null);
    await db.queue("publish_index", {}, "index");
    return true;
  }

  // After a vendor file or part is uploaded (or already held these bytes); the index naming it follows.
  // Only the publish_log rows read with the records: a change ingested since is not in this file.
  // Rows and catalog entries can change without the vendor file changing (a pattern or alias edit), so
  // these follow every vendor publish; each writes only when its bytes change. A retired product's rows
  // are never published, so it gets no job. The signals file holds only CVEs some vendor file holds, so a
  // CVE this file newly holds (a rescope) needs it too, with no cve_signals change to queue it (review r4).
  // For a part set, the pending-key dedup and CLAIM_LAST_KINDS keep this to one safe-versions run per product.
  async function afterVendor(src: VendorSource): Promise<void> {
    await db.stampPublished([...src.log_ids].sort((a, b) => a - b), deps.now().toISOString());
    for (const p of src.products.filter((x) => !x.retired).sort((a, b) => cmpStr(a.slug, b.slug))) {
      await db.queue("publish_safe_versions", { product: p.slug }, `safe-versions:${p.slug}`);
    }
    await db.queue("publish_catalog", {}, "catalog");
    await db.queue("publish_signals", {}, "signals");
    await db.queue("publish_texts", {}, "texts");
  }

  return {
    async publish_vendor(job) {
      const slug = slugPayload(job, "vendor");
      const n = partsOf(slug);
      if (n !== undefined) {
        // A split vendor (U3.12): one job per part, each loading and writing only its part.
        for (let part = 1; part <= n; part++) {
          await db.queue("publish_vendor_part", { vendor: slug, part }, `vendor:${slug}:p${part}`);
        }
        return;
      }
      const current = await currentOf("vendor", slug);
      const src = await db.loadVendor(slug);
      if (src === null) throw new Error(`unknown vendor ${slug}`);
      await writeData("vendor", slug, current, vendorFileBody(src));
      await afterVendor(src);
    },

    async publish_vendor_part(job) {
      const slug = slugPayload(job, "vendor");
      const part = isObj(job.payload) ? job.payload.part : undefined;
      if (typeof part !== "number" || !Number.isInteger(part) || part < 1) {
        throw new Error(`${job.kind} payload must be {vendor: <slug>, part: <integer from 1>}`);
      }
      // N is read from VENDOR_PARTS, never from the payload. A job queued before N changed is superseded.
      const n = partsOf(slug);
      if (n === undefined || part > n) {
        (deps.warn ?? console.warn)(`${job.kind} ${slug} part ${part}: ${slug} is ${n === undefined ? "not split" : `split in ${n}`}; superseded, nothing written`);
        return;
      }
      const name = `${slug}.p${part}`;
      const current = await currentOf("vendor-part", name);
      const src = await db.loadVendor(slug, part, n);
      if (src === null) throw new Error(`unknown vendor ${slug}`);
      const v = vendorFileBody(src);
      const body = {
        schema_version: VENDOR_PART_SCHEMA_VERSION,
        vendor: v.vendor,
        coverage: v.coverage,
        part: { n: part, of: n },
        cves: v.cves,
        unmapped_products: v.unmapped_products,
      };
      await writeData("vendor-part", name, current, body, n);
      await afterVendor(src);
    },

    async publish_signals() {
      const current = await currentOf("signals", "signals");
      await writeData("signals", "signals", current, signalsFileBody(await db.loadSignals()));
    },

    async publish_texts() {
      const current = await currentOf("texts", "texts");
      await writeData("texts", "texts", current, textsFileBody(await db.loadTexts()));
    },

    async publish_catalog() {
      const current = await currentOf("catalog", "catalog");
      await writeData("catalog", "catalog", current, catalogFileBody(await db.loadCatalog()));
    },

    async publish_safe_versions(job) {
      const slug = slugPayload(job, "product");
      const current = await currentOf("safe-versions", "safe-versions");
      const src = await db.loadSafeVersionSource(slug);
      if (src === null) throw new Error(`unknown product ${slug}`);
      const cves = src.cves
        .filter((c) => c.state === "published")
        .sort((a, b) => cmpCve(a.cve_id, b.cve_id))
        .map((c) => ({ id: c.cve_id, entries: [...c.entries].sort((a, b) => a.id - b.id).map(toNormalized) }));
      // Every train the catalog names gets a row (ARCHITECTURE 4.2), so an end-of-life train with no CVE still shows.
      const trains = Array.isArray(src.trains) ? src.trains.map((r) => trainRow(r, slug)) : [];
      const known = [...src.known_trains];
      for (const t of trains) if (t.train !== "*" && !known.includes(t.train)) known.push(t.train);
      const rows = build({
        product: { id: src.product.slug, vendor: src.product.vendor, versionPattern: src.product.version_pattern },
        cves,
        unmappedCount: src.unmapped_count,
        knownTrains: known,
        asOf: src.as_of,
        coverage: COVERAGE,
      });
      await db.saveSafeVersionRows(slug, withEol(rows, trains));
      await writeData("safe-versions", "safe-versions", current, safeVersionsFileBody(await db.loadSafeVersionRows()));
    },

    async publish_index() {
      const files = listedFiles(await db.currentFiles());
      // The CLI refuses an index that does not name each single kind (packages/cli sync.ts SINGLE_KINDS), so until
      // all three are current (the first publish after the U3.7 release, or a rebuild of ops.publish_files) no
      // index goes up: the live one, if any, stays. Nothing is lost: the job that makes the missing file current
      // queues the index again (review r4).
      if (SINGLE_KINDS.some((k) => !files.some((f) => f.kind === k))) return;
      const status = await db.ingestStatus();
      const seq = await db.nextSeq();
      const at = deps.now().toISOString();
      const body = {
        schema_version: INDEX_SCHEMA_VERSION,
        generated_at: at,
        seq,
        rules_format: RULES_FORMAT,
        latest_cli_version: deps.latestCliVersion,
        coverage: COVERAGE,
        status: { last_ingest_at: status.last_ingest_at, ingest_lag_minutes: status.ingest_lag_minutes },
        attribution: ATTRIBUTION,
        files: files.map((f) => {
          const base = { kind: f.kind, name: f.name, path: f.path, sha256: f.sha256, bytes: f.bytes };
          const m = f.kind === "vendor-part" ? PART_NAME.exec(f.name) : null;
          return m ? { ...base, vendor: m[1], part: Number(m[2]), parts: f.parts } : base;
        }),
      };
      // Recorded before the upload, so the index.json in the bucket is always recorded and its files are kept. If the
      // upload then fails, the live record names files the real index.json may not; the real one's files are still
      // kept through indexesSince unless index uploads keep failing for the 7 days KEEP_MS allows.
      await db.recordIndex({ seq, at, paths: files.map((f) => f.path) });
      await storage.put(INDEX_PATH, enc.encode(JSON.stringify(body)), {
        contentType: CONTENT_TYPE,
        cacheControl: INDEX_CACHE_CONTROL,
        upsert: true,
      });
    },

    async collect_old_files() {
      const live = await db.liveIndex();
      if (live === null) return; // nothing was ever published: nothing is old
      const cutoff = deps.now().getTime() - KEEP_MS;
      const keep = new Set<string>(live.paths);
      for (const i of await db.indexesSince(new Date(cutoff).toISOString())) for (const p of i.paths) keep.add(p);
      const listed = await storage.list("v1/");
      // Current files are read after the listing, so a file a concurrent writeData made current again during it
      // (KeyAlreadyExists on identical bytes) is kept. One made current between this read and the remove cannot
      // happen: the publish lock (makePublishLock) lets one run at a time handle publish kinds (U3.7).
      for (const f of await db.currentFiles()) keep.add(f.path);
      const old = listed
        .filter((o) => DATA_PATH.test(o.path) && !keep.has(o.path))
        .filter((o) => {
          const t = Date.parse(o.created_at);
          return Number.isFinite(t) && t < cutoff;
        })
        .map((o) => o.path)
        .sort(cmpStr);
      if (old.length > 0) await storage.remove(old);
    },
  };
}

/** The handlers index.ts registers: every publish kind once PUBLISH_RELEASED, else none. */
export function registeredPublishHandlers(deps: PublishDeps): Record<string, Handler> {
  return PUBLISH_RELEASED ? makePublishHandlers(deps) : {};
}

/** The publish lock RPCs (0022): publish_lock_try(p_holder, p_ttl_seconds) and publish_lock_release(p_holder). */
export interface PublishLockDb {
  /** Takes the lock when it is free, expired or held by this holder (renewing it); true when this holder has it. */
  tryLock(holder: string, ttlSeconds: number): Promise<boolean>;
  /** Frees the lock if this holder has it; otherwise a no-op. */
  releaseLock(holder: string): Promise<void>;
}

/**
 * One run-level lock over the publish kinds (U3.7), so two overlapping worker runs never run publish handlers at
 * once. A run that does not get it claims no publish kind (loop.ts RunOptions.lock); renormalize_cve still runs.
 */
export function makePublishLock(db: PublishLockDb, holder: string, ttlSeconds = PUBLISH_LOCK_TTL_SECONDS): RunLock {
  return {
    kinds: PUBLISH_KINDS,
    acquire: () => db.tryLock(holder, ttlSeconds),
    release: () => db.releaseLock(holder),
  };
}
