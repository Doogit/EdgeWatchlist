// U3.5 test fakes for the publish handlers: an in-memory PublishDb, PublishStorage and JobsDb, fed with real
// CVE JSON 5 records through ingest's own parseRecord and with the real catalog files. Shared by the Deno tests
// (worker/publish_test.ts) and the Node schema test (scripts/test/publish-schemas.test.ts), so it is
// runtime-neutral: no Deno globals, no node: imports, no npm: or jsr: specifiers. Callers pass the JSON in.
//
// The interfaces below are the contract publish.ts must accept (structurally). They are declared here, not
// imported from publish.ts, so this file loads before publish.ts exists. See the contract comment at the top of
// worker/publish_test.ts for what each handler does.
import { type Catalog, type EntryRow, type IssueRow, kevCatalogFrom, parseRecord, type Ref } from "../../ingest-cves/parse.ts";
import { type Handler, type Job, type JobsDb, LEASE_SECONDS, type RunSummary, runWorker } from "../loop.ts";
import {
  buildSafeVersionTable,
  type SafeVersionInput,
  type SafeVersionRow,
} from "../../../../packages/matcher/src/safe-versions.ts";
import type { Rule } from "../../../../packages/matcher/src/types.ts";

// ------------------------------------------------------------------ contract types

export interface PutOptions {
  contentType: string; // exactly "application/json" (bucket allowed_mime_types; supabase-js defaults to text/plain)
  cacheControl: string; // sent as the raw Cache-Control request header, never the multipart cacheControl field
  upsert: boolean; // false for content-addressed data files (write-once), true only for v1/index.json
}

export interface StoredObject {
  path: string; // full object path in the bucket, e.g. "v1/vendors/fortinet.0123456789abcdef.json"
  created_at: string; // ISO 8601
}

export interface PublishStorage {
  put(path: string, body: Uint8Array, opts: PutOptions): Promise<void>;
  list(prefix: string): Promise<StoredObject[]>; // every object under prefix, at any depth
  remove(paths: string[]): Promise<void>;
}

// One published data file, as index.json lists it (ARCHITECTURE 4.1).
export interface FileRef {
  kind: string; // "vendor" | "vendor-part" | "catalog" | "signals" | "safe-versions" | "texts"
  name: string; // vendor slug for kind "vendor"; else the kind
  path: string; // v1/vendors/<slug>.<sha16>.json or v1/<kind>.<sha16>.json
  sha256: string; // 64 hex, of the exact bytes uploaded
  bytes: number; // byte length of the exact bytes uploaded
  parts?: number | null; // a vendor-part file's part count (0025); absent for every other kind
}

export interface IndexRecord {
  seq: number;
  at: string; // the index's generated_at
  paths: string[]; // every files[].path the index named
}

// cve_records columns the vendor file needs.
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
  raw: unknown; // the full CVE JSON 5 record (cvss_cna / cvss_adp are derived from it, D-54)
}

// affected_entries columns (id is the row id: a stable order).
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
  products: { id: number; slug: string; retired: boolean }[]; // retired products get no safe-versions job
  records: StoredCve[]; // every CVE the vendor's file holds, withdrawn ones included (never dropped, D-47)
  entries: StoredEntry[]; // every affected_entries row of those records, any container, any vendor
  unmapped: { product_raw: string; cve_id: string }[]; // open unmapped_product issues of this vendor (D-13)
  log_ids: number[]; // unstamped publish_log rows of those records, read in the same snapshot (stamped after upload)
}

// cve_signals columns.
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

// A catalog lifecycle row (D-67; products.trains, 0020), as the catalog file and the database hold it.
export interface TrainRow {
  train: string;
  eol_date: string | null;
  status: string;
  source_url: string | null;
  as_of: string;
}

// The catalog file's vendors[] as published (schemas/v1/catalog.1.1.schema.json); the publisher wraps it.
// U3.11 (0023): hosts, hardware_eol_url, trains and upgrade_url, each null when not recorded.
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
  product: { slug: string; vendor: string; version_pattern: string | null }; // vendor = the vendor slug
  cves: { cve_id: string; state: "published" | "withdrawn"; entries: StoredEntry[] }[]; // CNA entries of this product
  unmapped_count: number;
  known_trains: string[]; // trains known from elsewhere; passed as knownTrains
  as_of: string; // the data date; the file must not use the wall clock
  trains?: TrainRow[] | null; // the product's catalog lifecycle rows (U3.11, 0023); null when not recorded
}

export interface TextSourceRow {
  cve_id: string;
  cna: unknown;
}

export interface PublishDb {
  loadVendor(slug: string, part?: number, parts?: number): Promise<VendorSource | null>;
  loadSignals(): Promise<SignalRow[]>;
  loadCatalog(): Promise<CatalogSource>;
  loadSafeVersionSource(product: string): Promise<SafeVersionSource | null>;
  saveSafeVersionRows(product: string, rows: SafeVersionRow[]): Promise<void>;
  loadSafeVersionRows(): Promise<SafeVersionRow[]>; // every product's stored rows
  loadTexts(): Promise<TextSourceRow[]>;
  currentFiles(): Promise<FileRef[]>; // the newest written file per (kind, name)
  // Call only after the upload succeeded. A compare-and-set (0019 publish_file_set, review r3): with
  // expectedSha256 (the current sha read before the source, null when there was none) it fails when another job
  // made a different file current since; undefined skips the check (tests that plant state).
  setCurrentFile(f: FileRef, expectedSha256?: string | null): Promise<void>;
  nextSeq(): Promise<number>; // nextval('publish_seq')
  recordIndex(r: IndexRecord): Promise<void>;
  liveIndex(): Promise<IndexRecord | null>; // the recorded index with the highest seq
  indexesSince(cutoff: string): Promise<IndexRecord[]>; // indexes with at >= cutoff
  ingestStatus(): Promise<{ last_ingest_at: string; ingest_lag_minutes: number }>;
  stampPublished(logIds: number[], at: string): Promise<number>; // publish_log.published_at of these rows, where still null
  queue(kind: string, payload: Record<string, unknown>, dedupKey: string): Promise<void>; // jobs insert, deduped on pending key
}

// U3.7 publish lock (nits 975, 976, 989, 990, 998, 999): the RPCs publish_lock_try(p_holder uuid, p_ttl_seconds int)
// returns boolean and publish_lock_release(p_holder uuid) returns void, over the single-row table ops.publish_lock.
// tryLock takes the lock when it is free, expired, or already held by the same holder (renewing it); release frees it
// only for its holder.
export interface PublishLockDb {
  tryLock(holder: string, ttlSeconds: number): Promise<boolean>;
  releaseLock(holder: string): Promise<void>;
}

export interface PublishDeps {
  storage: PublishStorage;
  db: PublishDb;
  now: () => Date;
  latestCliVersion: string;
  buildSafeVersionTable?: (input: SafeVersionInput) => SafeVersionRow[]; // default: the matcher's
}

// ------------------------------------------------------------------ catalog files

export interface CatalogFile {
  vendor: {
    slug: string;
    name: string;
    profile: string;
    vendor_strings?: string[];
    own_filers?: string[];
    own_filer_org_ids?: string[];
    hosts?: string[];
    hardware_eol_url?: string;
  };
  products: {
    slug: string;
    name: string;
    kind?: string | null;
    version_pattern?: string;
    version_hint?: string;
    platforms?: string[];
    partial_exact_lists?: boolean;
    aliases?: { source: string; vendor: string; product: string }[];
    trains?: TrainRow[];
    upgrade_url?: string;
  }[];
  out_of_scope?: { source: string; vendor: string; product: string; reason: string }[];
}

// ------------------------------------------------------------------ the fake world

export const AS_OF = "2026-12-01T00:00:00Z";
export const INGEST_STATUS = { last_ingest_at: "2026-12-01T00:10:00Z", ingest_lag_minutes: 3 };
export const SEQ_START = 41; // nextSeq returns 42, 43, ...: a value from the sequence, never a counter from 1
export const START_MS = Date.parse("2026-12-11T12:00:00Z");
export const DAY_MS = 86_400_000;

export interface PutLog {
  path: string;
  body: Uint8Array;
  opts: PutOptions;
  existing: string[]; // every object path that existed just before this put
}

export interface Invocation {
  kind: string;
  payload: unknown;
  puts: PutLog[];
  tableCalls: SafeVersionInput[];
  error: string | null;
}

export interface FakeJob extends Job {
  status: "pending" | "running" | "done" | "failed";
  claims: number;
  last_error: string | null;
}

export interface World {
  now(): Date;
  clock: { ms: number };
  db: PublishDb;
  storage: PublishStorage;
  jobsDb: JobsDb;
  jobs: FakeJob[];
  claimKinds: string[][]; // kinds passed to every claimJobs call
  objects: Map<string, { body: Uint8Array; opts: PutOptions; created_at: string }>;
  puts: PutLog[];
  removed: string[];
  tableCalls: SafeVersionInput[];
  table: (input: SafeVersionInput) => SafeVersionRow[]; // spy over the real buildSafeVersionTable
  publishLog: LogRow[];
  indexes: IndexRecord[];
  seqIssued: number[];
  knownTrains: Map<string, string[]>;
  signals: Map<string, SignalRow>;
  failPut: ((path: string) => boolean) | null; // a put whose path matches throws (once per match)
  lockDb: PublishLockDb; // the U3.7 publish lock, on w.clock
  lock: { holder: string | null; expiresMs: number; tries: string[]; releases: string[] };
  ingest(raw: unknown, upstreamAt: string): Promise<void>;
  logChange(cveId: string, upstreamAt: string): LogRow; // a publish_log row as ingest writes it (0007)
  addJob(kind: string, payload: Record<string, unknown>, dedupKey: string | null, over?: Partial<FakeJob>): FakeJob;
  drain(handlers: Record<string, Handler>): Promise<{ summary: RunSummary; invocations: Invocation[] }>;
  productId(slug: string): number;
}

export interface LogRow {
  id: number;
  cve_id: string;
  upstream_at: string;
  published_at: string | null;
}

interface StoredRecordState {
  cve: StoredCve;
  entries: StoredEntry[];
  issues: IssueRow[];
}

const enc = new TextEncoder();
export const bytesOf = (s: string): Uint8Array => enc.encode(s);
export const textOf = (b: Uint8Array): string => new TextDecoder().decode(b);

export async function sha256Hex(b: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", b as unknown as ArrayBuffer);
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/**
 * Builds a fake world from catalog files. Vendor ids are 1-based positions in catalogFiles; product ids run
 * across the files in order (as scripts/schema-samples.ts does). opts.reverse makes every list the fake DB
 * returns come back in reverse order (the publisher must not depend on DB row order). opts.retired names product
 * slugs whose products.retired_at is set (kept in the vendor source, flagged; their safe-version rows are dropped).
 * Mirrors 0019's SQL: a vendor's records are those with a CNA entry of the vendor (withdrawn records keep their
 * entries, 0007); signals and unmapped issues follow the 0019 filters. opts.overrides are unverified_overrides
 * rows (CVE id, vendor slug, product slugs), read into the Catalog through kevCatalogFrom as catalog_kev() returns them.
 */
export function makeWorld(
  catalogFiles: CatalogFile[],
  opts: { reverse?: boolean; startMs?: number; retired?: string[]; overrides?: { cve: string; vendor: string; products: string[] }[] } = {},
): World {
  const rev = <T>(xs: T[]): T[] => (opts.reverse ? [...xs].reverse() : [...xs]);
  const retired = new Set(opts.retired ?? []);
  const catalog: Catalog = { vendors: [], aliases: [], partialListProductIds: [] };
  const products: {
    id: number;
    slug: string;
    vendorId: number;
    vendorSlug: string;
    pattern: string | null;
    retired: boolean;
    trains: TrainRow[] | null;
  }[] = [];
  let pid = 0;
  catalogFiles.forEach((f, i) => {
    const vendorId = i + 1;
    const strings = new Set<string>(f.vendor.vendor_strings ?? []);
    for (const p of f.products) {
      pid++;
      products.push({
        id: pid,
        slug: p.slug,
        vendorId,
        vendorSlug: f.vendor.slug,
        pattern: p.version_pattern ?? null,
        retired: retired.has(p.slug),
        trains: p.trains !== undefined ? structuredClone(p.trains) : null,
      });
      if (p.partial_exact_lists === true) catalog.partialListProductIds.push(pid);
      for (const a of p.aliases ?? []) {
        if (a.source !== "cna") continue;
        strings.add(a.vendor);
        catalog.aliases.push({ vendorId, vendorString: a.vendor, productString: a.product, productId: pid, outOfScope: false });
      }
    }
    for (const a of f.out_of_scope ?? []) {
      if (a.source !== "cna") continue;
      strings.add(a.vendor);
      catalog.aliases.push({ vendorId, vendorString: a.vendor, productString: a.product, productId: null, outOfScope: true });
    }
    catalog.vendors.push({
      id: vendorId,
      slug: f.vendor.slug,
      name: f.vendor.name,
      vendorStrings: [...strings],
      ownFilers: f.vendor.own_filers ?? [],
      ownFilerOrgIds: f.vendor.own_filer_org_ids ?? [],
    });
  });
  if (opts.overrides !== undefined) {
    const idOf = (vendor: string, slug: string): number => {
      const p = products.find((x) => x.vendorSlug === vendor && x.slug === slug);
      if (!p) throw new Error(`fake: no product ${vendor}/${slug}`);
      return p.id;
    };
    const rows = opts.overrides.map((o) => ({
      cve_id: o.cve,
      vendor_id: catalogFiles.findIndex((f) => f.vendor.slug === o.vendor) + 1,
      product_ids: o.products.map((s) => idOf(o.vendor, s)),
    }));
    catalog.overrides = kevCatalogFrom({ kev_ids: [], attributions: [], overrides: rows, rev: "fake" }).overrides;
  }

  const records = new Map<string, StoredRecordState>();
  let entryId = 0;
  let logId = 0;
  let seq = SEQ_START;
  let jobId = 0;
  const currentFiles = new Map<string, FileRef>();
  const savedRows = new Map<string, SafeVersionRow[]>();

  const w = {
    clock: { ms: opts.startMs ?? START_MS },
    jobs: [] as FakeJob[],
    claimKinds: [] as string[][],
    objects: new Map<string, { body: Uint8Array; opts: PutOptions; created_at: string }>(),
    puts: [] as PutLog[],
    removed: [] as string[],
    tableCalls: [] as SafeVersionInput[],
    publishLog: [] as LogRow[],
    indexes: [] as IndexRecord[],
    seqIssued: [] as number[],
    knownTrains: new Map<string, string[]>(),
    signals: new Map<string, SignalRow>(),
    failPut: null as ((path: string) => boolean) | null,
    lock: { holder: null as string | null, expiresMs: 0, tries: [] as string[], releases: [] as string[] },
  } as World;

  // Mirrors 0022 publish_lock_try / publish_lock_release.
  w.lockDb = {
    tryLock(holder, ttlSeconds) {
      w.lock.tries.push(holder);
      const free = w.lock.holder === null || w.lock.expiresMs <= w.clock.ms || w.lock.holder === holder;
      if (free) {
        w.lock.holder = holder;
        w.lock.expiresMs = w.clock.ms + ttlSeconds * 1000;
      }
      return Promise.resolve(free);
    },
    releaseLock(holder) {
      w.lock.releases.push(holder);
      if (w.lock.holder === holder) w.lock.holder = null;
      return Promise.resolve();
    },
  };

  w.now = () => new Date(w.clock.ms);
  w.productId = (slug) => {
    const p = products.find((x) => x.slug === slug);
    if (!p) throw new Error(`fake: no product ${slug}`);
    return p.id;
  };
  w.table = (input) => {
    w.tableCalls.push(input);
    return buildSafeVersionTable(input);
  };

  w.ingest = async (raw, upstreamAt) => {
    const rec = raw as { cveMetadata: { cveId: string } };
    const cveId = rec.cveMetadata.cveId;
    const out = await parseRecord(JSON.stringify(raw), { cveId, upstreamAt }, catalog);
    if (out.kind !== "record") throw new Error(`fake: ${cveId} parsed as ${out.kind}`);
    const r = out.row;
    const prev = records.get(cveId);
    // 0007: a withdrawn record that was stored is kept with its entries (and its issues); one never stored is skipped.
    if (r.state === "withdrawn" && !prev) return;
    const keepPrev = r.state === "withdrawn" && prev !== undefined;
    const entries: StoredEntry[] = keepPrev ? prev.entries : r.entries.map((e: EntryRow) => ({
      id: ++entryId,
      cve_id: cveId,
      container: e.container,
      vendor_raw: e.vendor_raw,
      product_raw: e.product_raw,
      vendor_id: e.vendor_id,
      product_id: e.product_id,
      default_status: e.default_status,
      platforms: e.platforms,
      rules: e.rules,
      has_unparsed: e.has_unparsed,
      exact_only: e.exact_only,
    }));
    // 0007 sets only these columns on a withdrawal; title, CVSS, refs and filer stay as stored.
    const cve: StoredCve | null = keepPrev
      ? { ...prev.cve, state: r.state, withdrawn_at: r.withdrawn_at, record_updated_at: r.record_updated_at, raw: r.raw }
      : null;
    records.set(cveId, {
      cve: cve ?? {
        cve_id: r.cve_id,
        state: r.state,
        withdrawn_at: r.withdrawn_at,
        title: r.title,
        published_at: r.published_at,
        record_updated_at: r.record_updated_at,
        filed_by: r.filed_by,
        filed_by_org_id: r.filed_by_org_id,
        cvss_version: r.cvss_version,
        cvss_score: r.cvss_score,
        cvss_severity: r.cvss_severity,
        cvss_vector: r.cvss_vector,
        cvss_source: r.cvss_source,
        refs: r.refs,
        raw: r.raw,
      },
      entries,
      issues: keepPrev ? [...prev.issues, ...out.issues] : out.issues,
    });
    w.logChange(cveId, upstreamAt);
  };

  w.logChange = (cveId, upstreamAt) => {
    const row: LogRow = { id: ++logId, cve_id: cveId, upstream_at: upstreamAt, published_at: null };
    w.publishLog.push(row);
    return row;
  };

  // A CVE is in a vendor's file when one of its CNA entries names the vendor (0019 publish_vendor_source).
  const hasCnaOf = (s: StoredRecordState, vendorId: number) => s.entries.some((e) => e.container === "cna" && e.vendor_id === vendorId);

  // 0019 publish_unmapped: open issues of published (not withdrawn) records whose vendor string is one of the
  // vendor's CNA entries in that record.
  const vendorUnmapped = (vendorId: number): { product_raw: string; cve_id: string }[] => {
    const out: { product_raw: string; cve_id: string }[] = [];
    for (const s of records.values()) {
      if (s.cve.state === "withdrawn") continue;
      const raws = new Set(s.entries.filter((e) => e.container === "cna" && e.vendor_id === vendorId).map((e) => e.vendor_raw));
      for (const i of s.issues) {
        if (i.kind === "unmapped_product" && raws.has(i.vendor_raw)) out.push({ product_raw: i.product_raw, cve_id: i.cve_id });
      }
    }
    return out;
  };

  const db: PublishDb = {
    // 0025: part `part` of `parts` (ops.vendor_part: 1 + CVE number mod parts); the vendor's CNA entries (rules []
    // when unmapped) and every non-CNA entry; no other vendor's CNA entry.
    loadVendor(slug, part = 1, parts = 1) {
      const v = catalog.vendors.find((x) => x.slug === slug);
      if (!v) return Promise.resolve(null);
      const keyOf = (id: string) => 1 + Number(BigInt(id.split("-")[2]) % BigInt(parts));
      const mine = [...records.values()].filter((s) => hasCnaOf(s, v.id) && keyOf(s.cve.cve_id) === part);
      const ids = new Set(mine.map((s) => s.cve.cve_id));
      const entries = mine.flatMap((s) => structuredClone(s.entries))
        .filter((e) => e.container !== "cna" || e.vendor_id === v.id)
        .map((e) => (e.container === "cna" && e.product_id === null ? { ...e, rules: [] } : e));
      return Promise.resolve({
        vendor: { id: v.id, slug: v.slug, own_filer_org_ids: v.ownFilerOrgIds },
        products: rev(products.filter((p) => p.vendorId === v.id).map((p) => ({ id: p.id, slug: p.slug, retired: p.retired }))),
        records: rev(mine.map((s) => structuredClone(s.cve))),
        entries: rev(entries),
        unmapped: rev(vendorUnmapped(v.id).filter((u) => keyOf(u.cve_id) === part)),
        log_ids: rev(w.publishLog.filter((l) => l.published_at === null && ids.has(l.cve_id)).map((l) => l.id)),
      });
    },
    // 0019: signals of the CVEs some vendor file holds (a CNA entry with a vendor id).
    loadSignals() {
      const held = (id: string) => {
        const s = records.get(id);
        return s !== undefined && s.entries.some((e) => e.container === "cna" && e.vendor_id !== null);
      };
      return Promise.resolve(rev([...w.signals.values()].filter((s) => held(s.cve_id)).map((s) => ({ ...s }))));
    },
    // 0029 publish_texts_source() + ops.publish_cna_texts(): published records with a catalog-vendor CNA entry,
    // projecting only { descriptions, solutions, workarounds, configurations } with supportingMedia/extra keys stripped.
    loadTexts() {
      const projectTextList = (arr: unknown, cap: number): unknown[] => {
        if (!Array.isArray(arr)) return [];
        return arr.slice(0, 1001).map((x) => {
          if (typeof x !== "object" || x === null || Array.isArray(x)) return null;
          const o = x as Record<string, unknown>;
          if (typeof o.value !== "string") return null;
          const lang = !("lang" in o) || o.lang === null || o.lang === undefined
            ? null
            : typeof o.lang === "string"
            ? o.lang.trim().slice(0, 64)
            : false;
          let value: string;
          if (o.value.trim() === "") value = "";
          else if (o.value.length <= cap + 2) value = o.value;
          else {
            const head = o.value.slice(0, cap + 2);
            value = head.trim() !== "" ? head : `${o.value.slice(0, cap)}xx`;
          }
          return { lang, value };
        });
      };
      const rows: TextSourceRow[] = [...records.values()]
        .filter((s) => s.cve.state === "published" && s.entries.some((e) => e.container === "cna" && e.vendor_id !== null))
        .map((s) => {
          const containers = (s.cve.raw as { containers?: { cna?: unknown } } | null | undefined)?.containers;
          const rawCna = containers?.cna;
          const cnaObj = (typeof rawCna === "object" && rawCna !== null && !Array.isArray(rawCna) ? rawCna : {}) as Record<string, unknown>;
          return {
            cve_id: s.cve.cve_id,
            cna: {
              descriptions: projectTextList(cnaObj.descriptions, 10_000),
              solutions: projectTextList(cnaObj.solutions, 4_096),
              workarounds: projectTextList(cnaObj.workarounds, 4_096),
              configurations: projectTextList(cnaObj.configurations, 4_096),
            },
          };
        });
      return Promise.resolve(rev(rows));
    },
    loadCatalog() {
      return Promise.resolve({
        vendors: catalogFiles.map((f) => ({
          slug: f.vendor.slug,
          name: f.vendor.name,
          profile: f.vendor.profile,
          hosts: f.vendor.hosts !== undefined ? [...f.vendor.hosts] : null,
          hardware_eol_url: f.vendor.hardware_eol_url ?? null,
          products: f.products.map((p) => ({
            slug: p.slug,
            name: p.name,
            kind: p.kind ?? null,
            version_pattern: p.version_pattern ?? null,
            ...(p.version_hint !== undefined ? { version_hint: p.version_hint } : {}),
            platforms: p.platforms ?? [],
            aliases: (p.aliases ?? []).map((a) => ({ source: a.source, vendor: a.vendor, product: a.product })),
            // 0023: jsonb keys come back in jsonb's own order, not the catalog file's.
            trains: p.trains !== undefined ? p.trains.map((r) => ({ as_of: r.as_of, eol_date: r.eol_date, source_url: r.source_url, status: r.status, train: r.train })) : null,
            upgrade_url: p.upgrade_url ?? null,
          })),
          out_of_scope: (f.out_of_scope ?? []).map((a) => ({ source: a.source, vendor: a.vendor, product: a.product, reason: a.reason })),
        })),
      });
    },
    loadSafeVersionSource(slug) {
      const p = products.find((x) => x.slug === slug);
      if (!p) return Promise.resolve(null);
      const cves = [...records.values()]
        .map((s) => ({
          cve_id: s.cve.cve_id,
          state: s.cve.state,
          entries: structuredClone(s.entries.filter((e) => e.container === "cna" && e.product_id === p.id)),
        }))
        .filter((c) => c.entries.length > 0);
      return Promise.resolve({
        product: { slug: p.slug, vendor: p.vendorSlug, version_pattern: p.pattern },
        cves: rev(cves.map((c) => ({ ...c, entries: rev(c.entries) }))),
        unmapped_count: new Set(vendorUnmapped(p.vendorId).map((u) => u.product_raw)).size,
        known_trains: [...(w.knownTrains.get(slug) ?? [])],
        as_of: AS_OF,
        trains: p.trains !== null ? structuredClone(p.trains) : null,
      });
    },
    saveSafeVersionRows(product, rows) {
      savedRows.set(product, structuredClone(rows));
      return Promise.resolve();
    },
    loadSafeVersionRows() {
      // 0019 publish_safe_versions_rows: rows of products that are not retired.
      const live = [...savedRows.entries()].filter(([slug]) => !products.find((p) => p.slug === slug)?.retired);
      return Promise.resolve(rev(live.flatMap(([, rows]) => rows).map((r) => structuredClone(r))));
    },
    currentFiles() {
      return Promise.resolve(rev([...currentFiles.values()].map((f) => ({ ...f }))));
    },
    setCurrentFile(f, expectedSha256) {
      const key = `${f.kind}\0${f.name}`;
      const cur = currentFiles.get(key);
      if (expectedSha256 !== undefined && cur !== undefined && cur.sha256 !== expectedSha256 && cur.sha256 !== f.sha256) {
        return Promise.reject(new Error(`publish_file_set: ${f.kind} ${f.name} changed since it was read`));
      }
      currentFiles.set(key, { ...f });
      return Promise.resolve();
    },
    nextSeq() {
      seq++;
      w.seqIssued.push(seq);
      return Promise.resolve(seq);
    },
    recordIndex(r) {
      w.indexes.push({ seq: r.seq, at: r.at, paths: [...r.paths] });
      return Promise.resolve();
    },
    liveIndex() {
      // 0019 publish_indexes: live is the index with the highest seq, whatever order they were recorded in.
      const live = w.indexes.reduce<IndexRecord | null>((m, i) => (m === null || i.seq > m.seq ? i : m), null);
      return Promise.resolve(live ? { ...live, paths: [...live.paths] } : null);
    },
    indexesSince(cutoff) {
      const c = Date.parse(cutoff);
      return Promise.resolve(w.indexes.filter((i) => Date.parse(i.at) >= c).map((i) => ({ ...i, paths: [...i.paths] })));
    },
    ingestStatus() {
      return Promise.resolve({ ...INGEST_STATUS });
    },
    stampPublished(logIds, at) {
      let n = 0;
      for (const row of w.publishLog) {
        if (row.published_at === null && logIds.includes(row.id)) {
          row.published_at = at;
          n++;
        }
      }
      return Promise.resolve(n);
    },
    queue(kind, payload, dedupKey) {
      w.addJob(kind, payload, dedupKey);
      return Promise.resolve();
    },
  };
  w.db = db;

  w.storage = {
    put(path, body, o) {
      if (w.failPut?.(path)) {
        w.failPut = null;
        return Promise.reject(new Error(`fake storage: upload of ${path} failed`));
      }
      const existing = [...w.objects.keys()];
      const prev = w.objects.get(path);
      if (prev && !o.upsert) {
        // Content-addressed: the same path with other bytes would be a hash collision or a publisher bug.
        if (textOf(prev.body) !== textOf(body)) return Promise.reject(new Error(`fake storage: ${path} exists with other content`));
        // Storage answers KeyAlreadyExists and keeps the first object, created_at included (storage.ts put).
        w.puts.push({ path, body: body.slice(), opts: { ...o }, existing });
        return Promise.resolve();
      }
      w.puts.push({ path, body: body.slice(), opts: { ...o }, existing });
      w.objects.set(path, { body: body.slice(), opts: { ...o }, created_at: new Date(w.clock.ms).toISOString() });
      return Promise.resolve();
    },
    list(prefix) {
      return Promise.resolve(
        rev([...w.objects.entries()].filter(([p]) => p.startsWith(prefix)).map(([path, o]) => ({ path, created_at: o.created_at }))),
      );
    },
    remove(paths) {
      for (const p of paths) {
        w.removed.push(p);
        w.objects.delete(p);
      }
      return Promise.resolve();
    },
  };

  w.addJob = (kind, payload, dedupKey, over = {}) => {
    if (dedupKey !== null) {
      const twin = w.jobs.find((j) => j.status === "pending" && j.dedup_key === dedupKey);
      if (twin) return twin;
    }
    const j: FakeJob = {
      id: ++jobId,
      kind,
      payload,
      dedup_key: dedupKey,
      attempts: 0,
      max_attempts: 5,
      status: "pending",
      claims: 0,
      last_error: null,
      ...over,
    };
    w.jobs.push(j);
    return j;
  };

  w.jobsDb = {
    claimJobs(batch, _lease, kinds) {
      w.claimKinds.push([...kinds]);
      const out: Job[] = [];
      for (const j of w.jobs) {
        if (out.length >= batch) break;
        if (j.status !== "pending" || !kinds.includes(j.kind)) continue;
        j.status = "running";
        j.attempts++;
        j.claims++;
        out.push({ id: j.id, kind: j.kind, payload: j.payload, dedup_key: j.dedup_key, attempts: j.attempts, max_attempts: j.max_attempts });
      }
      return Promise.resolve(out);
    },
    completeJob(id) {
      const j = w.jobs.find((x) => x.id === id);
      if (!j || j.status !== "running") return Promise.resolve(false);
      j.status = "done";
      return Promise.resolve(true);
    },
    failJob(id, _attempts, error) {
      const j = w.jobs.find((x) => x.id === id);
      if (!j || j.status !== "running") return Promise.resolve(null);
      j.status = "failed"; // no retry in the fake: a failure stays visible to the test
      j.last_error = error;
      return Promise.resolve("failed");
    },
    purgeDoneJobs() {
      return Promise.resolve(0);
    },
  };

  w.drain = async (handlers) => {
    const invocations: Invocation[] = [];
    const wrapped: Record<string, Handler> = {};
    for (const [kind, h] of Object.entries(handlers)) {
      wrapped[kind] = async (job) => {
        const p0 = w.puts.length;
        const t0 = w.tableCalls.length;
        const inv: Invocation = { kind, payload: job.payload, puts: [], tableCalls: [], error: null };
        invocations.push(inv);
        try {
          await h(job);
        } catch (e) {
          inv.error = e instanceof Error ? e.message : String(e);
          throw e;
        } finally {
          inv.puts = w.puts.slice(p0);
          inv.tableCalls = w.tableCalls.slice(t0);
        }
      };
    }
    const summary = await runWorker(w.jobsDb, {
      batch: 1,
      leaseSeconds: LEASE_SECONDS,
      retrySeconds: 300,
      purgeAfterDays: 7,
      handlers: wrapped,
      maxJobs: 10_000,
      budgetMs: Number.MAX_SAFE_INTEGER,
      now: () => 0,
    });
    return { summary, invocations };
  };

  return w;
}

/** The publish_vendor jobs ingest queues (0007): payload {vendor}, dedup key vendor:<slug>. */
export function queueVendor(w: World, slug: string): FakeJob {
  return w.addJob("publish_vendor", { vendor: slug }, `vendor:${slug}`);
}

/** The publish_signals job ingest-kev / ingest-epss queue (0010): payload {}, dedup key signals. */
export function queueSignals(w: World): FakeJob {
  return w.addJob("publish_signals", {}, "signals");
}

/** The publish_texts job (0029, U6.11): payload {}, dedup key texts. */
export function queueTexts(w: World): FakeJob {
  return w.addJob("publish_texts", {}, "texts");
}
