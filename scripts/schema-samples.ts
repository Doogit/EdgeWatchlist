// Sample files for the published data contract (U3.4, D-47): one per file kind, at schema_version 1.0 (and index 1.1).
// Real data, run through the real code where it exists, so the samples are not only what the schema author wrote:
//   vendor         ingest's parseRecord (supabase/functions/ingest-cves/parse.ts) over real CVE JSON 5 records from
//                  the frozen priority corpus, with cvss_cna / cvss_adp from packages/display's per-container pick (D-54)
//   safe-versions  the matcher's buildSafeVersionTable (U3.6) over the committed pilot fixtures and the catalog
//   catalog        catalog/vendors/*.json, cut down to the published fields (ARCHITECTURE 4.1)
//   signals        the corpus's KEV, EPSS and CISA-ADP SSVC data for the vendor sample's CVEs
//   cli-output     the matcher's evaluate() and packages/display's priority() for one device of the CLI's example CSV
//   vendor-part    the fortinet vendor sample split into 2 parts by the part key 1 + (CVE number % 2) (U3.12, D-53)
//   index          the other samples' real SHA-256 and byte counts; index 1.1 lists the fortinet parts
// The file layout around the data (wrapper keys, the published CVE object, the CLI row) has no builder yet: it is
// taken from ARCHITECTURE section 4 and is the 1.0 contract until U3.5 and Phase 4 build it.
//
// Usage (repo root):  npx tsx scripts/schema-samples.ts --write    writes schemas/v1/fixtures/<kind>.<version>.json
// Importing this file has no side effects.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { pickContainerCvss } from "../packages/display/src/cvss.ts";
import { comparePriority, priority } from "../packages/display/src/priority.ts";
import type { CveSignals, PriorityResult } from "../packages/display/src/priority.ts";
import { evaluate } from "../packages/matcher/src/evaluate.ts";
import { normalizeEntry } from "../packages/matcher/src/normalize.ts";
import { buildSafeVersionTable } from "../packages/matcher/src/safe-versions.ts";
import type { SafeVersionRow } from "../packages/matcher/src/safe-versions.ts";
import type { CnaAffected, NormalizedEntry, Verdict } from "../packages/matcher/src/types.ts";
import { RULES_FORMAT } from "../packages/matcher/src/version.ts";
import { type Catalog, type EntryRow, parseRecord } from "../supabase/functions/ingest-cves/parse.ts";

export const SAMPLE_KINDS = ["index", "catalog", "vendor", "vendor-part", "signals", "safe-versions", "cli-output"] as const;
export type SampleKind = (typeof SAMPLE_KINDS)[number];
export const SAMPLE_VERSION = "1.0";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const CORPUS = join(ROOT, "docs/research/data/priority-corpus-2026-12-02");
const COVERAGE = { since: "2024-01-01", plus_kev: true };
// Fixed times, so the samples are reproducible: the corpus fetch date (README of the corpus folder).
const GENERATED_AT = "2026-12-02T12:00:00Z";
const ATTRIBUTION =
  "CVE data from the CVE Program (cve.org); KEV from CISA; EPSS from FIRST (first.org/epss); SSVC from CISA ADP Vulnrichment.";

// Vendor samples. No corpus record has CVSS in both containers: Fortinet records carry it in the CNA container
// (CVE-2026-104286 is in KEV; CVE-2025-43892 has ADP affected entries), SonicWall records only in CISA-ADP
// (CVE-2026-15409 is in KEV with known ransomware use). So there are two vendor samples, one per container.
const VENDOR_SAMPLES = [
  { vendor: "fortinet", cves: ["CVE-2026-104286", "CVE-2025-43892"], label: "" },
  { vendor: "sonicwall", cves: ["CVE-2026-15409", "CVE-2026-19868"], label: "sonicwall" },
];
// Safe-versions sample. knownTrains for FortiOS names a train no fixture CVE lists, as U3.5 will pass trains from the
// catalog's lifecycle rows, so the sample has a no_data_in_window row. unmappedCount is 0: every product string in the
// pilot fixtures is mapped or out of scope, so the real data gives no unmapped row. no_fix and unparsed rows do not
// occur in the fixtures with today's catalog patterns either.
const SAFE_PRODUCTS = [
  { vendor: "fortinet", product: "fortios", knownTrains: ["5.6"] },
  // noPattern: the row for a product with no version_pattern is built from a synthetic null pattern, so the sample
  // keeps its pattern_not_set row after the catalog gives fireware-os a pattern.
  { vendor: "watchguard", product: "fireware-os", knownTrains: [], noPattern: true },
];
// CLI sample: the first device of packages/cli/test/fixtures/csv/example.csv.
const DEVICE = { client: "Acme Ltd", device: "fw-edge-01", vendor: "Fortinet", product: "FortiOS", version: "7.2.5", model: "60F" };
const DEVICE_LINE = 2; // the device's line in the CLI's example CSV (header is line 1)
const DEVICE_PRODUCT = { vendor: "fortinet", product: "fortios" };

type Obj = Record<string, unknown>;
interface CatalogFile {
  vendor: { slug: string; name: string; profile: string; vendor_strings?: string[]; own_filer_org_ids?: string[] };
  products: {
    slug: string;
    name: string;
    kind?: string | null;
    version_pattern?: string;
    version_hint?: string;
    platforms?: string[];
    aliases?: { source: string; vendor: string; product: string }[];
  }[];
  out_of_scope?: { source: string; vendor: string; product: string; reason: string }[];
}
interface PilotCve {
  id: string;
  affected: CnaAffected[];
}

const readJson = <T>(p: string): T => JSON.parse(readFileSync(p, "utf8")) as T;

function catalogFiles(): CatalogFile[] {
  const dir = join(ROOT, "catalog/vendors");
  return readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => readJson<CatalogFile>(join(dir, f)));
}

// The catalog as ingest reads it from the database (backfill.ts catalog()), with ids by position.
function ingestCatalog(files: CatalogFile[]): { catalog: Catalog; productSlug: Map<number, string> } {
  const productSlug = new Map<number, string>();
  const catalog: Catalog = { vendors: [], aliases: [], partialListProductIds: [] };
  let pid = 0;
  files.forEach((f, i) => {
    const vendorId = i + 1;
    const strings = new Set<string>(f.vendor.vendor_strings ?? []);
    for (const p of f.products) {
      pid++;
      productSlug.set(pid, p.slug);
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
      ownFilers: [],
      ownFilerOrgIds: f.vendor.own_filer_org_ids ?? [],
    });
  });
  return { catalog, productSlug };
}

function corpusRecord(id: string): { text: string; rec: Obj } {
  const text = readFileSync(join(CORPUS, "cve", `${id}.json`), "utf8");
  return { text, rec: JSON.parse(text) as Obj };
}

const metricsOf = (container: unknown): unknown => (container as Obj | undefined)?.metrics;
const cisaAdp = (rec: Obj): Obj | undefined =>
  ((rec.containers as Obj).adp as Obj[] | undefined)?.find((a) => (a.providerMetadata as Obj | undefined)?.shortName === "CISA-ADP");

function cvssObject(metrics: unknown): { score: number; version: string; vector: string } | undefined {
  const m = pickContainerCvss(metrics);
  return m ? { score: m.score, version: m.version, vector: m.vector } : undefined;
}

function ssvcOf(rec: Obj): { exploitation: string | null; automatable: string | null; technical_impact: string | null } | undefined {
  for (const m of (metricsOf(cisaAdp(rec)) as Obj[] | undefined) ?? []) {
    const other = m.other as Obj | undefined;
    if (other?.type !== "ssvc") continue;
    const opts = ((other.content as Obj | undefined)?.options as Obj[] | undefined) ?? [];
    const get = (k: string): string | null => {
      const o = opts.find((x) => typeof x[k] === "string");
      return o ? (o[k] as string).toLowerCase() : null;
    };
    return { exploitation: get("Exploitation"), automatable: get("Automatable"), technical_impact: get("Technical Impact") };
  }
  return undefined;
}

function kevMap(): Map<string, { date_added: string; due_date: string; ransomware: boolean }> {
  const kev = readJson<{ vulnerabilities: Obj[] }>(join(CORPUS, "known_exploited_vulnerabilities.json"));
  return new Map(
    kev.vulnerabilities.map((v) => [
      v.cveID as string,
      { date_added: v.dateAdded as string, due_date: v.dueDate as string, ransomware: v.knownRansomwareCampaignUse === "Known" },
    ]),
  );
}

function epssMap(): Map<string, { score: number; percentile: number; date: string }> {
  const lines = gunzipSync(readFileSync(join(CORPUS, "epss_scores-current.csv.gz"))).toString("utf8").split(/\r?\n/);
  const date = /score_date:(\d{4}-\d{2}-\d{2})/.exec(lines[0])?.[1] ?? "";
  const out = new Map<string, { score: number; percentile: number; date: string }>();
  for (const l of lines.slice(2)) {
    const [cve, score, pct] = l.split(",");
    if (cve) out.set(cve, { score: Number(score), percentile: Number(pct), date });
  }
  return out;
}

/**
 * A vendor file's ADP notes, picked as worker/publish.ts picks them: ingest stores ADP entries with no vendor id
 * (notes only, never matched), so an ADP entry belongs to this vendor's file when its vendor string, trimmed and
 * without case, is one this record's CNA entries for the vendor use.
 */
export function adpNotesFor(entries: EntryRow[], vendorId: number): Obj[] {
  const key = (s: string) => s.trim().toLowerCase();
  const vendorRaws = new Set(entries.filter((e) => e.container === "cna" && e.vendor_id === vendorId).map((e) => key(e.vendor_raw)));
  return entries
    .filter((e) => e.container !== "cna" && vendorRaws.has(key(e.vendor_raw)))
    .map((e) => ({ container: e.container, vendor_raw: e.vendor_raw, product_raw: e.product_raw, default_status: e.default_status, rules: e.rules }));
}

async function vendorSample(files: CatalogFile[], vendor: string, ids: string[]): Promise<Obj> {
  const { catalog, productSlug } = ingestCatalog(files);
  const vendorId = catalog.vendors.find((v) => v.slug === vendor)?.id;
  if (vendorId === undefined) throw new Error(`catalog has no ${vendor}`);
  const ownOrgIds = (files.find((f) => f.vendor.slug === vendor)?.vendor.own_filer_org_ids ?? []).map((s) => s.toLowerCase());
  const cves: Obj[] = [];
  const unmapped = new Map<string, Set<string>>();
  for (const id of ids) {
    const { text, rec } = corpusRecord(id);
    const upstreamAt = (rec.cveMetadata as Obj).dateUpdated as string;
    const out = await parseRecord(text, { cveId: id, upstreamAt }, catalog);
    if (out.kind !== "record") throw new Error(`${id}: parseRecord gave ${out.kind}`);
    const row = out.row;
    // An issue row names no vendor, so match its vendor string against this vendor's entries (another vendor's unmapped product stays out).
    const vendorRaws = new Set(row.entries.filter((e) => e.vendor_id === vendorId).map((e) => e.vendor_raw));
    for (const i of out.issues) {
      if (i.kind === "unmapped_product" && vendorRaws.has(i.vendor_raw)) unmapped.set(i.product_raw, (unmapped.get(i.product_raw) ?? new Set()).add(id));
    }
    // Entries name a product; an unmapped product string of this vendor goes in unmapped_products (D-13), not here.
    const mine = row.entries.filter((e) => e.container === "cna" && e.vendor_id === vendorId && e.product_id !== null);
    const containers = rec.containers as Obj;
    const cvssCna = cvssObject(metricsOf(containers.cna));
    const cvssAdp = cvssObject(metricsOf(cisaAdp(rec)));
    cves.push({
      id: row.cve_id,
      state: row.state,
      title: row.title,
      published_at: row.published_at,
      updated_at: row.record_updated_at,
      ...(row.state === "withdrawn" ? { withdrawn_at: row.withdrawn_at } : {}),
      filed_by: row.filed_by,
      filed_by_vendor: row.filed_by_org_id !== null && ownOrgIds.includes(row.filed_by_org_id.toLowerCase()),
      ...(row.cvss_score !== null
        ? {
            cvss_version: row.cvss_version,
            cvss_score: row.cvss_score,
            cvss_severity: row.cvss_severity,
            cvss_vector: row.cvss_vector,
            cvss_source: row.cvss_source,
          }
        : {}),
      ...(cvssCna ? { cvss_cna: cvssCna } : {}),
      ...(cvssAdp ? { cvss_adp: cvssAdp } : {}),
      references: row.refs.map((r) => ({ url: r.url, ...(r.name !== undefined ? { name: r.name } : {}), ...(r.tags ? { tags: r.tags } : {}) })),
      entries: mine.map((e) => ({
        product: productSlug.get(e.product_id as number) ?? e.product_raw,
        product_raw: e.product_raw,
        default_status: e.default_status,
        platforms: e.platforms,
        rules: e.rules,
        has_unparsed: e.has_unparsed,
        exact_only: e.exact_only,
      })),
      adp_notes: adpNotesFor(row.entries, vendorId),
    });
  }
  return {
    schema_version: SAMPLE_VERSION,
    vendor,
    coverage: COVERAGE,
    cves,
    unmapped_products: [...unmapped].map(([product_raw, ids]) => ({ product_raw, cves: [...ids].sort() })),
  };
}

// Vendor-part sample (U3.12): the vendor sample's CVEs and unmapped items whose part key, 1 + (CVE number % of),
// is n. The server computes the key in ops.vendor_part (migration 0025); here it only splits a sample.
const VENDOR_PART_OF = 2;
const VENDOR_11_FLAGGED_CVE = "CVE-2025-43892";
function vendorPartSample(vendor: Obj, n: number, of: number): Obj {
  const inPart = (id: string) => 1 + Number(BigInt(id.split("-")[2]) % BigInt(of)) === n;
  const unmapped = (vendor.unmapped_products as { product_raw: string; cves: string[] }[])
    .map((u) => ({ product_raw: u.product_raw, cves: u.cves.filter(inPart) }))
    .filter((u) => u.cves.length > 0);
  return {
    schema_version: SAMPLE_VERSION,
    vendor: vendor.vendor,
    coverage: vendor.coverage,
    part: { n, of },
    cves: (vendor.cves as Obj[]).filter((c) => inPart(c.id as string)),
    unmapped_products: unmapped,
  };
}

function signalsSample(vendors: Obj[]): Obj {
  const kev = kevMap();
  const epss = epssMap();
  const cves = vendors.flatMap((v) => (v.cves as Obj[]).map((c) => c.id as string)).map((id) => {
    const k = kev.get(id);
    const e = epss.get(id);
    const s = ssvcOf(corpusRecord(id).rec);
    return { id, ...(k ? { kev: k } : {}), ...(e ? { epss: e } : {}), ...(s ? { ssvc: s } : {}) };
  });
  return { schema_version: SAMPLE_VERSION, coverage: COVERAGE, cves };
}

// Pilot fixture entries for one catalog product, matched as ingest does (vendor string, then product alias, case ignored).
function productCves(files: CatalogFile[], vendorSlug: string, productSlug: string): { id: string; entries: ReturnType<typeof normalizeEntry>[] }[] {
  const f = files.find((x) => x.vendor.slug === vendorSlug);
  const p = f?.products.find((x) => x.slug === productSlug);
  if (!f || !p) throw new Error(`catalog has no ${vendorSlug}/${productSlug}`);
  const key = (v: string, prod: string) => `${v.trim().toLowerCase()}\0${prod.trim().toLowerCase()}`;
  const names = new Set((p.aliases ?? []).filter((a) => a.source === "cna").map((a) => key(a.vendor, a.product)));
  const pilot = readJson<PilotCve[]>(join(ROOT, "packages/matcher/fixtures/pilot-cves.json"));
  const out: { id: string; entries: ReturnType<typeof normalizeEntry>[] }[] = [];
  for (const c of pilot) {
    const mine = c.affected.filter((a) => names.has(key(a.vendor ?? "", a.product ?? "")));
    if (mine.length) out.push({ id: c.id, entries: mine.map((a) => normalizeEntry(a)) });
  }
  return out;
}

function safeVersionsSample(files: CatalogFile[]): Obj {
  const picked: SafeVersionRow[] = [];
  const seen = new Set<string>();
  for (const sp of SAFE_PRODUCTS) {
    const f = files.find((x) => x.vendor.slug === sp.vendor);
    const p = f?.products.find((x) => x.slug === sp.product);
    if (!f || !p) throw new Error(`catalog has no ${sp.vendor}/${sp.product}`);
    const rows = buildSafeVersionTable({
      product: { id: p.slug, vendor: f.vendor.slug, versionPattern: sp.noPattern ? null : (p.version_pattern ?? null) },
      cves: productCves(files, sp.vendor, sp.product),
      unmappedCount: 0,
      knownTrains: sp.knownTrains,
      asOf: GENERATED_AT,
      coverage: COVERAGE,
    });
    // Keep the first row of each status, so the sample is small and shows every status the data gives.
    for (const r of rows) {
      if (seen.has(r.status)) continue;
      seen.add(r.status);
      picked.push(r);
    }
  }
  return { schema_version: SAMPLE_VERSION, coverage: COVERAGE, rows: picked };
}

function catalogSample(files: CatalogFile[]): Obj {
  const vendors = ["fortinet", "watchguard"].map((slug) => {
    const f = files.find((x) => x.vendor.slug === slug);
    if (!f) throw new Error(`catalog has no ${slug}`);
    return {
      slug: f.vendor.slug,
      name: f.vendor.name,
      profile: f.vendor.profile,
      products: f.products.slice(0, 3).map((p) => ({
        slug: p.slug,
        name: p.name,
        kind: p.kind ?? null,
        version_pattern: p.version_pattern ?? null,
        ...(p.version_hint !== undefined ? { version_hint: p.version_hint } : {}),
        platforms: p.platforms ?? [],
        aliases: (p.aliases ?? []).map((a) => ({ source: a.source, vendor: a.vendor, product: a.product })),
      })),
      out_of_scope: (f.out_of_scope ?? []).slice(0, 2).map((a) => ({ source: a.source, vendor: a.vendor, product: a.product, reason: a.reason })),
    };
  });
  return { schema_version: SAMPLE_VERSION, coverage: COVERAGE, vendors };
}

const ANY_VERSION = "^.{1,64}$";

/** The version just above `v`: its last run of digits plus one, width kept. Null when it has none. */
function bump(v: string): string | null {
  const m = /^(.*?)(\d+)(\D*)$/.exec(v);
  if (!m) return null;
  return `${m[1]}${(BigInt(m[2]) + 1n).toString().padStart(m[2].length, "0")}${m[3]}`;
}

// Fix hint (ARCHITECTURE 5.1): from the matching rule's upper bound, kept only when the matcher over all the
// entries calls the bound (first_fixed) or the next version (later_than) not_affected. Mirrors the CLI's fixOf in
// packages/cli/src/check.ts, which is not exported; this file does not import the CLI package.
export function fixOf(v: Verdict, entries: NormalizedEntry[], pattern: string | null): { kind: "first_fixed" | "later_than"; version: string } | null {
  const r = v.rule;
  if (v.status !== "affected" || !r || r.kind !== "range" || r.status !== "affected" || typeof r.hi !== "string") return null;
  const kind = r.hiInclusive ? "later_than" : "first_fixed";
  const probe = kind === "first_fixed" ? r.hi : bump(r.hi);
  if (probe === null) return null;
  try {
    let s = evaluate(entries, { version: probe, versionPattern: pattern }).status;
    // The next version after an inclusive bound is made up and may not fit the pattern: re-check under any short text.
    if (s === "unverified" && kind === "later_than" && pattern !== null) s = evaluate(entries, { version: probe, versionPattern: ANY_VERSION }).status;
    return s === "not_affected" ? { kind, version: r.hi } : null;
  } catch {
    return null;
  }
}

function cliSample(files: CatalogFile[], signals: Map<string, CveSignals>): Obj {
  const f = files.find((x) => x.vendor.slug === DEVICE_PRODUCT.vendor);
  const p = f?.products.find((x) => x.slug === DEVICE_PRODUCT.product);
  if (!p) throw new Error("catalog has no fortios");
  const counts = { affected: 0, unverified: 0, not_affected: 0, not_listed: 0 };
  const found: { pr: PriorityResult; row: Obj }[] = [];
  for (const c of productCves(files, DEVICE_PRODUCT.vendor, DEVICE_PRODUCT.product)) {
    const v = evaluate(c.entries, { version: DEVICE.version, platform: DEVICE.model, versionPattern: p.version_pattern ?? null });
    counts[v.status]++;
    if (v.status !== "affected" && v.status !== "unverified") continue;
    // The CSV row's tags: internet_facing "yes", criticality "high" (3).
    const pr = priority({ cve_id: c.id, status: v.status }, { internet_facing: true, criticality: 3 }, signals.get(c.id) ?? { status: "missing" });
    const fix = fixOf(v, c.entries, p.version_pattern ?? null);
    found.push({ pr, row: {
      line: DEVICE_LINE,
      client: DEVICE.client,
      device: DEVICE.device,
      vendor: DEVICE.vendor,
      product: DEVICE.product,
      version: DEVICE.version,
      model: DEVICE.model,
      cve: c.id,
      verdict: v.status,
      code: null,
      reason: v.reason,
      note: v.note ?? null,
      fix,
      fix_text: fix === null ? "" : fix.kind === "first_fixed" ? `fixed in ${fix.version}` : `fixed in a version after ${fix.version} in this release line`,
      priority: pr.level,
      priority_label: pr.level,
      priority_reasons: pr.priority_reasons,
      change: "new",
      first_seen: GENERATED_AT,
      acknowledged_at: null,
      ack_note: null,
    } });
  }
  // Highest priority first (the display package's sort); keep the top few.
  const rows = found.sort((a, b) => comparePriority(a.pr, b.pr)).map((f) => f.row);
  return {
    schema_version: SAMPLE_VERSION,
    generated_at: GENERATED_AT,
    client: DEVICE.client,
    cli_version: "0.1.0",
    rules_format: RULES_FORMAT,
    data: { seq: 1, generated_at: GENERATED_AT, last_ingest_at: GENERATED_AT, age_minutes: 0 },
    coverage: COVERAGE,
    attribution: ATTRIBUTION,
    devices: [{ line: DEVICE_LINE, client: DEVICE.client, device: DEVICE.device, vendor: DEVICE.vendor, product: DEVICE.product, version: DEVICE.version, model: DEVICE.model, status: "checked", code: null, reason: null, counts, eol: { status: "unknown", label: "unknown", train: "7.2", eol_date: null, source_url: null, as_of: null, stale: false, banner: null, hardware: { tracked: false, note: "Hardware end of life is not tracked.", url: null } } }],
    rows,
    // Input rows that map to no device (csv-spec): never dropped. An example of a product not in the catalog (csv-spec).
    input_rows: [
      { line: 5, client: DEVICE.client, device: "fw-branch-02", vendor: "Fortinet", product: "FortiExample", version: "1.0", model: null, verdict: "unverified", code: "vendor_product_unknown", reason: "vendor/product not in catalog", issue_url: "https://github.com/Doogit/EdgeWatchlist/issues/new?template=product-not-in-catalog.md" },
    ],
    warnings: [],
  };
}

// Signals for the priority table, from the same corpus files as the signals sample.
function prioritySignals(ids: string[]): Map<string, CveSignals> {
  const kev = kevMap();
  const epss = epssMap();
  const out = new Map<string, CveSignals>();
  for (const id of ids) {
    let rec: Obj;
    try {
      rec = corpusRecord(id).rec;
    } catch {
      continue;
    }
    const k = kev.get(id);
    const s = ssvcOf(rec);
    out.set(id, {
      status: "ok",
      kev: k ? { due_date: k.due_date, ransomware: k.ransomware } : null,
      epss: epss.get(id)?.score ?? null,
      cvss_cna: pickContainerCvss(metricsOf((rec.containers as Obj).cna)),
      cvss_adp: pickContainerCvss(metricsOf(cisaAdp(rec))),
      ssvc: {
        exploitation: (s?.exploitation ?? null) as "none" | "poc" | "active" | null,
        automatable: (s?.automatable ?? null) as "yes" | "no" | null,
        technical_impact: (s?.technical_impact ?? null) as "partial" | "total" | null,
      },
    });
  }
  return out;
}

export const sampleText = (data: unknown): string => `${JSON.stringify(data, null, 2)}\n`;

/** One sample file: its kind, an optional label (a second sample of the same kind), its data, and its version when not SAMPLE_VERSION. */
export interface Sample {
  kind: SampleKind;
  label: string;
  data: Obj;
  version?: string;
}

/** The version a sample's file is named with. */
export const sampleVersion = (s: { version?: string }): string => s.version ?? SAMPLE_VERSION;

/** File name of a sample at a version: `<kind>.<version>.json`, or `<kind>.<version>.<label>.json`. */
export const sampleFileName = (s: { kind: string; label: string }, version: string): string =>
  `${s.kind}.${version}${s.label ? `.${s.label}` : ""}.json`;

/** Every sample, freshly built from the real data and code. Deterministic: same repo, same output. */
export async function buildSamples(): Promise<Sample[]> {
  const files = catalogFiles();
  const vendors: { vendor: string; label: string; data: Obj }[] = [];
  for (const v of VENDOR_SAMPLES) vendors.push({ vendor: v.vendor, label: v.label, data: await vendorSample(files, v.vendor, v.cves) });
  const signals = signalsSample(vendors.map((v) => v.data));
  const safe = safeVersionsSample(files);
  const catalog = catalogSample(files);
  const fortiosIds = productCves(files, DEVICE_PRODUCT.vendor, DEVICE_PRODUCT.product).map((c) => c.id);
  const cli = cliSample(files, prioritySignals(fortiosIds));
  const fortinet = vendors.find((v) => v.vendor === "fortinet");
  if (!fortinet) throw new Error("no fortinet vendor sample");
  // The part body is the vendor 1.1 body: as in fixtures/vendor.1.1.json (written by hand), one real CVE's cvss_cna is
  // shown as cvss_cna_invalid, in the same key position, to show the shape only.
  const fortinet11 = {
    ...fortinet.data,
    cves: (fortinet.data.cves as Obj[]).map((c) =>
      c.id === VENDOR_11_FLAGGED_CVE && "cvss_cna" in c
        ? Object.fromEntries(Object.entries(c).map(([k, v]) => (k === "cvss_cna" ? ["cvss_cna_invalid", true] : [k, v])))
        : c,
    ),
  };
  const parts = Array.from({ length: VENDOR_PART_OF }, (_, i) => vendorPartSample(fortinet11, i + 1, VENDOR_PART_OF));
  const fileOf = (kind: string, name: string, prefix: string, d: Obj, extra: Obj = {}): Obj => {
    const text = sampleText(d);
    const sha256 = createHash("sha256").update(text).digest("hex");
    return { kind, name, path: `${prefix}.${sha256.slice(0, 16)}.json`, sha256, bytes: Buffer.byteLength(text), ...extra };
  };
  const indexOf = (version: string, files: Obj[]): Obj => ({
    schema_version: version,
    generated_at: GENERATED_AT,
    seq: 1,
    rules_format: RULES_FORMAT,
    latest_cli_version: "0.1.0",
    coverage: COVERAGE,
    status: { last_ingest_at: GENERATED_AT, ingest_lag_minutes: 0 },
    attribution: ATTRIBUTION,
    files,
  });
  const catalogFile = fileOf("catalog", "catalog", "v1/catalog", catalog);
  const tail = [fileOf("signals", "signals", "v1/signals", signals), fileOf("safe-versions", "safe-versions", "v1/safe-versions", safe)];
  // Index 1.0: one vendor file per vendor.
  const index = indexOf(SAMPLE_VERSION, [catalogFile, ...vendors.map((v) => fileOf("vendor", v.vendor, `v1/vendors/${v.vendor}`, v.data)), ...tail]);
  // Index 1.1 (U3.12): fortinet as a complete part set (and no fortinet vendor entry), sonicwall as one vendor file.
  const index11 = indexOf("1.1", [
    catalogFile,
    ...vendors.filter((v) => v !== fortinet).map((v) => fileOf("vendor", v.vendor, `v1/vendors/${v.vendor}`, v.data)),
    ...parts.map((p, i) =>
      fileOf("vendor-part", `fortinet.p${i + 1}`, `v1/vendor-parts/fortinet.p${i + 1}`, p, { vendor: "fortinet", part: i + 1, parts: VENDOR_PART_OF }),
    ),
    ...tail,
  ]);
  return [
    { kind: "index", label: "", data: index },
    { kind: "index", label: "", data: index11, version: "1.1" },
    { kind: "catalog", label: "", data: catalog },
    ...vendors.map((v): Sample => ({ kind: "vendor", label: v.label, data: v.data })),
    { kind: "vendor-part", label: "", data: parts[0] },
    { kind: "signals", label: "", data: signals },
    { kind: "safe-versions", label: "", data: safe },
    { kind: "cli-output", label: "", data: cli },
  ];
}

export const FIXTURES_DIR = join(ROOT, "schemas/v1/fixtures");

async function main(): Promise<void> {
  if (!process.argv.includes("--write")) {
    console.error("usage: tsx scripts/schema-samples.ts --write [--force]");
    process.exit(1);
  }
  const force = process.argv.includes("--force");
  for (const s of await buildSamples()) {
    const path = join(FIXTURES_DIR, sampleFileName(s, sampleVersion(s)));
    // Released samples are frozen: never overwrite one unless asked (only for a sample not yet released).
    if (existsSync(path) && !force) {
      console.error(`skipped ${path}: exists and is frozen (--force to overwrite an unreleased sample)`);
      continue;
    }
    writeFileSync(path, sampleText(s.data));
    console.log(`wrote ${path}`);
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  await main();
}
