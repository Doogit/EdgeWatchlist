// U6.6a items 6-7: a real-shaped published data set for the browser, built as test/shared-verdicts.test.ts
// builds it (402 real pilot records through the matcher's normaliser and the real catalog), served from
// local memory by the route guard under the data host's storage path. Node built-ins only.
// The expected verdicts come from the CLI's own pipeline (packages/cli/src/check.ts runCheck, unedited) over
// the same files, as that test does: the oracle is the CLI, not this file.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { namesOneVersion, normalizeEntry } from "../../../packages/matcher/src/normalize.ts";
import { profileFor } from "../../../packages/matcher/src/profiles.ts";
import type { CnaAffected, Rule } from "../../../packages/matcher/src/types.ts";
import { EXACT_ONLY_PARSER, OPEN_HEAD_PARSER, PARTIAL_LIST_PARSER, SINGLE_POINT_PARSER, XR_MAINTENANCE_PARSER } from "../../../packages/matcher/src/types.ts";

// biome-ignore lint/suspicious/noExplicitAny: loose JSON built by this file
type Json = any;
const root = new URL("../../../", import.meta.url);
const readJson = (rel: string): Json => JSON.parse(readFileSync(new URL(rel, root), "utf8"));
export const DATA_PREFIX = "/data/";

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");
const key = (vendor: string, product: string) => `${norm(vendor)}\0${norm(product)}`;
const encode = (v: unknown) => new TextEncoder().encode(`${JSON.stringify(v, null, 2)}\n`);

export type DeviceRow = { vendor: string; product: string; version: string; name?: string };
export const SAMPLE: DeviceRow[] = readJson("packages/matcher/scripts/sample-watchlist.json");

// has_unparsed and exact_only as the ingest worker derives them (ingest-cves parse.ts buildEntry), from the
// matcher's rules, with no override and no D-26 catch-all (this file normalises with no filer data).
function flags(a: CnaAffected, e: ReturnType<typeof normalizeEntry>) {
  const rules = e.rules;
  const pointRules = e.defaultStatus === "affected" ? normalizeEntry({ ...a, defaultStatus: undefined }).rules : rules;
  const statement = (r: Rule) => JSON.stringify([r.raw?.version, r.raw?.upper]);
  const points = new Set(pointRules.filter((r) => r.parser === SINGLE_POINT_PARSER).map(statement));
  const point = (r: Rule) => r.parser === SINGLE_POINT_PARSER || (points.has(statement(r)) && (r.kind === "exact" || (r.kind === "range" && r.hiInclusive === true)));
  const profile = profileFor(a.vendor ?? "");
  const exact = (r: Rule) => r.kind === "exact" || point(r) || namesOneVersion(r, profile);
  return {
    hasUnparsed: rules.some((r) => r.kind === "unparsed"),
    exactOnly:
      rules.some(exact) &&
      rules.every(
        (r) =>
          exact(r) ||
          r.parser === EXACT_ONLY_PARSER ||
          r.parser === PARTIAL_LIST_PARSER ||
          r.parser === OPEN_HEAD_PARSER ||
          r.parser === XR_MAINTENANCE_PARSER ||
          ((r.kind === "unparsed" || r.kind === "unspecified") && r.status === "unaffected"),
      ),
  };
}

export function build() {
  const design = (readJson("packages/matcher/fixtures/pilot-cves.json") as Array<{ id: string; cohort: string; affected: CnaAffected[] }>).filter((f) => f.cohort !== "jul");
  const catalog: Json = { schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, vendors: [] };
  const where = new Map<string, { vendor: string; product: string }>();
  const vendorOf = new Map<string, string>();
  for (const name of readdirSync(new URL("catalog/vendors/", root)).filter((n) => n.endsWith(".json")).sort()) {
    const file = readJson(`catalog/vendors/${name}`);
    const products = file.products.map((p: Json) => ({
      slug: p.slug,
      name: p.name,
      kind: p.kind ?? null,
      version_pattern: p.version_pattern ?? null,
      platforms: p.platforms ?? [],
      aliases: p.aliases,
    }));
    for (const p of products) for (const a of p.aliases) {
      where.set(key(a.vendor, a.product), { vendor: file.vendor.slug, product: p.slug });
      vendorOf.set(norm(a.vendor), file.vendor.slug);
    }
    catalog.vendors.push({ slug: file.vendor.slug, name: file.vendor.name, profile: file.vendor.profile, products, out_of_scope: file.out_of_scope });
  }
  const files = new Map<string, Json>();
  for (const f of design) {
    for (const a of f.affected) {
      const hit = where.get(key(a.vendor ?? "", a.product ?? ""));
      const fileOf = (slug: string) => {
        const file = files.get(slug) ?? { schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, vendor: slug, cves: [], unmapped_products: [] };
        files.set(slug, file);
        return file;
      };
      // The publisher's CVE object (vendorFileBody): every field, nulls where the record has no value here.
      const cveIn = (file: Json) => {
        let cve = file.cves.find((c: Json) => c.id === f.id);
        if (!cve) {
          cve = {
            id: f.id, state: "published", title: null, published_at: null, updated_at: null, filed_by: null, filed_by_vendor: false,
            cvss_version: null, cvss_score: null, cvss_severity: null, cvss_vector: null, cvss_source: null,
            references: [], entries: [], adp_notes: [],
          };
          file.cves.push(cve);
        }
        return cve;
      };
      if (!hit) {
        // A product string the catalog does not map, under a vendor it knows: the publisher lists the CVE with no entries
        // and lists the string with its CVEs (D-13), which makes the CVE `unverified` for every device of that vendor.
        const slug = vendorOf.get(norm(a.vendor ?? ""));
        if (!slug) continue;
        const file = fileOf(slug);
        cveIn(file);
        const list = file.unmapped_products;
        const u = list.find((x: Json) => x.product_raw === (a.product ?? ""));
        if (u) {
          if (!u.cves.includes(f.id)) u.cves.push(f.id);
        } else list.push({ product_raw: a.product ?? "", cves: [f.id] });
        continue;
      }
      const e = normalizeEntry(a);
      const cve = cveIn(fileOf(hit.vendor));
      const { hasUnparsed, exactOnly } = flags(a, e);
      cve.entries.push({ product: hit.product, default_status: e.defaultStatus, platforms: e.platforms ?? [], rules: e.rules, has_unparsed: hasUnparsed, exact_only: exactOnly });
    }
  }
  // Sorted as vendorFileBody sorts: CVEs by year then number, product strings and their CVE lists likewise.
  const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  const cmpCve = (a: string, b: string) => {
    const pa = a.split("-");
    const pb = b.split("-");
    return Number(pa[1]) - Number(pb[1]) || Number(pa[2]) - Number(pb[2]) || cmpStr(a, b);
  };
  for (const file of files.values()) {
    file.cves.sort((a: Json, b: Json) => cmpCve(a.id, b.id));
    file.unmapped_products.sort((a: Json, b: Json) => cmpStr(a.product_raw, b.product_raw));
    for (const u of file.unmapped_products) u.cves.sort(cmpCve);
  }
  return { catalog, vendors: files, signals: readJson("schemas/v1/fixtures/signals.1.0.json"), safeVersions: readJson("schemas/v1/fixtures/safe-versions.1.0.json") };
}

/**
 * Index plus every data file, content-addressed, keyed by path under DATA_PREFIX. `ingestAt` is the data's last ingest time.
 * `texts` is the optional texts body (texts.1.0.schema.json); with none, no texts file is listed.
 */
export function publishedFiles(ingestAt: string, data: ReturnType<typeof build> & { texts?: Json } = build()): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  const index = readJson("schemas/v1/fixtures/index.1.0.json");
  index.status.last_ingest_at = ingestAt;
  index.generated_at = ingestAt;
  index.out_of_sync = [];
  index.files = [];
  const put = (entry: Json, value: unknown) => {
    const bytes = encode(value);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    const path = `v1/${entry.stem}.${sha256.slice(0, 16)}.json`;
    const { stem: _stem, ...rest } = entry;
    out.set(path, bytes);
    index.files.push({ ...rest, path, sha256, bytes: bytes.byteLength });
  };
  put({ kind: "catalog", name: "catalog", stem: "catalog" }, data.catalog);
  put({ kind: "signals", name: "signals", stem: "signals" }, data.signals);
  put({ kind: "safe-versions", name: "safe-versions", stem: "safe-versions" }, data.safeVersions);
  if (data.texts) put({ kind: "texts", name: "texts", stem: "texts" }, data.texts);
  for (const [slug, file] of data.vendors) put({ kind: "vendor", name: slug, stem: `vendors/${slug}` }, file);
  out.set("v1/index.json", encode(index));
  return out;
}

/** The CLI's per-device results over the same files: the oracle for item 7. */
export async function cliDevices(files: Map<string, Uint8Array>, rows: DeviceRow[], now: Date): Promise<Json[]> {
  const cli = new URL("packages/cli/src/", root).href;
  const { runCheck } = await import(`${cli}check.ts`);
  const { LOCAL_INDEX, memoryStore } = await import(`${cli}sync.ts`);
  const store = memoryStore();
  for (const [path, bytes] of files) store.write(path === "v1/index.json" ? LOCAL_INDEX : path, bytes);
  const q = (s: string) => `"${s.replaceAll('"', '""')}"`;
  const csv = ["client,device,vendor,product,version,model,internet_facing,criticality", ...rows.map((r, i) => `Acme,dev-${i},${q(r.vendor)},${q(r.product)},${q(r.version)},,,`)].join("\n");
  const out = await runCheck({ csv: new TextEncoder().encode(`${csv}\n`), store, now: () => now });
  if (!out.ok) throw new Error(out.message);
  return out.result.devices;
}
