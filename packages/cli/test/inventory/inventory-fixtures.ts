// U4.20 test data: a synced store built from frozen real CVE records through the matcher's normaliser and
// the real catalog (catalog/vendors/*.json), the way check-golden.test.ts builds its store. Nothing here
// runs the CLI or the matcher's evaluate: expected values in the inventory tests come from the labels
// (docs/labels/labelled-set.json) and the catalog only.
import { normalizeEntry } from "../../../matcher/src/normalize.ts";
import type { CnaAffected } from "../../../matcher/src/types.ts";
import { LOCAL_INDEX, memoryStore, type Store } from "../../src/sync.ts";
import { baseIndex, encode, entryFor, fixtureFiles, type Json } from "../sync-fixtures.ts";

export const ROOT = new URL("../../../../", import.meta.url);

export type Fixture = { id: string; cohort: string; affected: CnaAffected[] };
export type CatalogFile = Json;

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");
export const aliasKey = (vendor: string, product: string) => `${norm(vendor)}\0${norm(product)}`;

/** Every vendor file under catalog/vendors, parsed, sorted by file name so the order is stable. */
export async function catalogFiles(): Promise<CatalogFile[]> {
  const names: string[] = [];
  for await (const f of Deno.readDir(new URL("catalog/vendors/", ROOT))) if (f.name.endsWith(".json")) names.push(f.name);
  names.sort();
  return Promise.all(names.map(async (n) => JSON.parse(await Deno.readTextFile(new URL(`catalog/vendors/${n}`, ROOT)))));
}

/** CNA alias (vendor, product) -> catalog vendor and product slug. */
export function aliasMap(files: CatalogFile[]): Map<string, { vendor: string; product: string }> {
  const where = new Map<string, { vendor: string; product: string }>();
  for (const file of files) {
    for (const p of file.products) for (const a of p.aliases) where.set(aliasKey(a.vendor, a.product), { vendor: file.vendor.slug, product: p.slug });
  }
  return where;
}

export async function readFixtures(path: string): Promise<Fixture[]> {
  return JSON.parse(await Deno.readTextFile(new URL(path, ROOT)));
}

/** A store as a finished sync leaves it: the published catalog shape of the real catalog, and one vendor file per
 * catalog vendor named by the records' mapped CNA entries. Entries with no catalog alias are left out, as in
 * check-golden.test.ts (D-13 data is covered by check.test.ts). */
export async function storeFrom(
  fixtures: Fixture[],
  opts: { files?: CatalogFile[]; trains?: boolean; index?: (index: Json) => void } = {},
): Promise<Store & { files: Map<string, Uint8Array> }> {
  const cat = opts.files ?? (await catalogFiles());
  const where = aliasMap(cat);
  // Products flagged partial_exact_lists, normalised as ingest does; their fixture records are all vendor-filed.
  const partial = new Set<string>(cat.flatMap((file) => file.products.filter((p: Json) => p.partial_exact_lists === true).map((p: Json) => p.slug)));
  const catalog: Json = {
    schema_version: "1.1",
    coverage: { since: "2024-01-01", plus_kev: true },
    vendors: cat.map((file) => ({
      slug: file.vendor.slug,
      name: file.vendor.name,
      profile: file.vendor.profile,
      hardware_eol_url: file.vendor.hardware_eol_url ?? null,
      products: file.products.map((p: Json) => ({
        slug: p.slug,
        name: p.name,
        kind: p.kind ?? null,
        version_pattern: p.version_pattern ?? null,
        platforms: p.platforms ?? [],
        aliases: p.aliases,
        trains: opts.trains === false ? null : (p.trains ?? null),
      })),
      out_of_scope: file.out_of_scope,
    })),
  };

  // Every catalog vendor gets a file, so a device is never unverified only because no record names its vendor.
  const vendorFiles = new Map<string, Json>();
  for (const file of cat) {
    vendorFiles.set(file.vendor.slug, { schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, vendor: file.vendor.slug, cves: [], unmapped_products: [] });
  }
  for (const f of fixtures) {
    const byVendor = new Map<string, Json[]>();
    for (const a of f.affected) {
      const hit = where.get(aliasKey(a.vendor ?? "", a.product ?? ""));
      if (!hit) continue;
      const e = normalizeEntry(a, partial.has(hit.product) ? { filedByVendor: true, partialList: true } : undefined);
      const list = byVendor.get(hit.vendor) ?? [];
      byVendor.set(hit.vendor, list);
      list.push({ product: hit.product, product_raw: a.product, default_status: e.defaultStatus, platforms: e.platforms ?? [], rules: e.rules });
    }
    for (const [vendor, entries] of byVendor) {
      const file = vendorFiles.get(vendor) as Json;
      file.cves.push({ id: f.id, state: "published", entries });
    }
  }

  const store = memoryStore();
  for (const [path, bytes] of await fixtureFiles()) store.write(path, bytes);
  const index = baseIndex();
  index.out_of_sync = [];
  index.files = index.files.filter((e: Json) => e.kind !== "catalog" && e.kind !== "vendor");
  const catBytes = encode(catalog);
  const catEntry = await entryFor("catalog", "catalog", catBytes);
  store.write(catEntry.path, catBytes);
  index.files.push(catEntry);
  for (const [vendor, file] of vendorFiles) {
    const bytes = encode(file);
    const entry = await entryFor("vendor", vendor, bytes);
    store.write(entry.path, bytes);
    index.files.push(entry);
  }
  opts.index?.(index);
  store.write(LOCAL_INDEX, encode(index));
  return store;
}

/** One CSV cell, quoted, with inner quotes doubled. */
export const cell = (s: string) => `"${s.replaceAll('"', '""')}"`;

/** mulberry32: a small seeded generator, so generated rows are the same on every run. */
export function seeded(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
