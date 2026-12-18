// U4.20 set G generator (D-49 "synthetic inventory built from the catalog"): rows come from
// catalog/vendors/*.json alone, at test time, from a fixed seed. No CSV is committed. Each row carries what the
// catalog says about it (pattern, end-of-life train), so the tests' expected values never come from a CLI run.
import { type CatalogFile, cell, seeded } from "./inventory-fixtures.ts";

export const SEED = 20261216;
export const CLIENTS = 30;
export const SPREAD_ROWS = 900;
/** Matches no catalog pattern (each generated row checks that), is under 64 characters, and holds no CSV meta. */
export const OFF_PATTERN = "zz-off-pattern-~1";
/** The version of the one row a product with no `observed.version_examples` gets. */
export const PLACEHOLDER = "1.0.0";

export type GRow = {
  vendor: string;
  product: string;
  version: string;
  vendorSlug: string;
  productSlug: string;
  kind: "example" | "placeholder" | "off_pattern" | "eol_train";
  /** The catalog's version_pattern, or null. */
  pattern: string | null;
  /** For an end-of-life train row: the train it was built from. */
  train: string | null;
};

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");

/** The CSV vendor and product strings for a product: a CNA alias whose product string no other product of any
 * vendor shares, else the slug pair (resolve accepts the slug, csv-spec section 4). */
function names(files: CatalogFile[], vendor: CatalogFile, product: CatalogFile): { vendor: string; product: string } {
  const owners = new Map<string, Set<string>>();
  for (const f of files) {
    for (const p of f.products) {
      for (const k of [p.slug, p.name, ...p.aliases.map((a: { product: string }) => a.product)].map(norm)) {
        const s = owners.get(k) ?? new Set<string>();
        s.add(`${f.vendor.slug}/${p.slug}`);
        owners.set(k, s);
      }
    }
  }
  const own = `${vendor.vendor.slug}/${product.slug}`;
  const alias = product.aliases.find((a: { product: string }) => owners.get(norm(a.product))?.size === 1 && owners.get(norm(a.product))?.has(own));
  return alias ? { vendor: alias.vendor, product: alias.product } : { vendor: vendor.vendor.slug, product: product.slug };
}

/** A version in the train that the product's pattern admits, or null when none of the simple forms fits. */
function trainVersion(train: string, pattern: string | null): string | null {
  if (pattern === null) return `${train}.0`;
  const re = new RegExp(pattern);
  return [train, `${train}.0`, `${train}.0.0`].find((v) => re.test(v)) ?? null;
}

/** Base rows: one per product per observed version example, one off-pattern row per patterned product, one per
 * end-of-life train row. */
export function baseRows(files: CatalogFile[]): { rows: GRow[]; untestableTrains: string[] } {
  const rows: GRow[] = [];
  const untestableTrains: string[] = [];
  for (const file of files) {
    for (const p of file.products) {
      const n = names(files, file, p);
      const pattern: string | null = p.version_pattern ?? null;
      const base = { vendor: n.vendor, product: n.product, vendorSlug: file.vendor.slug, productSlug: p.slug, pattern, train: null };
      const examples: string[] = p.observed?.version_examples ?? [];
      for (const v of examples) rows.push({ ...base, version: v, kind: "example" });
      // A product with no observed example still gets one row, so every product is in the set.
      if (examples.length === 0) rows.push({ ...base, version: PLACEHOLDER, kind: "placeholder" });
      if (pattern !== null) {
        if (new RegExp(pattern).test(OFF_PATTERN)) throw new Error(`${p.slug}: pattern admits the off-pattern value`);
        rows.push({ ...base, version: OFF_PATTERN, kind: "off_pattern" });
      }
      for (const t of p.trains ?? []) {
        if (t.train === "*" || t.status !== "end_of_life") continue;
        const v = trainVersion(t.train, pattern);
        if (v === null) untestableTrains.push(`${p.slug} ${t.train}`);
        else rows.push({ ...base, version: v, kind: "eol_train", train: t.train });
      }
    }
  }
  return { rows, untestableTrains };
}

/** The base rows spread over invented clients to SPREAD_ROWS rows; every device name is unique. */
export function spread(rows: GRow[], seed = SEED): Array<GRow & { client: string; device: string }> {
  const rand = seeded(seed);
  const out: Array<GRow & { client: string; device: string }> = [];
  for (let i = 0; i < Math.max(SPREAD_ROWS, rows.length); i++) {
    const r = i < rows.length ? (rows[i] as GRow) : (rows[Math.floor(rand() * rows.length)] as GRow);
    out.push({ ...r, client: `Client ${String(1 + Math.floor(rand() * CLIENTS)).padStart(2, "0")}`, device: `g-${i}` });
  }
  return out;
}

export const csvLine = (r: { client: string; device: string; vendor: string; product: string; version: string }, extra = ",,,") =>
  `${cell(r.client)},${cell(r.device)},${cell(r.vendor)},${cell(r.product)},${cell(r.version)}${extra}`;

/** U4.20 E: a unique sentinel in every client and device cell of sets A and G (canary.test.ts, sentinel.net.test.ts). */
export const SENTINEL = /snt\d+q/i;
export const hasSentinel = (s: string) => SENTINEL.test(s);
export function sentinelLines(a: Array<{ vendor: string; product: string; label: { version: string } }>, g: GRow[]): string[] {
  const rows = [
    ...a.map((r) => ({ vendor: r.vendor, product: r.product, version: r.label.version })),
    ...g.map((r) => ({ vendor: r.vendor, product: r.product, version: r.version })),
  ];
  return rows.map((r, i) => csvLine({ ...r, client: `Org Snt${2 * i}q`, device: `dev-Snt${2 * i + 1}q` }));
}
