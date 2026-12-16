// U4.4b: resolve U4.4a's valid CSV rows against the synced catalog (docs/csv-spec.md section 4,
// ARCHITECTURE 4.1 and 7.1, D-47, D-48). Pure: the catalog, the local index and the missing-records
// list come in as arguments; resolveFromStore reads them through the shared loader. Rule 2: no row is
// dropped and nothing unresolvable defaults to "not affected". Rule 5 and D-66: the catalog is fetched
// data, so it is checked at the boundary, and no reason below quotes it.
// Not checked here: that the vendor's rules file is held locally. U4.5 loads it and must give
// `unverified` for a resolved device whose vendor file is missing.
import { backtrackChoices } from "../../matcher/src/evaluate.ts";
import type { UnverifiedRow, ValidRow } from "./csv.ts";
import { keyOf } from "./csv.ts";
import { loadLocalFile } from "./local-data.ts";
import {
  type LocalIndex,
  type MissingRecord,
  readMissingRecords,
  type Store,
  SUPPORTED_RULES_FORMAT_MAJOR,
} from "./sync.ts";

export type ResolveReasonCode =
  | "vendor_product_unknown"
  | "vendor_product_ambiguous"
  | "rules_format_newer"
  | "data_out_of_sync"
  | "data_unavailable"
  | "data_unreadable"
  | "version_pattern_missing"
  | "version_pattern_invalid"
  | "version_pattern_failed";

export type RowOutcome =
  | {
    status: "resolved";
    line: number;
    row: ValidRow;
    /** Catalog slugs (checked against a slug pattern). */
    vendor: string;
    product: string;
    /** CVE ids named in missing-records.json for this vendor: each is `unverified` for this device (U4.5). */
    missingRecords: readonly string[];
  }
  | { status: "unverified"; line: number; row: ValidRow; code: ResolveReasonCode; reason: string }
  | {
    status: "out_of_scope";
    line: number;
    row: ValidRow;
    /** Fetched text from the catalog, at most 500 characters (a longer one makes the catalog unreadable). Escape it before printing; agent mode never prints it (D-66). */
    catalogReason: string;
  };

export type ResolveResult = {
  /** One outcome per valid CSV row, in file order. */
  devices: RowOutcome[];
  /** U4.4a's own unverified rows, unchanged. */
  csvUnverified: UnverifiedRow[];
  counts: { resolved: number; unverified: number; outOfScope: number; csvUnverified: number };
};

export type ResolveData =
  | { ok: true; index: Pick<LocalIndex, "rules_format" | "out_of_sync">; catalog: unknown; missing: MissingRecord[] }
  | { ok: false; code: "data_unavailable" | "data_unreadable"; reason: string };

const MAX_VENDORS = 1000;
const MAX_PRODUCTS = 2000;
const MAX_ALIASES = 1000;
const MAX_OUT_OF_SCOPE = 5000;
const MAX_STRING = 500;
const MAX_PATTERN = 200;
const MAX_BACKTRACK_CHOICES = 10_000; // twin of the matcher's limit
const MAX_VERSION = 64; // twin of the matcher's limit (evaluate.ts, train.ts): longer is always refused there
const SLUG =/^[a-z0-9-]{1,100}$/;

type Alias = { vendor: string; product: string };
type Product = { slug: string; name: string; pattern: string | null; aliases: Alias[] };
type Vendor = { slug: string; name: string; products: Product[]; outOfScope: Array<Alias & { reason: string }> };

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): v is string => typeof v === "string" && v.length <= MAX_STRING;
const list = (v: unknown, max: number): v is unknown[] => Array.isArray(v) && v.length <= max;

function readAlias(a: unknown): Alias | null {
  return isObj(a) && str(a.vendor) && str(a.product) ? { vendor: a.vendor, product: a.product } : null;
}

/** Shape check without Ajv. Null means the catalog is not usable, so no row may resolve against it. */
function readCatalog(c: unknown): Vendor[] | null {
  if (!isObj(c) || !list(c.vendors, MAX_VENDORS)) return null;
  const out: Vendor[] = [];
  const vendorSlugs = new Set<string>();
  for (const v of c.vendors) {
    if (!isObj(v) || typeof v.slug !== "string" || !SLUG.test(v.slug) || !str(v.name)) return null;
    if (vendorSlugs.has(v.slug)) return null;
    vendorSlugs.add(v.slug);
    if (!list(v.products, MAX_PRODUCTS) || !list(v.out_of_scope, MAX_OUT_OF_SCOPE)) return null;
    const products: Product[] = [];
    const productSlugs = new Set<string>();
    for (const p of v.products) {
      if (!isObj(p) || typeof p.slug !== "string" || !SLUG.test(p.slug) || !str(p.name) || !list(p.aliases, MAX_ALIASES)) return null;
      if (productSlugs.has(p.slug)) return null;
      productSlugs.add(p.slug);
      const pattern = p.version_pattern;
      if (pattern !== null && typeof pattern !== "string") return null;
      const aliases: Alias[] = [];
      for (const a of p.aliases) {
        const al = readAlias(a);
        if (!al) return null;
        aliases.push(al);
      }
      products.push({ slug: p.slug, name: p.name, pattern, aliases });
    }
    const outOfScope: Vendor["outOfScope"] = [];
    for (const o of v.out_of_scope) {
      const al = readAlias(o);
      if (!al || !isObj(o) || !str(o.reason)) return null;
      outOfScope.push({ ...al, reason: o.reason });
    }
    out.push({ slug: v.slug, name: v.name, products, outOfScope });
  }
  return out;
}

/** Vendor keys (csv-spec section 4): the slug, the name and every alias vendor string of the vendor. */
const vendorKeys = (v: Vendor): Set<string> =>
  new Set([
    keyOf(v.slug),
    keyOf(v.name),
    ...v.products.flatMap((p) => p.aliases.map((a) => keyOf(a.vendor))),
    ...v.outOfScope.map((o) => keyOf(o.vendor)),
  ]);

const productKeys = (p: Product): Set<string> => new Set([keyOf(p.slug), keyOf(p.name), ...p.aliases.map((a) => keyOf(a.product))]);

type Match =
  | { kind: "none" }
  | { kind: "ambiguous" }
  | { kind: "product"; vendor: Vendor; product: Product }
  | { kind: "out_of_scope"; reason: string };

type VendorIndex = { vendor: Vendor; products: Map<string, Product[]>; scope: Map<string, string[]> };

const push = <T>(m: Map<string, T[]>, k: string, v: T): void => {
  const l = m.get(k);
  if (l) l.push(v);
  else m.set(k, [v]);
};

/** Built once per resolveRows call: vendor key to vendors, and per vendor product key to products and scope reasons. */
function indexCatalog(vendors: Vendor[]): Map<string, VendorIndex[]> {
  const byVendor = new Map<string, VendorIndex[]>();
  for (const v of vendors) {
    const idx: VendorIndex = { vendor: v, products: new Map(), scope: new Map() };
    for (const p of v.products) for (const k of productKeys(p)) push(idx.products, k, p);
    for (const o of v.outOfScope) push(idx.scope, keyOf(o.product), o.reason);
    for (const k of vendorKeys(v)) push(byVendor, k, idx);
  }
  return byVendor;
}

function match(index: Map<string, VendorIndex[]>, vendorStr: string, productStr: string): Match {
  const pk = keyOf(productStr);
  const hits: Array<{ vendor: Vendor; product: Product }> = [];
  const scope: string[] = [];
  for (const idx of index.get(keyOf(vendorStr)) ?? []) {
    for (const p of idx.products.get(pk) ?? []) hits.push({ vendor: idx.vendor, product: p });
    scope.push(...(idx.scope.get(pk) ?? []));
  }
  if (hits.length > 1 || (hits.length === 1 && scope.length > 0)) return { kind: "ambiguous" };
  if (hits.length === 1) return { kind: "product", ...hits[0] };
  if (scope.length > 0) return { kind: "out_of_scope", reason: scope[0] };
  return { kind: "none" };
}

const noMissing: readonly string[] = Object.freeze([]);

const RULES_FORMAT =/^(\d{1,9})\.\d{1,9}\.\d{1,9}$/;

type Compiled = { re: RegExp } | { bad: { code: ResolveReasonCode; reason: string } };

/** Same gate as the matcher (length and backtracking bound); "" means "not set", as in the matcher. */
function compilePattern(pattern: string | null): Compiled {
  if (pattern === null || pattern === "") {
    return { bad: { code: "version_pattern_missing", reason: "the catalog has no version pattern for this product, so the version cannot be checked" } };
  }
  try {
    if (pattern.length > MAX_PATTERN || !(backtrackChoices(pattern) <= MAX_BACKTRACK_CHOICES)) throw new Error("unsafe");
    return { re: new RegExp(pattern) };
  } catch {
    return { bad: { code: "version_pattern_invalid", reason: "the catalog's version pattern for this product cannot be used" } };
  }
}

export function resolveRows(
  parsed: { rows: ValidRow[]; unverified: UnverifiedRow[] },
  data: ResolveData,
): ResolveResult {
  const devices: RowOutcome[] = [];
  const fail = (row: ValidRow, code: ResolveReasonCode, reason: string): RowOutcome => ({
    status: "unverified",
    line: row.line,
    row,
    code,
    reason,
  });

  let whole: { code: ResolveReasonCode; reason: string } | null = null;
  let index = new Map<string, VendorIndex[]>();
  const compiled = new Map<Product, Compiled>();
  const outOfSync = new Set<string>();
  const missingBy = new Map<string, string[]>();
  if (!data.ok) whole = { code: data.code, reason: data.reason };
  else {
    const m = RULES_FORMAT.exec(data.index.rules_format);
    const cat = readCatalog(data.catalog);
    if (!m) whole = { code: "data_unreadable", reason: "the published rules format could not be read; run `edge-watchlist sync`" };
    else if (Number(m[1]) > SUPPORTED_RULES_FORMAT_MAJOR) whole = { code: "rules_format_newer", reason: "the published rules need a newer CLI: update the CLI" };
    else if (!cat) whole = { code: "data_unreadable", reason: "the synced catalog is not in the expected shape; run `edge-watchlist sync`" };
    else {
      index = indexCatalog(cat);
      for (const s of data.index.out_of_sync) outOfSync.add(s);
      for (const r of data.missing) push(missingBy, r.vendor, r.cve);
      for (const l of missingBy.values()) Object.freeze(l);
    }
  }

  for (const row of parsed.rows) {
    if (whole) {
      devices.push(fail(row, whole.code, whole.reason));
      continue;
    }
    const m = match(index, row.vendor, row.product);
    if (m.kind === "none") devices.push(fail(row, "vendor_product_unknown", "the vendor and product are not in the catalog"));
    else if (m.kind === "ambiguous") devices.push(fail(row, "vendor_product_ambiguous", "the vendor and product match more than one catalog product"));
    else if (m.kind === "out_of_scope") devices.push({ status: "out_of_scope", line: row.line, row, catalogReason: m.reason });
    else if (outOfSync.has(m.vendor.slug)) devices.push(fail(row, "data_out_of_sync", "data out of sync for this vendor; run `edge-watchlist sync`"));
    else {
      let c = compiled.get(m.product);
      if (!c) {
        c = compilePattern(m.product.pattern);
        compiled.set(m.product, c);
      }
      if ("bad" in c) devices.push(fail(row, c.bad.code, c.bad.reason));
      else if (row.version.length > MAX_VERSION || !c.re.test(row.version)) {
        devices.push(fail(row, "version_pattern_failed", "the version does not match the form this product's versions take"));
      } else {
        devices.push({
          status: "resolved",
          line: row.line,
          row,
          vendor: m.vendor.slug,
          product: m.product.slug,
          missingRecords: missingBy.get(m.vendor.slug) ?? noMissing,
        });
      }
    }
  }
  const n = (s: RowOutcome["status"]) => devices.filter((d) => d.status === s).length;
  return {
    devices,
    csvUnverified: parsed.unverified,
    counts: {
      resolved: n("resolved"),
      unverified: n("unverified"),
      outOfScope: n("out_of_scope"),
      csvUnverified: parsed.unverified.length,
    },
  };
}

export const MISSING_UNREADABLE = "the local list of missing records could not be read; run `edge-watchlist sync`";

/**
 * Reads the synced copy through the shared loader (missing, stale and mismatched data are refused there).
 * `check` loads the catalog itself and calls resolveRows with it, so one run reads each file once.
 */
export async function resolveFromStore(
  store: Store,
  parsed: { rows: ValidRow[]; unverified: UnverifiedRow[] },
  now: () => Date,
): Promise<ResolveResult> {
  const loaded = await loadLocalFile(store, "catalog", now);
  if (!loaded.ok) return resolveRows(parsed, { ok: false, code: "data_unavailable", reason: loaded.reason });
  let missing: MissingRecord[];
  try {
    missing = readMissingRecords(store);
  } catch {
    return resolveRows(parsed, { ok: false, code: "data_unreadable", reason: MISSING_UNREADABLE });
  }
  return resolveRows(parsed, { ok: true, index: loaded.index, catalog: loaded.data, missing });
}
