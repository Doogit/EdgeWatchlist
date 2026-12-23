// U6.3: the page's device check and device file. A port of the CLI's check steps (packages/cli/src/
// resolve.ts, local-data.ts loadVendorData, check.ts runCheck; whether to share that code is still open):
// resolve each row against the catalog, read the vendor's rules, and ask packages/matcher, the only
// verdict source (rule 1). Every row gives one device; anything not loaded, resolved or compared is
// `unverified` with a code and a reason (rule 2). It reads only what the sync already holds in memory and
// sends nothing anywhere (rule 3, D-53): no request, address or browsing-state change depends on a row.
// Fetched strings are returned as data for the page to render as text (rule 5).
// Not ported: the CLI's missing-records and out-of-sync lists, which compare one sync with the last; the
// page keeps no state between visits, so a vendor that fails this sync is unverified as a whole instead.
// Priority and end-of-life display are not part of this unit.
import { backtrackChoices, evaluate, MAX_BACKTRACK_CHOICES } from "../../../packages/matcher/src/evaluate.ts";
import type { NormalizedEntry, Verdict, VerdictStatus } from "../../../packages/matcher/src/types.ts";
import type { PublishedIndex, SyncResult } from "./sync.ts";

export type DeviceRow = { vendor: string; product: string; version: string; name?: string };
export type CheckFix = { kind: "first_fixed" | "later_than"; version: string };
export type CheckItem = { cve: string; verdict: VerdictStatus; reason: string; note: string | null; code: string | null; fix: CheckFix | null };
export type VerdictCounts = Record<VerdictStatus, number>;
export type CheckDevice = {
  row: DeviceRow;
  status: "checked" | "unverified" | "out_of_scope";
  code: string | null;
  /** Never fetched text, except a sync reason, which the page also renders as text. */
  reason: string | null;
  /** Out of scope only: the catalog's free text. Render as text. */
  catalogReason: string | null;
  catalogVendor: string | null;
  catalogProduct: string | null;
  items: CheckItem[];
  counts: VerdictCounts;
};
/** `stale` is also in `warnings`; it is given apart so the page can recheck it with `staleWarning` alone. */
export type CheckResult = { devices: CheckDevice[]; counts: VerdictCounts; warnings: string[]; stale: string | null };

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const zero = (): VerdictCounts => ({ affected: 0, not_affected: 0, not_listed: 0, unverified: 0 });
const RELOAD = "reload the page to fetch the data again";

/** The CLI's key rule (csv.ts keyOf): case-folded, NFC. */
export const keyOf = (s: string): string => s.normalize("NFC").toLowerCase().toUpperCase().toLowerCase().normalize("NFC");

// ---------------------------------------------------------------- rows

// The CLI's CSV limits (csv.ts MAX_LENGTH); a device name is the CSV's `device` column.
export const MAX_LENGTH = { vendor: 200, product: 200, version: 100, name: 200 } as const;

/** The CLI's trim (csv.ts trim): spaces, tabs and NBSP only, so a row reads here as it reads there. */
function trim(s: string): string {
  const ws = (c: number): boolean => c === 32 || c === 9 || c === 0xa0;
  let a = 0;
  let b = s.length;
  while (a < b && ws(s.charCodeAt(a))) a++;
  while (b > a && ws(s.charCodeAt(b - 1))) b--;
  return a === 0 && b === s.length ? s : s.slice(a, b);
}

/** The CLI's length rule (csv.ts overLimit): more than `max` Unicode code points. */
function overLimit(s: string, max: number): boolean {
  if (s.length <= max) return false;
  if (s.length > 2 * max) return true;
  let n = 0;
  for (const _ of s) if (++n > max) return true;
  return false;
}

/** Checked after the trim, as the CLI checks a trimmed cell. */
function rowProblem(r: DeviceRow): string | null {
  for (const f of ["vendor", "product", "version"] as const) {
    const v = r[f];
    if (typeof v !== "string" || trim(v) === "") return `the ${f} is blank`;
    if (overLimit(trim(v), MAX_LENGTH[f])) return `the ${f} is longer than ${MAX_LENGTH[f]} characters`;
  }
  if (r.name !== undefined && (typeof r.name !== "string" || overLimit(trim(r.name), MAX_LENGTH.name))) return `the name is longer than ${MAX_LENGTH.name} characters`;
  return null;
}

/** The row the check reads: fields trimmed, as the CLI's CSV reader trims them. */
const trimmed = (r: DeviceRow): DeviceRow => ({ ...r, vendor: trim(r.vendor), product: trim(r.product), version: trim(r.version) });

// ---------------------------------------------------------------- catalog (resolve.ts)

const MAX_VENDORS = 1000;
const MAX_PRODUCTS = 2000;
const MAX_ALIASES = 1000;
const MAX_OUT_OF_SCOPE = 5000;
const MAX_STRING = 500;
const MAX_PATTERN = 200;
const MAX_VERSION = 64; // the matcher's limit
const SLUG = /^[a-z0-9-]{1,100}$/;

type Alias = { vendor: string; product: string };
type Product = { slug: string; name: string; pattern: string | null; aliases: Alias[] };
type Vendor = { slug: string; name: string; profile: string; products: Product[]; outOfScope: Array<Alias & { reason: string }> };

const str = (v: unknown): v is string => typeof v === "string" && v.length <= MAX_STRING;
const list = (v: unknown, max: number): v is unknown[] => Array.isArray(v) && v.length <= max;
const readAlias = (a: unknown): Alias | null => (isObj(a) && str(a.vendor) && str(a.product) ? { vendor: a.vendor, product: a.product } : null);

/** Shape check of the catalog. Null means it is not usable, so no row may resolve against it. */
export function readCatalog(c: unknown): Vendor[] | null {
  if (!isObj(c) || !list(c.vendors, MAX_VENDORS)) return null;
  const out: Vendor[] = [];
  const vendorSlugs = new Set<string>();
  for (const v of c.vendors) {
    if (!isObj(v) || typeof v.slug !== "string" || !SLUG.test(v.slug) || !str(v.name) || vendorSlugs.has(v.slug)) return null;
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
    out.push({ slug: v.slug, name: v.name, profile: typeof v.profile === "string" ? v.profile : "", products, outOfScope });
  }
  return out;
}

type VendorIndex = { vendor: Vendor; products: Map<string, Product[]>; scope: Map<string, string[]> };
type Match = { kind: "none" } | { kind: "ambiguous" } | { kind: "product"; vendor: Vendor; product: Product } | { kind: "out_of_scope"; reason: string };

const push = <T>(m: Map<string, T[]>, k: string, v: T): void => {
  const l = m.get(k);
  if (l) l.push(v);
  else m.set(k, [v]);
};

function indexCatalog(vendors: Vendor[]): Map<string, VendorIndex[]> {
  const byVendor = new Map<string, VendorIndex[]>();
  for (const v of vendors) {
    const idx: VendorIndex = { vendor: v, products: new Map(), scope: new Map() };
    for (const p of v.products) for (const k of new Set([keyOf(p.slug), keyOf(p.name), ...p.aliases.map((a) => keyOf(a.product))])) push(idx.products, k, p);
    for (const o of v.outOfScope) push(idx.scope, keyOf(o.product), o.reason);
    const keys = new Set([keyOf(v.slug), keyOf(v.name), ...v.products.flatMap((p) => p.aliases.map((a) => keyOf(a.vendor))), ...v.outOfScope.map((o) => keyOf(o.vendor))]);
    for (const k of keys) push(byVendor, k, idx);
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

type Compiled = { re: RegExp } | { bad: { code: string; reason: string } };

/** Same gate as the matcher (length and backtracking bound); "" means "not set". */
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

// ---------------------------------------------------------------- vendor rules (local-data.ts, check.ts)

const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;
const SCHEMA_1 = /^1\.(0|[1-9][0-9]*)$/;
/** `withdrawnRecords` holds the withdrawn records themselves, for the per-CVE page (U6.9); the check reads only `withdrawn`. */
export type VendorData =
  | { cves: Obj[]; withdrawn: string[]; unmapped: string[]; unmappedUnlisted: boolean; withdrawnRecords: Obj[] }
  | { code: string; reason: string };

const VENDOR_INVALID = { code: "vendor_file_invalid", reason: `the vendor's rules file is not in the expected form; ${RELOAD}` };

/** One vendor body from its single file or its part set, merged as the CLI merges it (U3.12). */
function mergeParts(slug: string, files: unknown[]): Obj | null {
  // The sync builds a list of more than one only from an index `parts` entry; one file is the whole body.
  if (files.length === 1) return isObj(files[0]) ? files[0] : null;
  if (files.length === 0) return null;
  const cves: unknown[] = [];
  const unmapped: ({ raw: unknown } | { merged: string })[] = [];
  const byRaw = new Map<string, Set<unknown> | null>();
  let odd: Obj | undefined;
  for (const [i, b] of files.entries()) {
    if (!isObj(b) || b.vendor !== slug || !isObj(b.part) || b.part.n !== i + 1 || b.part.of !== files.length) return null;
    if (!Array.isArray(b.cves) || !Array.isArray(b.unmapped_products)) return null;
    if (!odd && (typeof b.schema_version !== "string" || !SCHEMA_1.test(b.schema_version))) odd = b;
    cves.push(...b.cves);
    for (const u of b.unmapped_products) {
      if (!isObj(u) || typeof u.product_raw !== "string" || (u.cves !== undefined && !Array.isArray(u.cves))) {
        unmapped.push({ raw: u });
        continue;
      }
      if (!byRaw.has(u.product_raw)) {
        byRaw.set(u.product_raw, new Set());
        unmapped.push({ merged: u.product_raw });
      }
      const l = byRaw.get(u.product_raw);
      if (!Array.isArray(u.cves) || u.cves.length === 0) byRaw.set(u.product_raw, null);
      else if (l) for (const c of u.cves) l.add(c);
    }
  }
  const unmappedProducts = [
    ...unmapped.flatMap((u) => ("merged" in u ? [u.merged] : [])).map((p) => {
      const l = byRaw.get(p);
      return l ? { product_raw: p, cves: [...l] } : { product_raw: p };
    }),
    ...unmapped.flatMap((u) => ("raw" in u ? [u.raw] : [])),
  ];
  return { schema_version: (odd ?? (files[0] as Obj)).schema_version, vendor: slug, cves, unmapped_products: unmappedProducts };
}

export function readVendor(slug: string, files: unknown[]): VendorData {
  const data = mergeParts(slug, files);
  if (!data || typeof data.schema_version !== "string") return VENDOR_INVALID;
  const major = /^([1-9][0-9]*)\.(0|[1-9][0-9]*)$/.exec(data.schema_version)?.[1];
  if (major !== undefined && major !== "1") return { code: "vendor_file_invalid", reason: "the vendor's rules file is from a newer data version than this page reads" };
  if (major === undefined || data.vendor !== slug) return VENDOR_INVALID;
  if (!Array.isArray(data.cves) || !data.cves.every(isObj) || !Array.isArray(data.unmapped_products)) return VENDOR_INVALID;
  // A CVE or entry the page cannot read must not vanish (rule 2): the whole file is then unreadable.
  const ids = new Set<string>();
  const withdrawn: string[] = [];
  for (const cve of data.cves as Obj[]) {
    if (typeof cve.id !== "string" || !CVE_ID.test(cve.id) || ids.has(cve.id)) return VENDOR_INVALID;
    ids.add(cve.id);
    if (cve.state === "withdrawn") withdrawn.push(cve.id);
    else if (!Array.isArray(cve.entries) || !cve.entries.every((e) => isObj(e) && typeof e.product === "string")) return VENDOR_INVALID;
  }
  // D-13: a string with a CVE list makes only those CVEs unverified; one with no (or an empty) list leaves
  // the vendor's devices unverified as a whole.
  const unmapped = new Set<string>();
  let unlisted = false;
  for (const u of data.unmapped_products) {
    if (!isObj(u) || typeof u.product_raw !== "string") return VENDOR_INVALID;
    if (u.cves === undefined) {
      unlisted = true;
      continue;
    }
    if (Array.isArray(u.cves) && u.cves.every((c) => typeof c === "string" && CVE_ID.test(c))) for (const c of u.cves as string[]) unmapped.add(c);
    else return VENDOR_INVALID;
    if (u.cves.length === 0) unlisted = true;
  }
  return {
    cves: (data.cves as Obj[]).filter((c) => c.state !== "withdrawn"),
    withdrawn,
    unmapped: [...unmapped],
    unmappedUnlisted: unlisted,
    withdrawnRecords: (data.cves as Obj[]).filter((c) => c.state === "withdrawn"),
  };
}

export const UNMAPPED_REASON =
  "a product string in this vendor's data is not mapped to the catalog, so this CVE may apply to this device; check the vendor's advisory";
export const UNMAPPED_DEVICE_REASON =
  "this vendor's data has a product string that is not mapped to the catalog, so any CVE of the vendor may apply; check the vendor's advisories";
const OUT_OF_SCOPE_REASON = "this product is out of scope for this tool";
export const ANY_VERSION = "^.{1,64}$";

/** The version just above `v`: its last run of digits plus one, width kept. Null when it has none. */
export function bump(v: string): string | null {
  const m = /^(.*?)(\d+)(\D*)$/.exec(v);
  if (!m) return null;
  return `${m[1]}${(BigInt(m[2]) + 1n).toString().padStart(m[2].length, "0")}${m[3]}`;
}

/** ARCHITECTURE 5.1 fix hint, exactly as the CLI gives it (check.ts fixOf). */
export function fixOf(v: Verdict, entries: NormalizedEntry[], pattern: string | null): CheckFix | null {
  const r = v.rule;
  if (v.status !== "affected" || !r || r.kind !== "range" || r.status !== "affected" || typeof r.hi !== "string") return null;
  const kind = r.hiInclusive ? "later_than" : "first_fixed";
  const probe = kind === "first_fixed" ? r.hi : bump(r.hi);
  if (probe === null) return null;
  try {
    let s = evaluate(entries, { version: probe, versionPattern: pattern }).status;
    if (s === "unverified" && kind === "later_than" && pattern !== null) s = evaluate(entries, { version: probe, versionPattern: ANY_VERSION }).status;
    if (s !== "not_affected") return null;
  } catch {
    return null;
  }
  return { kind, version: r.hi };
}

/**
 * The words for a `later_than` hint. The record names no fixed version, and a later one may still be affected: a
 * vendor's "all versions" is often filed as a range that ends at the newest release of that day.
 */
export const listedUpTo = (version: string): string => `listed up to ${version}; check the advisory for a fixed version`;

// ---------------------------------------------------------------- the check

const STALE_MS = 24 * 3600_000;
const RULES_FORMAT = /^(\d{1,9})\.\d{1,9}\.\d{1,9}$/;
const SUPPORTED_RULES_FORMAT_MAJOR = 1;

/** The sync checks staleness once; this runs again while the page stays open. */
export function staleWarning(index: Pick<PublishedIndex, "status">, now: () => Date): string | null {
  const last = index.status.last_ingest_at;
  const age = now().getTime() - Date.parse(last);
  if (Number.isNaN(age)) return "the data's last ingest time cannot be read, so it may be stale";
  if (age > STALE_MS) return `data is stale: the last ingest was at ${last}, more than 24 hours ago; ${RELOAD}`;
  if (age < -STALE_MS) return `the last ingest time ${last} is more than 24 hours in the future, so staleness cannot be checked`;
  return null;
}

/** Items by vendor, product and version, with the one SyncResult they were computed from. */
export type ItemCache = { from: SyncResult | null; items: Map<string, CheckItem[]> };
export const newItemCache = (): ItemCache => ({ from: null, items: new Map() });

/**
 * `cache` lets the page keep items between checks of the same sync result, so editing one row evaluates only
 * that row. Given another sync result, the cache is emptied first, so its items never outlive their data.
 */
export function checkDevices(sync: SyncResult, rows: DeviceRow[], now: () => Date, cache: ItemCache = newItemCache()): CheckResult {
  if (cache.from !== sync) {
    cache.items.clear();
    cache.from = sync;
  }
  const devices: CheckDevice[] = [];
  const warnings: string[] = [];
  const add = (d: Omit<CheckDevice, "counts" | "catalogReason" | "catalogVendor" | "catalogProduct"> & Partial<CheckDevice>) => {
    const counts = zero();
    for (const i of d.items) counts[i.verdict]++;
    // A device that is unverified as a whole counts once, as in the CLI.
    if (d.status === "unverified" && counts.unverified === 0) counts.unverified++;
    devices.push({ catalogReason: null, catalogVendor: null, catalogProduct: null, ...d, counts });
  };
  const fail = (row: DeviceRow, code: string, reason: string, more: Partial<CheckDevice> = {}) => add({ row, status: "unverified", code, reason, items: [], ...more });

  let whole: { code: string; reason: string } | null = null;
  let index = new Map<string, VendorIndex[]>();
  const profileOf = new Map<string, string>();
  let stale: string | null = null;
  if (!sync.ok) whole = { code: "data_unavailable", reason: sync.reason };
  else {
    // The texts file's warning is about the CVE page's vendor text only.
    warnings.push(...sync.warnings.filter((w) => !/stale|in the future|vendor text is not available/.test(w)));
    stale = staleWarning(sync.index, now);
    if (stale) warnings.push(stale);
    const m = RULES_FORMAT.exec(sync.index.rules_format);
    const cat = readCatalog(sync.catalog);
    if (sync.allUnverified) whole = { code: "rules_format_newer", reason: sync.allUnverified };
    else if (!m) whole = { code: "data_unreadable", reason: `the published rules format could not be read; ${RELOAD}` };
    else if (Number(m[1]) > SUPPORTED_RULES_FORMAT_MAJOR) whole = { code: "rules_format_newer", reason: "the published rules need a newer version of this page; reload it" };
    else if (!cat) whole = { code: "data_unreadable", reason: `the catalog is not in the expected shape; ${RELOAD}` };
    else {
      index = indexCatalog(cat);
      for (const v of cat) profileOf.set(v.slug, v.profile);
    }
  }

  const compiled = new Map<Product, Compiled>();
  const vendorData = new Map<string, VendorData>();
  const itemCache = cache.items;
  for (const raw of rows) {
    const problem = rowProblem(raw);
    if (problem) {
      fail(raw, "row_invalid", problem);
      continue;
    }
    if (!sync.ok || whole) {
      const w = whole ?? { code: "data_unavailable", reason: "" }; // whole is set whenever the sync failed
      fail(raw, w.code, w.reason);
      continue;
    }
    const row = trimmed(raw);
    const m = match(index, row.vendor, row.product);
    if (m.kind === "none") {
      fail(raw, "vendor_product_unknown", "the vendor and product are not in the catalog");
      continue;
    }
    if (m.kind === "ambiguous") {
      fail(raw, "vendor_product_ambiguous", "the vendor and product match more than one catalog product");
      continue;
    }
    if (m.kind === "out_of_scope") {
      add({ row: raw, status: "out_of_scope", code: "out_of_scope", reason: OUT_OF_SCOPE_REASON, catalogReason: m.reason, items: [] });
      continue;
    }
    const slug = m.vendor.slug;
    const where = { catalogVendor: slug, catalogProduct: m.product.slug };
    // A vendor whose files failed this sync is the CLI's out-of-sync vendor: checked before the pattern, as there.
    const why = sync.unverifiedVendors.get(slug);
    if (why !== undefined) {
      fail(raw, "vendor_unverified", `this vendor's data could not be verified (${why}); ${RELOAD}`, where);
      continue;
    }
    let c = compiled.get(m.product);
    if (!c) {
      c = compilePattern(m.product.pattern);
      compiled.set(m.product, c);
    }
    if ("bad" in c) {
      fail(raw, c.bad.code, c.bad.reason);
      continue;
    }
    if (row.version.length > MAX_VERSION || !c.re.test(row.version)) {
      fail(raw, "version_pattern_failed", "the version does not match the form this product's versions take");
      continue;
    }
    const files = sync.vendors.get(slug);
    if (!files) {
      fail(raw, "vendor_file_missing", `this vendor's rules file was not loaded (it may not be published); ${RELOAD}`, where);
      continue;
    }
    let vendor = vendorData.get(slug);
    if (!vendor) {
      vendor = readVendor(slug, files);
      vendorData.set(slug, vendor);
    }
    if ("code" in vendor) {
      fail(raw, vendor.code, vendor.reason, where);
      continue;
    }
    // Devices of one product and version get the same items: computed once per cache (a long list stays fast).
    const cacheKey = `${slug}\0${m.product.slug}\0${row.version}`;
    const cached = itemCache.get(cacheKey);
    const items: CheckItem[] = cached ? [...cached] : [];
    const pattern = m.product.pattern;
    const profile = profileOf.get(slug) ?? "";
    if (!cached) {
      for (const cve of vendor.cves) {
        const entries = (cve.entries as Obj[]).filter((e) => e.product === m.product.slug);
        if (entries.length === 0) continue;
        const published = entries.map((e) => ({ ...e, vendor: slug, defaultStatus: e.default_status, profile })) as unknown as NormalizedEntry[];
        let v: Verdict;
        try {
          v = evaluate(published, { version: row.version, versionPattern: pattern });
        } catch {
          v = { status: "unverified", reason: "the published rules could not be compared" };
        }
        items.push({ cve: cve.id as string, verdict: v.status, reason: v.reason, note: v.note ?? null, code: null, fix: fixOf(v, published, pattern) });
      }
      // D-13: an unmapped product string may be this product. An affected or unverified item stays; a clear one is replaced.
      const at = new Map(items.map((i, n) => [i.cve, n] as const));
      const withdrawn = new Set(vendor.withdrawn);
      for (const id of vendor.unmapped) {
        if (withdrawn.has(id)) continue;
        const n = at.get(id) ?? -1;
        if (n >= 0 && (items[n].verdict === "affected" || items[n].verdict === "unverified")) continue;
        const item: CheckItem = { cve: id, verdict: "unverified", reason: UNMAPPED_REASON, note: null, code: "unmapped_product", fix: null };
        if (n >= 0) items[n] = item;
        else {
          at.set(id, items.length);
          items.push(item);
        }
      }
      itemCache.set(cacheKey, [...items]);
    }
    if (vendor.unmappedUnlisted) add({ row: raw, status: "unverified", code: "unmapped_product", reason: UNMAPPED_DEVICE_REASON, items, ...where });
    else add({ row: raw, status: "checked", code: null, reason: null, items, ...where });
  }

  const counts = zero();
  for (const d of devices) for (const k of Object.keys(counts) as VerdictStatus[]) counts[k] += d.counts[k];
  return { devices, counts, warnings, stale };
}

// ---------------------------------------------------------------- the device list and its file

/** The list with one row changed. Pure: it only builds a new list. */
export function editDevice(rows: DeviceRow[], at: number, change: Partial<DeviceRow>): DeviceRow[] {
  return rows.map((r, i) => (i === at ? { ...r, ...change } : r));
}

export const DEVICE_FILE_KIND = "edge-watchlist-devices";
export const MAX_DEVICE_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_DEVICES = 20_000; // the CLI's row limit (csv.ts MAX_ROWS)

export type DeviceFileResult = { ok: true; devices: DeviceRow[]; rejected: { position: number; reason: string }[] } | { ok: false; reason: string };

/** The file the page saves on the user's machine: JSON, one object per device, in list order. */
export function saveDeviceFile(rows: DeviceRow[]): string {
  const devices = rows.map((r) => (r.name === undefined ? { vendor: r.vendor, product: r.product, version: r.version } : { vendor: r.vendor, product: r.product, version: r.version, name: r.name }));
  return `${JSON.stringify({ schema_version: "1.0", kind: DEVICE_FILE_KIND, devices }, null, 2)}\n`;
}

/**
 * A file the user opened. The file as a whole is refused with a reason when it is too large, not JSON, not
 * a 1.x device list, or holds too many rows. A row of the wrong shape is listed in `rejected` with its
 * position (from 1) and a reason, so nothing in the file is dropped without the user being told.
 */
export function openDeviceFile(text: string): DeviceFileResult {
  const size = new TextEncoder().encode(text).byteLength;
  if (size > MAX_DEVICE_FILE_BYTES) return { ok: false, reason: `the file is too large: ${size} bytes, over the limit of ${MAX_DEVICE_FILE_BYTES} bytes` };
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return { ok: false, reason: "the file is not JSON, so it is not a device list saved by this page" };
  }
  if (!isObj(data)) return { ok: false, reason: "the file is not a device list saved by this page" };
  const sv = data.schema_version;
  if (typeof sv !== "string" || !/^[1-9][0-9]{0,8}\.(0|[1-9][0-9]{0,8})$/.test(sv)) return { ok: false, reason: "the file has no schema_version, so it is not a device list saved by this page" };
  if (!SCHEMA_1.test(sv)) return { ok: false, reason: `the file's schema_version ${sv} is newer than this page reads` };
  if (data.kind !== undefined && data.kind !== DEVICE_FILE_KIND) return { ok: false, reason: "the file is not a device list saved by this page" };
  if (!Array.isArray(data.devices)) return { ok: false, reason: "the file has no list of devices" };
  if (data.devices.length > MAX_DEVICES) return { ok: false, reason: `the file lists ${data.devices.length} devices, over the limit of ${MAX_DEVICES}` };
  const devices: DeviceRow[] = [];
  const rejected: { position: number; reason: string }[] = [];
  data.devices.forEach((d: unknown, i: number) => {
    const position = i + 1;
    if (!isObj(d)) {
      rejected.push({ position, reason: "the entry is not a device" });
      return;
    }
    // Lengths as the check counts them (after the trim, in code points), so a row the check accepts reopens.
    const bad = (["vendor", "product", "version"] as const).find((f) => typeof d[f] !== "string" || overLimit(trim(d[f] as string), MAX_LENGTH[f]));
    if (bad) {
      rejected.push({ position, reason: `the ${bad} is missing, not text, or longer than ${MAX_LENGTH[bad]} characters` });
      return;
    }
    if (d.name !== undefined && (typeof d.name !== "string" || overLimit(trim(d.name), MAX_LENGTH.name))) {
      rejected.push({ position, reason: `the name is not text, or longer than ${MAX_LENGTH.name} characters` });
      return;
    }
    const row: DeviceRow = { vendor: d.vendor as string, product: d.product as string, version: d.version as string };
    if (typeof d.name === "string") row.name = d.name;
    devices.push(row);
  });
  return { ok: true, devices, rejected };
}
