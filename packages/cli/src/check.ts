// U4.5 `check`: CSV in, resolve (U4.4b, over the catalog loaded here), match (packages/matcher, the only verdict source), rank
// only through U4.18's adapter, and a result model out. The state writer (U4.6) and the output writer
// (U4.7) are empty interfaces, each called once with the result. Rule 2: every CSV data row is one
// device in the result; anything not parsed, resolved or compared is `unverified` with a code. Rule 3:
// no network, and no reason from published data names a client or device (a reason that comes from a
// CSV row or from resolve can: see CheckDevice.reason). Rule 5: the published files are data.
import { evaluate } from "../../matcher/src/evaluate.ts";
import type { NormalizedEntry, Verdict, VerdictStatus } from "../../matcher/src/types.ts";
import { type CsvWarning, keyOf, type UnverifiedRow, type ValidRow, parseInventoryCsv } from "./csv.ts";
import { conditionLine } from "../../display/src/condition.ts";
import { type DeviceEol, deviceEol, link } from "./eol.ts";
import { loadLocalFile, loadVendorData } from "./local-data.ts";
import { loadSignals, prioritise, type SignalsTable } from "./priority/adapter.ts";
import { MISSING_UNREADABLE, resolveRows } from "./resolve.ts";
import { type LocalIndex, MISSING_REASON, type MissingRecord, readMissingRecords, type Store } from "./sync.ts";

export type VerdictCounts = Record<VerdictStatus, number>;

export type CheckFix = { kind: "first_fixed" | "later_than"; version: string };

export type CheckItem = {
  cve: string;
  verdict: VerdictStatus;
  reason: string;
  note: string | null;
  code: string | null;
  /** ARCHITECTURE 5.1; null unless the item is affected through a range with an upper bound. */
  fix: CheckFix | null;
  /** The vendor file's `updated_at` of the CVE record, for U4.6's `record_updated` change; null when not given. */
  updated_at: string | null;
  priority: ReturnType<typeof prioritise>;
  /** U4.14 (D-69): the CVSS condition line from the record's vectors; display only. Absent reads as no vector. */
  condition?: string;
};

export type CheckDevice = {
  line: number;
  row: ValidRow | null;
  status: "checked" | "unverified" | "out_of_scope";
  code: string | null;
  /**
   * Never fetched text, but not always free of input text: a reason from a CSV row (csv-spec section 9)
   * or from resolve can name the client or device or quote the CSV vendor and product (for example
   * `conflicting_duplicate`, `vendor_product_unknown`). Agent mode (U4.12, deferred past v1) must print a fixed text by
   * `code`, alias names, and never print this field as it is.
   */
  reason: string | null;
  /** The CSV row that failed validation, with its column and other lines; null for every other device. */
  failed: UnverifiedRow | null;
  /** Out of scope only: the catalog's free text, for human-mode output; never for agent mode (rule 3). */
  catalogReason: string | null;
  items: CheckItem[];
  counts: VerdictCounts;
  /** The catalog slugs resolve matched; null when the row did not match one product. */
  catalogVendor: string | null;
  catalogProduct: string | null;
  /** U4.13 (D-67): display only, never an input to a verdict, a count or an exit code. */
  eol: DeviceEol;
  /** U4.14 (D-69): the catalog product's upgrade link (https only); display only. */
  upgradeUrl?: string | null;
};

/**
 * `withdrawn`: ids of the CVEs published as withdrawn in the vendor files this run loaded, that is only the
 * vendors of resolved devices; it is not the full list. U4.6's history reads every vendor file for that.
 * `warnings` and `criticalityNumbersUsed` come from the CSV (csv-spec sections 5, 9 and 10) for U4.7.
 * `index`: the local index the run read its data through, for the output header. runCheck always sets it;
 * a result built by hand (tests) may leave it out, and the output writer then reads the local index.
 */
export type CheckResult = {
  devices: CheckDevice[];
  counts: VerdictCounts;
  signalsAvailable: boolean;
  withdrawn: string[];
  warnings: CsvWarning[];
  criticalityNumbersUsed: boolean;
  index?: LocalIndex;
};

/**
 * What the state step hands on. `history` is U4.6's per-item view (change, first_seen, acknowledged_at)
 * that the output writer needs (ARCHITECTURE 4.3). `commit` makes the new state final; it runs only after
 * the output was written, so a failed output write leaves the changes to show again on the next run.
 */
export type StateStep = { history?: unknown; commit?: () => void | Promise<void> };
// biome-ignore lint/suspicious/noConfusingVoidType: writers may return nothing, sync or async (Promise<void>).
export type StateWriter = { write(result: CheckResult): void | StateStep | Promise<void | StateStep> };
export type OutputWriter = { write(result: CheckResult, history?: unknown): void | Promise<void> };

// D-53 (2026-12-14): a CSV file error and no usable synced data are both hard failures, exit 1.
export type CheckOutcome = { ok: true; result: CheckResult } | { ok: false; exitCode: 1; message: string };

// biome-ignore lint/suspicious/noConfusingVoidType: matches StateWriter, whose writers may return nothing.
const noop: { write(result: CheckResult, history?: unknown): void | StateStep } = { write: () => {} };
const zero = (): VerdictCounts => ({ affected: 0, unverified: 0, not_affected: 0, not_listed: 0 });
const countOf = (items: CheckItem[]): VerdictCounts => {
  const c = zero();
  for (const i of items) c[i.verdict]++;
  return c;
};

const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const RUN_SYNC = "run `edge-watchlist sync`";

type Product = { pattern: string | null; profile: string; upgradeUrl: string | null };
type VendorData =
  | { cves: Record<string, unknown>[]; withdrawn: string[]; unmapped: string[]; unmappedUnlisted: boolean }
  | { code: string; reason: string };

const UNMAPPED_REASON =
  "a product string in this vendor's data is not mapped to the catalog, so this CVE may apply to this device; check the vendor's advisory";
const UNMAPPED_DEVICE_REASON =
  "this vendor's data has a product string that is not mapped to the catalog, so any CVE of the vendor may apply; check the vendor's advisories";
const OUT_OF_SCOPE_REASON = "this product is out of scope for this tool";
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
// Only an RFC 3339 timestamp is carried; anything else is unknown (null), as with a CVE id.
const updatedOf = (cve: Record<string, unknown> | undefined): string | null =>
  typeof cve?.updated_at === "string" && cve.updated_at.length <= 40 && RFC3339.test(cve.updated_at) ? cve.updated_at : null;

const NO_VECTOR = "CVSS vector not available";
// Same flag test as priority/adapter.ts: a flagged container (any value but absent or false) has no usable vector.
// Unlike priority (which marks the signals invalid), the other container's vector still shows.
const vectorOf = (rec: Record<string, unknown> | undefined, key: "cvss_cna" | "cvss_adp"): string | null => {
  const flag = rec?.[`${key}_invalid`];
  const m = rec?.[key];
  if ((flag !== undefined && flag !== false) || !isObj(m) || typeof m.vector !== "string") return null;
  return m.vector;
};
/** The condition line for a CVE record; only the published CNA and ADP vectors are read (never the CSV row). */
const conditionOf = (rec: Record<string, unknown> | undefined): string => {
  if (!rec) return NO_VECTOR;
  const cna = vectorOf(rec, "cvss_cna");
  const adp = vectorOf(rec, "cvss_adp");
  return conditionLine(cna === null ? null : { vector: cna }, adp === null ? null : { vector: adp, source: "CISA-ADP" });
};

const ANY_VERSION ="^.{1,64}$";

/** The version just above `v`: its last run of digits plus one, width kept. Null when it has none. */
function bump(v: string): string | null {
  const m = /^(.*?)(\d+)(\D*)$/.exec(v);
  if (!m) return null;
  const n = (BigInt(m[2]) + 1n).toString().padStart(m[2].length, "0");
  return `${m[1]}${n}${m[3]}`;
}

/**
 * ARCHITECTURE 5.1: an exclusive upper bound is `first_fixed`, an inclusive one `later_than`; other rules
 * give no hint. The returned rule is only one of the entry's rules, so the hint is given only when the
 * matcher itself, run over all the entries, calls the hinted version (`first_fixed`) or the next one
 * (`later_than`) `not_affected`. Another entry, a default status of affected or a train rule can make it
 * affected; under a default of unknown or none it is `not_listed` (D-21), which the record does not call
 * fixed; a probe the matcher cannot compare (unverified, or an error) is not known either. All drop the hint.
 */
export function fixOf(v: Verdict, entries: NormalizedEntry[], pattern: string | null): CheckFix | null {
  const r = v.rule;
  if (v.status !== "affected" || !r || r.kind !== "range" || r.status !== "affected" || typeof r.hi !== "string") return null;
  const kind = r.hiInclusive ? "later_than" : "first_fixed";
  const probe = kind === "first_fixed" ? r.hi : bump(r.hi);
  if (probe === null) return null;
  try {
    let s = evaluate(entries, { version: probe, versionPattern: pattern }).status;
    // The next version after an inclusive bound is made up: it may not fit the product's pattern
    // (1.2.9 -> 1.2.10 under one digit per part). The hint is about the bound, so compare it under a pattern
    // that accepts any short text (the matcher refuses a missing pattern).
    if (s === "unverified" && kind === "later_than" && pattern !== null) s = evaluate(entries, { version: probe, versionPattern: ANY_VERSION }).status;
    if (s !== "not_affected") return null;
  } catch {
    return null;
  }
  return { kind, version: r.hi };
}

/** Catalog vendor profile and product pattern by slug; the catalog's shape was already checked by resolve. */
function catalogIndex(catalog: Record<string, unknown>): Map<string, Product> {
  const out = new Map<string, Product>();
  for (const v of Array.isArray(catalog.vendors) ? catalog.vendors : []) {
    if (!isObj(v) || !Array.isArray(v.products)) continue;
    for (const p of v.products) {
      if (!isObj(p)) continue;
      out.set(`${v.slug}/${p.slug}`, {
        pattern: typeof p.version_pattern === "string" ? p.version_pattern : null,
        profile: typeof v.profile === "string" ? v.profile : "",
        upgradeUrl: link(p.upgrade_url),
      });
    }
  }
  return out;
}

async function loadVendor(store: Store, index: LocalIndex, slug: string): Promise<VendorData> {
  // One vendor file, or a whole part set merged into one body (U3.12); the checks below run on that body.
  const loaded = await loadVendorData(store, index, slug);
  if (!loaded.ok) return { code: loaded.code, reason: loaded.reason };
  const invalid = { code: "vendor_file_invalid", reason: `the vendor's rules file is not in the expected form; ${RUN_SYNC}` };
  const data = loaded.data;
  if (typeof data.schema_version !== "string") return invalid;
  const major = /^([1-9][0-9]*)\.(0|[1-9][0-9]*)$/.exec(data.schema_version)?.[1];
  if (major !== undefined && major !== "1") {
    return { code: "vendor_file_invalid", reason: "the vendor's rules file is from a newer data version; update the CLI" };
  }
  if (major === undefined || data.vendor !== slug) return invalid;
  if (!Array.isArray(data.cves) || !data.cves.every(isObj) || !Array.isArray(data.unmapped_products)) return invalid;
  // A CVE or entry the CLI cannot read must not vanish (rule 2): the whole file is then unreadable.
  const ids = new Set<string>();
  const withdrawn: string[] = [];
  for (const cve of data.cves as Record<string, unknown>[]) {
    if (typeof cve.id !== "string" || !CVE_ID.test(cve.id) || ids.has(cve.id)) return invalid;
    ids.add(cve.id);
    if (cve.state === "withdrawn") {
      withdrawn.push(cve.id);
    } else if (!Array.isArray(cve.entries) || !cve.entries.every((e) => isObj(e) && typeof e.product === "string")) {
      return invalid;
    }
  }
  const unmapped = new Set<string>();
  // D-13 (2026-12-14): a string with a CVE list makes only those CVEs unverified; a string with no (or an
  // empty) CVE list narrows nothing, so it leaves the vendor's devices unverified as a whole.
  let unlisted = false;
  for (const u of data.unmapped_products) {
    if (!isObj(u) || typeof u.product_raw !== "string") return invalid;
    if (u.cves === undefined) {
      unlisted = true;
      continue;
    }
    if (Array.isArray(u.cves) && u.cves.every((c) => typeof c === "string" && CVE_ID.test(c))) for (const c of u.cves as string[]) unmapped.add(c);
    else return invalid;
    if (u.cves.length === 0) unlisted = true;
  }
  return {
    cves: (data.cves as Record<string, unknown>[]).filter((c) => c.state !== "withdrawn"),
    withdrawn,
    unmapped: [...unmapped],
    unmappedUnlisted: unlisted,
  };
}

export async function runCheck(
  args: { csv: Uint8Array; store: Store; now: () => Date; stateWriter?: StateWriter; outputWriter?: OutputWriter },
): Promise<CheckOutcome> {
  const { store, now } = args;
  const parsed = parseInventoryCsv(args.csv);
  if (!parsed.ok) return { ok: false, exitCode: 1, message: `check: ${parsed.error.message}` };

  const loaded = await loadLocalFile(store, "catalog", now);
  if (!loaded.ok) return { ok: false, exitCode: 1, message: `check: ${loaded.reason}` };
  const index = loaded.index;

  // Resolve takes the catalog and index loaded above and missing-records.json read once here, so the run
  // uses one copy of each. An unreadable list leaves missingRead null: resolve makes every row unverified.
  let missingRead: MissingRecord[] | null;
  try {
    missingRead = readMissingRecords(store);
  } catch {
    missingRead = null;
  }
  const resolved = resolveRows(
    parsed,
    missingRead === null
      ? { ok: false, code: "data_unreadable", reason: MISSING_UNREADABLE }
      : { ok: true, index, catalog: loaded.data, missing: missingRead },
  );
  const signals: SignalsTable = await loadSignals(store, now);
  const products = catalogIndex(loaded.data);
  const vendors = new Map<string, Promise<VendorData>>();

  const devices: CheckDevice[] = [];
  // A device that is unverified as a whole counts once as unverified (csv-spec sections 5 and 10).
  // Its own unverified count is added only when no item already counts one, so the totals do not double.
  const today = now().toISOString().slice(0, 10);
  const add = (
    d: Omit<CheckDevice, "counts" | "catalogReason" | "failed" | "catalogVendor" | "catalogProduct" | "eol"> & {
      catalogReason?: string;
      failed?: UnverifiedRow;
      catalogVendor?: string;
      catalogProduct?: string;
    },
  ) => {
    const counts = countOf(d.items);
    if (d.status === "unverified" && counts.unverified === 0) counts.unverified++;
    const catalogVendor = d.catalogVendor ?? null;
    const catalogProduct = d.catalogProduct ?? null;
    const eol = deviceEol(loaded.data, catalogVendor, catalogProduct, d.row?.version ?? null, today, counts.not_listed);
    const upgradeUrl = catalogVendor !== null && catalogProduct !== null ? (products.get(`${catalogVendor}/${catalogProduct}`)?.upgradeUrl ?? null) : null;
    devices.push({ ...d, upgradeUrl, catalogReason: d.catalogReason ?? null, failed: d.failed ?? null, catalogVendor, catalogProduct, eol, counts });
  };
  // A CVE named in missing-records.json is unverified for every device of its vendor (sync wrote it).
  const missingItems = (d: { row: ValidRow; missingRecords: readonly string[] }, seen: Set<string>, withdrawn: Set<string>): CheckItem[] => {
    const out: CheckItem[] = [];
    for (const id of new Set(d.missingRecords)) {
      if (seen.has(id) || withdrawn.has(id)) continue;
      out.push({
        cve: id,
        verdict: "unverified",
        reason: MISSING_REASON,
        note: null,
        code: "record_missing",
        fix: null,
        updated_at: null,
        priority: prioritise({ verdict: "unverified", cve: { id } }, d.row, signals),
        condition: NO_VECTOR,
      });
    }
    return out;
  };

  const outOfSyncItems = (row: ValidRow): CheckItem[] => {
    const missing = missingRead ?? [];
    const key = keyOf(row.vendor);
    const productKey = keyOf(row.product);
    const slugs = new Set<string>();
    const ownProduct = new Set<string>(); // of those, the vendors that also know the row's product
    for (const v of Array.isArray(loaded.data.vendors) ? loaded.data.vendors : []) {
      if (!isObj(v) || typeof v.slug !== "string" || !index.out_of_sync.includes(v.slug)) continue;
      const products = (Array.isArray(v.products) ? v.products : []).filter(isObj);
      const aliases = products.flatMap((p) => (Array.isArray(p.aliases) ? p.aliases : []).filter(isObj));
      const names = [v.slug, v.name, ...aliases.map((a) => a.vendor), ...(Array.isArray(v.out_of_scope) ? v.out_of_scope : []).map((o) => (isObj(o) ? o.vendor : null))];
      if (!names.some((n) => typeof n === "string" && keyOf(n) === key)) continue;
      slugs.add(v.slug);
      const pnames = products.flatMap((p) => [p.slug, p.name]).concat(aliases.map((a) => a.product));
      if (pnames.some((n) => typeof n === "string" && keyOf(n) === productKey)) ownProduct.add(v.slug);
    }
    // Resolve picks one vendor by vendor key plus product key; when several share the vendor string, the
    // one that knows the product is the device's. If none does, all stay (more unverified items, never fewer).
    const own = ownProduct.size > 0 ? ownProduct : slugs;
    const ids = new Set<string>();
    for (const m of missing) if (own.has(m.vendor)) ids.add(m.cve);
    return missingItems({ row, missingRecords: [...ids] }, new Set(), new Set());
  };

  for (const u of resolved.csvUnverified) {
    add({ line: u.line, row: null, status: "unverified", code: u.code, reason: u.reason, items: [], failed: u });
  }
  for (const d of resolved.devices) {
    if (d.status === "unverified") {
      // A vendor out of sync still lists its missing records (csv-spec section 10): resolve does not name
      // the vendor for such a device, so it is found again here from the CSV vendor string.
      const items = d.code === "data_out_of_sync" ? outOfSyncItems(d.row) : [];
      add({ line: d.line, row: d.row, status: "unverified", code: d.code, reason: d.reason, items });
    } else if (d.status === "out_of_scope") {
      add({ line: d.line, row: d.row, status: "out_of_scope", code: "out_of_scope", reason: OUT_OF_SCOPE_REASON, catalogReason: d.catalogReason, items: [] });
    } else {
      let vp = vendors.get(d.vendor);
      if (!vp) {
        vp = loadVendor(store, index, d.vendor);
        vendors.set(d.vendor, vp);
      }
      const vendor = await vp;
      if ("code" in vendor) {
        add({
          line: d.line,
          row: d.row,
          status: "unverified",
          code: vendor.code,
          reason: vendor.reason,
          catalogVendor: d.vendor,
          catalogProduct: d.product,
          items: missingItems(d, new Set(), new Set()),
        });
        continue;
      }
      const product = products.get(`${d.vendor}/${d.product}`);
      const items: CheckItem[] = [];
      const seen = new Set<string>();
      const withdrawn = new Set(vendor.withdrawn);
      for (const cve of vendor.cves) {
        const id = cve.id as string;
        const entries = (cve.entries as Record<string, unknown>[]).filter((e) => e.product === d.product);
        if (entries.length === 0) continue;
        const published = entries.map((e) => ({ ...e, vendor: d.vendor, defaultStatus: e.default_status, profile: product?.profile ?? "" }));
        let v: Verdict;
        try {
          // The CSV model column is informational only (csv-spec section 5): no platform is passed.
          v = evaluate(published as unknown as NormalizedEntry[], { version: d.row.version, versionPattern: product?.pattern ?? null });
        } catch {
          v = { status: "unverified", reason: "the published rules could not be compared" };
        }
        seen.add(id);
        items.push({
          cve: id,
          verdict: v.status,
          reason: v.reason,
          note: v.note ?? null,
          code: null,
          fix: fixOf(v, published as unknown as NormalizedEntry[], product?.pattern ?? null),
          updated_at: updatedOf(cve),
          priority: prioritise({ verdict: v.status, cve }, d.row, signals),
          condition: conditionOf(cve),
        });
      }
      // D-13: a CVE listed under an unmapped product string may apply to any device of the vendor. One
      // item per device and CVE: an affected or unverified mapped item stays; a not_affected or
      // not_listed one is replaced, since the unmapped string may be this very product.
      const itemAt = new Map(items.map((i, n) => [i.cve, n] as const));
      const recById = new Map(vendor.cves.map((c) => [c.id as string, c] as const));
      for (const id of vendor.unmapped) {
        if (withdrawn.has(id)) continue;
        const at = itemAt.get(id) ?? -1;
        if (at >= 0 && (items[at].verdict === "affected" || items[at].verdict === "unverified")) continue;
        const rec = recById.get(id);
        const item: CheckItem = {
          cve: id,
          verdict: "unverified",
          reason: UNMAPPED_REASON,
          note: null,
          code: "unmapped_product",
          fix: null,
          updated_at: updatedOf(rec),
          priority: prioritise({ verdict: "unverified", cve: rec ?? { id } }, d.row, signals),
          condition: conditionOf(rec),
        };
        if (at >= 0) items[at] = item;
        else {
          itemAt.set(id, items.length);
          items.push(item);
        }
        seen.add(id);
      }
      items.push(...missingItems(d, seen, withdrawn));
      if (vendor.unmappedUnlisted) {
        add({ line: d.line, row: d.row, status: "unverified", code: "unmapped_product", reason: UNMAPPED_DEVICE_REASON, catalogVendor: d.vendor, catalogProduct: d.product, items });
      } else {
        add({ line: d.line, row: d.row, status: "checked", code: null, reason: null, catalogVendor: d.vendor, catalogProduct: d.product, items });
      }
    }
  }
  devices.sort((a, b) => a.line - b.line);

  const counts = zero();
  for (const d of devices) for (const k of Object.keys(counts) as VerdictStatus[]) counts[k] += d.counts[k];
  const withdrawn = new Set<string>();
  for (const vp of vendors.values()) for (const id of (await vp as { withdrawn?: string[] }).withdrawn ?? []) withdrawn.add(id);
  const result: CheckResult = {
    devices,
    counts,
    signalsAvailable: signals.ok,
    withdrawn: [...withdrawn].sort(),
    warnings: parsed.warnings,
    criticalityNumbersUsed: parsed.criticalityNumbersUsed,
    index,
  };
  const step = (await (args.stateWriter ?? noop).write(result)) as StateStep | undefined;
  await (args.outputWriter ?? noop).write(result, step?.history);
  await step?.commit?.();
  return { ok: true, result };
}
