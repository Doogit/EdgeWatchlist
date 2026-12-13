// U4.5 `check`: CSV in, resolve (U4.4b), match (packages/matcher, the only verdict source), rank
// only through U4.18's adapter, and a result model out. The state writer (U4.6) and the output writer
// (U4.7) are empty interfaces, each called once with the result. Rule 2: every CSV data row is one
// device in the result; anything not parsed, resolved or compared is `unverified` with a code. Rule 3:
// no network, and no reason below names a client or device. Rule 5: the published files are data.
import { evaluate } from "../../matcher/src/evaluate.ts";
import type { NormalizedEntry, VerdictStatus } from "../../matcher/src/types.ts";
import { type ValidRow, parseInventoryCsv } from "./csv.ts";
import { loadLocalFile } from "./local-data.ts";
import { loadSignals, prioritise, type SignalsTable } from "./priority/adapter.ts";
import { resolveFromStore } from "./resolve.ts";
import { type IndexFileEntry, type LocalIndex, MISSING_REASON, readLocalIndex, sha256Hex, type Store } from "./sync.ts";

export type VerdictCounts = Record<VerdictStatus, number>;

export type CheckItem = {
  cve: string;
  verdict: VerdictStatus;
  reason: string;
  note: string | null;
  code: string | null;
  priority: ReturnType<typeof prioritise>;
};

export type CheckDevice = {
  line: number;
  row: ValidRow | null;
  status: "checked" | "unverified" | "out_of_scope";
  code: string | null;
  reason: string | null;
  items: CheckItem[];
  counts: VerdictCounts;
};

export type CheckResult = { devices: CheckDevice[]; counts: VerdictCounts; signalsAvailable: boolean };

export type StateWriter = { write(result: CheckResult): void | Promise<void> };
export type OutputWriter = { write(result: CheckResult): void | Promise<void> };

export type CheckOutcome = { ok: true; result: CheckResult } | { ok: false; exitCode: 1 | 2; message: string };

const noop = { write: () => {} };
const zero = (): VerdictCounts => ({ affected: 0, unverified: 0, not_affected: 0, not_listed: 0 });
const countOf = (items: CheckItem[]): VerdictCounts => {
  const c = zero();
  for (const i of items) c[i.verdict]++;
  return c;
};

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const RUN_SYNC = "run `edge-watchlist sync`";

type Product = { pattern: string | null; profile: string };
type VendorData = { cves: Record<string, unknown>[] } | { code: string; reason: string };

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
      });
    }
  }
  return out;
}

async function loadVendor(store: Store, index: LocalIndex, slug: string): Promise<VendorData> {
  const entry: IndexFileEntry | undefined = index.files.find((f) => f.kind === "vendor" && f.name === slug);
  if (!entry) return { code: "vendor_file_missing", reason: `the vendor's rules file is not held locally; ${RUN_SYNC}` };
  const bytes = store.read(entry.path);
  if (bytes === null || bytes.byteLength !== entry.bytes || (await sha256Hex(bytes)) !== entry.sha256) {
    return { code: "vendor_file_mismatch", reason: `the vendor's rules file is missing or does not match the local index; ${RUN_SYNC}` };
  }
  const invalid = { code: "vendor_file_invalid", reason: `the vendor's rules file is not in the expected form; ${RUN_SYNC}` };
  let data: unknown;
  try {
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return invalid;
  }
  if (!isObj(data) || typeof data.schema_version !== "string" || !/^1\.(0|[1-9][0-9]*)$/.test(data.schema_version)) return invalid;
  if (!Array.isArray(data.cves) || !data.cves.every(isObj)) return invalid;
  return { cves: data.cves as Record<string, unknown>[] };
}

export async function runCheck(
  args: { csv: Uint8Array; store: Store; now: () => Date; stateWriter?: StateWriter; outputWriter?: OutputWriter },
): Promise<CheckOutcome> {
  const { store, now } = args;
  const parsed = parseInventoryCsv(args.csv);
  if (!parsed.ok) return { ok: false, exitCode: 1, message: `check: ${parsed.error.message}` };

  const loaded = await loadLocalFile(store, "catalog", now);
  if (!loaded.ok) return { ok: false, exitCode: 2, message: `check: ${loaded.reason}` };
  const index = readLocalIndex(store);
  if (index === null) return { ok: false, exitCode: 2, message: `check: there is no synced data; ${RUN_SYNC}` };

  const resolved = await resolveFromStore(store, parsed, now);
  const signals: SignalsTable = await loadSignals(store, now);
  const products = catalogIndex(loaded.data);
  const vendors = new Map<string, Promise<VendorData>>();

  const devices: CheckDevice[] = [];
  const add = (d: Omit<CheckDevice, "counts">) => devices.push({ ...d, counts: countOf(d.items) });

  for (const u of resolved.csvUnverified) {
    add({ line: u.line, row: null, status: "unverified", code: u.code, reason: u.reason, items: [] });
  }
  for (const d of resolved.devices) {
    if (d.status === "unverified") {
      add({ line: d.line, row: d.row, status: "unverified", code: d.code, reason: d.reason, items: [] });
    } else if (d.status === "out_of_scope") {
      add({ line: d.line, row: d.row, status: "out_of_scope", code: null, reason: d.catalogReason, items: [] });
    } else {
      let vp = vendors.get(d.vendor);
      if (!vp) {
        vp = loadVendor(store, index, d.vendor);
        vendors.set(d.vendor, vp);
      }
      const vendor = await vp;
      if ("code" in vendor) {
        add({ line: d.line, row: d.row, status: "unverified", code: vendor.code, reason: vendor.reason, items: [] });
        continue;
      }
      const product = products.get(`${d.vendor}/${d.product}`);
      const items: CheckItem[] = [];
      const seen = new Set<string>();
      for (const cve of vendor.cves) {
        if (typeof cve.id !== "string" || cve.state === "withdrawn") continue;
        const entries = (Array.isArray(cve.entries) ? cve.entries : []).filter((e) => isObj(e) && e.product === d.product);
        if (entries.length === 0) continue;
        const published = entries.map((e) => ({ ...e, vendor: d.vendor, defaultStatus: e.default_status, profile: product?.profile ?? "" }));
        let v: { status: VerdictStatus; reason: string; note?: string };
        try {
          // The CSV model column is informational only (csv-spec section 5): no platform is passed.
          v = evaluate(published as unknown as NormalizedEntry[], { version: d.row.version, versionPattern: product?.pattern ?? null });
        } catch {
          v = { status: "unverified", reason: "the published rules could not be compared" };
        }
        seen.add(cve.id);
        items.push({
          cve: cve.id,
          verdict: v.status,
          reason: v.reason,
          note: v.note ?? null,
          code: null,
          priority: prioritise({ verdict: v.status, cve }, d.row, signals),
        });
      }
      for (const id of d.missingRecords) {
        if (seen.has(id)) continue;
        items.push({
          cve: id,
          verdict: "unverified",
          reason: MISSING_REASON,
          note: null,
          code: "record_missing",
          priority: prioritise({ verdict: "unverified", cve: { id } }, d.row, signals),
        });
      }
      add({ line: d.line, row: d.row, status: "checked", code: null, reason: null, items });
    }
  }
  devices.sort((a, b) => a.line - b.line);

  const counts = zero();
  for (const d of devices) for (const k of Object.keys(counts) as VerdictStatus[]) counts[k] += d.counts[k];
  const result: CheckResult = { devices, counts, signalsAvailable: signals.ok };
  await (args.stateWriter ?? noop).write(result);
  await (args.outputWriter ?? noop).write(result);
  return { ok: true, result };
}
