// U4.8: the shared loader for commands that read the synced local copy (safe-versions now, the
// catalog for U4.4b next). It returns one parsed data file of a single-entry kind ("catalog",
// "signals", "safe-versions"), but only when the copy is usable: a local index exists, the data is
// not stale (ARCHITECTURE 4.3: older than 24 hours is refused, not used), the kind is held, the file is still there and still matches its sha256 and size, and it is JSON
// with a schema_version this CLI reads. Anything else is a refusal with a fixed reason: the files hold
// fetched free text, so no reason ever quotes them. The caller validates the file's own shape.
import { type LocalIndex, readLocalIndex, sha256Hex, type Store } from "./sync.ts";

const STALE_MS = 24 * 3600_000;
const RUN_SYNC = "run `edge-watchlist sync`";

export type LoadResult = { ok: true; index: LocalIndex; data: Record<string, unknown> } | { ok: false; reason: string };

const refuse = (reason: string): LoadResult => ({ ok: false, reason });

export async function loadLocalFile(store: Store, kind: string, now: () => Date): Promise<LoadResult> {
  let index: LocalIndex | null;
  try {
    index = readLocalIndex(store);
  } catch {
    return refuse(`the local data could not be read; ${RUN_SYNC}`);
  }
  if (index === null) return refuse(`there is no synced data; ${RUN_SYNC}`);

  const last = index.status.last_ingest_at;
  const age = now().getTime() - Date.parse(last);
  if (age > STALE_MS) return refuse(`the local data is stale: the last ingest was at ${last}, more than 24 hours ago; ${RUN_SYNC}`);
  if (age < -STALE_MS) return refuse(`the last ingest time ${last} is more than 24 hours in the future, so staleness cannot be checked; ${RUN_SYNC}`);

  // out_of_sync holds vendor slugs only, so it is not checked for these kinds. Sync keeps one entry
  // per single kind and does not constrain its name, so the entry is found by kind alone.
  const entry = index.files.find((f) => f.kind === kind);
  if (!entry) return refuse(`the ${kind} data is not in the local data; ${RUN_SYNC}`);

  const bytes = store.read(entry.path);
  if (bytes === null || bytes.byteLength !== entry.bytes || (await sha256Hex(bytes)) !== entry.sha256) {
    return refuse(`the local ${kind} file is missing or does not match the local index; ${RUN_SYNC}`);
  }
  let data: unknown;
  try {
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return refuse(`the local ${kind} file is not UTF-8 JSON; ${RUN_SYNC}`);
  }
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    return refuse(`the local ${kind} file is not a JSON object; ${RUN_SYNC}`);
  }
  const sv = (data as Record<string, unknown>).schema_version;
  if (typeof sv === "string" && /^[1-9][0-9]{0,8}\.[0-9]{1,9}$/.test(sv) && Number(sv.split(".")[0]) > 1) {
    return refuse(`the local ${kind} file uses a newer schema_version than this CLI reads; update the CLI`);
  }
  if (typeof sv !== "string" || !/^1\.(0|[1-9][0-9]*)$/.test(sv)) {
    return refuse(`the local ${kind} file's schema_version is not 1.x; ${RUN_SYNC}`);
  }
  return { ok: true, index, data: data as Record<string, unknown> };
}

// ---------------------------------------------------------------- a vendor's rules (U3.12)

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const SCHEMA_1 = /^1\.(0|[1-9][0-9]*)$/;

export type VendorDataResult = { ok: true; data: Obj } | { ok: false; code: string; reason: string };

const VENDOR_MISSING: VendorDataResult = {
  ok: false,
  code: "vendor_file_missing",
  reason: `the vendor's rules file is not held locally (it may no longer be published); ${RUN_SYNC}`,
};
const VENDOR_MISMATCH: VendorDataResult = {
  ok: false,
  code: "vendor_file_mismatch",
  reason: `the vendor's rules file is missing or does not match the local index; ${RUN_SYNC}`,
};
const VENDOR_INVALID: VendorDataResult = { ok: false, code: "vendor_file_invalid", reason: `the vendor's rules file is not in the expected form; ${RUN_SYNC}` };

/**
 * The parsed rules of one vendor from the local copy: its one `vendor` file, or its `vendor-part` set merged
 * into one vendor body. A set is used only whole: every part 1..parts named once with one `parts` value, never
 * beside a `vendor` file, each file held with its sha256, each body naming this vendor and its own part. Then
 * `cves` are joined in part order and `unmapped_products` by `product_raw` with their CVE lists unioned (in the publisher's order); an item
 * with no list (or an empty one) in any part gives the merged item no list (D-13: it narrows nothing). The caller
 * runs its usual checks on the returned body (a CVE in two parts is a repeated id there). A part whose
 * schema_version is not 1.x lends it to the merged body, so the caller's check rejects it.
 */
export async function loadVendorData(store: Store, index: LocalIndex, slug: string): Promise<VendorDataResult> {
  const files = index.files.filter((f) => (f.kind === "vendor" && f.name === slug) || (f.kind === "vendor-part" && f.vendor === slug));
  if (files.length === 0) return VENDOR_MISSING;
  const single = files.length === 1 && files[0].kind === "vendor";
  if (!single) {
    const of = files[0].parts;
    const nums = new Set(files.map((f) => f.part));
    if (
      typeof of !== "number" ||
      files.some((f) => f.kind !== "vendor-part" || f.parts !== of) ||
      files.length !== of ||
      nums.size !== of ||
      ![...nums].every((n) => Number.isInteger(n) && (n as number) >= 1 && (n as number) <= of)
    ) {
      return VENDOR_INVALID;
    }
    files.sort((a, b) => (a.part as number) - (b.part as number));
  }
  const bodies: Obj[] = [];
  for (const f of files) {
    const bytes = store.read(f.path);
    if (bytes === null || bytes.byteLength !== f.bytes || (await sha256Hex(bytes)) !== f.sha256) return VENDOR_MISMATCH;
    let data: unknown;
    try {
      data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      return VENDOR_INVALID;
    }
    if (!isObj(data)) return VENDOR_INVALID;
    if (!single && !(data.vendor === slug && isObj(data.part) && data.part.n === f.part && data.part.of === f.parts)) return VENDOR_INVALID;
    if (!single && !(Array.isArray(data.cves) && Array.isArray(data.unmapped_products))) return VENDOR_INVALID;
    bodies.push(data);
  }
  if (single) return { ok: true, data: bodies[0] };

  const odd = bodies.find((b) => typeof b.schema_version !== "string" || !SCHEMA_1.test(b.schema_version));
  const cves: unknown[] = [];
  // An item of the wrong shape is kept as it is, so the caller rejects it.
  const unmapped: ({ raw: unknown } | { merged: string })[] = [];
  const byRaw = new Map<string, Set<unknown> | null>(); // product_raw -> its CVE ids, or null for no list
  for (const b of bodies) {
    cves.push(...(b.cves as unknown[]));
    for (const u of b.unmapped_products as unknown[]) {
      if (!isObj(u) || typeof u.product_raw !== "string" || (u.cves !== undefined && !Array.isArray(u.cves))) {
        unmapped.push({ raw: u });
        continue;
      }
      if (!byRaw.has(u.product_raw)) {
        byRaw.set(u.product_raw, new Set());
        unmapped.push({ merged: u.product_raw });
      }
      const list = byRaw.get(u.product_raw);
      if (!Array.isArray(u.cves) || u.cves.length === 0) byRaw.set(u.product_raw, null);
      else if (list) for (const c of u.cves) list.add(c);
    }
  }
  // The publisher's order for one file (worker publish.ts): product_raw, then each list by CVE year and number.
  // An item of the wrong shape makes the body invalid anyway, so it goes last.
  const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  const cmpCve = (a: unknown, b: unknown): number => {
    if (typeof a !== "string" || typeof b !== "string") return 0;
    const pa = a.split("-");
    const pb = b.split("-");
    return Number(pa[1]) - Number(pb[1]) || Number(pa[2]) - Number(pb[2]) || cmpStr(a, b);
  };
  const merged = unmapped.flatMap((u) => ("merged" in u ? [u.merged] : [])).sort(cmpStr);
  const unmappedProducts = [
    ...merged.map((p) => {
      const list = byRaw.get(p);
      return list ? { product_raw: p, cves: [...list].sort(cmpCve) } : { product_raw: p };
    }),
    ...unmapped.flatMap((u) => ("raw" in u ? [u.raw] : [])),
  ];
  return { ok: true, data: { schema_version: (odd ?? bodies[0]).schema_version, vendor: slug, cves, unmapped_products: unmappedProducts } };
}
