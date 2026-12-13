// Test data for U4.5 `check`: the published sample set in schemas/v1/fixtures (vendor files and
// signals byte-identical to the samples, which the CLI did not write), with the sample catalog
// extended so the vendor files' products resolve. The catalog additions use the real catalog's
// patterns where it has one (catalog/vendors/*.json); SonicOS has none yet, so a test pattern is set.
import { LOCAL_INDEX, MISSING_RECORDS, memoryStore, type Store } from "../src/sync.ts";
import { baseIndex, decode, encode, entryFor, fixtureFiles, HOUR, INGEST_AT, type Json, sample } from "./sync-fixtures.ts";

export const fresh = () => new Date(INGEST_AT + HOUR);
export const stale = () => new Date(INGEST_AT + 25 * HOUR);

const THREE_PART = "^[vV]?\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}$";
const alias = (vendor: string, product: string) => ({ source: "cna", vendor, product });
const product = (slug: string, name: string, vendor: string, pattern: string | null, platforms: string[] = []) => ({
  slug,
  name,
  kind: null,
  version_pattern: pattern,
  platforms,
  aliases: [alias(vendor, name)],
});

/** The sample catalog plus the products the sample vendor files name, and a vendor with no file. */
export function checkCatalog(): Json {
  const c = sample.catalog();
  const forti = c.vendors.find((v: Json) => v.slug === "fortinet");
  forti.products.push(product("fortios", "FortiOS", "Fortinet", THREE_PART));
  // A loose pattern so a version the matcher cannot compare gets past resolve (case 4c).
  forti.products.push(product("fortimail", "FortiMail", "Fortinet", "^[0-9a-z.]{1,20}$"));
  c.vendors.push({
    slug: "sonicwall",
    name: "SonicWall",
    profile: "sonicwall",
    products: [
      product("sonicos", "SonicOS", "SonicWall", "^\\d\\.\\d\\.\\d-\\d{4}$", ["Gen5", "Gen6", "Gen7", "Gen8"]),
      product("sma1000", "SMA1000", "SonicWall", "^\\d{2}\\.\\d\\.\\d-\\d{5}$", ["Linux"]),
    ],
    out_of_scope: [],
  });
  // In the catalog, but the sample index holds no qnap vendor file (case 4d).
  c.vendors.push({
    slug: "qnap",
    name: "QNAP",
    profile: "qnap",
    products: [product("qts", "QTS", "QNAP", THREE_PART)],
    out_of_scope: [],
  });
  return c;
}

export type StoreOptions = {
  /** Change the local index after the catalog entry is rewritten. */
  index?: (index: Json) => void;
  /** Change the check catalog before it is written. */
  catalog?: (catalog: Json) => void;
  /** missing-records.json content; none written when absent. */
  missing?: Json[];
  /** Replace the signals file with these bytes under the same index entry (a hash mismatch). */
  signalsBytes?: Uint8Array;
};

/** A store as a finished sync leaves it, with the check catalog in place of the sample catalog. */
export async function checkStore(opts: StoreOptions = {}): Promise<Store & { files: Map<string, Uint8Array> }> {
  const store = memoryStore();
  for (const [path, bytes] of await fixtureFiles()) store.write(path, bytes);
  const cat = checkCatalog();
  opts.catalog?.(cat);
  const catBytes = encode(cat);
  const entry = await entryFor("catalog", "catalog", catBytes);
  store.write(entry.path, catBytes);
  const index = baseIndex();
  index.out_of_sync = [];
  index.files = index.files.map((f: Json) => (f.kind === "catalog" ? entry : f));
  if (opts.signalsBytes) {
    const s = index.files.find((f: Json) => f.kind === "signals");
    store.write(s.path, opts.signalsBytes);
  }
  opts.index?.(index);
  store.write(LOCAL_INDEX, encode(index));
  if (opts.missing) store.write(MISSING_RECORDS, encode(opts.missing));
  return store;
}

/** CSV text to bytes. */
export const csv = (lines: string[]): Uint8Array => new TextEncoder().encode(`${lines.join("\n")}\n`);

export const HEADER = "client,device,vendor,product,version,model,internet_facing,criticality";

/** One row per verdict kind the sample data can give, with no duplicate devices. Lines 2 to 10. */
export const HAPPY_ROWS = [
  HEADER,
  "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,yes,high", // 2: affected CVE-2025-43892 (not in KEV)
  "Acme,fw-edge-02,Fortinet,FortiOS,7.6.1,,no,", // 3: not_affected CVE-2025-43892
  "Acme,mail-01,Fortinet,FortiMail,7.4.2,,,", // 4: affected CVE-2026-104286 (KEV)
  "Acme,mail-02,Fortinet,FortiMail,7.4.abc,,yes,low", // 5: matcher unverified CVE-2026-104286
  "Beta,sma-01,SonicWall,SMA1000,12.4.3-03300,,yes,", // 6: affected CVE-2026-15409 (KEV)
  "Beta,sma-02,SonicWall,SMA1000,12.4.3-03500,,,", // 7: not_listed CVE-2026-15409
  "Beta,gw-01,SonicWall,SonicOS,7.3.0-7012,,,medium", // 8: affected CVE-2026-19868 (KEV)
  "Beta,gw-02,SonicWall,SonicOS,7.3.4-7100,,,", // 9: not_listed CVE-2026-19868
  "Beta,fmg-01,Fortinet,FortiManager,7.4.1,,,", // 10: resolved, no CVE in the fortinet file names it
];

/** Hand-pinned from the published ranges (schemas/v1/fixtures/vendor.1.0*.json). line -> [cve, verdict][] */
export const HAPPY_VERDICTS: Record<number, Array<[string, string]>> = {
  2: [["CVE-2025-43892", "affected"]],
  3: [["CVE-2025-43892", "not_affected"]],
  4: [["CVE-2026-104286", "affected"]],
  5: [["CVE-2026-104286", "unverified"]],
  6: [["CVE-2026-15409", "affected"]],
  7: [["CVE-2026-15409", "not_listed"]],
  8: [["CVE-2026-19868", "affected"]],
  9: [["CVE-2026-19868", "not_listed"]],
  10: [],
};

/** The published vendor-file item for a CVE id. */
export function vendorItem(id: string): Json {
  for (const file of [sample.fortinet(), sample.sonicwall()]) {
    const found = file.cves.find((c: Json) => c.id === id);
    if (found) return found;
  }
  throw new Error(`no fixture item ${id}`);
}

/** Rewrite one vendor file in a store and its local index entry (the file stays hash-valid). */
export async function rewriteVendor(store: Store, slug: string, change: (file: Json) => void): Promise<void> {
  const index = decode(store.read(LOCAL_INDEX) as Uint8Array);
  const i = index.files.findIndex((f: Json) => f.kind === "vendor" && f.name === slug);
  const file = decode(store.read(index.files[i].path) as Uint8Array);
  change(file); // the return value is ignored: assignment expressions return the assigned value
  const bytes = encode(file);
  index.files[i] = await entryFor("vendor", slug, bytes);
  store.write(index.files[i].path, bytes);
  store.write(LOCAL_INDEX, encode(index));
}

/** Put raw bytes in a vendor file's place. `hashValid` true: the index entry is rewritten to match; false: it is left as it was. */
export async function putVendorBytes(store: Store, slug: string, change: (bytes: Uint8Array) => Uint8Array<ArrayBuffer>, hashValid: boolean): Promise<void> {
  const index = decode(store.read(LOCAL_INDEX) as Uint8Array);
  const i = index.files.findIndex((f: Json) => f.kind === "vendor" && f.name === slug);
  const bytes = change(store.read(index.files[i].path) as Uint8Array);
  if (!hashValid) {
    store.write(index.files[i].path, bytes);
    return;
  }
  index.files[i] = await entryFor("vendor", slug, bytes);
  store.write(index.files[i].path, bytes);
  store.write(LOCAL_INDEX, encode(index));
}

/** Calls to globalThis.fetch are recorded and refused while `body` runs. */
export async function withNoFetch<T>(body: () => Promise<T>): Promise<{ value: T; calls: number }> {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (() => {
    calls++;
    return Promise.reject(new Error("network refused in test"));
  }) as typeof fetch;
  try {
    return { value: await body(), calls };
  } finally {
    globalThis.fetch = real;
  }
}
