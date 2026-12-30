// Seeds catalog/vendors/*.json into the database through the seed_catalog RPC
// (supabase/migrations/0003_seed_catalog.sql, last redefined in 0026), in one transaction.
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx seed-catalog.ts   (hosted, via seed.yml)
//   SUPABASE_LOCAL_URL=... SUPABASE_LOCAL_SERVICE_KEY=... npx tsx seed-catalog.ts --local
//
// Every file is validated first (shape from check-catalog.ts, plus the values the
// database checks). A bad file fails the whole run, names the file and field, and
// nothing is sent. The key is only ever sent as a request header; it is never
// logged or put in an error message.
//
// Rename procedure (C16): add the new product with its new slug, keep the old name
// as an alias on the new product, and remove the old product entry. The next run
// retires the old slug (retired_at set, never deleted) and re-points the old
// name's alias at the new product. A product that returns to the catalog is
// un-retired.
//
// catalog/ owns every mapped alias (D-48): a mapped alias no longer in catalog/
// is deleted, and the run prints it. The same holds for out-of-scope aliases (a
// vendor file's "out_of_scope" entries, product_id null with a reason; 0016). A vendor file that disappears is refused
// unless the vendor is retired on purpose: list its slug in SEED_RETIRE_VENDORS
// (comma-separated); it is then set to 'paused' and its products are retired.
// catalog/ also owns the kev_attributions rows (0024): the table holds exactly the rows of the files sent. The
// unverified_overrides rows (U2.16) are sent the same way; a database before their migration refuses the key.
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { GENERIC, PROFILES } from "../packages/matcher/src/profiles.ts";
import { checkCatalog, checkCatalogDir } from "./check-catalog.ts";

export class SeedValidationError extends Error {}

export interface CatalogFile {
  vendor: Record<string, unknown>;
  products: Record<string, unknown>[];
  out_of_scope?: { source: string; vendor: string; product: string; reason: string }[];
  kev_attributions?: {
    cve_id: string;
    assigner_org_id: string;
    cna_vendor: string;
    cna_product: string;
    products: string[];
    basis: string;
    reviewed: string;
  }[];
  unverified_overrides?: {
    cve_id: string;
    products: string[];
    reason: string;
    evidence: string;
    reviewed: string;
  }[];
  multi_product_aliases?: {
    cna_vendor: string;
    cna_product: string;
    products: string[];
    evidence: string;
    reviewed: string;
  }[];
}

export interface Catalog {
  files: CatalogFile[];
}

export interface SeedStats {
  vendors_written: number;
  products_written: number;
  products_retired: number;
  aliases_written: number;
  retired_products: string[];
  retired_vendors: string[];
  removed_aliases: { source: string; vendor: string; product: string }[];
  // Added by migration 0013; absent on an older database.
  vendors_queued?: string[];
  // Added by migration 0016; absent on an older database.
  out_of_scope_written?: number;
  removed_out_of_scope?: { source: string; vendor: string; product: string }[];
}

const VENDOR_STATUS = ["pilot", "supported", "paused"];
const KINDS = ["os", "firmware", "application", "hardware", "service"];
const ALIAS_SOURCES = ["cna", "console", "csv", "manual"];
const PROFILE_IDS = [...PROFILES.map((p) => p.id), GENERIC.id];
const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;

// Reads and validates every vendor file; throws SeedValidationError listing each problem.
export function loadCatalog(dir: string): Catalog {
  const problems = checkCatalogDir(dir).map((i) => `${i.file}: ${i.message}`);
  if (problems.length > 0) throw new SeedValidationError(problems.join("\n"));

  // checkCatalogDir already ensured these are regular lower-case .json files. Read each
  // once more and check that copy, so the text that is seeded is the text that was checked.
  const texts = readdirSync(dir)
    .filter((n) => n.endsWith(".json"))
    .sort()
    .map((n) => ({ path: `${dir}/${n}`, text: readFileSync(`${dir}/${n}`, "utf8") }));
  problems.push(...checkCatalog(texts).map((i) => `${i.file}: ${i.message}`));
  if (problems.length > 0) throw new SeedValidationError(problems.join("\n"));

  const files: CatalogFile[] = [];
  for (const { path, text } of texts) {
    const j = JSON.parse(text) as CatalogFile;
    const bad = (field: string, allowed: string[]) =>
      problems.push(`${path}: ${field}: must be one of ${allowed.join(", ")}`);
    if (!VENDOR_STATUS.includes(j.vendor.status as string)) bad("vendor.status", VENDOR_STATUS);
    if (!PROFILE_IDS.includes(j.vendor.profile as string)) bad("vendor.profile", PROFILE_IDS);
    if (j.products.length === 0)
      problems.push(`${path}: products: must not be empty (to drop a vendor, delete its file and retire it)`);
    j.products.forEach((p, i) => {
      if (p.kind !== null && !KINDS.includes(p.kind as string)) bad(`products[${i}].kind`, KINDS);
      (p.aliases as { source: string }[]).forEach((a, n) => {
        if (!ALIAS_SOURCES.includes(a.source)) bad(`products[${i}].aliases[${n}].source`, ALIAS_SOURCES);
      });
    });
    (j.out_of_scope ?? []).forEach((e, n) => {
      if (!ALIAS_SOURCES.includes(e.source)) bad(`out_of_scope[${n}].source`, ALIAS_SOURCES);
    });
    files.push(j);
  }
  if (problems.length > 0) throw new SeedValidationError(problems.join("\n"));
  return { files };
}

// A product with no version_hint in catalog/ is sent as null, so removing a hint
// clears it. The RPC itself leaves the column unchanged when the key is absent
// (migration 0014), which keeps a payload from an older client harmless.
// version_pattern is sent the same way; the RPC clears it when absent (0015).
// The end-of-life fields (U3.9, 0020) are sent as null when absent too, so a removal clears the column; like
// version_hint, the RPC leaves them unchanged when the key is absent (an older seed client).
function withHints(files: CatalogFile[]): CatalogFile[] {
  return files.map((f) => ({
    ...f,
    vendor: {
      ...f.vendor,
      hosts: f.vendor.hosts ?? null,
      hardware_eol_url: f.vendor.hardware_eol_url ?? null,
    },
    products: f.products.map((p) => ({
      ...p,
      version_hint: p.version_hint ?? null,
      version_pattern: p.version_pattern ?? null,
      trains: p.trains ?? null,
      upgrade_url: p.upgrade_url ?? null,
    })),
  }));
}

export async function seedCatalog(opts: {
  url: string;
  key: string;
  dir: string;
  retireVendors?: string[];
}): Promise<SeedStats> {
  const catalog = loadCatalog(opts.dir); // validates before any network call
  const retire = opts.retireVendors ?? [];
  const inCatalog = new Set(catalog.files.map((f) => f.vendor.slug));
  const badRetire = retire.filter((s) => !SLUG.test(s) || inCatalog.has(s));
  if (badRetire.length > 0)
    throw new SeedValidationError(`retire vendors must be slugs not in the catalog: ${badRetire.join(", ")}`);
  let res: Response;
  try {
    res = await fetch(`${opts.url.replace(/\/+$/, "")}/rest/v1/rpc/seed_catalog`, {
      method: "POST",
      headers: {
        apikey: opts.key,
        authorization: `Bearer ${opts.key}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ p_catalog: withHints(catalog.files), p_retire_vendors: retire }),
    });
  } catch {
    // do not chain the cause: keep request details (and so the key) out of the error
    throw new Error("seed_catalog request failed: could not reach the database API");
  }
  const text = await res.text();
  if (!res.ok) throw new Error(`seed_catalog failed: HTTP ${res.status} ${text.slice(0, 500)}`);
  return JSON.parse(text) as SeedStats;
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  const local = process.argv.includes("--local");
  const url = (local ? process.env.SUPABASE_LOCAL_URL : process.env.SUPABASE_URL) ?? "";
  const key = (local ? process.env.SUPABASE_LOCAL_SERVICE_KEY : process.env.SUPABASE_SERVICE_ROLE_KEY) ?? "";
  if (!url || !key) {
    console.error(
      local
        ? "seed-catalog: set SUPABASE_LOCAL_URL and SUPABASE_LOCAL_SERVICE_KEY"
        : "seed-catalog: set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY",
    );
    process.exit(1);
  }
  const dir = fileURLToPath(new URL("../catalog/vendors", import.meta.url));
  const retireVendors = (process.env.SEED_RETIRE_VENDORS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");
  seedCatalog({ url, key, dir, retireVendors }).then(
    (stats) => {
      for (const v of stats.retired_vendors) console.warn(`seed-catalog: vendor paused: ${v}`);
      for (const p of stats.retired_products) console.warn(`seed-catalog: product retired: ${p}`);
      for (const a of stats.removed_aliases)
        console.warn(`seed-catalog: alias removed: ${a.source} "${a.vendor}" / "${a.product}"`);
      for (const a of stats.removed_out_of_scope ?? [])
        console.warn(`seed-catalog: out-of-scope alias removed: ${a.source} "${a.vendor}" / "${a.product}"`);
      if (Array.isArray(stats.vendors_queued))
        console.log(
          `seed-catalog: vendors queued: ${stats.vendors_queued.length ? stats.vendors_queued.join(", ") : "none"}`,
        );
      else
        console.warn("seed-catalog: warning: vendors_queued is missing from the result (database older than migration 0013); no republish was queued");
      console.log(`seed-catalog: OK ${JSON.stringify(stats)}`);
    },
    (e: Error) => {
      console.error(`seed-catalog: ${e.message}`);
      process.exit(1);
    },
  );
}
