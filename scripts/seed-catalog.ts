// Seeds catalog/vendors/*.json into the database through the seed_catalog RPC
// (supabase/migrations/0003_seed_catalog.sql), in one transaction.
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
// un-retired. Aliases are never deleted by the seed.
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { checkCatalogDir } from "./check-catalog.ts";

export class SeedValidationError extends Error {}

export interface CatalogFile {
  vendor: Record<string, unknown>;
  products: Record<string, unknown>[];
}

export interface Catalog {
  files: CatalogFile[];
}

export interface SeedStats {
  vendors_written: number;
  products_written: number;
  products_retired: number;
  aliases_written: number;
}

const VENDOR_STATUS = ["pilot", "supported", "paused"];
const KINDS = ["os", "firmware", "application", "hardware", "service"];
const ALIAS_SOURCES = ["cna", "console", "csv", "manual"];

// Reads and validates every vendor file; throws SeedValidationError listing each problem.
export function loadCatalog(dir: string): Catalog {
  const problems = checkCatalogDir(dir).map((i) => `${i.file}: ${i.message}`);
  if (problems.length > 0) throw new SeedValidationError(problems.join("\n"));

  // checkCatalogDir already ensured these are regular lower-case .json files
  const names = readdirSync(dir)
    .filter((n) => n.endsWith(".json"))
    .sort();
  const files: CatalogFile[] = [];
  for (const name of names) {
    const path = `${dir}/${name}`;
    const j = JSON.parse(readFileSync(path, "utf8")) as CatalogFile;
    const bad = (field: string, allowed: string[]) =>
      problems.push(`${path}: ${field}: must be one of ${allowed.join(", ")}`);
    if (!VENDOR_STATUS.includes(j.vendor.status as string)) bad("vendor.status", VENDOR_STATUS);
    j.products.forEach((p, i) => {
      if (p.kind !== null && !KINDS.includes(p.kind as string)) bad(`products[${i}].kind`, KINDS);
      (p.aliases as { source: string }[]).forEach((a, n) => {
        if (!ALIAS_SOURCES.includes(a.source)) bad(`products[${i}].aliases[${n}].source`, ALIAS_SOURCES);
      });
    });
    files.push(j);
  }
  if (problems.length > 0) throw new SeedValidationError(problems.join("\n"));
  return { files };
}

export async function seedCatalog(opts: { url: string; key: string; dir: string }): Promise<SeedStats> {
  const catalog = loadCatalog(opts.dir); // validates before any network call
  let res: Response;
  try {
    res = await fetch(`${opts.url.replace(/\/+$/, "")}/rest/v1/rpc/seed_catalog`, {
      method: "POST",
      headers: {
        apikey: opts.key,
        authorization: `Bearer ${opts.key}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ p_catalog: catalog.files }),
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
  seedCatalog({ url, key, dir }).then(
    (stats) => console.log(`seed-catalog: OK ${JSON.stringify(stats)}`),
    (e: Error) => {
      console.error(`seed-catalog: ${e.message}`);
      process.exit(1);
    },
  );
}
