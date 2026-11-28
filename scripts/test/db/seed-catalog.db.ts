// DB tests for seed-catalog against the local Supabase stack. Run with `npm run test:db -w scripts`.
// Needs SUPABASE_LOCAL_URL and SUPABASE_LOCAL_SERVICE_KEY (CI exports them; see ci.yml, db job).
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { SeedValidationError, seedCatalog } from "../../seed-catalog.ts";

const url = process.env.SUPABASE_LOCAL_URL ?? "";
const key = process.env.SUPABASE_LOCAL_SERVICE_KEY ?? "";
const realDir = fileURLToPath(new URL("../../../catalog/vendors", import.meta.url));

type Row = Record<string, unknown>;

const headers = { apikey: key, authorization: `Bearer ${key}` };

async function rest(path: string, init: RequestInit = {}): Promise<Response> {
  const res = await fetch(`${url}/rest/v1/${path}`, { ...init, headers: { ...headers, ...(init.headers ?? {}) } });
  if (!res.ok) throw new Error(`REST ${init.method ?? "GET"} ${path.split("?")[0]} failed: ${res.status} ${await res.text()}`);
  return res;
}

async function rows(table: string): Promise<Row[]> {
  const out: Row[] = [];
  for (let offset = 0; ; offset += 500) {
    const page = (await (await rest(`${table}?select=*&order=id&limit=500&offset=${offset}`)).json()) as Row[];
    out.push(...page);
    if (page.length < 500) return out;
  }
}

async function snapshot() {
  return { vendors: await rows("vendors"), products: await rows("products"), aliases: await rows("product_aliases") };
}

async function clearAll() {
  for (const t of ["product_aliases", "products", "vendors"]) await rest(`${t}?id=gt.0`, { method: "DELETE" });
}

function catalogCounts() {
  let products = 0;
  let aliases = 0;
  const files = readdirSync(realDir).filter((n) => n.endsWith(".json"));
  for (const f of files) {
    const j = JSON.parse(readFileSync(join(realDir, f), "utf8"));
    products += j.products.length;
    for (const p of j.products) aliases += p.aliases.length;
  }
  return { vendors: files.length, products, aliases };
}

function tempCopy(): string {
  const dir = mkdtempSync(join(tmpdir(), "seed-catalog-db-"));
  cpSync(realDir, dir, { recursive: true });
  return dir;
}

// biome-ignore lint/suspicious/noExplicitAny: test mutates arbitrary shapes
function edit(dir: string, file: string, fn: (j: any) => void) {
  const p = join(dir, file);
  const j = JSON.parse(readFileSync(p, "utf8"));
  fn(j);
  writeFileSync(p, JSON.stringify(j, null, 1));
}

async function withTemp(fn: (dir: string) => Promise<void>) {
  const dir = tempCopy();
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

before(async () => {
  assert.ok(url && key, "set SUPABASE_LOCAL_URL and SUPABASE_LOCAL_SERVICE_KEY (from `supabase status -o env`)");
  await clearAll();
});

test("empty database: 7 vendors and every catalog product and alias", async () => {
  await clearAll();
  const want = catalogCounts();
  await seedCatalog({ url, key, dir: realDir });
  const s = await snapshot();
  assert.equal(s.vendors.length, 7);
  assert.equal(s.vendors.length, want.vendors);
  assert.equal(s.products.length, want.products);
  assert.equal(s.aliases.length, want.aliases);
  assert.ok(s.products.every((p) => p.retired_at === null));
  assert.ok(s.vendors.every((v) => Array.isArray(v.own_filer_org_ids) && (v.own_filer_org_ids as unknown[]).length === 0));
});

test("every seeded product has a null version_pattern (D-22)", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const s = await snapshot();
  assert.ok(s.products.length > 0);
  assert.ok(s.products.every((p) => p.version_pattern === null));
});

test("a second run changes no rows (full snapshot, including ids and updated_at)", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const before = await snapshot();
  const stats = await seedCatalog({ url, key, dir: realDir });
  assert.deepEqual(await snapshot(), before);
  assert.deepEqual(stats, { vendors_written: 0, products_written: 0, products_retired: 0, aliases_written: 0 });
});

test("a product removed from the catalog gets retired_at and nothing is deleted; it is un-retired when it returns", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const full = await snapshot();
  await withTemp(async (dir) => {
    let removed = "";
    edit(dir, "qnap.json", (j) => {
      removed = j.products.pop().slug;
    });
    await seedCatalog({ url, key, dir });
    const after = await snapshot();
    assert.equal(after.products.length, full.products.length);
    assert.equal(after.aliases.length, full.aliases.length);
    const retired = after.products.filter((p) => p.retired_at !== null);
    assert.deepEqual(retired.map((p) => p.slug), [removed]);
    // seeding the full catalog again un-retires it
    await seedCatalog({ url, key, dir: realDir });
    const back = await snapshot();
    assert.ok(back.products.every((p) => p.retired_at === null));
    assert.equal(back.products.length, full.products.length);
  });
});

test("rename: the old name becomes an alias of the new product and the old slug is retired", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    await seedCatalog({ url, key, dir });
    let oldSlug = "";
    let oldAlias: { source: string; vendor: string; product: string } | undefined;
    edit(dir, "pfsense.json", (j) => {
      const p = j.products[0];
      oldSlug = p.slug;
      oldAlias = p.aliases[0];
      p.slug = `${p.slug}-renamed`;
      p.name = `${p.name} Renamed`;
      p.aliases.push({ source: "cna", vendor: p.aliases[0].vendor, product: `${p.name}` });
    });
    // the renamed product is a new row; the old slug is retired because it is absent
    await seedCatalog({ url, key, dir });
    const s = await snapshot();
    const old = s.products.find((p) => p.slug === oldSlug);
    const renamed = s.products.find((p) => p.slug === `${oldSlug}-renamed`);
    assert.ok(old && old.retired_at !== null);
    assert.ok(renamed && renamed.retired_at === null);
    // the old name's alias now points at the new product
    const al = s.aliases.find(
      (a) => String(a.product_string).toLowerCase() === String(oldAlias?.product).toLowerCase(),
    );
    assert.equal(al?.product_id, renamed?.id);
  });
});

test("a malformed file fails naming the file and field, and writes nothing", async () => {
  await clearAll();
  const empty = await snapshot();
  await withTemp(async (dir) => {
    edit(dir, "cisco.json", (j) => {
      delete j.products[0].slug;
    });
    await assert.rejects(
      seedCatalog({ url, key, dir }),
      (e: unknown) =>
        e instanceof SeedValidationError && e.message.includes("cisco.json") && e.message.includes("products[0].slug"),
    );
  });
  assert.deepEqual(await snapshot(), empty);

  // and on a seeded database nothing changes either
  await seedCatalog({ url, key, dir: realDir });
  const seeded = await snapshot();
  await withTemp(async (dir) => {
    edit(dir, "fortinet.json", (j) => {
      j.vendor.status = "bogus";
    });
    await assert.rejects(seedCatalog({ url, key, dir }), SeedValidationError);
  });
  assert.deepEqual(await snapshot(), seeded);
});

test("an alias that differs only in case does not create a second row", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const before = await snapshot();
  await withTemp(async (dir) => {
    edit(dir, "cisco.json", (j) => {
      const a = j.products[0].aliases[0];
      a.vendor = a.vendor.toUpperCase();
      a.product = a.product.toLowerCase();
    });
    await seedCatalog({ url, key, dir });
  });
  const after = await snapshot();
  assert.equal(after.aliases.length, before.aliases.length);
  assert.equal(after.products.length, before.products.length);
});

test("the RPC is one transaction: a failure in a later vendor rolls back an earlier one", async () => {
  await clearAll();
  const empty = await snapshot();
  const good = JSON.parse(readFileSync(join(realDir, "qnap.json"), "utf8"));
  const bad = JSON.parse(readFileSync(join(realDir, "pfsense.json"), "utf8"));
  bad.vendor.status = "bogus"; // passes no validation here; the database check constraint rejects it
  const res = await fetch(`${url}/rest/v1/rpc/seed_catalog`, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify({ p_catalog: [good, bad] }),
  });
  assert.equal(res.ok, false);
  assert.deepEqual(await snapshot(), empty);
});
