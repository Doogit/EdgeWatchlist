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

// Each product's version_hint as the catalog in `dir` gives it ("vendor/product" -> hint or null).
function catalogHints(dir: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".json"))) {
    const j = JSON.parse(readFileSync(join(dir, f), "utf8"));
    for (const p of j.products) out[`${j.vendor.slug}/${p.slug}`] = p.version_hint ?? null;
  }
  return out;
}

function dbHints(s: { vendors: Row[]; products: Row[] }): Record<string, unknown> {
  const slugs = new Map(s.vendors.map((v) => [v.id, v.slug]));
  return Object.fromEntries(s.products.map((p) => [`${slugs.get(p.vendor_id)}/${p.slug}`, p.version_hint]));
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
  // own_filer_org_ids is seeded from the catalog (U2.4); before U2.4 it was never written and stayed empty
  const byFile = Object.fromEntries(
    readdirSync(realDir)
      .filter((n) => n.endsWith(".json"))
      .map((n) => JSON.parse(readFileSync(join(realDir, n), "utf8")).vendor)
      .map((v) => [v.slug, v.own_filer_org_ids]),
  );
  assert.deepEqual(Object.fromEntries(s.vendors.map((v) => [v.slug, v.own_filer_org_ids])), byFile);
});

test("own_filer_org_ids and version_hint: written from the catalog, a change queues the vendor, removal clears", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    const org = "00000000-0000-4000-8000-0000000000aa";
    edit(dir, "pfsense.json", (j) => {
      j.vendor.own_filer_org_ids = [org];
      j.products[0].version_hint = "Status > Dashboard, for example 2.7.2";
    });
    await seedCatalog({ url, key, dir });
    let s = await snapshot();
    const v = s.vendors.find((x) => x.slug === "pfsense");
    assert.deepEqual(v?.own_filer_org_ids, [org]);
    const p0 = JSON.parse(readFileSync(join(dir, "pfsense.json"), "utf8")).products[0].slug;
    assert.equal(s.products.find((p) => p.vendor_id === v?.id && p.slug === p0)?.version_hint, "Status > Dashboard, for example 2.7.2");
    // every other product keeps its catalog hint (null where the catalog has none)
    assert.deepEqual(dbHints(s), catalogHints(dir));

    // a changed hint alone is a real write and queues only that vendor
    edit(dir, "pfsense.json", (j) => {
      j.products[0].version_hint = "Status > Dashboard, for example 2.8.0";
    });
    let stats = await seedCatalog({ url, key, dir });
    assert.equal(stats.products_written, 1);
    assert.deepEqual(stats.vendors_queued, ["pfsense"]);

    // a changed org id list alone is a real write and queues only that vendor
    edit(dir, "qnap.json", (j) => {
      j.vendor.own_filer_org_ids = [];
    });
    stats = await seedCatalog({ url, key, dir });
    assert.equal(stats.vendors_written, 1);
    assert.deepEqual(stats.vendors_queued, ["qnap"]);
    s = await snapshot();
    assert.deepEqual(s.vendors.find((x) => x.slug === "qnap")?.own_filer_org_ids, []);

    // a hint removed from the catalog (key absent) is cleared, not kept
    edit(dir, "pfsense.json", (j) => {
      delete j.products[0].version_hint;
    });
    stats = await seedCatalog({ url, key, dir });
    assert.deepEqual(stats.vendors_queued, ["pfsense"]);
    s = await snapshot();
    assert.equal(s.products.find((p) => p.vendor_id === v?.id && p.slug === p0)?.version_hint, null);
    assert.deepEqual(dbHints(s), catalogHints(dir));

    // and a repeat run writes nothing
    const again = await snapshot();
    stats = await seedCatalog({ url, key, dir });
    assert.deepEqual(stats.vendors_queued, []);
    assert.deepEqual(await snapshot(), again);
  });
});

test("an RPC payload without own_filer_org_ids or version_hint (an older seed client) leaves both unchanged", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    edit(dir, "pfsense.json", (j) => {
      j.products[0].version_hint = "Status > Dashboard";
    });
    await seedCatalog({ url, key, dir });
    const seeded = await snapshot();
    const files = readdirSync(dir)
      .filter((n) => n.endsWith(".json"))
      .sort()
      .map((n) => JSON.parse(readFileSync(join(dir, n), "utf8")) as Row);
    for (const f of files) {
      delete (f.vendor as Row).own_filer_org_ids;
      for (const p of f.products as Row[]) delete p.version_hint;
    }
    const res = await rpc({ p_catalog: files });
    assert.equal(res.ok, true, await res.text());
    assert.deepEqual(await snapshot(), seeded);
  });
});

test("version_pattern: a seed writes it from the catalog, and a later seed without it clears it to null", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    const pat = "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,3}$";
    edit(dir, "pfsense.json", (j) => {
      j.products[0].version_pattern = pat;
    });
    await seedCatalog({ url, key, dir });
    let s = await snapshot();
    const v = s.vendors.find((x) => x.slug === "pfsense");
    const p0 = JSON.parse(readFileSync(join(dir, "pfsense.json"), "utf8")).products[0].slug;
    assert.equal(s.products.find((p) => p.vendor_id === v?.id && p.slug === p0)?.version_pattern, pat);

    edit(dir, "pfsense.json", (j) => {
      delete j.products[0].version_pattern;
    });
    await seedCatalog({ url, key, dir });
    s = await snapshot();
    assert.equal(s.products.find((p) => p.vendor_id === v?.id && p.slug === p0)?.version_pattern, null);
  });
});

test("version_pattern: a non-string, non-null value in the payload raises the named error", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const files = readdirSync(realDir)
    .filter((n) => n.endsWith(".json"))
    .sort()
    .map((n) => JSON.parse(readFileSync(join(realDir, n), "utf8")) as Row);
  (files[0].products as Row[])[0].version_pattern = 3;
  const res = await rpc({ p_catalog: files });
  assert.equal(res.ok, false);
  assert.match(await res.text(), /seed_catalog: p_catalog\[0\]\.products\[0\]\.version_pattern: must be a string or null when present/);
});

test("a second run changes no rows (full snapshot, including ids and updated_at)", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const before = await snapshot();
  const stats = await seedCatalog({ url, key, dir: realDir });
  assert.deepEqual(await snapshot(), before);
  assert.deepEqual(stats, {
    vendors_written: 0,
    products_written: 0,
    products_retired: 0,
    aliases_written: 0,
    retired_products: [],
    retired_vendors: [],
    removed_aliases: [],
    vendors_queued: [],
  });
});

test("a product removed from the catalog gets retired_at (row kept) and its aliases are removed and reported; it is un-retired when it returns", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const full = await snapshot();
  await withTemp(async (dir) => {
    let removed = "";
    let removedAliases: unknown[] = [];
    edit(dir, "qnap.json", (j) => {
      const p = j.products.pop();
      removed = p.slug;
      removedAliases = p.aliases;
    });
    const stats = await seedCatalog({ url, key, dir });
    const after = await snapshot();
    assert.equal(after.products.length, full.products.length);
    // no alias may keep resolving a CNA string to the retired product
    assert.equal(after.aliases.length, full.aliases.length - removedAliases.length);
    const retired = after.products.filter((p) => p.retired_at !== null);
    assert.deepEqual(retired.map((p) => p.slug), [removed]);
    assert.ok(!after.aliases.some((a) => a.product_id === retired[0].id));
    assert.deepEqual(stats.retired_products, [`qnap/${removed}`]);
    assert.equal(stats.removed_aliases.length, removedAliases.length);
    // seeding the full catalog again un-retires it
    await seedCatalog({ url, key, dir: realDir });
    const back = await snapshot();
    assert.ok(back.products.every((p) => p.retired_at === null));
    assert.equal(back.products.length, full.products.length);
    // and its aliases are re-created and point at it again
    assert.equal(back.aliases.length, full.aliases.length);
    const returned = back.products.find((p) => p.slug === removed);
    const aliasKey = (a: { source: unknown; vendor: unknown; product: unknown }) =>
      `${a.source}|${String(a.vendor).toLowerCase()}|${String(a.product).toLowerCase()}`;
    const want = (removedAliases as { source: string; vendor: string; product: string }[]).map(aliasKey).sort();
    const got = back.aliases
      .filter((a) => a.product_id === returned?.id)
      .map((a) => aliasKey({ source: a.source, vendor: a.vendor_string, product: a.product_string }))
      .sort();
    assert.deepEqual(got, want);
  });
});

test("catalog wins: an out-of-scope row with a catalog alias's key is mapped to the catalog product and its reason cleared", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const cisco = JSON.parse(readFileSync(join(realDir, "cisco.json"), "utf8"));
  const a = cisco.products[0].aliases[0];
  const s0 = await snapshot();
  const vendorId = s0.vendors.find((v) => v.slug === "cisco")?.id;
  const product = s0.products.find((p) => p.vendor_id === vendorId && p.slug === cisco.products[0].slug);
  // replace the mapped row with an out-of-scope row of the same key (different case)
  const row = s0.aliases.find((x) => x.product_id === product?.id && x.product_string === a.product);
  await rest(`product_aliases?id=eq.${row?.id}`, { method: "DELETE" });
  await rest("product_aliases", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      vendor_id: vendorId,
      source: a.source,
      vendor_string: a.vendor.toUpperCase(),
      product_string: a.product.toLowerCase(),
      out_of_scope_reason: "not tracked",
    }),
  });
  const stats = await seedCatalog({ url, key, dir: realDir });
  assert.equal(stats.aliases_written, 1);
  assert.deepEqual(stats.removed_aliases, []);
  const s = await snapshot();
  assert.equal(s.aliases.length, s0.aliases.length);
  const hits = s.aliases.filter(
    (x) =>
      x.source === a.source &&
      String(x.vendor_string).toLowerCase() === a.vendor.toLowerCase() &&
      String(x.product_string).toLowerCase() === a.product.toLowerCase(),
  );
  assert.equal(hits.length, 1);
  assert.equal(hits[0].product_id, product?.id);
  assert.equal(hits[0].vendor_id, vendorId);
  assert.equal(hits[0].out_of_scope_reason, null);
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

async function rpc(body: unknown): Promise<Response> {
  return fetch(`${url}/rest/v1/rpc/seed_catalog`, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

test("the RPC is one transaction: a failure in the last statement (aliases) rolls back vendors and products", async () => {
  await clearAll();
  const empty = await snapshot();
  const good = JSON.parse(readFileSync(join(realDir, "qnap.json"), "utf8"));
  const bad = JSON.parse(readFileSync(join(realDir, "pfsense.json"), "utf8"));
  // a well-formed payload whose only fault is an alias source the alias check constraint rejects,
  // so vendors and products are written by earlier statements before the alias insert fails
  bad.products[0].aliases[0].source = "nvd";
  const res = await rpc({ p_catalog: [good, bad] });
  assert.equal(res.ok, false);
  assert.match(await res.text(), /23514/);
  assert.deepEqual(await snapshot(), empty);
});

test("an alias removed from the catalog is deleted and reported; out-of-scope rows are kept", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    await seedCatalog({ url, key, dir });
    // an out-of-scope row (product_id null) is not catalog-owned and must survive
    const vendorId = (await snapshot()).vendors.find((v) => v.slug === "cisco")?.id;
    await rest("product_aliases", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ vendor_id: vendorId, source: "cna", vendor_string: "Cisco", product_string: "Webex Test", out_of_scope_reason: "not tracked" }),
    });
    let old: { source: string; vendor: string; product: string } | undefined;
    edit(dir, "pfsense.json", (j) => {
      const p = j.products.find((x: { slug: string }) => x.slug === "pfsense-ce");
      old = p.aliases[0];
      p.aliases = [{ source: "cna", vendor: old?.vendor, product: "pfSense Community Edition" }];
    });
    const stats = await seedCatalog({ url, key, dir });
    assert.deepEqual(stats.removed_aliases, [old]);
    const s = await snapshot();
    assert.ok(!s.aliases.some((a) => String(a.product_string).toLowerCase() === String(old?.product).toLowerCase()));
    assert.ok(s.aliases.some((a) => a.product_string === "pfSense Community Edition"));
    assert.ok(s.aliases.some((a) => a.product_string === "Webex Test" && a.product_id === null));
  });
});

test("a vendor missing from the catalog is refused unless retired explicitly; then it is paused", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const seeded = await snapshot();
  await withTemp(async (dir) => {
    rmSync(join(dir, "sonicwall.json"));
    await assert.rejects(seedCatalog({ url, key, dir }), (e: unknown) => e instanceof Error && e.message.includes("sonicwall"));
    assert.deepEqual(await snapshot(), seeded);

    const stats = await seedCatalog({ url, key, dir, retireVendors: ["sonicwall"] });
    assert.deepEqual(stats.retired_vendors, ["sonicwall"]);
    const s = await snapshot();
    const v = s.vendors.find((x) => x.slug === "sonicwall");
    assert.equal(v?.status, "paused");
    const theirs = s.products.filter((p) => p.vendor_id === v?.id);
    assert.ok(theirs.length > 0 && theirs.every((p) => p.retired_at !== null));
    assert.deepEqual(stats.retired_products.slice().sort(), theirs.map((p) => `sonicwall/${p.slug}`).sort());

    // once retired, later runs without the flag succeed and change nothing
    const again = await snapshot();
    await seedCatalog({ url, key, dir });
    assert.deepEqual(await snapshot(), again);
  });
});

test("a retire slug that matches no vendor in the database is refused and writes nothing", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const seeded = await snapshot();
  await assert.rejects(
    seedCatalog({ url, key, dir: realDir, retireVendors: ["sonicwal"] }),
    (e: unknown) => e instanceof Error && e.message.includes("sonicwal"),
  );
  assert.deepEqual(await snapshot(), seeded);
});

test("retiring a vendor whose status was already paused still reports it", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    edit(dir, "qnap.json", (j) => {
      j.vendor.status = "paused";
    });
    await seedCatalog({ url, key, dir });
    rmSync(join(dir, "qnap.json"));
    const stats = await seedCatalog({ url, key, dir, retireVendors: ["qnap"] });
    assert.deepEqual(stats.retired_vendors, ["qnap"]);
    assert.ok(stats.retired_products.length > 0);
    // a repeat with the flag changes and reports nothing
    const again = await seedCatalog({ url, key, dir, retireVendors: ["qnap"] });
    assert.deepEqual(again.retired_vendors, []);
    assert.deepEqual(again.retired_products, []);
  });
});

test("the RPC rejects an empty catalog and writes nothing", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const seeded = await snapshot();
  const res = await rpc({ p_catalog: [] });
  assert.equal(res.ok, false);
  assert.match(await res.text(), /non-empty array/);
  assert.deepEqual(await snapshot(), seeded);
});

test("the RPC rejects a malformed payload (backstop) and writes nothing", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const seeded = await snapshot();
  const cases: [string, (files: Row[]) => unknown][] = [
    ["product without aliases", (fs) => {
      delete (fs[0].products as Row[])[0].aliases;
      return { p_catalog: fs };
    }],
    ["vendor without products", (fs) => {
      delete fs[0].products;
      return { p_catalog: fs };
    }],
    ["vendor with empty products", (fs) => {
      fs[0].products = [];
      return { p_catalog: fs };
    }],
    ["unknown top-level key", (fs) => {
      fs[0].extra = 1;
      return { p_catalog: fs };
    }],
    ["product platforms not an array", (fs) => {
      delete (fs[0].products as Row[])[0].platforms;
      return { p_catalog: fs };
    }],
    ["own_filer_org_ids not an array", (fs) => {
      (fs[0].vendor as Row).own_filer_org_ids = "d1c1063e-7a18-46af-9102-31f8928bc633";
      return { p_catalog: fs };
    }],
    ["own_filer_org_ids with a null entry", (fs) => {
      (fs[0].vendor as Row).own_filer_org_ids = [null];
      return { p_catalog: fs };
    }],
    ["own_filer_org_ids entry not a UUID", (fs) => {
      (fs[0].vendor as Row).own_filer_org_ids = ["not-a-uuid"];
      return { p_catalog: fs };
    }],
    ["version_hint not a string or null", (fs) => {
      (fs[0].products as Row[])[0].version_hint = 3;
      return { p_catalog: fs };
    }],
  ];
  const all = readdirSync(realDir).filter((n) => n.endsWith(".json")).sort();
  for (const [name, make] of cases) {
    const files = all.map((n) => JSON.parse(readFileSync(join(realDir, n), "utf8")) as Row);
    const res = await rpc(make(files));
    assert.equal(res.ok, false, name);
    assert.deepEqual(await snapshot(), seeded, name);
  }
});
