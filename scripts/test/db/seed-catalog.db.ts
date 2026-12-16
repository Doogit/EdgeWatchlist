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
    // U2.4: out-of-scope entries are product_aliases rows too (product_id null)
    aliases += (j.out_of_scope ?? []).length;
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
    const text = await res.text();
    assert.equal(res.ok, true, text);
    assert.deepEqual(JSON.parse(text).vendors_queued, [], "nothing changed, so no vendor is queued");
    assert.deepEqual(await snapshot(), seeded);
  });
});

test("version_pattern: a pattern-only change is a real write and queues only that vendor", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    await seedCatalog({ url, key, dir });
    edit(dir, "pfsense.json", (j) => {
      j.products[0].version_pattern = "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,3}$";
    });
    const stats = await seedCatalog({ url, key, dir });
    assert.equal(stats.products_written, 1);
    assert.deepEqual(stats.vendors_queued, ["pfsense"]);
    const again = await seedCatalog({ url, key, dir });
    assert.deepEqual(again.vendors_queued, [], "a repeat queues nothing");
  });
});

// Seeds the catalog, inserts a CNA entry that resolves through the last qnap product's alias, then
// seeds again with that product removed. With `outOfScope` its aliases move to the out_of_scope list.
async function removedProductProbe(cve: string, outOfScope: boolean) {
  await clearAll();
  const cleanup = async () => {
    await rest(`ingest_issues?cve_id=eq.${cve}`, { method: "DELETE" });
    await rest(`cve_records?cve_id=eq.${cve}`, { method: "DELETE" });
  };
  await cleanup();
  let open = -1;
  await withTemp(async (dir) => {
    try {
      await seedCatalog({ url, key, dir });
      const s0 = await snapshot();
      const vendor = s0.vendors.find((v) => v.slug === "qnap");
      let slug = "";
      let alias = { vendor: "", product: "" };
      edit(dir, "qnap.json", (j) => {
        const popped = j.products.pop();
        slug = popped.slug;
        const cna = popped.aliases.filter((a: { source: string }) => a.source === "cna");
        alias = cna[0];
        if (outOfScope) {
          j.out_of_scope = [
            ...(j.out_of_scope ?? []),
            ...cna.map((a: { source: string; vendor: string; product: string }) => ({
              ...a,
              reason: "removed from the catalog in a test",
            })),
          ];
        }
      });
      const product = s0.products.find((p) => p.vendor_id === vendor?.id && p.slug === slug);
      assert.ok(vendor && product && alias.product, "the product and a cna alias exist before the seed");
      const json = { "content-type": "application/json" };
      await rest("cve_records", {
        method: "POST",
        headers: json,
        body: JSON.stringify({ cve_id: cve, in_scope: "since_2024", raw: {}, raw_sha256: "test" }),
      });
      await rest("affected_entries", {
        method: "POST",
        headers: json,
        body: JSON.stringify({
          cve_id: cve,
          container: "cna",
          vendor_raw: alias.vendor,
          product_raw: alias.product,
          vendor_id: vendor.id,
          product_id: product.id,
          rules: [],
          normalizer_version: "test", // non-integer: the 0012 version floor ignores it
          entry_sha256: "test",
        }),
      });
      const entryRow = async () =>
        ((await (await rest(`affected_entries?cve_id=eq.${cve}&select=product_id`)).json()) as Row[])[0];
      const openIssues = async () =>
        ((await (await rest(`ingest_issues?cve_id=eq.${cve}&kind=eq.unmapped_product&select=*`)).json()) as Row[]).filter(
          (i) => i.resolved_at === null,
        );
      // the insert trigger resolves the entry through the alias, so the precondition is real
      assert.equal((await entryRow()).product_id, product.id, "the entry resolves to the product before the seed");
      assert.equal((await openIssues()).length, 0, "no issue before the seed");
      const stats = await seedCatalog({ url, key, dir });
      assert.deepEqual(stats.retired_products, [`qnap/${slug}`]);
      assert.equal((await entryRow()).product_id, null, "the row no longer points at the retired product");
      open = (await openIssues()).length;
    } finally {
      await cleanup();
    }
  });
  return open;
}

test("a product removed from the catalog with its aliases out of scope: the entry moves to a null product and opens no issue", async () => {
  assert.equal(await removedProductProbe("CVE-2099-990002", true), 0);
});

test("a product removed from the catalog with its aliases deleted: the entry moves to a null product and opens an issue", async () => {
  assert.equal(await removedProductProbe("CVE-2099-990003", false), 1);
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

test("partial_exact_lists (U2.10d): written from the catalog, a change queues only that vendor, removal sets false", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    await seedCatalog({ url, key, dir });
    let s = await snapshot();
    const flagged = () => s.products.filter((p) => p.partial_exact_lists === true).length;
    // The real catalog flags five Cisco products; every other product is false, never null.
    assert.equal(flagged(), 5);
    assert.ok(s.products.every((p) => typeof p.partial_exact_lists === "boolean"), "no null flags");

    const p0 = JSON.parse(readFileSync(join(dir, "pfsense.json"), "utf8")).products[0].slug;
    const v = (await snapshot()).vendors.find((x) => x.slug === "pfsense");
    edit(dir, "pfsense.json", (j) => {
      j.products[0].partial_exact_lists = true;
    });
    const stats = await seedCatalog({ url, key, dir });
    assert.equal(stats.products_written, 1);
    assert.deepEqual(stats.vendors_queued, ["pfsense"]);
    s = await snapshot();
    assert.equal(s.products.find((p) => p.vendor_id === v?.id && p.slug === p0)?.partial_exact_lists, true);

    edit(dir, "pfsense.json", (j) => {
      delete j.products[0].partial_exact_lists;
    });
    await seedCatalog({ url, key, dir });
    s = await snapshot();
    assert.equal(s.products.find((p) => p.vendor_id === v?.id && p.slug === p0)?.partial_exact_lists, false);
    assert.deepEqual((await seedCatalog({ url, key, dir })).vendors_queued, [], "a repeat queues nothing");
  });
});

test("partial_exact_lists (U2.10d): a non-boolean value in the payload raises the named error", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const files = readdirSync(realDir)
    .filter((n) => n.endsWith(".json"))
    .sort()
    .map((n) => JSON.parse(readFileSync(join(realDir, n), "utf8")) as Row);
  (files[0].products as Row[])[0].partial_exact_lists = "true";
  const res = await rpc({ p_catalog: files });
  assert.equal(res.ok, false);
  assert.match(await res.text(), /seed_catalog: p_catalog\[0\]\.products\[0\]\.partial_exact_lists: must be a boolean when present/);
});

// U3.9 (migration 0020): products.trains and products.upgrade_url, vendors.hosts and vendors.hardware_eol_url.
const U39_TRAINS = [
  { train: "0.2", eol_date: null, status: "supported", source_url: "https://docs.example.com/releases", as_of: "2026-12-01" },
  { train: "0.1", eol_date: "2020-01-01", status: "end_of_life", source_url: "https://docs.example.com/releases", as_of: "2026-12-01" },
];
const U39_STAR = [{ train: "*", eol_date: null, status: "unknown", source_url: null, as_of: "2026-12-01" }];
const U39_UPGRADE = "https://docs.example.com/upgrade";
const U39_HOSTS = ["docs.example.com", "www.example.com"];
const U39_HW = "https://www.example.com/lifecycle";

// The real files carry lifecycle fields since U3.10: strip them from every file so only pfsense's below are set.
function stripLifecycle(dir: string): void {
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".json")))
    edit(dir, f, (j) => {
      delete j.vendor.hosts;
      delete j.vendor.hardware_eol_url;
      for (const p of j.products) {
        delete p.trains;
        delete p.upgrade_url;
      }
    });
}

function withLifecycle(dir: string): string[] {
  stripLifecycle(dir);
  let slugs: string[] = [];
  edit(dir, "pfsense.json", (j) => {
    j.vendor.hosts = U39_HOSTS;
    j.vendor.hardware_eol_url = U39_HW;
    j.products[0].trains = U39_TRAINS;
    j.products[0].upgrade_url = U39_UPGRADE;
    j.products[1].trains = U39_STAR;
    slugs = j.products.map((p: { slug: string }) => p.slug);
  });
  return slugs;
}

test("U3.9: the 7 real vendor files seed with trains, upgrade_url, hosts and hardware_eol_url as the files give them (or null), and a repeat queues nothing", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const s = await snapshot();
  assert.equal(s.vendors.length, 7);
  for (const v of s.vendors) {
    const src = JSON.parse(readFileSync(join(realDir, `${v.slug}.json`), "utf8"));
    assert.ok("hosts" in v && "hardware_eol_url" in v, "vendors has the 0020 columns");
    assert.deepEqual(v.hosts, src.vendor.hosts ?? null, `${v.slug}: hosts`);
    assert.equal(v.hardware_eol_url, src.vendor.hardware_eol_url ?? null, `${v.slug}: hardware_eol_url`);
    for (const p of s.products.filter((x) => x.vendor_id === v.id)) {
      const sp = src.products.find((x: { slug: string }) => x.slug === p.slug);
      assert.ok("trains" in p && "upgrade_url" in p, "products has the 0020 columns");
      assert.deepEqual(p.trains, sp.trains ?? null, `${v.slug}/${p.slug}: trains`);
      assert.equal(p.upgrade_url, sp.upgrade_url ?? null, `${v.slug}/${p.slug}: upgrade_url`);
    }
  }
  assert.ok(s.vendors.some((v) => v.hosts !== null) && s.products.some((p) => p.trains !== null), "the real files carry lifecycle fields");
  const again = await seedCatalog({ url, key, dir: realDir });
  assert.deepEqual(again.vendors_queued, [], "the same values on both sides is no change");
});

test("U3.9: lifecycle rows, upgrade_url, hosts and hardware_eol_url reach products and vendors; a change queues only that vendor; removal clears", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    stripLifecycle(dir);
    await seedCatalog({ url, key, dir });
    const slugs = withLifecycle(dir);
    const stats = await seedCatalog({ url, key, dir });
    assert.deepEqual(stats.vendors_queued, ["pfsense"]);
    let s = await snapshot();
    const v = s.vendors.find((x) => x.slug === "pfsense");
    const prod = (slug: string) => s.products.find((p) => p.vendor_id === v?.id && p.slug === slug);
    assert.deepEqual(v?.hosts, U39_HOSTS);
    assert.equal(v?.hardware_eol_url, U39_HW);
    assert.deepEqual(prod(slugs[0])?.trains, U39_TRAINS);
    assert.equal(prod(slugs[0])?.upgrade_url, U39_UPGRADE);
    assert.deepEqual(prod(slugs[1])?.trains, U39_STAR);
    assert.equal(prod(slugs[1])?.upgrade_url, null);
    for (const other of s.vendors.filter((x) => x.slug !== "pfsense")) assert.equal(other.hosts, null, `${other.slug}: hosts`);

    const again = await seedCatalog({ url, key, dir });
    assert.deepEqual(again.vendors_queued, [], "a repeat queues nothing");

    // Each field alone is a real change: none may drop out of the "is distinct from" checks.
    // biome-ignore lint/suspicious/noExplicitAny: matches edit()'s callback type
    const single: [string, (j: any) => void, (v: Row | undefined, p: Row | undefined) => unknown, unknown][] = [
      // keeps every host the URLs use, so the catalog lint still passes
      ["hosts", (j) => (j.vendor.hosts = [...U39_HOSTS, "shop.example.com"]), (v) => v?.hosts, [...U39_HOSTS, "shop.example.com"]],
      ["hardware_eol_url", (j) => (j.vendor.hardware_eol_url = `${U39_HW}-2`), (v) => v?.hardware_eol_url, `${U39_HW}-2`],
      ["upgrade_url", (j) => (j.products[0].upgrade_url = `${U39_UPGRADE}?v=2`), (_v, p) => p?.upgrade_url, `${U39_UPGRADE}?v=2`],
    ];
    for (const [label, mutate, read, want] of single) {
      edit(dir, "pfsense.json", mutate);
      const one = await seedCatalog({ url, key, dir });
      assert.deepEqual(one.vendors_queued, ["pfsense"], `a change to only ${label} queues the vendor`);
      s = await snapshot();
      const vv = s.vendors.find((x) => x.slug === "pfsense");
      assert.deepEqual(read(vv, s.products.find((x) => x.vendor_id === vv?.id && x.slug === slugs[0])), want, `${label} read back`);
    }

    edit(dir, "pfsense.json", (j) => {
      j.products[0].trains[1].status = "unknown";
    });
    const changed = await seedCatalog({ url, key, dir });
    assert.deepEqual(changed.vendors_queued, ["pfsense"], "a row change queues the vendor");
    s = await snapshot();
    const vc = s.vendors.find((x) => x.slug === "pfsense");
    const pc: Row | undefined = s.products.find((x) => x.vendor_id === vc?.id && x.slug === slugs[0]);
    assert.deepEqual(pc?.trains, [U39_TRAINS[0], { ...U39_TRAINS[1], status: "unknown" }], "the changed rows read back whole");

    edit(dir, "pfsense.json", (j) => {
      delete j.vendor.hosts;
      delete j.vendor.hardware_eol_url;
      delete j.products[0].trains;
      delete j.products[0].upgrade_url;
      delete j.products[1].trains;
    });
    const removed = await seedCatalog({ url, key, dir });
    assert.deepEqual(removed.vendors_queued, ["pfsense"]);
    s = await snapshot();
    const v2 = s.vendors.find((x) => x.slug === "pfsense");
    assert.equal(v2?.hosts, null);
    assert.equal(v2?.hardware_eol_url, null);
    for (const slug of slugs) {
      const p: Row | undefined = s.products.find((x) => x.vendor_id === v2?.id && x.slug === slug);
      assert.equal(p?.trains, null, `${slug}: trains`);
      assert.equal(p?.upgrade_url, null, `${slug}: upgrade_url`);
    }
  });
});

test("U3.9: an empty trains or hosts array is kept as given, not turned into null", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    const slugs = withLifecycle(dir);
    // The catalog lint refuses an empty hosts list, so call the RPC directly: this pins the database's rule.
    const files = readdirSync(dir)
      .filter((n) => n.endsWith(".json"))
      .sort()
      .map((n) => JSON.parse(readFileSync(join(dir, n), "utf8")) as Row);
    const pf = files.find((f) => (f.vendor as Row).slug === "pfsense") as Row;
    (pf.vendor as Row).hosts = [];
    (pf.products as Row[])[0].trains = [];
    const res = await rpc({ p_catalog: files });
    assert.equal(res.ok, true, await res.text());
    const s = await snapshot();
    const v = s.vendors.find((x) => x.slug === "pfsense");
    assert.deepEqual(v?.hosts, []);
    assert.deepEqual(s.products.find((p) => p.vendor_id === v?.id && p.slug === slugs[0])?.trains, []);
  });
});

test("U3.9: an RPC payload without the lifecycle keys (an older seed client) leaves them unchanged", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    withLifecycle(dir);
    await seedCatalog({ url, key, dir });
    const seeded = await snapshot();
    const files = readdirSync(dir)
      .filter((n) => n.endsWith(".json"))
      .sort()
      .map((n) => JSON.parse(readFileSync(join(dir, n), "utf8")) as Row);
    for (const f of files) {
      delete (f.vendor as Row).hosts;
      delete (f.vendor as Row).hardware_eol_url;
      for (const p of f.products as Row[]) {
        delete p.trains;
        delete p.upgrade_url;
      }
    }
    const res = await rpc({ p_catalog: files });
    const text = await res.text();
    assert.equal(res.ok, true, text);
    assert.deepEqual(JSON.parse(text).vendors_queued, [], "nothing changed, so no vendor is queued");
    assert.deepEqual(await snapshot(), seeded);
  });
});

test("U3.9: the RPC backstop refuses trains, upgrade_url, hosts or hardware_eol_url of the wrong type and writes nothing", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const before = await snapshot();
  const base = () =>
    readdirSync(realDir)
      .filter((n) => n.endsWith(".json"))
      .sort()
      .map((n) => JSON.parse(readFileSync(join(realDir, n), "utf8")) as Row);
  const trainsErr = /p_catalog\[0\]\.products\[0\]\.trains: must be an array of objects or null when present/;
  const hostsErr = /p_catalog\[0\]\.vendor\.hosts: must be an array of strings or null when present/;
  // [label, "product" or "vendor", key, value, expected error]
  const cases: [string, "product" | "vendor", string, unknown, RegExp][] = [
    ["trains an object", "product", "trains", {}, trainsErr],
    ["a trains row a string", "product", "trains", ["2.8"], trainsErr],
    ["upgrade_url a number", "product", "upgrade_url", 3, /p_catalog\[0\]\.products\[0\]\.upgrade_url: must be a string or null when present/],
    ["hosts a string", "vendor", "hosts", "docs.netgate.com", hostsErr],
    ["a hosts entry a number", "vendor", "hosts", [3], hostsErr],
    ["hardware_eol_url a number", "vendor", "hardware_eol_url", 3, /p_catalog\[0\]\.vendor\.hardware_eol_url: must be a string or null when present/],
  ];
  for (const [label, where, k, value, error] of cases) {
    const files = base();
    const target = where === "vendor" ? (files[0].vendor as Row) : (files[0].products as Row[])[0];
    target[k] = value;
    const res = await rpc({ p_catalog: files });
    assert.equal(res.ok, false, `${label} was accepted`);
    assert.match(await res.text(), error, label);
  }
  assert.deepEqual(await snapshot(), before, "nothing was written");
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
    out_of_scope_written: 0,
    removed_out_of_scope: [],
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

// U2.4 changes the last assertion: before 0016 the catalog could not hold out-of-scope aliases, so a
// hand-made out-of-scope row was kept. Now catalog/ owns out-of-scope rows too (D-48: aliases are
// edited by hand in catalog/, no database-to-repo write-back), so one not in the catalog is removed
// and reported. Hosted held 0 out-of-scope rows on 2026-12-08 (read-only count), so nothing is lost.
test("an alias removed from the catalog is deleted and reported; an out-of-scope row not in the catalog is removed and reported", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    await seedCatalog({ url, key, dir });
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
    assert.ok(!s.aliases.some((a) => a.product_string === "Webex Test"));
    assert.deepEqual(stats.removed_out_of_scope, [{ source: "cna", vendor: "Cisco", product: "Webex Test" }]);
  });
});

// ---- U2.4 out-of-scope aliases (K-CATALOG scope:endpoint-apps; D-13). Spec for migration 0016.

const OOS_REASON = "endpoint or host agent, out of scope (D-13; K-CATALOG scope:endpoint-apps)";

function oosCount(dir: string): number {
  return readdirSync(dir)
    .filter((n) => n.endsWith(".json"))
    .reduce((n, f) => n + (JSON.parse(readFileSync(join(dir, f), "utf8")).out_of_scope ?? []).length, 0);
}

const sameKey = (a: Row, vendor: string, product: string) =>
  a.source === "cna" &&
  String(a.vendor_string).toLowerCase() === vendor.toLowerCase() &&
  String(a.product_string).toLowerCase() === product.toLowerCase();

test("out_of_scope: a seed writes each entry with product_id null and its reason, and a repeat writes nothing", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    edit(dir, "pfsense.json", (j) => {
      j.out_of_scope = [...(j.out_of_scope ?? []), { source: "cna", vendor: "Netgate", product: "pfSense Test Agent", reason: OOS_REASON }];
    });
    const stats = await seedCatalog({ url, key, dir });
    assert.equal(stats.out_of_scope_written, oosCount(dir));
    const s = await snapshot();
    const v = s.vendors.find((x) => x.slug === "pfsense");
    const hits = s.aliases.filter((a) => sameKey(a, "Netgate", "pfSense Test Agent"));
    assert.equal(hits.length, 1);
    assert.equal(hits[0].product_id, null);
    assert.equal(hits[0].out_of_scope_reason, OOS_REASON);
    assert.equal(hits[0].vendor_id, v?.id);
    assert.equal(hits[0].vendor_string, "Netgate");
    assert.equal(hits[0].product_string, "pfSense Test Agent");
    assert.equal(s.aliases.filter((a) => a.product_id === null).length, oosCount(dir));
    assert.ok(stats.vendors_queued?.includes("pfsense"));

    const again = await snapshot();
    const stats2 = await seedCatalog({ url, key, dir });
    assert.equal(stats2.out_of_scope_written, 0);
    assert.deepEqual(stats2.removed_out_of_scope, []);
    assert.deepEqual(stats2.vendors_queued, []);
    assert.deepEqual(await snapshot(), again);

    // a changed reason alone is a real write and queues only that vendor
    edit(dir, "pfsense.json", (j) => {
      j.out_of_scope.at(-1).reason = "host agent, out of scope";
    });
    const stats3 = await seedCatalog({ url, key, dir });
    assert.equal(stats3.out_of_scope_written, 1);
    assert.deepEqual(stats3.vendors_queued, ["pfsense"]);
    const row = (await snapshot()).aliases.find((a) => sameKey(a, "Netgate", "pfSense Test Agent"));
    assert.equal(row?.out_of_scope_reason, "host agent, out of scope");
    assert.equal(row?.id, hits[0].id);
  });
});

test("out_of_scope: an entry dropped from the catalog (also with the key absent) is removed and reported", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    const entry = { source: "cna", vendor: "Netgate", product: "pfSense Test Agent", reason: OOS_REASON };
    edit(dir, "pfsense.json", (j) => {
      j.out_of_scope = [entry];
    });
    await seedCatalog({ url, key, dir });
    assert.ok((await snapshot()).aliases.some((a) => sameKey(a, entry.vendor, entry.product)));
    edit(dir, "pfsense.json", (j) => {
      delete j.out_of_scope;
    });
    const stats = await seedCatalog({ url, key, dir });
    assert.deepEqual(stats.removed_out_of_scope, [{ source: "cna", vendor: "Netgate", product: "pfSense Test Agent" }]);
    assert.equal(stats.out_of_scope_written, 0);
    assert.deepEqual(stats.removed_aliases, []);
    assert.deepEqual(stats.vendors_queued, ["pfsense"]);
    assert.ok(!(await snapshot()).aliases.some((a) => sameKey(a, entry.vendor, entry.product)));
  });
});

test("out_of_scope: a product retired with its alias moved to out_of_scope converts the row in place, and back again", async () => {
  await clearAll();
  await withTemp(async (dir) => {
    await seedCatalog({ url, key, dir });
    const s0 = await snapshot();
    let slug = "";
    let alias: { source: string; vendor: string; product: string } = { source: "", vendor: "", product: "" };
    edit(dir, "qnap.json", (j) => {
      const p = j.products.pop();
      slug = p.slug;
      alias = p.aliases[0];
      j.out_of_scope = [...(j.out_of_scope ?? []), { ...alias, reason: OOS_REASON }];
    });
    const before = s0.aliases.find((a) => sameKey(a, alias.vendor, alias.product));
    assert.ok(before && before.product_id !== null);

    // a product-mapped row becomes out of scope: no unique-key violation, one row for the key
    const stats = await seedCatalog({ url, key, dir });
    assert.deepEqual(stats.retired_products, [`qnap/${slug}`]);
    assert.equal(stats.out_of_scope_written, 1);
    let s = await snapshot();
    let hits = s.aliases.filter((a) => sameKey(a, alias.vendor, alias.product));
    assert.equal(hits.length, 1);
    assert.equal(hits[0].product_id, null);
    assert.equal(hits[0].out_of_scope_reason, OOS_REASON);
    assert.ok(s.products.find((p) => p.slug === slug)?.retired_at !== null);
    // the converted string is not reported as removed: it is still a known string
    assert.ok(!stats.removed_aliases.some((a) => a.product.toLowerCase() === alias.product.toLowerCase()));

    // and the reverse: back to the product (catalog wins), reason cleared, product un-retired
    const back = await seedCatalog({ url, key, dir: realDir });
    assert.deepEqual(back.removed_out_of_scope, []);
    s = await snapshot();
    hits = s.aliases.filter((a) => sameKey(a, alias.vendor, alias.product));
    assert.equal(hits.length, 1);
    const prod = s.products.find((p) => p.slug === slug);
    assert.equal(prod?.retired_at, null);
    assert.equal(hits[0].product_id, prod?.id);
    assert.equal(hits[0].out_of_scope_reason, null);
  });
});

test("out_of_scope: the same string as a product alias in one payload is refused by the RPC and writes nothing", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const seeded = await snapshot();
  const files = readdirSync(realDir)
    .filter((n) => n.endsWith(".json"))
    .sort()
    .map((n) => JSON.parse(readFileSync(join(realDir, n), "utf8")) as Row);
  const a = ((files[0].products as Row[])[0].aliases as Row[])[0];
  files[0].out_of_scope = [{ source: a.source, vendor: a.vendor, product: a.product, reason: OOS_REASON }];
  const res = await rpc({ p_catalog: files });
  assert.equal(res.ok, false);
  assert.deepEqual(await snapshot(), seeded);
});

test("out_of_scope: a malformed entry in the payload is refused by the RPC backstop and writes nothing", async () => {
  await clearAll();
  await seedCatalog({ url, key, dir: realDir });
  const seeded = await snapshot();
  const all = readdirSync(realDir).filter((n) => n.endsWith(".json")).sort();
  const cases: [string, unknown][] = [
    ["not an array", { source: "cna", vendor: "X", product: "Y", reason: "r" }],
    ["entry without reason", [{ source: "cna", vendor: "X", product: "Y" }]],
    ["entry with empty reason", [{ source: "cna", vendor: "X", product: "Y", reason: "" }]],
    ["entry without product", [{ source: "cna", vendor: "X", reason: "r" }]],
  ];
  for (const [name, value] of cases) {
    const files = all.map((n) => JSON.parse(readFileSync(join(realDir, n), "utf8")) as Row);
    files[0].out_of_scope = value;
    const res = await rpc({ p_catalog: files });
    assert.equal(res.ok, false, name);
    assert.match(await res.text(), /seed_catalog: p_catalog\[0\]\.out_of_scope/, name);
    assert.deepEqual(await snapshot(), seeded, name);
  }
});

test("out_of_scope: an open unmapped_product issue for the string is resolved by the seed, and reopened when the entry leaves", async () => {
  await clearAll();
  const cve = "CVE-2099-990001";
  const cleanup = async () => {
    await rest(`ingest_issues?cve_id=eq.${cve}`, { method: "DELETE" });
    await rest(`cve_records?cve_id=eq.${cve}`, { method: "DELETE" });
  };
  await cleanup();
  await withTemp(async (dir) => {
    try {
      await seedCatalog({ url, key, dir });
      const vendorId = (await snapshot()).vendors.find((v) => v.slug === "fortinet")?.id;
      const json = { "content-type": "application/json" };
      await rest("cve_records", {
        method: "POST",
        headers: json,
        body: JSON.stringify({ cve_id: cve, in_scope: "since_2024", raw: {}, raw_sha256: "test" }),
      });
      await rest("affected_entries", {
        method: "POST",
        headers: json,
        body: JSON.stringify({
          cve_id: cve,
          container: "cna",
          vendor_raw: "Fortinet",
          product_raw: "FortiTest Agent",
          vendor_id: vendorId,
          rules: [],
          normalizer_version: "test", // non-integer: the 0012 version floor ignores it
          entry_sha256: "test",
        }),
      });
      const issues = async () =>
        (await (await rest(`ingest_issues?cve_id=eq.${cve}&kind=eq.unmapped_product&select=*`)).json()) as Row[];
      // precondition: the unmapped entry has an open issue (0011's resolve-at-write)
      let open = await issues();
      assert.equal(open.length, 1);
      assert.equal(open[0].resolved_at, null);

      edit(dir, "fortinet.json", (j) => {
        j.out_of_scope = [...(j.out_of_scope ?? []), { source: "cna", vendor: "Fortinet", product: "fortitest agent", reason: OOS_REASON }];
      });
      await seedCatalog({ url, key, dir });
      open = await issues();
      assert.equal(open.length, 1);
      assert.notEqual(open[0].resolved_at, null, "a string that is now out of scope is a known string: its issue is resolved");
      const entry = ((await (await rest(`affected_entries?cve_id=eq.${cve}&select=product_id`)).json()) as Row[])[0];
      assert.equal(entry.product_id, null);

      edit(dir, "fortinet.json", (j) => {
        j.out_of_scope = j.out_of_scope.filter((e: Row) => e.product !== "fortitest agent");
      });
      await seedCatalog({ url, key, dir });
      open = await issues();
      assert.equal(open.length, 1);
      assert.equal(open[0].resolved_at, null, "never silently mapped to a gone alias: the issue is open again");
    } finally {
      await cleanup();
    }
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
  // The optional third item is the error text the case must raise, so it cannot pass for another reason.
  const cases: [string, (files: Row[]) => unknown, RegExp?][] = [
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
    }, /array of strings/],
    ["own_filer_org_ids with a null entry", (fs) => {
      (fs[0].vendor as Row).own_filer_org_ids = [null];
      return { p_catalog: fs };
    }, /array of strings/],
    ["own_filer_org_ids entry not a UUID", (fs) => {
      (fs[0].vendor as Row).own_filer_org_ids = ["not-a-uuid"];
      return { p_catalog: fs };
    }],
    ["version_hint not a string or null", (fs) => {
      (fs[0].products as Row[])[0].version_hint = 3;
      return { p_catalog: fs };
    }, /version_hint: must be a string or null/],
  ];
  const all = readdirSync(realDir).filter((n) => n.endsWith(".json")).sort();
  for (const [name, make, message] of cases) {
    const files = all.map((n) => JSON.parse(readFileSync(join(realDir, n), "utf8")) as Row);
    const res = await rpc(make(files));
    assert.equal(res.ok, false, name);
    if (message) assert.match(await res.text(), message, name);
    assert.deepEqual(await snapshot(), seeded, name);
  }
});
