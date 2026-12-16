// Pure tests for seed-catalog validation. No database; part of `npm test`.
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { loadCatalog, SeedValidationError, seedCatalog } from "../seed-catalog.ts";

const realDir = fileURLToPath(new URL("../../catalog/vendors", import.meta.url));

function tempCopy(): string {
  const dir = mkdtempSync(join(tmpdir(), "seed-catalog-"));
  cpSync(realDir, dir, { recursive: true });
  return dir;
}

// biome-ignore lint/suspicious/noExplicitAny: test mutates arbitrary shapes
type Json = any;

function edit(dir: string, file: string, fn: (j: Json) => void) {
  const p = join(dir, file);
  const j = JSON.parse(readFileSync(p, "utf8"));
  fn(j);
  writeFileSync(p, JSON.stringify(j, null, 1));
}

test("loadCatalog reads every real vendor file", () => {
  const cat = loadCatalog(realDir);
  assert.equal(cat.files.length, readdirSync(realDir).filter((n) => n.endsWith(".json")).length);
  assert.equal(cat.files.length, 7);
});

test("an empty catalog directory fails before any network call", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seed-catalog-empty-"));
  try {
    assert.throws(
      () => loadCatalog(dir),
      (e: unknown) => e instanceof SeedValidationError && e.message.includes("no vendor files found"),
    );
    await assert.rejects(seedCatalog({ url: "http://127.0.0.1:1", key: "k", dir }), SeedValidationError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a missing required field fails naming the file and the field", () => {
  const dir = tempCopy();
  try {
    edit(dir, "cisco.json", (j) => {
      delete j.products[2].name;
    });
    assert.throws(
      () => loadCatalog(dir),
      (e: unknown) =>
        e instanceof SeedValidationError && e.message.includes("cisco.json") && e.message.includes("products[2].name"),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// U2.4 replaces the D-22 test that rejected any version_pattern: an anchored one now loads, a bad one still fails naming the field.
test("version_pattern in a catalog file loads when anchored and fails naming the field when not", () => {
  const dir = tempCopy();
  try {
    edit(dir, "qnap.json", (j) => {
      j.products[0].version_pattern = "^\\d+$";
    });
    assert.doesNotThrow(() => loadCatalog(dir));
    edit(dir, "qnap.json", (j) => {
      j.products[0].version_pattern = "\\d+";
    });
    assert.throws(
      () => loadCatalog(dir),
      (e: unknown) =>
        e instanceof SeedValidationError && e.message.includes("qnap.json") && e.message.includes("version_pattern"),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Capture the body seedCatalog would POST, without a network.
async function sentProducts(dir: string): Promise<Json[]> {
  const realFetch = globalThis.fetch;
  let body = "";
  globalThis.fetch = (async (_u: unknown, init?: { body?: string }) => {
    body = init?.body ?? "";
    return new Response("{}", { status: 200 });
  }) as typeof fetch;
  try {
    await seedCatalog({ url: "http://127.0.0.1:1", key: "k", dir });
  } finally {
    globalThis.fetch = realFetch;
  }
  return (JSON.parse(body).p_catalog as Json[]).flatMap((f) => f.products);
}

test("seed payload: a product without version_pattern is sent with version_pattern null", async () => {
  const dir = tempCopy();
  try {
    edit(dir, "qnap.json", (j) => {
      delete j.products[0].version_pattern;
    });
    const sent = (await sentProducts(dir)).find((p) => p.slug === JSON.parse(readFileSync(join(dir, "qnap.json"), "utf8")).products[0].slug);
    assert.ok(sent && "version_pattern" in sent, "key must be present so a removal clears the column");
    assert.equal(sent.version_pattern, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("seed payload: a product with a version_pattern is sent unchanged", async () => {
  const dir = tempCopy();
  try {
    let slug = "";
    edit(dir, "qnap.json", (j) => {
      j.products[0].version_pattern = "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,3}$";
      slug = j.products[0].slug;
    });
    // a rejected payload is the wrong answer, not an inconclusive one
    const all = await sentProducts(dir).catch((e: Error) => assert.fail(`seed rejected a valid version_pattern: ${e.message}`));
    const sent = all.find((p) => p.slug === slug);
    assert.equal(sent?.version_pattern, "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,3}$");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// U3.9 expected behaviour: the seed sends each product's trains and upgrade_url and each vendor's hosts and
// hardware_eol_url, and sends null when the catalog has none, so a removal clears the column (the RPC keeps the
// column when the key is absent, for an older seed client). The 7 vendor files have none yet (U3.10 adds them).
async function sentFiles(dir: string): Promise<Json[]> {
  const realFetch = globalThis.fetch;
  let body = "";
  globalThis.fetch = (async (_u: unknown, init?: { body?: string }) => {
    body = init?.body ?? "";
    return new Response("{}", { status: 200 });
  }) as typeof fetch;
  try {
    await seedCatalog({ url: "http://127.0.0.1:1", key: "k", dir });
  } finally {
    globalThis.fetch = realFetch;
  }
  return JSON.parse(body).p_catalog as Json[];
}

test("U3.9 seed payload: the 7 real vendor files send trains and upgrade_url on every product, hosts and hardware_eol_url on every vendor, as the file gives them or null", async () => {
  const files = await sentFiles(realDir);
  assert.equal(files.length, 7);
  for (const f of files) {
    const src = JSON.parse(readFileSync(join(realDir, `${f.vendor.slug}.json`), "utf8"));
    for (const k of ["hosts", "hardware_eol_url"]) {
      assert.ok(k in f.vendor, `${f.vendor.slug}: vendor.${k} must be sent so a removal clears the column`);
      assert.deepEqual(f.vendor[k], src.vendor[k] ?? null, `${f.vendor.slug}: vendor.${k}`);
    }
    for (const p of f.products) {
      const sp = src.products.find((x: Json) => x.slug === p.slug);
      for (const k of ["trains", "upgrade_url"]) {
        assert.ok(k in p, `${f.vendor.slug}/${p.slug}: ${k} must be sent so a removal clears the column`);
        assert.deepEqual(p[k], sp[k] ?? null, `${f.vendor.slug}/${p.slug}: ${k}`);
      }
    }
  }
  assert.ok(files.some((f) => f.vendor.hosts !== null) && files.some((f) => f.products.some((p: Json) => p.trains !== null)), "the real files carry lifecycle fields");
});

test("U3.9 seed payload: trains, upgrade_url, hosts and hardware_eol_url are sent as the catalog gives them, and a product without them is sent null", async () => {
  const dir = tempCopy();
  try {
    const trains = [
      { train: "0.2", eol_date: null, status: "supported", source_url: "https://docs.example.com/releases", as_of: "2026-12-01" },
      { train: "0.1", eol_date: "2020-01-01", status: "end_of_life", source_url: "https://docs.example.com/releases", as_of: "2026-12-01" },
    ];
    let slugs: string[] = [];
    edit(dir, "pfsense.json", (j) => {
      // Start from no rows (the real file has rows since U3.10), so products[2..] are sent without them.
      for (const p of j.products) {
        delete p.trains;
        delete p.upgrade_url;
      }
      j.vendor.hosts = ["docs.example.com", "www.example.com"];
      j.vendor.hardware_eol_url = "https://www.example.com/lifecycle";
      j.products[0].trains = trains;
      j.products[0].upgrade_url = "https://docs.example.com/upgrade";
      j.products[1].trains = [{ train: "*", eol_date: null, status: "unknown", source_url: null, as_of: "2026-12-01" }];
      slugs = j.products.map((p: Json) => p.slug);
    });
    const files = await sentFiles(dir).catch((e: Error) => assert.fail(`seed rejected valid lifecycle fields: ${e.message}`));
    const f = files.find((x) => x.vendor.slug === "pfsense");
    assert.deepEqual(f.vendor.hosts, ["docs.example.com", "www.example.com"]);
    assert.equal(f.vendor.hardware_eol_url, "https://www.example.com/lifecycle");
    const bySlug = (s: string) => f.products.find((p: Json) => p.slug === s);
    assert.deepEqual(bySlug(slugs[0]).trains, trains);
    assert.equal(bySlug(slugs[0]).upgrade_url, "https://docs.example.com/upgrade");
    assert.deepEqual(bySlug(slugs[1]).trains, [{ train: "*", eol_date: null, status: "unknown", source_url: null, as_of: "2026-12-01" }]);
    assert.ok("upgrade_url" in bySlug(slugs[1]), "a product without upgrade_url is sent with the key");
    assert.equal(bySlug(slugs[1]).upgrade_url, null);
    for (const s of slugs.slice(2)) assert.equal(bySlug(s).trains, null, `${s}: trains`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("values the database would reject are caught first: status, kind, alias source", () => {
  const cases: [string, (j: Json) => void, string][] = [
    [
      "pfsense.json",
      (j) => {
        j.vendor.status = "bogus";
      },
      "vendor.status",
    ],
    [
      "pfsense.json",
      (j) => {
        j.products[0].kind = "gadget";
      },
      "products[0].kind",
    ],
    [
      "pfsense.json",
      (j) => {
        j.products[0].aliases[0].source = "nvd";
      },
      "products[0].aliases[0].source",
    ],
    [
      // U2.4: an out-of-scope entry takes its source from the same set as product aliases
      "pfsense.json",
      (j) => {
        j.out_of_scope = [{ source: "nvd", vendor: "Netgate", product: "pfSense Test Agent", reason: "endpoint or host agent" }];
      },
      "out_of_scope[0].source",
    ],
    [
      "cisco.json",
      (j) => {
        j.vendor.profile = "ciscoo";
      },
      "vendor.profile",
    ],
    [
      "cisco.json",
      (j) => {
        j.products = [];
      },
      "products: must not be empty",
    ],
  ];
  for (const [file, fn, field] of cases) {
    const dir = tempCopy();
    try {
      edit(dir, file, fn as (j: unknown) => void);
      assert.throws(
        () => loadCatalog(dir),
        (e: unknown) => e instanceof SeedValidationError && e.message.includes(file) && e.message.includes(field),
        field,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("invalid JSON and duplicate aliases fail the whole load", () => {
  const dir = tempCopy();
  try {
    writeFileSync(join(dir, "zzz.json"), "{ not json");
    assert.throws(() => loadCatalog(dir), (e: unknown) => e instanceof SeedValidationError && e.message.includes("zzz.json"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  const dir2 = tempCopy();
  try {
    // an alias that differs only in case from another product's alias is a duplicate
    edit(dir2, "pfsense.json", (j) => {
      const a = j.products[0].aliases[0];
      j.products[1].aliases.push({ source: a.source, vendor: a.vendor.toUpperCase(), product: a.product.toUpperCase() });
    });
    assert.throws(() => loadCatalog(dir2), (e: unknown) => e instanceof SeedValidationError && e.message.includes("duplicate alias"));
  } finally {
    rmSync(dir2, { recursive: true, force: true });
  }
});

test("seedCatalog validates before any network call", async () => {
  const dir = tempCopy();
  try {
    edit(dir, "cisco.json", (j) => {
      delete j.vendor.name;
    });
    // port 1 would refuse the connection; a validation error must come first
    await assert.rejects(
      seedCatalog({ url: "http://127.0.0.1:1", key: "k", dir }),
      (e: unknown) => e instanceof SeedValidationError && e.message.includes("vendor.name"),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("retireVendors must be valid slugs that are not in the catalog, checked before any network call", async () => {
  for (const retireVendors of [["cisco"], ["Not A Slug"]]) {
    await assert.rejects(
      seedCatalog({ url: "http://127.0.0.1:1", key: "k", dir: realDir, retireVendors }),
      (e: unknown) => e instanceof SeedValidationError && e.message.includes(retireVendors[0]),
      retireVendors[0],
    );
  }
});

test("the service key never appears in an error message", async () => {
  const key = "SECRET-KEY-VALUE-123";
  await assert.rejects(seedCatalog({ url: "http://127.0.0.1:1", key, dir: realDir }), (e: unknown) => {
    const text = `${(e as Error).message}\n${(e as Error).stack ?? ""}\n${String((e as { cause?: unknown }).cause ?? "")}`;
    return e instanceof Error && !text.includes(key) && e.message !== "not implemented";
  });
});
