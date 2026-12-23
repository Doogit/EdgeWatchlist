// U4.8 `safe-versions`: prints the published table from the synced local data. Written from
// ARCHITECTURE 4.2 and D-21, D-47, D-66, D-68 before the code. The oracle is the published sample
// schemas/v1/fixtures/safe-versions.1.0.json. Stale data is refused (exit 2), not printed.
import { strict as assert } from "node:assert";
import { run, safeVersions } from "../src/commands/safe-versions.ts";
import { memoryStore } from "../src/sync.ts";
import { syncedStore } from "./local-data.ts";
import { encode, HOUR, INGEST_AT, type Json, sample } from "./sync-fixtures.ts";

const fresh = () => new Date(INGEST_AT + HOUR);

// The table lines: header and notes are skipped by taking the lines that start with a product.
const cells = (line: string) => line.trim().split(/\s{2,}/);

const storeWith = (rows: Json[]) => storeWithFile("safe-versions", { ...sample.safeVersions(), rows });

async function storeWithFile(kind: string, body: Json) {
  const bytes = encode(body);
  const hex = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const store = await syncedStore((idx) => {
    const e = idx.files.find((f: { kind: string }) => f.kind === kind);
    e.sha256 = hex;
    e.bytes = bytes.byteLength;
    e.path = `v1/${kind}.${hex.slice(0, 16)}.json`;
  });
  store.write(`v1/${kind}.${hex.slice(0, 16)}.json`, bytes);
  return store;
}

Deno.test("U4.8 (+): the printed rows equal the fixture's rows", async () => {
  const r = await safeVersions(await syncedStore(), fresh);
  assert.equal(r.exitCode, 0);
  assert.deepEqual(r.err, []);
  const want = sample.safeVersions().rows.map((row: Json) => [
    row.product,
    row.train,
    row.lowest_clear_kind === "later_than" ? `after ${row.lowest_clear}` : (row.lowest_clear ?? "-"),
    row.lowest_clear_kind ?? "-",
    row.status,
    "unknown", // a 1.0 row has no end-of-life field
  ]);
  const got = r.out.map(cells).filter((c) => want.some((w: string[]) => w[0] === c[0] && w[1] === c[1]));
  assert.deepEqual(got, want);
});

Deno.test("U4.8 (+): D-68 wording, and the word safe is never printed", async () => {
  const r = await safeVersions(await syncedStore(), fresh);
  const text = r.out.join("\n");
  assert.ok(text.includes("lowest version with no listed CVE"), text);
  assert.ok(!/safe/i.test(text), text);
  assert.ok(!/safe/i.test(r.err.join("\n")));
});

Deno.test("U4.8 (+): a train with no row is said to be unknown, not clear (ARCHITECTURE 4.2)", async () => {
  const r = await safeVersions(await syncedStore(), fresh);
  assert.ok(/no row.*unknown/i.test(r.out.join("\n")), r.out.join("\n"));
});

Deno.test("U4.8 (-): no synced data is exit 2 with a run-sync message", async () => {
  const r = await safeVersions(memoryStore(), fresh);
  assert.equal(r.exitCode, 2);
  assert.deepEqual(r.out, []);
  assert.ok(r.err.join("\n").includes("edge-watchlist sync"));
});

Deno.test("U4.8 (-): stale data is exit 2 and prints no table", async () => {
  const r = await safeVersions(await syncedStore(), () => new Date(INGEST_AT + 25 * HOUR));
  assert.equal(r.exitCode, 2);
  assert.deepEqual(r.out, []);
  assert.ok(r.err.join("\n").includes("stale"));
});

Deno.test("U4.8 (-): safe-versions missing from the local index is exit 2, never an empty table", async () => {
  const missing = await syncedStore((i) => {
    i.files = i.files.filter((f: { kind: string }) => f.kind !== "safe-versions");
  });
  const r = await safeVersions(missing, fresh);
  assert.equal(r.exitCode, 2);
  assert.deepEqual(r.out, []);
  assert.ok(r.err.length > 0);
});

Deno.test("U4.8 (review r1 M1): a later_than version is never shown as the lowest version with no listed CVE", async () => {
  const r = await safeVersions(await syncedStore(), fresh);
  const line = r.out.find((l) => l.startsWith("fortios") && l.includes("6.4"));
  assert.ok(line);
  const c = cells(line);
  assert.equal(c[2], "after 6.4.16");
  const first = await storeWith([{ ...sample.safeVersions().rows[1], lowest_clear_kind: "first_fixed" }]);
  const f = (await safeVersions(first, fresh)).out.find((l) => l.startsWith("fortios"));
  assert.ok(f);
  assert.equal(cells(f)[2], "6.4.16");
});

// A row's as_of is when its product's data last changed, so it is not printed as the table's date.
Deno.test("U4.8 (review r1 S2): the coverage window and the data date are printed, with no table date", async () => {
  const r = await safeVersions(await syncedStore(), fresh);
  const text = r.out.join("\n");
  assert.ok(text.includes("since 2024-01-01"), text);
  assert.ok(/plus KEV/.test(text), text);
  assert.ok(text.includes("Data as of "), text);
  assert.ok(!text.includes("Table as of"), text);
});

Deno.test("U4.8 (review r1 S2): the coverage window is fetched text and is escaped", async () => {
  const cov = { since: "2024\u001b[31m", plus_kev: false };
  const base = sample.safeVersions();
  const sv = { ...base, coverage: cov, rows: base.rows.map((r: Json) => ({ ...r, coverage: cov })) };
  const bytes = encode(sv);
  const hex = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const store = await syncedStore((idx) => {
    const e = idx.files.find((f: { kind: string }) => f.kind === "safe-versions");
    e.sha256 = hex;
    e.bytes = bytes.byteLength;
    e.path = `v1/safe-versions.${hex.slice(0, 16)}.json`;
  });
  store.write(`v1/safe-versions.${hex.slice(0, 16)}.json`, bytes);
  const r = await safeVersions(store, fresh);
  assert.equal(r.exitCode, 0);
  const text = r.out.join("");
  assert.ok(!/[\p{Cc}\p{Cf}]/u.test(text), JSON.stringify(text));
  assert.ok(text.includes("\\x1b"), text);
});

Deno.test("U4.8 (review r1 N1): a literal backslash is escaped so it cannot pass for an escape", async () => {
  const row = { ...sample.safeVersions().rows[1], product: "a\\x1bb" };
  const r = await safeVersions(await storeWith([row]), fresh);
  const line = r.out.find((l) => l.startsWith("a"));
  assert.ok(line);
  assert.ok(line.startsWith("a\\\\x1bb"), line);
});

Deno.test("U4.8 (review r1 N3): a legend explains the statuses and the closing note makes no claim about columns it lacks", async () => {
  const r = await safeVersions(await syncedStore(), fresh);
  const text = r.out.join("\n");
  assert.ok(text.includes("no_data_in_window:"), text);
  assert.ok(text.includes("enumerated_only:"), text);
  assert.ok(!/Not listed means/.test(text), text);
});

Deno.test("U4.8 (review r1 N4): an empty table says so and does not look like an answer", async () => {
  const r = await safeVersions(await storeWith([]), fresh);
  assert.equal(r.exitCode, 0);
  assert.ok(r.out.join("\n").includes("no rows in the published table"), r.out.join("\n"));
});

Deno.test("U4.8 (review r1 N5): every status the matcher publishes is known to the CLI, none prints as unknown", async () => {
  const { SAFE_VERSION_STATUSES } = await import("../../matcher/src/safe-versions.ts");
  for (const status of SAFE_VERSION_STATUSES) {
    const row = { ...sample.safeVersions().rows[1], status };
    const r = await safeVersions(await storeWith([row]), fresh);
    const line = r.out.find((l) => l.startsWith("fortios"));
    assert.ok(line, status);
    assert.notEqual(cells(line)[4], "unknown", status);
  }
});

Deno.test("U4.8 (-): a file that is not a table is exit 2 (malformed rows), never an empty table", async () => {
  for (const rows of [[1], [{ product: 5, train: "1.0" }], [{ product: "a", train: "1.0", status: 3 }]]) {
    const r = await safeVersions(await storeWith(rows), fresh);
    assert.equal(r.exitCode, 2, JSON.stringify(rows));
    assert.deepEqual(r.out, []);
  }
});

Deno.test("U4.8 (+/-): an unknown status prints as unknown, never as clear, and shows no version", async () => {
  const row = { ...sample.safeVersions().rows[1], status: "brand_new_status", lowest_clear: "9.9.9" };
  const r = await safeVersions(await storeWith([row]), fresh);
  assert.equal(r.exitCode, 0);
  const line = r.out.find((l) => l.startsWith("fortios"));
  assert.ok(line);
  const c = cells(line);
  assert.equal(c[4], "unknown");
  assert.ok(!line.includes("9.9.9"));
  assert.ok(!line.includes("brand_new_status"), "an unrecognised value is fetched text, not echoed");
  assert.ok(!line.includes("clear_from"));
});

Deno.test("U4.8 (+/-): clear_from with no version is unknown, never clear", async () => {
  const row = { ...sample.safeVersions().rows[1], lowest_clear: null, lowest_clear_kind: null };
  const r = await safeVersions(await storeWith([row]), fresh);
  const line = r.out.find((l) => l.startsWith("fortios"));
  assert.ok(line);
  assert.equal(cells(line)[4], "unknown");
});

Deno.test("U4.8 (-): control characters in product, train and version are escaped, not echoed raw", async () => {
  const base = sample.safeVersions().rows[1];
  const row = { ...base, product: "forti\u001b[31mos\u0007", train: "6.‮4\n", lowest_clear: "6.4.\u0000x\r", lowest_clear_kind: "later_than" };
  const r = await safeVersions(await storeWith([row]), fresh);
  assert.equal(r.exitCode, 0);
  const text = r.out.join("\n");
  assert.ok(text.includes("after 6.4.\\x00x\\x0d"), "the version is printed and escaped");
  assert.ok(!/[\p{Cc}\p{Cf}]/u.test(text.split("\n").join("")), JSON.stringify(text));
  assert.ok(text.includes("\\x1b"), text);
  assert.equal(r.out.filter((l) => l.startsWith("forti")).length, 1, "a newline in the data adds no line");
});

Deno.test("U4.8 (review r2 N2): the after-the-data warning reads the earliest as_of by instant, and a bad as_of gives none", async () => {
  const base = sample.safeVersions().rows[1];
  // The limit is 2026-12-03T12:00Z. By instant `current` (09:00Z) is the earliest; as text `ahead` sorts first.
  const ahead = { ...base, train: "1.0", as_of: "2026-12-03T13:00:00Z" };
  const current = { ...base, train: "2.0", as_of: "2026-12-03T14:00:00+05:00" };
  for (const rows of [[ahead, current], [{ ...ahead, as_of: "" }], [{ ...ahead, as_of: "yesterday" }]]) {
    const text = (await safeVersions(await storeWith(rows), fresh)).out.join("\n");
    assert.ok(!text.includes("Warning:"), text);
    assert.ok(!text.includes("unstated date."), text);
  }
});

Deno.test("U4.8 (review r2 N3): the legend makes no absolute claim and names the window", async () => {
  const text = (await safeVersions(await syncedStore(), fresh)).out.join("\n");
  assert.ok(text.includes("only later versions in this train have no listed CVE in the window"), text);
  assert.ok(!text.includes("only later versions are clear"), text);
});

Deno.test("U4.8 (review r2 N4): combining marks and odd spaces are escaped, space runs collapse, repeated pairs are unknown", async () => {
  const base = sample.safeVersions().rows[1];
  const row = { ...base, product: "fo̶rt i　os", train: "7.6" };
  const t = (await safeVersions(await storeWith([row]), fresh)).out.join("\n");
  assert.ok(t.includes("fo\\u{336}rt\\xa0i\\u{3000}os"), t);
  const fake = { ...base, product: "fortios  7.6  7.6.0  first_fixed  clear_from", train: "7.6", status: "no_fix", lowest_clear: null, lowest_clear_kind: null };
  const f = (await safeVersions(await storeWith([fake]), fresh)).out.find((l) => l.startsWith("fortios"));
  assert.ok(f);
  assert.ok(f.startsWith("fortios 7.6 7.6.0 first_fixed clear_from  "), f);
  const d1 = { ...base, train: "6.4", status: "clear_from" };
  const d2 = { ...base, train: "6.4", status: "no_fix", lowest_clear: null, lowest_clear_kind: null };
  const d = (await safeVersions(await storeWith([d1, d2]), fresh)).out.filter((l) => l.startsWith("fortios"));
  assert.equal(d.length, 2);
  for (const l of d) assert.equal(cells(l)[4], "unknown", l);
});

Deno.test("U4.8 (review r3 N1): a clear_from version of only spaces is unknown, never clear", async () => {
  const row = { ...sample.safeVersions().rows[1], lowest_clear: " ", lowest_clear_kind: "first_fixed" };
  const line = (await safeVersions(await storeWith([row]), fresh)).out.find((l) => l.startsWith("fortios"));
  assert.ok(line);
  assert.equal(cells(line)[4], "unknown");
});

Deno.test("U4.8 (review r3 N2): rows that print the same are a repeated pair and are unknown", async () => {
  const base = sample.safeVersions().rows[1];
  const a = { ...base, product: "forti  os", train: "6.4", status: "no_fix", lowest_clear: null, lowest_clear_kind: null };
  const b = { ...base, product: "forti os", train: "6.4" };
  const t1 = (await safeVersions(await storeWith([a, b]), fresh)).out.filter((l) => l.startsWith("forti os"));
  assert.equal(t1.length, 2);
  for (const l of t1) assert.equal(cells(l)[4], "unknown", l);
  const c = { ...base, product: `${"p".repeat(200)}x`, train: "6.4" };
  const d = { ...base, product: `${"p".repeat(200)}y`, train: "6.4", status: "no_fix", lowest_clear: null, lowest_clear_kind: null };
  const t2 = (await safeVersions(await storeWith([c, d]), fresh)).out.filter((l) => l.startsWith("ppp"));
  assert.equal(t2.length, 2);
  for (const l of t2) assert.equal(cells(l)[4], "unknown", l);
});

Deno.test("U4.8 (review r3 N3): an as_of long before the data gives no warning and no date", async () => {
  const old = await storeWith(sample.safeVersions().rows.map((r: Json) => ({ ...r, as_of: "2025-01-01T00:00:00Z" })));
  const r = await safeVersions(old, fresh);
  assert.equal(r.exitCode, 0);
  const text = r.out.join("\n");
  assert.ok(!text.includes("Warning:"), text);
  assert.ok(!text.includes("2025-01-01"), text);
  assert.ok(!text.includes("stopped being rebuilt"), text);
});

Deno.test("U4.8 (review r4 N1): a leading or trailing space and invisible fillers cannot hide a repeated pair", async () => {
  const base = sample.safeVersions().rows[1];
  const a = { ...base, product: "fortios", train: "6.4" };
  const b = { ...base, product: "fortios ", train: "6.4", status: "no_fix", lowest_clear: null, lowest_clear_kind: null };
  const t1 = (await safeVersions(await storeWith([a, b]), fresh)).out.filter((l) => l.startsWith("fortios"));
  assert.equal(t1.length, 2);
  assert.notEqual(cells(t1[0])[0], cells(t1[1])[0], t1.join("\n"));
  assert.ok(t1.some((l) => l.startsWith("fortios\\x20")), t1.join("\n"));
  const c = { ...base, product: "fortiosㅤ", train: "6.4", status: "no_fix", lowest_clear: null, lowest_clear_kind: null };
  const out = (await safeVersions(await storeWith([c]), fresh)).out.join("\n");
  assert.ok(!out.includes("ㅤ"), "filler echoed raw");
  assert.ok(out.includes("\\u{3164}"), out);
});

Deno.test("U4.8 (review r4 N2): a row whose own window differs from the table's is said so", async () => {
  const rows = sample.safeVersions().rows;
  const same = (await safeVersions(await syncedStore(), fresh)).out.join("\n");
  assert.ok(!same.includes("differs between rows"), same);
  const odd = rows.map((r: Json, i: number) => (i === 0 ? { ...r, coverage: { since: "2020-01-01", plus_kev: false } } : r));
  const out = (await safeVersions(await storeWith(odd), fresh)).out.join("\n");
  assert.ok(out.includes("the window differs between rows"), out);
});

Deno.test("U4.8 (review r4 N3): a table dated after the data also carries a warning", async () => {
  const future = await storeWith(sample.safeVersions().rows.map((r: Json) => ({ ...r, as_of: "2099-01-01T00:00:00Z" })));
  const r = await safeVersions(future, fresh);
  assert.equal(r.exitCode, 0);
  assert.ok(r.out.join("\n").includes("Warning: the table is dated more than 24 hours after the data"), r.out.join("\n"));
});

Deno.test("U4.8 (-): a very long data string is clipped", async () => {
  const row = { ...sample.safeVersions().rows[1], product: "p".repeat(5000) };
  const r = await safeVersions(await storeWith([row]), fresh);
  assert.ok(!r.out.join("\n").includes("p".repeat(201)));
});

// The end-of-life column (D-67), the last cell of a row. fresh() is 2026-12-02.
const eolOf = async (eol: unknown): Promise<string> => {
  const row = { ...sample.safeVersions().rows[1], ...(eol === undefined ? {} : { eol }) };
  const r = await safeVersions(await storeWith([row]), fresh);
  assert.equal(r.exitCode, 0);
  const line = r.out.find((l) => l.startsWith("fortios"));
  assert.ok(line);
  return cells(line)[5];
};

Deno.test("D-67 (+): each row ends with the train's end-of-life status", async () => {
  const row = { source_url: null, as_of: "2026-12-01" };
  assert.equal(await eolOf({ ...row, status: "end_of_life", eol_date: "2021-09-30" }), "end of life");
  assert.equal(await eolOf({ ...row, status: "supported", eol_date: null }), "supported");
  assert.equal(await eolOf({ ...row, status: "supported", eol_date: "2026-12-02" }), "end of life", "the date has come");
  const r = await safeVersions(await syncedStore(), fresh);
  assert.ok(r.out.some((l) => /^product .*end of life$/.test(l)), "the column has a heading");
});

Deno.test("D-67 (-): a missing, malformed, unrecognised or stale end-of-life value never reads as supported", async () => {
  const ok = { status: "supported", eol_date: null, source_url: null, as_of: "2026-12-01" };
  assert.equal(await eolOf(undefined), "unknown", "a 1.0 file has no eol");
  assert.equal(await eolOf({ ...ok, as_of: "2025-11-01" }), "unknown (stale)");
  for (const bad of [null, 1, "supported", [ok], {}, { ...ok, as_of: 5 }, { ...ok, eol_date: 7 }, { status: "supported", as_of: ok.as_of }]) {
    assert.equal(await eolOf(bad), "unknown", JSON.stringify(bad));
  }
  assert.equal(await eolOf({ ...ok, status: "\u001b[31msupported" }), "unknown", "fetched text is not echoed");
});

Deno.test("D-67 (-): a train listed twice shows an unknown end-of-life status", async () => {
  const row = { ...sample.safeVersions().rows[1], eol: { status: "supported", eol_date: null, source_url: null, as_of: "2026-12-01" } };
  const r = await safeVersions(await storeWith([row, row]), fresh);
  const lines = r.out.filter((l) => l.startsWith("fortios"));
  assert.equal(lines.length, 2);
  for (const l of lines) assert.deepEqual(cells(l).slice(4), ["unknown", "unknown"]);
});

const NO_ROW = "Products with no row (unknown, never clear): ";
const noRowLine = (out: string[]) => out.find((l) => l.startsWith(NO_ROW))?.slice(NO_ROW.length);

Deno.test("rule 2 (+): every catalog product with no row in the table is named as unknown", async () => {
  const slugs = sample.catalog().vendors.flatMap((v: Json) => v.products.map((p: Json) => p.slug)) as string[];
  const inTable = new Set(sample.safeVersions().rows.map((r: Json) => r.product));
  const want = slugs.filter((s) => !inTable.has(s)).sort();
  assert.ok(want.length > 0 && want.length < slugs.length, "the samples hold both kinds");
  assert.equal(noRowLine((await safeVersions(await syncedStore(), fresh)).out), want.join(", "));
  assert.equal(noRowLine((await safeVersions(await storeWith([]), fresh)).out), [...slugs].sort().join(", "), "an empty table names all");
  const full = slugs.map((product) => ({ ...sample.safeVersions().rows[1], product }));
  assert.equal(noRowLine((await safeVersions(await storeWith(full), fresh)).out), undefined, "nothing to name");
});

Deno.test("rule 2 (-): with no usable catalog the table still prints and says the missing products cannot be named", async () => {
  const store = await syncedStore((i) => {
    i.files = i.files.filter((f: { kind: string }) => f.kind !== "catalog");
  });
  const r = await safeVersions(store, fresh);
  assert.equal(r.exitCode, 0);
  assert.ok(r.out.some((l) => l.startsWith("fortios")));
  assert.equal(noRowLine(r.out), undefined);
  assert.match(cannotName(r.out), /not in the local data; run `edge-watchlist sync`$/);
});

const cannotName = (out: string[]) => out.find((l) => l.startsWith("Products with no row cannot be named: ")) ?? "";

Deno.test("rule 2 (-): a catalog file that cannot be opened does not cost the user the table", async () => {
  const store = await syncedStore();
  const read = store.read;
  store.read = (name) => {
    if (name.includes("catalog.")) throw new Deno.errors.PermissionDenied("os text C:/Users/someone");
    return read.call(store, name);
  };
  const r = await safeVersions(store, fresh);
  assert.equal(r.exitCode, 0);
  assert.ok(r.out.some((l) => l.startsWith("fortios")));
  assert.match(cannotName(r.out), /could not be read/);
  assert.ok(!r.out.join("\n").includes("os text"), "the system's text is not printed");
});

Deno.test("rule 2 (-): a malformed catalog says the missing products cannot be named, and prints none of its text", async () => {
  const product = (change: Json) => {
    const c = sample.catalog();
    c.vendors[0].products[0] = change === null ? null : { ...c.vendors[0].products[0], ...change };
    return c;
  };
  const cases: [string, Json][] = [
    ["vendors not a list", { ...sample.catalog(), vendors: {} }],
    ["no vendors", { ...sample.catalog(), vendors: [] }],
    ["null vendor", { ...sample.catalog(), vendors: [...sample.catalog().vendors, null] }],
    ["no products list", { ...sample.catalog(), vendors: [{ ...sample.catalog().vendors[0], products: undefined }] }],
    ["null product", product(null)],
    ["numeric slug", product({ slug: 7 })],
    ["empty slug", product({ slug: "" })],
    ["slug with control characters", product({ slug: "\u001b[31mzz\n" })],
  ];
  for (const [name, catalog] of cases) {
    const r = await safeVersions(await storeWithFile("catalog", catalog), fresh);
    assert.equal(r.exitCode, 0, name);
    assert.ok(r.out.some((l) => l.startsWith("fortios")), name);
    assert.equal(noRowLine(r.out), undefined, name);
    assert.match(cannotName(r.out), /malformed/, name);
    assert.ok(!r.out.join("\n").includes("zz"), name);
  }
});

Deno.test("rule 2 (-): a catalog from a newer format says to update the CLI, not to sync", async () => {
  const r = await safeVersions(await storeWithFile("catalog", { ...sample.catalog(), schema_version: "2.0" }), fresh);
  assert.equal(r.exitCode, 0);
  assert.match(cannotName(r.out), /update the CLI$/);
});

Deno.test("U4.8: run refuses an argument before any file access, and with no data exits 2", async () => {
  const e = console.error;
  let err = "";
  console.error = (...a: unknown[]) => {
    err += `${a.join(" ")}\n`;
  };
  // A missing dir inside a readable temp dir, so a permission error cannot stand in for "no data".
  const root = await Deno.makeTempDir();
  const data = `${root}/missing/data`;
  try {
    assert.equal(await run(["extra"], { data, state: "x", config: "y" }), 2);
    assert.ok(err.includes("safe-versions: takes no arguments"), err);
    err = "";
    assert.equal(await run([], { data, state: "x", config: "y" }), 2);
    assert.ok(err.includes("there is no synced data; run `edge-watchlist sync`"), err);
  } finally {
    console.error = e;
    await Deno.remove(root, { recursive: true });
  }
});
