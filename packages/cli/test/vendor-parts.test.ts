// U3.12 expected behaviour in the CLI: vendor part sets (`vendor-part`), spec docs/plans/2026-12-16-u3-12-spec.md
// section 3, tests 22-29. Written before the build (tests first). The split vendor here is the fortinet sample
// (schemas/v1/fixtures/vendor.1.0.json, which the CLI did not write) cut into 3 parts; sonicwall stays a single
// file and is the "other vendor" that must be unaffected. The CLI never computes the part key, so which CVE goes in
// which part is the test's choice. Served by an injected fetch: no test touches the network.
import { strict as assert } from "node:assert";
import { type CheckDevice, type CheckResult, runCheck } from "../src/check.ts";
import { LOCAL_INDEX, memoryStore, readLocalIndex, readMissingRecords, type Store, sync, type SyncResult } from "../src/sync.ts";
import { checkCatalog, csv, fresh, HAPPY_ROWS, HAPPY_VERDICTS } from "./check-fixtures.ts";
import { baseIndex, CLI_VERSION, decode, encode, entryFor, type Json, sample, sha256Hex } from "./sync-fixtures.ts";

const BASE = "https://data.example.test/storage/v1/object/public/published/";
const INDEX = "v1/index.json";
const FORTI_LINES = [2, 3, 4, 5, 10]; // HAPPY_ROWS lines whose vendor is Fortinet
const SONIC_LINES = [6, 7, 8, 9];
const A = "CVE-2026-104286"; // the fortinet sample's first CVE
const B = "CVE-2025-43892"; // its second

type Req = { method: string; url: string; path: string };

class Host {
  files = new Map<string, Uint8Array<ArrayBuffer>>();
  requests: Req[] = [];
  fetch: typeof fetch = (input, init) => {
    const req = new Request(input, init);
    const path = req.url.startsWith(BASE) ? req.url.slice(BASE.length) : req.url;
    this.requests.push({ method: req.method, url: req.url, path });
    const body = req.method === "GET" ? this.files.get(path) : undefined;
    if (!body) return Promise.resolve(new Response("not found", { status: 404 }));
    return Promise.resolve(new Response(body, { headers: { etag: `"${path}"`, "content-type": "application/json" } }));
  };
}

type PartSpec = {
  cves: string[];
  unmapped?: Json[];
  body?: (b: Json) => void; // changed after the body is built, before hashing
  entry?: (e: Json) => void; // changed after the entry is built
  serve?: (b: Uint8Array<ArrayBuffer>) => Uint8Array<ArrayBuffer>; // bytes the host serves instead
};

const fortiCve = (id: string): Json => {
  const c = sample.fortinet().cves.find((x: Json) => x.id === id);
  assert.ok(c, `no fortinet sample CVE ${id}`);
  return c;
};

// Part n of `of`: the body the publisher writes and the index entry for it.
async function part(n: number, of: number, spec: PartSpec, host: Host): Promise<Json> {
  const forti = sample.fortinet();
  const body: Json = {
    schema_version: "1.0",
    vendor: "fortinet",
    coverage: forti.coverage,
    part: { n, of },
    cves: spec.cves.map(fortiCve),
    unmapped_products: spec.unmapped ?? [],
  };
  spec.body?.(body);
  const bytes = encode(body);
  const sha256 = await sha256Hex(bytes);
  const entry: Json = {
    kind: "vendor-part",
    name: `fortinet.p${n}`,
    path: `v1/vendor-parts/fortinet.p${n}.${sha256.slice(0, 16)}.json`,
    sha256,
    bytes: bytes.byteLength,
    vendor: "fortinet",
    part: n,
    parts: of,
  };
  spec.entry?.(entry);
  host.files.set(entry.path, spec.serve ? spec.serve(bytes) : bytes);
  return entry;
}

// The sample set with the check catalog, fortinet as `forti` entries (parts, or the sample vendor entry), at seq.
async function publish(host: Host, seq: number, forti: Json[] | "single"): Promise<Json> {
  const idx = baseIndex();
  const files = idx.files as Json[];
  for (const f of files) {
    if (f.kind === "catalog") continue;
    if (f.kind === "vendor" && f.name === "fortinet") {
      host.files.set(f.path, encode(sample.fortinet()));
      continue;
    }
    const s = f.kind === "vendor" ? sample.sonicwall() : f.kind === "signals" ? sample.signals() : sample.safeVersions();
    host.files.set(f.path, encode(s));
  }
  const catBytes = encode(checkCatalog());
  const cat = await entryFor("catalog", "catalog", catBytes);
  host.files.set(cat.path, catBytes);
  const sonic = files.find((f) => f.kind === "vendor" && f.name === "sonicwall");
  const fortiSingle = files.find((f) => f.kind === "vendor" && f.name === "fortinet");
  const rest = files.filter((f) => f.kind === "signals" || f.kind === "safe-versions");
  idx.schema_version = "1.1";
  idx.seq = seq;
  idx.files = [cat, fortiSingle, sonic, ...rest];
  if (forti !== "single") idx.files = [cat, sonic, ...forti, ...rest];
  host.files.set(INDEX, encode(idx));
  return idx;
}

async function parts(host: Host, specs: PartSpec[], of = specs.length): Promise<Json[]> {
  const out: Json[] = [];
  for (const [i, s] of specs.entries()) out.push(await part(i + 1, of, s, host));
  return out;
}

const deps = (host: Host) => ({ fetch: host.fetch, baseUrl: BASE, now: fresh, cliVersion: CLI_VERSION });
const text = (r: SyncResult) => r.messages.join("\n");

async function synced(host: Host, store: Store = memoryStore()): Promise<{ store: Store; result: SyncResult }> {
  const result = await sync(store, deps(host));
  return { store, result };
}

async function check(store: Store): Promise<CheckResult> {
  const out = await runCheck({ csv: csv(HAPPY_ROWS), store, now: fresh });
  assert.ok(out.ok, out.ok ? "" : `check refused: ${out.message}`);
  return out.result;
}

const byLine = (r: CheckResult, line: number): CheckDevice => {
  const d = r.devices.find((x) => x.line === line);
  assert.ok(d, `no device for line ${line}`);
  return d;
};
const verdicts = (d: CheckDevice) => d.items.map((i) => [i.cve, i.verdict]);

// The check result of the sample set with fortinet as one vendor file.
async function singleFileResult(): Promise<CheckResult> {
  const host = new Host();
  await publish(host, 100, "single");
  const { store, result } = await synced(host);
  assert.equal(result.exitCode, 0, text(result));
  return check(store);
}

const GOOD: PartSpec[] = [{ cves: [A] }, { cves: [B] }, { cves: [] }];

// ------------------------------------------------------------------ 22

Deno.test("U3.12-22 metamorphic: fortinet split into 3 parts gives the same check output as the single file", async () => {
  const want = await singleFileResult();
  // The single-file run is the real oracle only if fortinet is checked there.
  assert.deepEqual(verdicts(byLine(want, 2)), HAPPY_VERDICTS[2]);
  const host = new Host();
  await publish(host, 100, await parts(host, GOOD));
  const { store, result } = await synced(host);
  assert.equal(result.exitCode, 0, text(result));
  assert.deepEqual(result.outOfSync, [], "no vendor out of sync");
  const got = await check(store);
  // `index` is the local index the run read through, so it names the parts here and the single file there.
  const { index: gotIndex, ...gotRest } = got;
  const { index: wantIndex, ...wantRest } = want;
  assert.ok(gotIndex && wantIndex, "both runs report their index");
  assert.deepEqual(gotRest, wantRest);
});

// ------------------------------------------------------------------ 23

const BAD_SETS: [string, (host: Host) => Promise<Json[]>][] = [
  ["a missing part", async (h) => (await parts(h, GOOD)).filter((e) => e.part !== 2)],
  ["entries disagreeing on parts", (h) => parts(h, [{ cves: [A] }, { cves: [B], entry: (e) => (e.parts = 4) }, { cves: [] }])],
  ["body part.of not equal to parts", (h) => parts(h, [{ cves: [A] }, { cves: [B], body: (b) => (b.part.of = 4) }, { cves: [] }])],
  ["body part.n wrong", (h) => parts(h, [{ cves: [A] }, { cves: [B], body: (b) => (b.part.n = 3) }, { cves: [] }])],
  ["body vendor of another vendor", (h) => parts(h, [{ cves: [A] }, { cves: [B], body: (b) => (b.vendor = "sonicwall") }, { cves: [] }])],
  ["a CVE in two parts", (h) => parts(h, [{ cves: [A] }, { cves: [B] }, { cves: [B] }])],
  ["one part's sha256 mismatch", (h) =>
    parts(h, [{ cves: [A] }, {
      cves: [B],
      serve: (b) => {
        const out = new Uint8Array(b);
        out[out.length - 3] = out[out.length - 3] === 0x20 ? 0x0a : 0x20; // same size, other bytes
        return out;
      },
    }, { cves: [] }])],
];

for (const [name, make] of BAD_SETS) {
  Deno.test(`U3.12-23 (-) ${name}: every fortinet device is data_out_of_sync, sonicwall unaffected, exit 0`, async () => {
    const host = new Host();
    await publish(host, 100, await make(host));
    const { store, result } = await synced(host);
    assert.equal(result.exitCode, 0, text(result));
    assert.deepEqual(result.outOfSync, ["fortinet"]);
    const r = await check(store);
    for (const l of FORTI_LINES) {
      assert.equal(byLine(r, l).status, "unverified", `line ${l}`);
      assert.equal(byLine(r, l).code, "data_out_of_sync", `line ${l}`);
    }
    for (const l of SONIC_LINES) assert.deepEqual(verdicts(byLine(r, l)), HAPPY_VERDICTS[l], `line ${l}`);
  });
}

Deno.test("U3.12-23 (-) both a vendor and a vendor-part set listed for fortinet: data_out_of_sync, exit 0", async () => {
  const host = new Host();
  const idx = await publish(host, 100, await parts(host, GOOD));
  const single = baseIndex().files.find((f: Json) => f.kind === "vendor" && f.name === "fortinet");
  idx.files.splice(1, 0, single);
  host.files.set(INDEX, encode(idx));
  const { store, result } = await synced(host);
  assert.equal(result.exitCode, 0, text(result));
  assert.deepEqual(result.outOfSync, ["fortinet"]);
  const r = await check(store);
  for (const l of FORTI_LINES) assert.equal(byLine(r, l).code, "data_out_of_sync", `line ${l}`);
  for (const l of SONIC_LINES) assert.deepEqual(verdicts(byLine(r, l)), HAPPY_VERDICTS[l], `line ${l}`);
});

Deno.test("U3.12-23 (-) a part's hash mismatch after a complete set: the previous complete set is kept while held", async () => {
  const host = new Host();
  const first = await parts(host, GOOD);
  await publish(host, 100, first);
  const { store } = await synced(host);
  // The next set changes part 2, and the host serves it damaged.
  const next = await parts(host, [{ cves: [A] }, {
    cves: [B],
    body: (b) => (b.cves[0].title = "changed"),
    serve: (b) => {
      const out = new Uint8Array(b);
      const i = new TextDecoder().decode(out).indexOf("changed");
      out[i + 2] = "X".charCodeAt(0);
      return out;
    },
  }, { cves: [] }]);
  await publish(host, 101, next);
  const { result } = await synced(host, store);
  assert.equal(result.exitCode, 0, text(result));
  assert.deepEqual(result.outOfSync, ["fortinet"]);
  const local = readLocalIndex(store);
  assert.ok(local);
  assert.deepEqual(
    local.files.filter((f) => f.kind === "vendor-part").map((f) => f.path),
    first.map((e) => e.path),
    "the local index keeps the previous complete set",
  );
  for (const e of first) assert.equal(await sha256Hex(store.read(e.path) as Uint8Array), e.sha256, `${e.path} still held`);
  const r = await check(store);
  for (const l of FORTI_LINES) assert.equal(byLine(r, l).code, "data_out_of_sync", `line ${l}`);
});

// ------------------------------------------------------------------ 24

const BAD_ENTRIES: [string, (es: Json[]) => void][] = [
  ["name fortinet.p0", (es) => Object.assign(es[0], { name: "fortinet.p0", part: 0, path: es[0].path.replace(".p1.", ".p0.") })],
  ["name fortinet.p01", (es) => Object.assign(es[0], { name: "fortinet.p01", path: es[0].path.replace(".p1.", ".p01.") })],
  ["name Fortinet.p1", (es) => Object.assign(es[0], { name: "Fortinet.p1", vendor: "Fortinet", path: es[0].path.replace("fortinet.p1", "Fortinet.p1") })],
  ["a path outside v1/vendor-parts/", (es) => Object.assign(es[0], { path: es[0].path.replace("v1/vendor-parts/", "v1/vendors/") })],
  ["vendor not the name's slug", (es) => Object.assign(es[0], { vendor: "sonicwall" })],
  ["parts 1", (es) => Object.assign(es[0], { parts: 1 })],
  ["parts 65", (es) => Object.assign(es[0], { parts: 65 })],
  ["part not the name's number", (es) => Object.assign(es[0], { part: 2 })],
  ["a repeated name", (es) => es.push({ ...es[0] })],
];

for (const [name, change] of BAD_ENTRIES) {
  Deno.test(`U3.12-24 (-) index entry ${name}: the sync fails with exit 2 and the local data is kept`, async () => {
    const host = new Host();
    await publish(host, 100, await parts(host, GOOD));
    const { store, result } = await synced(host);
    assert.equal(result.exitCode, 0, text(result));
    const before = store.read(LOCAL_INDEX);
    const es = await parts(host, GOOD);
    change(es);
    await publish(host, 101, es);
    const second = await synced(host, store);
    assert.equal(second.result.exitCode, 2, text(second.result));
    assert.deepEqual(store.read(LOCAL_INDEX), before, "the local index is unchanged");
  });
}

// ------------------------------------------------------------------ 25

Deno.test("U3.12-25 an interrupted sync (the local-index write throws after new parts were written): check uses the old complete set", async () => {
  const host = new Host();
  await publish(host, 100, await parts(host, GOOD));
  const mem = memoryStore();
  await synced(host, mem);
  const want = await check(mem);
  assert.deepEqual(verdicts(byLine(want, 4)), HAPPY_VERDICTS[4], "the old set checks fortinet");
  // The next set drops A; the local-index write fails.
  await publish(host, 101, await parts(host, [{ cves: [] }, { cves: [B] }, { cves: [] }]));
  let wrote = 0;
  const failing: Store = {
    read: (n) => mem.read(n),
    write: (n, d) => {
      if (n === LOCAL_INDEX) throw new Error("disk full");
      if (n.startsWith("v1/vendor-parts/")) wrote++;
      mem.write(n, d);
    },
    remove: (n) => mem.remove(n),
  };
  await sync(failing, deps(host)).catch(() => undefined);
  assert.ok(wrote > 0, "new part files were written before the index");
  const got = await check(mem);
  // The old set's verdicts are used: every device equals the old run once record_missing items (and the
  // per-device counts, which count them) are set aside.
  const noMissing = (d: CheckDevice) => ({ ...d, counts: null, items: d.items.filter((i) => i.code !== "record_missing") });
  assert.deepEqual(got.devices.map(noMissing), want.devices.map(noMissing));
  // D-59: the CVE the new set dropped stays unverified on every fortinet device with no item of its own for it.
  let missing = 0;
  for (const l of FORTI_LINES) {
    const d = byLine(got, l);
    const held = byLine(want, l).items.some((i) => i.cve === A);
    const rm = d.items.filter((i) => i.code === "record_missing");
    assert.deepEqual(rm.map((i) => [i.cve, i.verdict]), held ? [] : [[A, "unverified"]], `line ${l}`);
    const w = byLine(want, l).counts;
    assert.deepEqual(d.counts, { ...w, unverified: w.unverified + rm.length }, `line ${l} counts`);
    missing += rm.length;
  }
  assert.ok(missing > 0, "at least one fortinet device has a record_missing item for the dropped CVE");
  for (const l of SONIC_LINES) assert.ok(!byLine(got, l).items.some((i) => i.code === "record_missing"), `line ${l}`);
});

// ------------------------------------------------------------------ 26

Deno.test("U3.12-26 vanish check over the union: a CVE moved between parts is not missing", async () => {
  const host = new Host();
  await publish(host, 100, await parts(host, GOOD));
  const { store } = await synced(host);
  await publish(host, 101, await parts(host, [{ cves: [] }, { cves: [B] }, { cves: [A] }]));
  const { result } = await synced(host, store);
  assert.equal(result.exitCode, 0, text(result));
  assert.deepEqual(result.missing, []);
  assert.deepEqual(readMissingRecords(store), []);
  assert.deepEqual(verdicts(byLine(await check(store), 4)), HAPPY_VERDICTS[4]);
});

Deno.test("U3.12-26 (-) vanish check over the union: a CVE absent from every new part is record_missing", async () => {
  const host = new Host();
  await publish(host, 100, await parts(host, GOOD));
  const { store } = await synced(host);
  await publish(host, 101, await parts(host, [{ cves: [] }, { cves: [B] }, { cves: [] }]));
  const { result } = await synced(host, store);
  assert.equal(result.exitCode, 0, text(result));
  assert.deepEqual(result.missing.map((m) => [m.vendor, m.cve]), [["fortinet", A]]);
  const d = byLine(await check(store), 4);
  assert.ok(d.items.some((i) => i.cve === A && i.verdict === "unverified" && i.code === "record_missing"), JSON.stringify(d.items));
});

Deno.test("U3.12-26 from a single vendor file to a part set: kept CVEs are not missing, a dropped one is record_missing", async () => {
  for (const [specs, missing] of [[GOOD, []], [[{ cves: [] }, { cves: [B] }, { cves: [] }], [["fortinet", A]]]] as [PartSpec[], string[][]][]) {
    const host = new Host();
    await publish(host, 100, "single");
    const { store } = await synced(host);
    await publish(host, 101, await parts(host, specs));
    const { result } = await synced(host, store);
    assert.equal(result.exitCode, 0, text(result));
    assert.deepEqual(result.missing.map((m) => [m.vendor, m.cve]), missing);
    assert.deepEqual(result.outOfSync, []);
  }
});

Deno.test("U3.12-26 from a part set to a single vendor file: kept CVEs are not missing, a dropped one is record_missing", async () => {
  const C = "CVE-2026-99990"; // in the part set only
  const extra: PartSpec[] = [{ cves: [A] }, { cves: [B] }, { cves: [], body: (b) => b.cves.push({ ...fortiCve(A), id: C }) }];
  for (const [specs, missing] of [[GOOD, []], [extra, [["fortinet", C]]]] as [PartSpec[], string[][]][]) {
    const host = new Host();
    await publish(host, 100, await parts(host, specs));
    const { store, result: first } = await synced(host);
    assert.equal(first.exitCode, 0, text(first));
    await publish(host, 101, "single");
    const { result } = await synced(host, store);
    assert.equal(result.exitCode, 0, text(result));
    assert.deepEqual(result.missing.map((m) => [m.vendor, m.cve]), missing);
    assert.deepEqual(result.outOfSync, []);
    assert.deepEqual(readLocalIndex(store)?.files.filter((f) => f.kind === "vendor-part"), [], "no part is listed locally any more");
  }
});

// ------------------------------------------------------------------ 27

Deno.test("U3.12-27 loader: local-data.ts exports loadVendorData", async () => {
  const mod = (await import("../src/local-data.ts")) as Record<string, unknown>;
  assert.equal(typeof mod.loadVendorData, "function");
});

Deno.test("U3.12-27 (-) loader: a damaged local index naming 2 of 3 parts gives vendor_file_invalid", async () => {
  const host = new Host();
  await publish(host, 100, await parts(host, GOOD));
  const { store } = await synced(host);
  const idx = decode(store.read(LOCAL_INDEX) as Uint8Array);
  const n = idx.files.length;
  idx.files = idx.files.filter((f: Json) => f.name !== "fortinet.p3");
  assert.equal(idx.files.length, n - 1, "the local index named part 3");
  store.write(LOCAL_INDEX, encode(idx));
  const r = await check(store);
  for (const l of FORTI_LINES) assert.equal(byLine(r, l).code, "vendor_file_invalid", `line ${l}`);
  for (const l of SONIC_LINES) assert.deepEqual(verdicts(byLine(r, l)), HAPPY_VERDICTS[l], `line ${l}`);
});

Deno.test("U3.12-27 (-) loader: a deleted part file gives vendor_file_mismatch", async () => {
  const host = new Host();
  const es = await parts(host, GOOD);
  await publish(host, 100, es);
  const { store } = await synced(host);
  assert.ok(store.read(es[1].path), "part 2 was held");
  store.remove(es[1].path);
  const r = await check(store);
  for (const l of FORTI_LINES) assert.equal(byLine(r, l).code, "vendor_file_mismatch", `line ${l}`);
  for (const l of SONIC_LINES) assert.deepEqual(verdicts(byLine(r, l)), HAPPY_VERDICTS[l], `line ${l}`);
});

// ------------------------------------------------------------------ 28

Deno.test("U3.12-28 unmapped merge: an unmapped string's CVE lists are unioned across parts", async () => {
  const host = new Host();
  await publish(host, 100, await parts(host, [
    { cves: [A], unmapped: [{ product_raw: "FortiOS-6K7K", cves: ["CVE-2026-99999"] }] },
    { cves: [B], unmapped: [{ product_raw: "FortiOS-6K7K", cves: ["CVE-2026-99998"] }] },
    { cves: [] },
  ]));
  const { store, result } = await synced(host);
  assert.equal(result.exitCode, 0, text(result));
  const d = byLine(await check(store), 3); // FortiOS 7.6.1: not_affected by B
  assert.equal(d.status, "checked");
  const unmapped = d.items.filter((i) => i.code === "unmapped_product").map((i) => [i.cve, i.verdict]).sort();
  assert.deepEqual(unmapped, [["CVE-2026-99998", "unverified"], ["CVE-2026-99999", "unverified"]]);
  assert.ok(d.items.some((i) => i.cve === B && i.verdict === "not_affected"), "the mapped item is kept");
});

Deno.test("U3.12-28 unmapped merge: merged items are in the publisher's order (product_raw, then CVE number)", async () => {
  const host = new Host();
  await publish(host, 100, await parts(host, [
    { cves: [A], unmapped: [{ product_raw: "FortiOS-Z", cves: ["CVE-2026-100000"] }] },
    { cves: [B], unmapped: [{ product_raw: "FortiOS-A", cves: ["CVE-2026-99997"] }, { product_raw: "FortiOS-Z", cves: ["CVE-2026-99998"] }] },
    { cves: [] },
  ]));
  const { store, result } = await synced(host);
  assert.equal(result.exitCode, 0, text(result));
  const local = readLocalIndex(store);
  assert.ok(local);
  const { loadVendorData } = await import("../src/local-data.ts");
  const loaded = await loadVendorData(store, local, "fortinet");
  assert.ok(loaded.ok);
  assert.deepEqual(loaded.data.unmapped_products, [
    { product_raw: "FortiOS-A", cves: ["CVE-2026-99997"] },
    { product_raw: "FortiOS-Z", cves: ["CVE-2026-99998", "CVE-2026-100000"] },
  ]);
  const d = byLine(await check(store), 3);
  assert.deepEqual(
    d.items.filter((i) => i.code === "unmapped_product").map((i) => i.cve),
    ["CVE-2026-99997", "CVE-2026-99998", "CVE-2026-100000"],
  );
});

Deno.test("U3.12-28 (-) unmapped merge: an item with no list in one part leaves the vendor's devices unverified (D-13)", async () => {
  for (const noList of [{ product_raw: "FortiOS-X" }, { product_raw: "FortiOS-X", cves: [] }]) {
    const host = new Host();
    await publish(host, 100, await parts(host, [
      { cves: [A], unmapped: [{ product_raw: "FortiOS-X", cves: ["CVE-2026-99999"] }] },
      { cves: [B], unmapped: [noList] },
      { cves: [] },
    ]));
    const { store, result } = await synced(host);
    assert.equal(result.exitCode, 0, text(result));
    const r = await check(store);
    for (const l of [2, 3, 4, 5]) {
      assert.equal(byLine(r, l).status, "unverified", `line ${l} ${JSON.stringify(noList)}`);
      assert.equal(byLine(r, l).code, "unmapped_product", `line ${l} ${JSON.stringify(noList)}`);
    }
  }
});

// ------------------------------------------------------------------ 29

Deno.test("U3.12-29 privacy: every part of every vendor is fetched whole, in index order, with no query string", async () => {
  // Sync reads no inventory: the CSV below (no fortinet device) is never an input to what is fetched.
  const host = new Host();
  const idx = await publish(host, 100, await parts(host, GOOD));
  const { store, result } = await synced(host);
  assert.equal(result.exitCode, 0, text(result));
  assert.deepEqual(
    host.requests.map((r) => [r.method, r.path]),
    [["GET", INDEX], ...idx.files.map((f: Json) => ["GET", f.path])],
    "the index, then every listed file once, in index order",
  );
  for (const r of host.requests) {
    assert.equal(r.url, BASE + r.path, "the URL is the base plus the published path");
    assert.ok(!r.url.includes("?") && !r.url.includes("#"), `no query or fragment: ${r.url}`);
  }
  const out = await runCheck({ csv: csv([HAPPY_ROWS[0], HAPPY_ROWS[6]]), store, now: fresh });
  assert.ok(out.ok);
  assert.equal(host.requests.length, 1 + idx.files.length, "check fetches nothing");
});
