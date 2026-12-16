// U6.2: the browser page's sync (D-53, rule 3). It fetches v1/index.json and then every published
// data file, whatever the user runs, and applies the CLI's checks (packages/cli/src/sync.ts). A file
// that fails a check makes its vendor, or every result, unverified with a reason (rule 2).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { DATA_HOST } from "../src/config.ts";
import {
  DEFAULT_BASE_URL,
  MAX_DATA_BYTES,
  MAX_INDEX_BYTES,
  MAX_INDEX_FILES,
  MAX_TOTAL_BYTES,
  type SyncResult,
  syncPublishedData,
} from "../src/sync.ts";

const BASE = "https://data.example/storage/v1/object/public/published/";
const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

type Files = Map<string, Uint8Array>; // path -> body
type Entry = { kind: string; name: string; path: string; sha256: string; bytes: number };

// A published set: index plus catalog, signals, safe-versions and two vendors, all hashes real.
function published(edit?: (idx: Record<string, unknown>, files: Files, entries: Entry[]) => void) {
  const files: Files = new Map();
  const entries: Entry[] = [];
  const add = (kind: string, name: string, body: unknown) => {
    const b = enc(body);
    const h = sha(b);
    const stem = kind === "vendor" ? `vendors/${name}` : kind;
    const path = `v1/${stem}.${h.slice(0, 16)}.json`;
    files.set(path, b);
    entries.push({ kind, name, path, sha256: h, bytes: b.byteLength });
  };
  add("catalog", "catalog", { schema_version: "1.0", vendors: [] });
  add("signals", "signals", { schema_version: "1.0", cves: [] });
  add("safe-versions", "safe-versions", { schema_version: "1.0", rows: [] });
  add("vendor", "fortinet", { schema_version: "1.1", vendor: "fortinet", cves: [{ id: "CVE-2024-0001" }] });
  add("vendor", "sonicwall", { schema_version: "1.0", vendor: "sonicwall", cves: [{ id: "CVE-2024-0002" }] });
  const idx: Record<string, unknown> = {
    schema_version: "1.0",
    generated_at: "2026-12-16T00:00:00Z",
    seq: 7,
    rules_format: "1.0.0",
    latest_cli_version: "0.1.0",
    coverage: { since: "2024-01-01", plus_kev: true },
    status: { last_ingest_at: "2026-12-16T00:00:00Z", ingest_lag_minutes: 5 },
    attribution: "x",
    files: entries,
  };
  edit?.(idx, files, entries);
  files.set("v1/index.json", enc(idx));
  return files;
}

type Call = { url: string; init: RequestInit | undefined };
function fakeFetch(files: Files, opts: { fail?: (url: string) => "throw" | "hang" | number | undefined } = {}) {
  const calls: Call[] = [];
  const fn = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    const f = opts.fail?.(url);
    if (f === "throw") throw new TypeError("network down");
    if (f === "hang") return new Promise<Response>(() => {});
    if (typeof f === "number") return new Response(null, { status: f });
    const body = url.startsWith(BASE) ? files.get(url.slice(BASE.length)) : undefined;
    return body ? new Response(new Uint8Array(body), { status: 200 }) : new Response(null, { status: 404 });
  }) as typeof fetch;
  return { fn, calls };
}

const run = (files: Files, opts?: Parameters<typeof fakeFetch>[1], timeoutMs?: number) => {
  const f = fakeFetch(files, opts);
  return syncPublishedData({ fetch: f.fn, baseUrl: BASE, now: () => new Date("2026-12-16T01:00:00Z"), timeoutMs }).then(
    (r) => ({ r, calls: f.calls }),
  );
};

const ok = (r: SyncResult) => {
  assert.equal(r.ok, true, r.ok ? "" : r.reason);
  return r as Extract<SyncResult, { ok: true }>;
};
const failed = (r: SyncResult, re: RegExp) => {
  assert.equal(r.ok, false);
  assert.match((r as Extract<SyncResult, { ok: false }>).reason, re);
};

test("the sync takes no inventory (one argument), so the request list is the same whatever the devices", async () => {
  // D-53: the inventory never reaches the sync, so it cannot shape a request. The device lists below
  // are not passed in (there is no way to); the test checks that two runs, one per list, match and
  // name none of their text.
  assert.equal(syncPublishedData.length, 1);
  const lists = [
    ["FortiGate 100F,7.2.5", "SonicWall TZ470,7.0.1"],
    ["Cisco ASA 5506,9.8.4"],
  ];
  const seen: string[][] = [];
  for (const devices of lists) {
    const { r, calls } = await run(published());
    ok(r);
    const urls = calls.map((c) => c.url);
    for (const u of urls) {
      assert.ok(!u.includes("?") && !u.includes("#"), `no query or fragment: ${u}`);
      for (const d of devices) for (const part of d.split(/[ ,]/)) assert.ok(!u.includes(part), `${u} names ${part}`);
    }
    seen.push(urls);
  }
  assert.deepEqual(seen[0], seen[1]);
  assert.equal(seen[0]?.[0], `${BASE}v1/index.json`);
  assert.equal(seen[0]?.length, 6, "index plus five data files, in index order");
});

test("requests are plain GETs: index revalidated, no credentials, no referrer, redirects refused", async () => {
  const { calls } = await run(published());
  for (const c of calls) {
    assert.equal(c.init?.method ?? "GET", "GET");
    assert.equal(c.init?.credentials, "omit");
    assert.equal(c.init?.referrerPolicy, "no-referrer");
    assert.equal(c.init?.redirect, "error");
    assert.equal(c.init?.body, undefined);
  }
  assert.equal(calls[0]?.init?.cache, "no-cache", "index.json is not content-addressed");
});

test("an index and files that match their sha256 load into memory", async () => {
  const { r } = await run(published());
  const d = ok(r);
  assert.equal(d.index.seq, 7);
  assert.deepEqual([...d.vendors.keys()], ["fortinet", "sonicwall"]);
  assert.deepEqual((d.vendors.get("fortinet") as { cves: unknown[] }).cves, [{ id: "CVE-2024-0001" }]);
  assert.ok(d.catalog && d.signals && d.safeVersions);
  assert.equal(d.unverifiedVendors.size, 0);
  assert.equal(d.allUnverified, null);
  assert.deepEqual(d.warnings, []);
});

test("a vendor file whose sha256 does not match makes that vendor unverified, nothing dropped", async () => {
  const files = published((_i, f, e) => {
    const s = e.find((x) => x.name === "sonicwall") as Entry;
    f.set(s.path, enc({ schema_version: "1.0", vendor: "sonicwall", cves: [] }).slice(0, s.bytes));
  });
  const d = ok((await run(files)).r);
  assert.match(d.unverifiedVendors.get("sonicwall") ?? "", /sha256/);
  assert.ok(!d.vendors.has("sonicwall"));
  assert.ok(d.vendors.has("fortinet"));
});

test("a vendor file larger than its declared bytes is refused and the vendor is unverified", async () => {
  const files = published((_i, f, e) => {
    const s = e.find((x) => x.name === "sonicwall") as Entry;
    f.set(s.path, new Uint8Array(s.bytes + 10));
  });
  const d = ok((await run(files)).r);
  assert.match(d.unverifiedVendors.get("sonicwall") ?? "", /larger than/);
});

test("a vendor file with an unsupported schema_version major is unverified", async () => {
  const files = published((_i, f, e) => {
    const s = e.find((x) => x.name === "fortinet") as Entry;
    const b = enc({ schema_version: "2.0", vendor: "fortinet", cves: [] });
    const h = sha(b);
    f.delete(s.path);
    s.sha256 = h;
    s.bytes = b.byteLength;
    s.path = `v1/vendors/fortinet.${h.slice(0, 16)}.json`;
    f.set(s.path, b);
  });
  const d = ok((await run(files)).r);
  assert.match(d.unverifiedVendors.get("fortinet") ?? "", /schema_version 2\.0/);
});

test("index failures make every result unverified, with a reason", async () => {
  const cases: [string, Files, RegExp][] = [
    ["index over MAX_INDEX_BYTES", new Map([["v1/index.json", new Uint8Array(MAX_INDEX_BYTES + 1)]]), /larger than/],
    [
      "index over MAX_INDEX_FILES",
      published((i) => {
        i.files = Array.from({ length: MAX_INDEX_FILES + 1 }, () => ({ kind: "texts", name: "t", path: "p", sha256: "0", bytes: 0 }));
      }),
      /more than 1000 files/,
    ],
    ["schema_version major 2", published((i) => (i.schema_version = "2.0")), /schema_version 2\.0 is newer/],
    ["not JSON", new Map([["v1/index.json", new TextEncoder().encode("<html>")]]), /not UTF-8 JSON/],
    [
      "a path outside the allowlist",
      published((_i, _f, e) => {
        (e[3] as Entry).path = "../evil.json";
      }),
      /path is not an allowed/,
    ],
    [
      "a vendor entry over MAX_DATA_BYTES",
      published((_i, _f, e) => {
        (e[3] as Entry).bytes = MAX_DATA_BYTES + 1;
      }),
      /over the 10485760-byte limit/,
    ],
  ];
  for (const [name, files, re] of cases) {
    const { r, calls } = await run(files);
    failed(r, re);
    assert.equal(calls.length, 1, `${name}: no data file fetched`);
  }
});

test("a catalog, signals or safe-versions file that fails its check fails the whole sync", async () => {
  for (const kind of ["catalog", "signals", "safe-versions"]) {
    const files = published((_i, f, e) => {
      const s = e.find((x) => x.kind === kind) as Entry;
      f.set(s.path, new Uint8Array(s.bytes));
    });
    failed((await run(files)).r, new RegExp(`${kind}.*sha256`));
  }
});

test("a rules_format major above 1 loads but marks every result unverified", async () => {
  const d = ok((await run(published((i) => (i.rules_format = "2.0.0")))).r);
  assert.match(d.allUnverified ?? "", /rules_format 2\.0\.0/);
});

test("texts and model-text entries are never fetched; an unknown kind is ignored and keeps the request set", async () => {
  const base = (await run(published())).calls.map((c) => c.url);
  const files = published((_i, _f, e) => {
    const h = "a".repeat(64);
    e.push({ kind: "texts", name: "texts", path: `v1/texts.${h.slice(0, 16)}.json`, sha256: h, bytes: 10 });
    e.push({ kind: "model-text", name: "model-text", path: `v1/model-text.${h.slice(0, 16)}.json`, sha256: h, bytes: 10 });
    e.push({ kind: "vendor-part", name: "cisco", path: "v1/vendors/cisco.part-1.x.json", sha256: h, bytes: 10 });
  });
  const { r, calls } = await run(files);
  const d = ok(r);
  assert.deepEqual(
    calls.map((c) => c.url),
    base,
  );
  assert.ok(!d.vendors.has("cisco"));
  assert.match(d.warnings.join("\n"), /unknown kind/);
});

test("a fetch error on the index shows an error state, never a loaded result", async () => {
  failed((await run(published(), { fail: (u) => (u.endsWith("index.json") ? "throw" : undefined) })).r, /could not fetch/);
  failed((await run(published(), { fail: (u) => (u.endsWith("index.json") ? 500 : undefined) })).r, /HTTP 500/);
});

test("a fetch that hangs times out: the index fails the sync, a vendor goes unverified", async () => {
  failed((await run(published(), { fail: (u) => (u.endsWith("index.json") ? "hang" : undefined) }, 20)).r, /timed out/);
  const d = ok((await run(published(), { fail: (u) => (u.includes("sonicwall") ? "hang" : undefined) }, 20)).r);
  assert.match(d.unverifiedVendors.get("sonicwall") ?? "", /timed out/);
});

test("a vendor file that errors is retried once, then unverified", async () => {
  const { r, calls } = await run(published(), { fail: (u) => (u.includes("sonicwall") ? 503 : undefined) });
  const d = ok(r);
  assert.match(d.unverifiedVendors.get("sonicwall") ?? "", /HTTP 503/);
  assert.equal(calls.filter((c) => c.url.includes("sonicwall")).length, 2);
});

test("a missing data file (404, or Supabase Storage's 400) refetches the index once", async () => {
  for (const status of [404, 400]) {
    const { r, calls } = await run(published(), { fail: (u) => (u.includes("sonicwall") ? status : undefined) });
    const d = ok(r);
    assert.match(d.unverifiedVendors.get("sonicwall") ?? "", /not found/);
    assert.equal(calls.filter((c) => c.url.endsWith("index.json")).length, 2, `HTTP ${status}`);
  }
});

test("a refetched index that lists the moved file loads the vendor", async () => {
  const first = published();
  const second = published((i) => (i.seq = 8));
  let n = 0;
  const calls: string[] = [];
  const f = (async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    const path = url.slice(BASE.length);
    if (path === "v1/index.json") n++;
    const files = n === 1 ? first : second;
    // The first index's sonicwall file is gone by the time it is fetched.
    if (n === 1 && path.includes("sonicwall")) return new Response(null, { status: 400 });
    const b = files.get(path);
    return b ? new Response(new Uint8Array(b)) : new Response(null, { status: 404 });
  }) as typeof fetch;
  const d = ok(await syncPublishedData({ fetch: f, baseUrl: BASE, now: () => new Date("2026-12-16T01:00:00Z") }));
  assert.equal(d.index.seq, 8);
  assert.ok(d.vendors.has("sonicwall"));
  assert.equal(d.unverifiedVendors.size, 0);
});

test("a refetched index with an older seq fails the sync", async () => {
  let n = 0;
  const first = published();
  const older = published((i) => (i.seq = 6));
  const f = (async (input: RequestInfo | URL) => {
    const path = String(input).slice(BASE.length);
    if (path === "v1/index.json") n++;
    if (path.includes("sonicwall")) return new Response(null, { status: 404 });
    const b = (n === 1 ? first : older).get(path);
    return b ? new Response(new Uint8Array(b)) : new Response(null, { status: 404 });
  }) as typeof fetch;
  failed(await syncPublishedData({ fetch: f, baseUrl: BASE, now: () => new Date("2026-12-16T01:00:00Z") }), /seq 6 is older/);
});

test("a retry bypasses the browser cache, and a good second copy loads", async () => {
  const files = published();
  const bad = new Map(files);
  const s = [...files.keys()].find((p) => p.includes("sonicwall")) as string;
  bad.set(s, new Uint8Array((files.get(s) as Uint8Array).byteLength));
  const calls: Call[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    const path = url.slice(BASE.length);
    const first = calls.filter((c) => c.url === url).length === 1;
    const b = (first ? bad : files).get(path);
    return b ? new Response(new Uint8Array(b)) : new Response(null, { status: 404 });
  }) as typeof fetch;
  const d = ok(await syncPublishedData({ fetch: f, baseUrl: BASE, now: () => new Date("2026-12-16T01:00:00Z") }));
  assert.ok(d.vendors.has("sonicwall"));
  const tries = calls.filter((c) => c.url.includes("sonicwall"));
  assert.deepEqual(
    tries.map((c) => c.init?.cache),
    ["default", "reload"],
  );
});

test("a catalog vendor with no published file is unverified, never missing from the result", async () => {
  const files = published((_i, f, e) => {
    const c = e.find((x) => x.kind === "catalog") as Entry;
    const b = enc({ schema_version: "1.1", vendors: [{ slug: "cisco" }, { slug: "fortinet" }, { slug: "sonicwall" }] });
    f.delete(c.path);
    c.sha256 = sha(b);
    c.bytes = b.byteLength;
    c.path = `v1/catalog.${c.sha256.slice(0, 16)}.json`;
    f.set(c.path, b);
    // Cisco published only in a kind this page does not read yet.
    const h = "b".repeat(64);
    e.push({ kind: "vendor-part", name: "cisco", path: `v1/vendors/cisco.part-1.${h.slice(0, 16)}.json`, sha256: h, bytes: 10 });
  });
  const d = ok((await run(files)).r);
  assert.match(d.unverifiedVendors.get("cisco") ?? "", /no rules file is published/);
  assert.ok(!d.vendors.has("cisco"));
  assert.ok(d.vendors.has("fortinet") && d.vendors.has("sonicwall"));
});

test("data-contract shape checks: vendor name, CVE ids, and a single file's shape", async () => {
  const swap = (kind: string, name: string, body: unknown) =>
    published((_i, f, e) => {
      const s = e.find((x) => x.kind === kind && x.name === name) as Entry;
      const b = enc(body);
      f.delete(s.path);
      s.sha256 = sha(b);
      s.bytes = b.byteLength;
      s.path = `v1/${kind === "vendor" ? `vendors/${name}` : kind}.${s.sha256.slice(0, 16)}.json`;
      f.set(s.path, b);
    });
  let d = ok((await run(swap("vendor", "sonicwall", { schema_version: "1.0", vendor: "fortinet", cves: [] }))).r);
  assert.match(d.unverifiedVendors.get("sonicwall") ?? "", /vendor field does not match/);
  for (const cves of [[{ id: "CVE-24-1" }], [{}], ["CVE-2024-0002"]]) {
    d = ok((await run(swap("vendor", "sonicwall", { schema_version: "1.0", vendor: "sonicwall", cves }))).r);
    assert.match(d.unverifiedVendors.get("sonicwall") ?? "", /CVE id is missing or invalid/);
  }
  failed((await run(swap("catalog", "catalog", { schema_version: "1.0" }))).r, /catalog: no vendors list/);
  failed((await run(swap("signals", "signals", { schema_version: "1.0", rows: [] }))).r, /signals: no cves list/);
  failed((await run(swap("safe-versions", "safe-versions", { schema_version: "3.0", rows: [] }))).r, /safe-versions: schema_version 3\.0/);
});

test("an index whose data files add up to more than the page's MAX_TOTAL_BYTES fails before any data fetch", async () => {
  assert.ok(MAX_TOTAL_BYTES <= 32 * 1024 * 1024, "a tab holds every parsed file in memory");
  const files = published((_i, _f, e) => {
    for (let i = 0; i < 4; i++) {
      const h = (i + 1).toString(16).repeat(64);
      e.push({ kind: "vendor", name: `big${i}`, path: `v1/vendors/big${i}.${h.slice(0, 16)}.json`, sha256: h, bytes: MAX_DATA_BYTES });
    }
  });
  const { r, calls } = await run(files);
  failed(r, /add up to more than/);
  assert.equal(calls.length, 1);
});

test("outside a secure context (no crypto.subtle) the sync fails with a reason and fetches nothing", async () => {
  const real = globalThis.crypto;
  Object.defineProperty(globalThis, "crypto", { value: {}, configurable: true, writable: true });
  try {
    const { r, calls } = await run(published());
    failed(r, /HTTPS/);
    assert.equal(calls.length, 0);
  } finally {
    Object.defineProperty(globalThis, "crypto", { value: real, configurable: true, writable: true });
  }
});

test("the default base URL is the public bucket on the one CSP origin", () => {
  assert.equal(DEFAULT_BASE_URL, `${DATA_HOST}/storage/v1/object/public/published/`);
  assert.equal(new URL(DEFAULT_BASE_URL).origin, DATA_HOST);
});

test("a last ingest time more than 24 hours ahead loads with a warning", async () => {
  const files = published((i) => (i.status = { last_ingest_at: "2026-12-20T00:00:00Z", ingest_lag_minutes: 5 }));
  const d = ok((await run(files)).r);
  assert.match(d.warnings.join("\n"), /in the future/);
});

test("stale data loads with a warning", async () => {
  const files = published((i) => (i.status = { last_ingest_at: "2026-12-10T00:00:00Z", ingest_lag_minutes: 5 }));
  const d = ok((await run(files)).r);
  assert.match(d.warnings.join("\n"), /stale/);
});
