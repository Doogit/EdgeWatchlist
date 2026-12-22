// U7.3g PR 3b: the I/O step of the clearing-move check, expected behaviour. It runs the real sync, the real diff and
// the real series logic over a small published set built here and served by a fake fetch (D-72: nothing vendored).
// The module is loaded with a guard, so on the old source each test fails on an assertion.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { ClearingAck, Series } from "../clearing-series.ts";

const mod = await import("../clearing-check.ts").catch(() => null);
function m(): NonNullable<typeof mod> {
  assert.ok(mod, "scripts/clearing-check.ts exists");
  return mod;
}

const HOUR = 3600_000;
const DAY = 24 * HOUR;
const T0 = Date.parse("2026-12-10T12:00:00.000Z");
const BASE = "https://data.example/";
const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

// ---- the published set: vendor acme in one file with 60 CVEs, `cleared` of them with a lower fix version; vendor bolt in two parts.
const range = (hi: string) => ({ kind: "range", status: "affected", lo: "7.0.0", hi, hiInclusive: false, parser: "generic:range", raw: { version: "7.0.0", upper: hi } });
const cve = (n: number, product: string, clear: boolean) => ({
  id: `CVE-2026-${10000 + n}`,
  state: "published",
  entries: [{ product, default_status: "unaffected", platforms: [], rules: [range(clear ? "7.0.1" : "7.0.5")], has_unparsed: false, exact_only: false }],
});
const catalogVendor = (slug: string, hint = "e.g. 7.0.1") => ({
  slug,
  profile: "generic",
  products: [{ slug: `${slug}-gw`, version_pattern: "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}$", version_hint: hint }],
});
const VENDORS = ["acme", "bolt"].map((slug) => ({ vendor: { slug }, products: [{ slug: `${slug}-gw`, version_examples: ["7.0.2"] }] }));

interface Site {
  files: Map<string, Uint8Array>;
  calls: string[];
}
interface Change {
  rows?: { product: string; train: string; lowest_clear: string; lowest_clear_kind: string }[];
  hint?: string;
  rulesFormat?: string;
  ingestAt?: number;
  acmeCves?: unknown;
}
function publish(cleared: number, at: number, c: Change = {}): Site {
  const files = new Map<string, Uint8Array>();
  const entries: Record<string, unknown>[] = [];
  const add = (kind: string, name: string, stem: string, body: Record<string, unknown>, more = {}) => {
    const bytes = enc({ schema_version: "1.0", ...body });
    const path = `v1/${stem}.${sha(bytes).slice(0, 16)}.json`;
    files.set(path, bytes);
    entries.push({ kind, name, path, sha256: sha(bytes), bytes: bytes.byteLength, ...more });
  };
  add("catalog", "catalog", "catalog", { vendors: VENDORS.map((v) => catalogVendor(v.vendor.slug, c.hint)) });
  add("signals", "signals", "signals", { cves: [] });
  add("safe-versions", "safe-versions", "safe-versions", { rows: c.rows ?? [] });
  add("vendor", "acme", "vendors/acme", { vendor: "acme", cves: c.acmeCves ?? Array.from({ length: 60 }, (_, i) => cve(i, "acme-gw", i < cleared)), unmapped_products: [] });
  for (const n of [1, 2]) {
    const body = { vendor: "bolt", part: { n, of: 2 }, cves: [cve(500 + n, "bolt-gw", false)], unmapped_products: [] };
    add("vendor-part", `bolt.p${n}`, `vendor-parts/bolt.p${n}`, body, { vendor: "bolt", part: n, parts: 2 });
  }
  const when = new Date(at).toISOString();
  files.set(
    "v1/index.json",
    enc({
      schema_version: "1.1",
      generated_at: when,
      seq: Math.floor((at - T0) / 1000) + 1,
      rules_format: c.rulesFormat ?? "1.0.0",
      latest_cli_version: "0.1.0",
      coverage: { since: "2020-01-01", plus_kev: true },
      status: { last_ingest_at: new Date(c.ingestAt ?? at).toISOString(), ingest_lag_minutes: 1 },
      attribution: "test",
      files: entries,
    }),
  );
  return { files, calls: [] };
}
const serve = (s: Site): typeof fetch => async (url) => {
  const path = String(url).slice(BASE.length);
  s.calls.push(path);
  const bytes = s.files.get(path);
  return bytes ? new Response(new Uint8Array(bytes)) : new Response("", { status: 404 });
};

async function inDir(body: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "clearing-check-"));
  try {
    await body(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
async function run(dir: string, site: Site, at: number, acks: ClearingAck[] = [], over: Record<string, unknown> = {}) {
  const log: string[] = [];
  const out = await m().runClearingCheck(
    { dir, baseUrl: BASE, fetch: serve(site), now: () => new Date(at), log: (l) => log.push(l), vendors: VENDORS, ...over },
    acks,
  );
  return { ...out, log };
}
const series = (dir: string): Series => JSON.parse(readFileSync(join(dir, "series.json"), "utf8"));
const listing = (dir: string) => (readdirSync(dir, { recursive: true }) as string[]).map((p) => p.replaceAll("\\", "/")).sort();
const contents = (dir: string) => listing(dir).filter((p) => p.endsWith(".json")).map((p) => `${p} ${sha(readFileSync(join(dir, p)))}`);
// A series that is 6 days old at AGED, with its first state as both baselines.
const AGED = T0 + 6 * DAY;
const aged = (dir: string) => run(dir, publish(0, T0), T0);

test("U7.3g first run: a new series starts, every file is kept, and only the baseline rule fails", async () => {
  await inDir(async (dir) => {
    const site = publish(0, T0);
    const r = await run(dir, site, T0);
    assert.equal(r.fails.length, 1);
    assert.match(r.fails[0], /^clearing-moves-baseline: there is no stored series .*until 2026-12-16T12:00:00\.000Z$/);
    assert.equal(series(dir).entries.length, 1);
    for (const p of site.files.keys()) if (p !== "v1/index.json") assert.ok(existsSync(join(dir, p)), p);
    // The next run finds the series; it is still young, so the rule still fails.
    const next = await run(dir, publish(0, T0 + 4 * HOUR), T0 + 4 * HOUR);
    assert.equal(next.fails.length, 1);
    assert.match(next.fails[0], /^clearing-moves-baseline: the baseline is under 6 days old/);
    assert.equal(series(dir).entries.length, 2);
  });
});

test("U7.3g unchanged data on an aged series passes with no line, and downloads the index only", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    const site = publish(0, AGED);
    const r = await run(dir, site, AGED);
    assert.deepEqual([r.fails, r.warns, r.notes], [[], [], []]);
    assert.deepEqual(site.calls, ["v1/index.json"]);
    assert.equal(series(dir).entries.length, 2);
  });
});

test("U7.3g a drop of 11 fails, prints its whole move list, and fails again on the next run", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    for (const at of [AGED, AGED + 4 * HOUR]) {
      const r = await run(dir, publish(11, at), at);
      assert.equal(r.fails.length, 1);
      assert.match(r.fails[0], /^clearing-moves: sudden drop: 11 clearing moves over the limit of 10 /);
      const hash = r.fails[0].slice(-64);
      assert.ok(r.log.some((l) => l.includes(`move list ${hash}`)));
      assert.equal(r.log.filter((l) => l.startsWith("move {")).length, 11);
      assert.equal(series(dir).entries.length, 1);
      assert.equal(series(dir).reports[0].hash, hash);
    }
  });
});

test("U7.3g the same drop passes once its list is acked, and the live state is stored", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    const failed = await run(dir, publish(11, AGED), AGED);
    const [report] = series(dir).reports;
    assert.ok(failed.fails[0].endsWith(report.hash));
    const ack: ClearingAck = { rule: "clearing-moves", baseline: report.baseline, moves_hash: report.hash, since: "2026-12-16", until: "2026-12-30", reason: "planned" };
    const at = AGED + 4 * HOUR;
    const live = publish(11, at);
    const r = await run(dir, live, at, [ack]);
    assert.deepEqual(r.fails, []);
    assert.match(r.warns[0], /sudden drop: 11 clearing moves acknowledged/);
    for (const p of live.files.keys()) if (p !== "v1/index.json") assert.ok(existsSync(join(dir, p)), p);
    // The accepted state is the next baseline.
    assert.deepEqual((await run(dir, publish(11, at + HOUR), at + HOUR, [ack])).fails, []);
  });
});

test("U7.3g only changed files are downloaded, and files that no kept state names are removed", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    const old = listing(dir).filter((p) => p.startsWith("v1/vendors/"));
    // One hour past the window: the first state leaves the series once the live one is accepted.
    const site = publish(5, AGED + HOUR);
    const r = await run(dir, site, AGED + HOUR);
    assert.deepEqual(r.fails, []);
    assert.match(r.notes[0], /sudden drop: 5 clearing moves within the limit of 10 /);
    assert.equal(site.calls.length, 2);
    assert.match(site.calls[1], /^v1\/vendors\/acme\./);
    const now = listing(dir);
    assert.deepEqual(now.filter((p) => p.startsWith("v1/vendors/")), [site.calls[1]]);
    assert.ok(!now.includes(old[0]));
    assert.equal(now.filter((p) => p.startsWith("index/")).length, 1);
    assert.equal(now.filter((p) => p.startsWith("v1/vendor-parts/")).length, 2);
  });
});

test("U7.3g a missing, changed or broken stored file starts a new series under the baseline rule, never a pass", async () => {
  const damage: [string, (dir: string) => void, RegExp][] = [
    ["vendor file missing", (d) => unlinkSync(join(d, listing(d).find((p) => p.startsWith("v1/vendors/acme")) as string)), /a stored baseline file is missing or changed/],
    ["part file changed", (d) => writeFileSync(join(d, listing(d).find((p) => p.startsWith("v1/vendor-parts/bolt.p2")) as string), "{}"), /a stored baseline file is missing or changed/],
    ["index changed", (d) => writeFileSync(join(d, listing(d).find((p) => p.startsWith("index/") && p.endsWith(".json")) as string), "{}"), /a stored index is missing or changed/],
    ["series not JSON", (d) => writeFileSync(join(d, "series.json"), "{"), /the stored series is broken \(not JSON\)/],
    ["series missing", (d) => unlinkSync(join(d, "series.json")), /there is no stored series/],
  ];
  for (const [name, hit, why] of damage) {
    await inDir(async (dir) => {
      await aged(dir);
      hit(dir);
      const r = await run(dir, publish(11, AGED), AGED);
      assert.equal(r.fails.length, 1, name);
      assert.match(r.fails[0], /^clearing-moves-baseline: /, name);
      assert.match(r.fails[0], why, name);
      assert.equal(series(dir).started_at, new Date(AGED).toISOString(), name);
      // The new series is whole: the next run reads it.
      assert.match((await run(dir, publish(11, AGED + HOUR), AGED + HOUR)).fails[0], /the baseline is under 6 days old/, name);
    });
  }
});

test("U7.3g a live file that cannot be read fails, and nothing stored changes", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    const before = contents(dir);
    for (const [name, change] of [
      ["missing", (s: Site, p: string) => s.files.delete(p)],
      ["wrong bytes", (s: Site, p: string) => s.files.set(p, enc({}))],
    ] as const) {
      const site = publish(5, AGED);
      change(site, [...site.files.keys()].find((p) => p.startsWith("v1/vendors/acme")) as string);
      const r = await run(dir, site, AGED);
      assert.equal(r.fails.length, 1, name);
      assert.match(r.fails[0], /^clearing-moves: the live data was not read, so no move was counted: /, name);
      assert.deepEqual(contents(dir), before, name);
    }
  });
  // With no stored series either, both rules fail and no series starts from data that was not read.
  await inDir(async (dir) => {
    const r = await run(dir, { files: new Map(), calls: [] }, T0);
    assert.deepEqual(r.fails.map((f) => f.split(":")[0]), ["clearing-moves", "clearing-moves-baseline"]);
    assert.deepEqual(listing(dir), []);
  });
});

test("U7.3g a diff over its cap fails and the live state is not accepted", async () => {
  const limits = { maxMs: 1e-9, maxRssBytes: 8 * 1024 ** 3 };
  await inDir(async (dir) => {
    await aged(dir);
    const r = await run(dir, publish(0, AGED), AGED, [], { limits });
    assert.match(r.fails[0], /^clearing-moves: sudden drop not measured: /);
    assert.equal(series(dir).entries.length, 1);
  });
  await inDir(async (dir) => {
    const r = await run(dir, publish(0, T0), T0, [], { limits });
    assert.match(r.fails[0], /^clearing-moves: the live data could not be compared: /);
    assert.match(r.fails[1], /^clearing-moves-baseline: .*no new series could start$/);
    assert.equal(existsSync(join(dir, "series.json")), false);
  });
});

test("U7.3g the slow drop is counted against the oldest state: 10 moves a run pass one by one and fail together", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    // Also on a young series: the baseline line does not hide a slow drop.
    for (let i = 1; i <= 6; i++) {
      const at = T0 + i * 4 * HOUR;
      const r = await run(dir, publish(i * 10, at), at);
      const slow = r.fails.filter((f) => f.startsWith("clearing-moves: "));
      assert.equal(r.fails.filter((f) => f.startsWith("clearing-moves-baseline: ")).length, 1, `run ${i}`);
      assert.ok(r.notes.some((l) => /sudden drop: 10 clearing moves within the limit of 10 /.test(l)), `run ${i}`);
      if (i < 6) assert.deepEqual(slow, [], `run ${i}`);
      else {
        assert.match(slow[0] ?? "", /^clearing-moves: slow drop: 60 clearing moves over the limit of 50 against baseline [0-9a-f]{64} of 2026-12-10T12:00:00\.000Z/);
        assert.equal(r.log.filter((l) => l.startsWith("move {")).length, 60);
      }
      assert.equal(series(dir).entries.length, i + 1, "the sudden drop passed, so the state is accepted");
    }
  });
});

test("U7.3g a stored vendor file that matches its hashes but cannot be loaded starts a new series, it is not skipped", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    const old = series(dir).entries[0].index_sha256;
    const index = JSON.parse(readFileSync(join(dir, "index", `${old}.json`), "utf8"));
    const bytes = enc("not a vendor file");
    const f = index.files.find((x: { name: string }) => x.name === "acme");
    Object.assign(f, { path: `v1/vendors/acme.${sha(bytes).slice(0, 16)}.json`, sha256: sha(bytes), bytes: bytes.byteLength });
    writeFileSync(join(dir, f.path), bytes);
    writeFileSync(join(dir, "index", `${sha(enc(index))}.json`), enc(index));
    writeFileSync(join(dir, "series.json"), readFileSync(join(dir, "series.json"), "utf8").replaceAll(old, sha(enc(index))));
    const r = await run(dir, publish(0, AGED), AGED);
    assert.equal(r.fails.length, 1);
    assert.match(r.fails[0], /^clearing-moves-baseline: a stored baseline could not be read \(vendor acme: /);
    assert.equal(series(dir).entries.length, 1);
  });
});

test("U7.3g stale data, a rules_format this check does not read and a broken vendor file fail and change nothing stored", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    const before = contents(dir);
    for (const [change, why] of [
      [{ ingestAt: AGED - 25 * HOUR }, /data is stale/],
      [{ rulesFormat: "2.0.0" }, /its rules_format is not one this check reads/],
      [{ acmeCves: "none" }, /vendor acme: /],
    ] as [Change, RegExp][]) {
      const r = await run(dir, publish(0, AGED, change), AGED);
      assert.equal(r.fails.length, 1, String(why));
      assert.match(r.fails[0], /^clearing-moves: the live data was not read, so no move was counted: /);
      assert.match(r.fails[0], why);
      assert.deepEqual(contents(dir), before, String(why));
    }
  });
});

test("U7.3g a stored state that is whole but cannot be read starts a new series", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    const s = series(dir);
    const old = readFileSync(join(dir, "index", `${s.entries[0].index_sha256}.json`), "utf8");
    const next = old.replace(/("rules_format": ?)"1\.0\.0"/, '$1"2.0.0"');
    assert.notEqual(next, old);
    s.entries[0].index_sha256 = sha(new TextEncoder().encode(next));
    writeFileSync(join(dir, "index", `${s.entries[0].index_sha256}.json`), next);
    writeFileSync(join(dir, "series.json"), JSON.stringify(s));
    const r = await run(dir, publish(0, AGED), AGED);
    assert.equal(r.fails.length, 1);
    assert.match(r.fails[0], /^clearing-moves-baseline: a stored baseline could not be read \(its rules_format /);
    assert.equal(series(dir).started_at, new Date(AGED).toISOString());
  });
});

test("U7.3g safe-version rows are compared, and fetched text in a move line cannot form a runner command", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    const bad = "##[stop-commands]quiet-token";
    const rows = Array.from({ length: 11 }, (_, i) => ({ product: "acme-gw", train: `t${i}`, lowest_clear: bad, lowest_clear_kind: "first_fixed" }));
    const r = await run(dir, publish(0, AGED, { rows }), AGED);
    assert.match(r.fails[0] ?? "", /sudden drop: 11 clearing moves over the limit of 10 /);
    const moves = r.log.filter((l) => l.startsWith("move {"));
    assert.equal(moves.length, 11);
    // The runner takes "##[name]" anywhere in a line. Escaped, the line is still the same JSON.
    assert.deepEqual(r.log.filter((l) => l.includes("##[")), []);
    assert.equal(JSON.parse(moves[0].slice(5)).to, `first_fixed ${bad}`);
  });
});

test("U7.3g the version examples reach the diff: a new version hint alone is no move", async () => {
  await inDir(async (dir) => {
    await aged(dir);
    assert.deepEqual((await run(dir, publish(0, AGED, { hint: "as shown by the device" }), AGED)).fails, []);
  });
});

test("U7.3g downloads stop: no request starts after 4 minutes, and one request ends after 30 seconds", async (t) => {
  await inDir(async (dir) => {
    const site = publish(0, T0);
    let clock = 0;
    const now = t.mock.method(performance, "now", () => clock);
    const slow: typeof fetch = async (url, init) => {
      const r = await serve(site)(url, init);
      clock += 4 * 60_000 + 1;
      return r;
    };
    const r = await run(dir, site, T0, [], { fetch: slow });
    now.mock.restore();
    assert.match(r.fails[0], /^clearing-moves: the live data was not read/);
    assert.deepEqual(site.calls, ["v1/index.json"]);
  });
  await inDir(async (dir) => {
    const waits: unknown[] = [];
    const timer = t.mock.method(globalThis, "setTimeout", ((f: () => void, ms: number) => {
      waits.push(ms);
      queueMicrotask(f);
      return 0;
    }) as unknown as typeof setTimeout);
    const r = await run(dir, publish(0, T0), T0, [], { fetch: () => new Promise(() => {}) });
    timer.mock.restore();
    assert.match(r.fails[0], /timed out after 30 s/);
    assert.ok(waits.length > 0 && waits.every((w) => w === 30_000), String(waits));
  });
});

test("U7.3g a series that cannot be saved is one more FAIL, and the computed lines stay", async () => {
  const threw = (e: unknown) => ({ fails: [`the check threw: ${e}`] });
  await inDir(async (dir) => {
    mkdirSync(join(dir, "series.json.new")); // the write of the new series fails
    const first = await run(dir, publish(0, T0), T0).catch(threw);
    assert.match(first.fails[0], /^clearing-moves-baseline: there is no stored series/);
    assert.match(first.fails[1] ?? "", /^clearing-moves: the series was not saved: /);
  });
  await inDir(async (dir) => {
    await aged(dir);
    mkdirSync(join(dir, "series.json.new"));
    const r = await run(dir, publish(11, AGED), AGED).catch(threw);
    assert.match(r.fails[0], /sudden drop: 11 clearing moves over the limit of 10 /);
    assert.match(r.fails[1] ?? "", /^clearing-moves: the series was not saved: /);
  });
});

test("U7.3g the caps are the panel's, and the version examples come from the catalog files", () => {
  assert.deepEqual(m().CLEARING_LIMITS, { maxMs: 600_000, maxRssBytes: 2 * 1024 ** 3 });
  assert.deepEqual(m().versionExamples([...VENDORS, { vendor: { slug: "cog" }, products: [{ slug: "cog-gw" }] }]), {
    "acme/acme-gw": ["7.0.2"],
    "bolt/bolt-gw": ["7.0.2"],
    "cog/cog-gw": [],
  });
});
