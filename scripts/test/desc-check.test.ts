// U2.16 step 2 desc-check, the run (red first): published files through CLI sync() and a fresh memoryStore(), the
// cvelistV5 fetch, the run deadline, the C2 override check and the weekly.yml job. Build spec: the U2.16 step 2 plan, as
// amended by the 2026-12-18 rebuild panel (items 1-3). Every world is built here in code; nothing is vendored.
// Limits owned by the reused modules are tested there: published file and total caps, a path listed twice, sha256 and
// index checks in packages/cli/test/sync.test.ts; record caps and parsing in desc-check-eval.test.ts.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { parse as parseYaml } from "yaml";
import { DEFAULT_BASE_URL } from "../../packages/cli/src/sync.ts";
import { DESC_ACKS } from "../desc-check-acks.ts";
import type { CatalogVendor, DescAck } from "../desc-check-eval.ts";
import {
  CVELIST_BASE,
  checkOverrides,
  cvelistUrl,
  FETCH_CAP,
  FETCH_CONCURRENCY,
  gitLogArgs,
  MAX_FETCH_FAILURES,
  MAX_RECORD_BYTES,
  OVERRIDE_PARSER,
  RUN_DEADLINE_MS,
  type RunDeps,
  readCatalogs,
  runDescCheck,
} from "../desc-check.ts";

// ---------- builders: valid defaults, each test sets only what it uses ----------
type Obj = Record<string, unknown>;
const NOW = new Date("2026-12-17T01:00:00Z");
const GENERATED_AT = "2026-12-16T23:07:01.954Z";
const DATE = "2024-05-01T10:00:00.000Z";
const UPDATED = "2024-06-01T00:00:00Z";
const INDEX_URL = `${DEFAULT_BASE_URL}v1/index.json`;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const idOf = (url: string) => (url.startsWith(CVELIST_BASE) ? /\/(CVE-\d{4}-\d+)\.json$/.exec(url)?.[1] : undefined);
const ids = (n: number) => Array.from({ length: n }, (_, i) => `CVE-2024-${10001 + i}`);
const FORTI = ids(10);
const PF = "CVE-2025-34172";
// A record whose description names 7.2.0 through 7.2.8; `upTo` below 7.2.8 makes the pair flag 7.2.8.
const record = (id: string, o: { upTo?: string; state?: string } = {}) =>
  JSON.stringify({
    cveMetadata: { cveId: id, state: o.state ?? "PUBLISHED" },
    containers: {
      cna: {
        providerMetadata: { dateUpdated: DATE },
        descriptions: [{ lang: "en", value: "Fortinet FortiOS version 7.2.0 through 7.2.8 allows a remote attacker in." }],
        affected: [{ product: "FortiOS", versions: [{ version: "7.2.0", lessThanOrEqual: o.upTo ?? "7.2.8", status: "affected" }] }],
      },
    },
  });
const prod = (slug: string, alias: string) => ({ slug, version_pattern: "^\\d+\\.\\d+\\.\\d+$", aliases: [{ source: "cna", product: alias }] });
const catalogs = (overrides: Array<{ cve_id: string; products: string[] }> = []): CatalogVendor[] => [
  { vendor: { slug: "fortinet" }, products: [prod("fortios", "FortiOS")], unverified_overrides: overrides },
  { vendor: { slug: "qnap" }, products: [prod("qts", "QTS")] },
  { vendor: { slug: "pfsense" }, products: [prod("pfsense-ce", "pfSense CE")] },
];
const OVR = { kind: "range", status: "unknown", parser: OVERRIDE_PARSER };
const pcve = (id: string, products = ["fortios"], rules: Obj[] = []): Obj => ({ id, state: "published", updated_at: UPDATED, entries: products.map((product) => ({ product, rules })) });
const vendorFile = (vendor: string, cves: unknown[], extra: Obj = {}) => JSON.stringify({ schema_version: "1.1", vendor, generated_at: GENERATED_AT, ...extra, cves });
const DEFAULT_VENDORS = () => ({ fortinet: vendorFile("fortinet", FORTI.map((id) => pcve(id))), pfsense: vendorFile("pfsense", [pcve(PF, ["pfsense-ce"])]) });
const SINGLES = { catalog: '{"schema_version":"1.0","vendors":[]}', signals: '{"schema_version":"1.0","cves":[]}', "safe-versions": '{"schema_version":"1.0","rows":[]}' };

type Serve = string | number | ((attempt: number) => Response);
interface WorldOpts {
  vendors?: Record<string, string>;
  parts?: Record<string, string[]>;
  singles?: Record<string, string>;
  records?: Record<string, Serve>;
  lastIngest?: string;
  rulesFormat?: string;
  indexStatus?: number;
  dropPath?: RegExp; // index entries left out after hashing
  tamper?: RegExp; // published paths served with other bytes than the index's sha256
  catalogs?: CatalogVendor[];
  acks?: readonly unknown[];
  wrap?: (f: RunDeps["fetch"]) => RunDeps["fetch"];
  deps?: Partial<RunDeps>;
}
function makeWorld(o: WorldOpts = {}) {
  const served = new Map<string, string>();
  const entry = (kind: string, name: string, stem: string, body: string, extra: Obj = {}) => {
    const path = `v1/${stem}.${sha(body).slice(0, 16)}.json`;
    served.set(path, body);
    return { kind, name, path, sha256: sha(body), bytes: Buffer.byteLength(body), ...extra };
  };
  const files = [
    ...Object.entries(o.singles ?? SINGLES).map(([k, b]) => entry(k, k, k, b)),
    ...Object.entries(o.vendors ?? DEFAULT_VENDORS()).map(([v, b]) => entry("vendor", v, `vendors/${v}`, b)),
    ...Object.entries(o.parts ?? {}).flatMap(([v, l]) =>
      l.map((b, i) => entry("vendor-part", `${v}.p${i + 1}`, `vendor-parts/${v}.p${i + 1}`, b, { vendor: v, part: i + 1, parts: l.length })),
    ),
  ].filter((f) => !o.dropPath?.test(f.path));
  const index = JSON.stringify({
    schema_version: "1.1",
    generated_at: GENERATED_AT,
    seq: 1,
    rules_format: o.rulesFormat ?? "1.0.0",
    latest_cli_version: "0.1.0",
    coverage: { since: "2024-01-01", plus_kev: true },
    status: { last_ingest_at: o.lastIngest ?? "2026-12-16T23:00:04.473Z", ingest_lag_minutes: 0 },
    attribution: "CVE data from the CVE Program.",
    files,
  });
  const calls: string[] = [];
  const tries = new Map<string, number>();
  const fetch: RunDeps["fetch"] = async (url) => {
    calls.push(url);
    if (url === INDEX_URL) return new Response(index, { status: o.indexStatus ?? 200 });
    const id = idOf(url);
    if (id) {
      tries.set(id, (tries.get(id) ?? 0) + 1);
      const s = o.records?.[id] ?? record(id);
      return typeof s === "number" ? new Response("err", { status: s }) : typeof s === "string" ? new Response(s) : s(tries.get(id) ?? 1);
    }
    const path = url.slice(DEFAULT_BASE_URL.length);
    const body = served.get(path);
    if (body === undefined) return new Response("not found", { status: 404 });
    return new Response(o.tamper?.test(path) ? body.replace("CVE-2024", "CVE-2023") : body);
  };
  const deps: RunDeps = { fetch: o.wrap ? o.wrap(fetch) : fetch, gitLastChange: () => null, now: () => NOW, catalogs: o.catalogs ?? catalogs(), acks: o.acks ?? [], ...o.deps };
  return { deps, calls, fetched: () => [...tries.keys()] };
}
const run = (o: WorldOpts = {}) => runDescCheck(makeWorld(o).deps);
const text = (r: { lines: string[]; summary: string }) => `${r.lines.join("\n")}\n${r.summary}`;
const outcomes = (r: { results: Array<{ cve: string; result: string; reason?: string }> }, id: string) => r.results.filter((x) => x.cve === id).map((x) => [x.result, x.reason ?? null]);
const ack = (cve: string): DescAck => ({ cve, product: "fortios", reason: "description typo", cna_date: DATE, note: "ack note text r4" });
// A fetch that never answers and rejects only on abort; the ref'd interval keeps Node from ending the test as pending.
const neverAnswers = (init: RequestInit): Promise<Response> =>
  new Promise<Response>((_, reject) => {
    const hold = setInterval(() => {}, 1000);
    init.signal?.addEventListener("abort", () => {
      clearInterval(hold);
      reject(init.signal?.reason);
    });
  });

// ---------- the whole run ----------
test("(+) run: clean, override, acked and no_parser pairs pass with exit 0; the flag line has the fixed format", async () => {
  const vendors = { ...DEFAULT_VENDORS(), fortinet: vendorFile("fortinet", FORTI.map((id, i) => pcve(id, ["fortios"], i === 1 ? [OVR] : []))) };
  const o: WorldOpts = { vendors, catalogs: catalogs([{ cve_id: FORTI[1], products: ["fortios"] }]), records: { [FORTI[2]]: record(FORTI[2], { upTo: "7.2.4" }) } };
  const w = makeWorld({ ...o, acks: [ack(FORTI[2])] });
  const r = await runDescCheck(w.deps);
  assert.equal(r.exitCode, 0, text(r));
  assert.ok(r.summary.includes("**Passed.**"), r.summary);
  const count = (res: string) => r.results.filter((x) => x.result === res).length;
  assert.deepEqual([count("clean"), count("override"), count("acked"), r.results.length], [8, 1, 1, 11]);
  assert.deepEqual(outcomes(r, PF), [["not_covered", "no_parser"]]);
  assert.ok(!w.fetched().includes(PF), "a vendor with no parser fetches nothing");
  assert.ok(r.overrides.every((x) => x.status === "ok") && r.overrides.length === 1);
  const flagged = await run(o);
  assert.deepEqual(flagged.failures, ["flag"]);
  assert.ok(flagged.lines.includes(`flag ${FORTI[2]} fortinet/fortios 7.2.8 src=cvelistV5@${DATE} published@${UPDATED}`), text(flagged));
});

test("(+) run: a vendor-part set is read whole; duplicate CVEs merge; qnap and shared CVEs fetch once", async () => {
  const part = (n: number, l: string[]) => vendorFile("fortinet", l.map((id) => pcve(id)), { part: { n, of: 2 } });
  const r = await run({ vendors: { pfsense: DEFAULT_VENDORS().pfsense }, parts: { fortinet: [part(1, FORTI.slice(0, 5)), part(2, FORTI.slice(5))] } });
  assert.equal(r.exitCode, 0, text(r));
  assert.equal(r.results.filter((x) => x.result === "clean").length, 10);
  // Copy 1 has no patterned product; copy 2 carries fortios — dropping the merge loses the pair.
  const twice = await run({ vendors: { fortinet: vendorFile("fortinet", [pcve(FORTI[0], []), pcve(FORTI[0], ["fortios"])]) } });
  assert.deepEqual(outcomes(twice, FORTI[0]), [["clean", null]]);
  // qnap is in PARSER_VENDORS and a CVE shared with fortinet is fetched once across both vendors.
  const qRec = JSON.stringify({
    cveMetadata: { cveId: FORTI[0], state: "PUBLISHED" },
    containers: {
      cna: {
        providerMetadata: { dateUpdated: DATE },
        descriptions: [{ lang: "en", value: "FortiOS 7.2.0 and QNAP QTS 5.1.0 allow access." }],
        affected: [
          { product: "FortiOS", versions: [{ version: "7.2.0", status: "affected" }] },
          { product: "QTS", versions: [{ version: "5.1.0", status: "affected" }] },
        ],
      },
    },
  });
  let fetches = 0;
  const w = makeWorld({
    vendors: { fortinet: vendorFile("fortinet", [pcve(FORTI[0])]), qnap: vendorFile("qnap", [pcve(FORTI[0], ["qts"])]) },
    records: { [FORTI[0]]: () => { fetches++; return new Response(qRec); } },
  });
  const shared = await runDescCheck(w.deps);
  assert.equal(shared.exitCode, 0, text(shared));
  assert.equal(fetches, 1, "shared CVE fetched once");
  assert.deepEqual(outcomes(shared, FORTI[0]), [["clean", null], ["clean", null]]);
});

test("(-) published: a sync failure, a sha256 mismatch (sync exits 0), an out-of-sync vendor, stale data and a bad catalog file fail before any record", async () => {
  const cases: Array<[string, WorldOpts]> = [
    ["index 500", { indexStatus: 500 }],
    ["sha256 mismatch", { tamper: /^v1\/vendors\/fortinet\./ }],
    ["part set incomplete", { parts: { qnap: [vendorFile("qnap", [], { part: { n: 1, of: 2 } }), "{}"] }, dropPath: /qnap\.p2/ }],
    ["stale index", { lastIngest: "2026-12-15T00:00:00.000Z" }],
    ["bad catalog file", { singles: { ...SINGLES, catalog: "{}" } }],
  ];
  for (const [name, o] of cases) {
    const w = makeWorld(o);
    const r = await runDescCheck(w.deps);
    assert.deepEqual([r.exitCode, r.failures, r.results, w.fetched()], [1, ["published"], [], []], `${name}\n${text(r)}`);
    assert.ok(r.lines.some((l) => l.startsWith("sync: ")), `${name}: the sync message is printed`);
    assert.ok(r.summary.includes("- `published`: "), name);
  }
});

test("(-) published: a malformed entry, a non-CVE id or a vendor that is not a plain slug fails, and never reaches a line or the table", async () => {
  const odd = "forti--net";
  const cases: Array<[string, WorldOpts]> = [
    ["malformed entry", { vendors: { fortinet: vendorFile("fortinet", [pcve(FORTI[0]), { ...pcve(FORTI[1]), entries: [{ product: 7, rules: [] }] }]) } }],
    ["missing entries", { vendors: { fortinet: vendorFile("fortinet", [{ id: FORTI[0], state: "published" }]) } }],
    ["non-object rule", { vendors: { fortinet: vendorFile("fortinet", [pcve(FORTI[0], ["fortios"], [7 as never])]) } }],
    ["unknown state", { vendors: { fortinet: vendorFile("fortinet", [{ ...pcve(FORTI[0]), state: "bogus" }]) } }],
    ["future rules_format", { rulesFormat: "2.0.0" }],
    ["non-CVE id", { vendors: { fortinet: vendorFile("fortinet", [pcve("CVE-24-1")]) } }],
    ["not a slug", { vendors: { [odd]: vendorFile(odd, [pcve(FORTI[0])]) }, catalogs: [{ vendor: { slug: odd }, products: [prod("fortios", "FortiOS")] }] }],
  ];
  for (const [name, o] of cases) {
    const w = makeWorld(o);
    const r = await runDescCheck(w.deps);
    assert.deepEqual([r.exitCode, r.failures, r.results, w.fetched()], [1, ["published"], [], []], `${name}\n${text(r)}`);
    assert.ok(!text(r).includes("CVE-24-1") && !r.summary.includes(`| ${odd}`), name);
  }
  // Control characters in a sync fetch error are sanitised on sync: lines.
  const ctrl = await run({ wrap: () => () => Promise.reject(new Error("boom\n\x1b[31m::error::forged")) });
  assert.deepEqual(ctrl.failures, ["published"]);
  assert.ok(ctrl.lines.some((l) => l.startsWith("sync: ")) && ctrl.lines.every((l) => ![...l].some((ch) => ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f)));
});

test("(-) published bounds: capped problems and capped non-parser pairs fail closed", async () => {
  // L2-2: thousands of malformed CVEs cap problems instead of growing unboundedly.
  const badCves = Array.from({ length: 500 }, (_, i) => ({ id: `CVE-2024-${10000 + i}` }));
  const rProb = await run({ vendors: { fortinet: vendorFile("fortinet", badCves) } });
  assert.deepEqual(rProb.failures, ["published"]);
  assert.ok(rProb.lines.filter((l) => l.startsWith("published file problem:")).length <= 25, "problems capped");
  // L2-3: huge non-parser vendor fails closed as `published` with empty results before exhausting heap.
  const manyProds = Array.from({ length: 20 }, (_, i) => prod(`p${i}`, `P${i}`));
  const pSlugs = manyProds.map((p) => p.slug);
  const bigNonParser = vendorFile("pfsense", Array.from({ length: 3000 }, (_, i) => pcve(`CVE-2024-${10000 + i}`, pSlugs)));
  const rCap = await run({ vendors: { pfsense: bigNonParser }, catalogs: [{ vendor: { slug: "pfsense" }, products: manyProds }] });
  assert.deepEqual([rCap.exitCode, rCap.failures, rCap.results], [1, ["published"], []]);
});

// ---------- cvelistV5 records ----------
test("(-) records: a 404, a 503 twice, bad JSON, a REJECTED record or another CVE's record is not_covered: fetch; five pass", async () => {
  const bad: Record<string, Serve> = { [FORTI[0]]: 404, [FORTI[1]]: 503, [FORTI[2]]: "{ not json", [FORTI[3]]: record(FORTI[3], { state: "REJECTED" }), [FORTI[4]]: record("CVE-2099-0001") };
  const r = await run({ records: bad });
  assert.equal(r.exitCode, 0, text(r));
  for (const id of Object.keys(bad)) {
    assert.deepEqual(outcomes(r, id), [["not_covered", "fetch"]], id);
    assert.ok(r.lines.some((l) => l.startsWith(`not_covered:fetch ${id} fortinet/fortios - src=cvelistV5@`)), id);
  }
});

test("(-) records: a failure past MAX_FETCH_FAILURES fails the run and stops fetching", async () => {
  const many = ids(40);
  const w = makeWorld({ vendors: { fortinet: vendorFile("fortinet", many.map((id) => pcve(id))) }, records: Object.fromEntries(many.map((id) => [id, 404])) });
  const r = await runDescCheck(w.deps);
  assert.deepEqual([r.exitCode, r.failures], [1, ["cvelist-fetch"]]);
  assert.ok(w.fetched().length <= MAX_FETCH_FAILURES + FETCH_CONCURRENCY, `asked for ${w.fetched().length}`);
  assert.equal(r.results.length, 40, "every pair is accounted for");
});

test("(+) records: a failed fetch is retried once", async () => {
  const r = await run({ records: { [FORTI[0]]: (n) => (n === 1 ? new Response("busy", { status: 503 }) : new Response(record(FORTI[0]))) } });
  assert.deepEqual(outcomes(r, FORTI[0]), [["clean", null]]);
});

test("(-) records: more than FETCH_CAP records to fetch fails before any fetch", async () => {
  const w = makeWorld({ vendors: { fortinet: vendorFile("fortinet", ids(FETCH_CAP + 1).map((id) => pcve(id))) } });
  const r = await runDescCheck(w.deps);
  assert.deepEqual([r.exitCode, r.failures, w.fetched()], [1, ["fetch-cap"], []]);
});

test("(-) records: a body with no Content-Length is read only up to MAX_RECORD_BYTES, then not_covered: fetch", async () => {
  const CHUNK = 64 * 1024;
  let pulled = 0;
  const endless = () =>
    new Response(
      new ReadableStream<Uint8Array>({
        pull(c) {
          pulled += CHUNK;
          if (pulled > 64 * 1024 * 1024) c.close();
          else c.enqueue(new Uint8Array(CHUNK).fill(0x20));
        },
      }),
    );
  const r = await run({ records: { [FORTI[0]]: endless } });
  assert.deepEqual(outcomes(r, FORTI[0]), [["not_covered", "fetch"]]);
  assert.ok(pulled <= MAX_RECORD_BYTES + 4 * CHUNK, `read ${pulled} bytes (no retry on oversize)`);
});

test("(-) records: a fetch that never answers times out twice and is not_covered: fetch", { timeout: 5000 }, async () => {
  let hung = 0;
  const wrap = (f: RunDeps["fetch"]): RunDeps["fetch"] => (url, init) => {
    if (idOf(url) !== FORTI[0]) return f(url, init);
    hung++;
    return neverAnswers(init);
  };
  const r = await run({ wrap, deps: { fetchTimeoutMs: 50 } });
  assert.equal(hung, 2);
  assert.equal(r.exitCode, 0, text(r));
  assert.deepEqual(outcomes(r, FORTI[0]), [["not_covered", "fetch"]]);
});

test("(+) records: fetches overlap, never more than FETCH_CONCURRENCY at once, and reach it", async () => {
  let active = 0;
  let peak = 0;
  const wrap = (f: RunDeps["fetch"]): RunDeps["fetch"] => async (url, init) => {
    if (!idOf(url)) return f(url, init);
    peak = Math.max(peak, ++active);
    await new Promise((res) => setTimeout(res, 5));
    active--;
    return f(url, init);
  };
  const r = await run({ wrap });
  assert.equal(r.exitCode, 0, text(r));
  assert.equal(peak, FETCH_CONCURRENCY);
});

// ---------- the run deadline ----------
test("(-) deadline: hung record fetches end at the run deadline; every pair is accounted for; not a fetch failure", { timeout: 5000 }, async () => {
  const wrap = (f: RunDeps["fetch"]): RunDeps["fetch"] => (url, init) => (idOf(url) ? neverAnswers(init) : f(url, init));
  const t0 = performance.now();
  const r = await run({ wrap, deps: { runDeadlineMs: 300 } });
  assert.ok(performance.now() - t0 < 3000);
  assert.deepEqual([r.exitCode, r.failures, r.results.length], [1, ["deadline"], 11]);
  assert.ok(r.summary.includes("- `deadline`: "), r.summary);
});

test("(-) deadline: one that passes while the published files are read aborts hung fetch and fails as `deadline`", { timeout: 5000 }, async () => {
  const wrap = (f: RunDeps["fetch"]): RunDeps["fetch"] => (url, init) => (!idOf(url) ? neverAnswers(init) : f(url, init));
  const t0 = performance.now();
  const r = await run({ wrap, deps: { runDeadlineMs: 50 } });
  assert.ok(performance.now() - t0 < 2000, "deadline aborted hung published fetch");
  assert.deepEqual([r.exitCode, r.failures, r.results], [1, ["deadline"], []]);
});

test("(-) deadline: RUN_DEADLINE_MS is 15 minutes, inside the job's 20-minute limit", () => {
  assert.equal(RUN_DEADLINE_MS, 15 * 60_000);
  assert.ok(RUN_DEADLINE_MS < (weekly().jobs["desc-check"]?.["timeout-minutes"] ?? 0) * 60_000);
});

// ---------- acks, output and the summary ----------
test("(-) output: a void ack flags and an unused ack only warns; no ack note is printed; an invalid ack list fails", async () => {
  const o: WorldOpts = { records: { [FORTI[2]]: record(FORTI[2], { upTo: "7.2.4" }) } };
  const r = await run({ ...o, acks: [{ ...ack(FORTI[2]), cna_date: "2025-01-01T00:00:00.000Z" }, ack(FORTI[3])] });
  assert.deepEqual(r.failures, ["flag"]);
  assert.ok(r.lines.some((l) => l.startsWith(`ack void (record changed) ${FORTI[2]} fortinet/fortios`)), text(r));
  assert.ok(r.lines.some((l) => l.startsWith(`ack unused ${FORTI[3]} fortios`)), text(r));
  assert.ok(!text(r).includes("ack note text") && !text(r).includes("remote attacker"));
  assert.deepEqual((await run({ ...o, acks: [{ cve: FORTI[0] }, ack(FORTI[2])] })).failures, ["ack-list", "flag"]);
  assert.equal((await run({ acks: DESC_ACKS })).exitCode, 0, "the real ack list is valid; its acks are only unused here");
});

// ---------- C2: override rows ----------
const overrideWorld = (rows: ReturnType<typeof readCatalogs>) => {
  const pub = new Map<string, Obj[]>();
  for (const c of rows) {
    const byId = new Map<string, string[]>();
    for (const r of c.unverified_overrides ?? []) byId.set(r.cve_id, [...(byId.get(r.cve_id) ?? []), ...r.products]);
    pub.set(c.vendor.slug, [...byId].map(([id, ps]) => pcve(id, ps, [OVR])));
  }
  return pub;
};
const c2 = (o: { published?: Map<string, Obj[]>; commit?: string | null; generatedAt?: string; now?: Date } = {}) =>
  checkOverrides({
    catalogs: catalogs([{ cve_id: FORTI[0], products: ["fortios"] }]),
    published: (o.published ?? new Map([["fortinet", [pcve(FORTI[0])]]])) as never,
    indexGeneratedAt: o.generatedAt ?? GENERATED_AT,
    gitLastChange: () => o.commit ?? null,
    now: o.now ?? NOW,
  }).map((x) => x.status);

test("(+) C2 over every override row in the catalog: each listed product with a u2-16:override rule is ok", () => {
  const cats = readCatalogs();
  const listed = cats.flatMap((c) => (c.unverified_overrides ?? []).flatMap((r) => r.products.map((p) => `${r.cve_id} ${p}`)));
  assert.ok(listed.length >= 20, `${listed.length} products`);
  const out = checkOverrides({ catalogs: cats, published: overrideWorld(cats) as never, indexGeneratedAt: GENERATED_AT, gitLastChange: () => null, now: NOW });
  assert.deepEqual(out.map((x) => `${x.cve} ${x.product}`).sort(), [...listed].sort());
  assert.deepEqual(out.filter((x) => x.status !== "ok"), []);
});

test("(-) C2: no rule, wrong parser/product, missing or withdrawn CVE fails; commit cached per CVE; pending within 7 days", () => {
  assert.deepEqual(c2(), ["fail"]);
  const wrongRule = new Map([["fortinet", [{ ...pcve(FORTI[0]), entries: [{ product: "fortios", rules: [{ parser: "cna" }] }, { product: "fortiproxy", rules: [OVR] }] }]]]);
  assert.deepEqual(c2({ published: wrongRule }), ["fail"]);
  assert.deepEqual(c2({ published: new Map() }), ["fail"]);
  assert.deepEqual(c2({ published: new Map([["fortinet", [{ ...pcve(FORTI[0]), state: "withdrawn", entries: [] }]]]) }), ["fail"]);
  assert.deepEqual(c2({ commit: "2026-12-17T00:10:00+01:00" }), ["pending"]); // 23:10Z, after 23:07:01.954Z
  assert.deepEqual(c2({ commit: "2026-12-17T00:05:00+01:00" }), ["fail"]); // 23:05Z: a string compare would say later
  assert.deepEqual(c2({ commit: "2026-12-02T00:00:00Z", generatedAt: "2026-12-01T00:00:00Z", now: new Date("2026-12-10T00:00:01Z") }), ["fail"]);
  let gitCalls = 0;
  checkOverrides({
    catalogs: catalogs([{ cve_id: FORTI[0], products: ["fortios", "fortiproxy"] }]),
    published: new Map() as never,
    indexGeneratedAt: GENERATED_AT,
    gitLastChange: () => { gitCalls++; return null; },
    now: NOW,
  });
  assert.equal(gitCalls, 1, "gitLastChange cached per (vendor, cve)");
});

test("(-) C2 in the run: an override fail fails the run; a pending publish passes", async () => {
  const o: WorldOpts = { catalogs: catalogs([{ cve_id: FORTI[0], products: ["fortios"] }]) };
  const r = await run(o);
  assert.deepEqual(r.failures, ["override"]);
  assert.ok(r.lines.some((l) => l.startsWith(`override fail ${FORTI[0]} fortinet/fortios: `)), text(r));
  const p = await run({ ...o, deps: { gitLastChange: () => "2026-12-16T23:30:00Z" } });
  assert.equal(p.exitCode, 0, text(p));
  assert.ok(p.lines.some((l) => l.startsWith(`pending publish ${FORTI[0]} fortinet/fortios: `)), text(p));
});

// ---------- paths, git and the workflow ----------
test("cvelistUrl and gitLogArgs: the raw cvelistV5 path on main; a first-parent pickaxe on one catalog file; bad input throws", () => {
  assert.equal(cvelistUrl("CVE-2019-6697"), "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2019/6xxx/CVE-2019-6697.json");
  assert.equal(cvelistUrl("CVE-2026-107154"), "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/107xxx/CVE-2026-107154.json");
  assert.deepEqual(gitLogArgs("fortinet", "CVE-2019-6697"), ["log", "-1", "--first-parent", "-SCVE-2019-6697", "--format=%cI", "--", "catalog/vendors/fortinet.json"]);
  const bad = (f: () => unknown) => assert.throws(f, (e: unknown) => e instanceof Error && !/not implemented/.test(e.message));
  for (const id of ["CVE-24-1", "../CVE-2024-1234", "CVE-2024-1234/../x"]) bad(() => cvelistUrl(id));
  for (const [v, id] of [["../fortinet", "CVE-2019-6697"], ["fortinet", "CVE-2019-6697'; rm"], ["Forti net", "CVE-2019-6697"]]) bad(() => gitLogArgs(v, id));
});

type Job = { "timeout-minutes"?: number; permissions?: unknown; environment?: unknown; needs?: string[]; steps?: Array<{ run?: string; with?: Obj }> };
const weekly = () => parseYaml(readFileSync(new URL("../../.github/workflows/weekly.yml", import.meta.url), "utf8")) as { jobs: Record<string, Job | undefined> };
test("weekly.yml: job desc-check reads only (no environment, full history for C2), and the notify issue names it", () => {
  const { jobs } = weekly();
  const job = jobs["desc-check"];
  assert.ok(job, "job desc-check");
  assert.deepEqual([job["timeout-minutes"], job.permissions, job.environment], [20, { contents: "read" }, undefined]);
  assert.equal(job.steps?.[0]?.with?.["persist-credentials"], false);
  assert.equal(job.steps?.[0]?.with?.["fetch-depth"], 0);
  assert.ok(job.steps?.some((s) => s.run === "npm ci --ignore-scripts"));
  assert.ok(job.steps?.some((s) => s.run === "npx tsx scripts/desc-check.ts"));
  assert.ok(jobs.notify?.needs?.includes("desc-check"));
  const body = (jobs.notify?.steps ?? []).map((s) => s.run ?? "").join("\n");
  assert.match(body, /the description-data check/);
  assert.match(body, /seed and publish/);
});
