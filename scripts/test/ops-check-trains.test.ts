// U3.11 (D-67): the daily ops check warns, never fails, on a stale or near end-of-life catalog train row.
// Offline: the catalog rows and the clock are injected.
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { type FetchLike, runOpsCheck } from "../ops-check.ts";
// Read through the namespace, so a missing export fails a test, not the module load.
import * as opsCheck from "../ops-check.ts";

const trainWarnings = (v: readonly unknown[], now: Date): string[] => {
  const f = (opsCheck as unknown as { trainWarnings?: (v: readonly unknown[], n: Date) => string[] }).trainWarnings;
  assert.equal(typeof f, "function", "ops-check.ts must export trainWarnings");
  return (f as (v: readonly unknown[], n: Date) => string[])(v, now);
};

const TODAY = new Date("2026-12-13T12:00:00.000Z");
const HEALTHY = readFileSync(new URL("./fixtures/ops-check/healthy.json", import.meta.url), "utf8");
const NOW = new Date("2026-12-03T06:03:00.000Z");

type Row = { train: string; status: string; eol_date: string | null; source_url: string | null; as_of: string };
const row = (over: Partial<Row> = {}): Row => ({
  train: "7.2",
  status: "supported",
  eol_date: null,
  source_url: "https://example.com/eol",
  as_of: "2026-11-13",
  ...over,
});
const vendors = (...trains: Row[]) => [{ vendor: { slug: "v" }, products: [{ slug: "v-product", trains }] }];

test("U3.11 empty catalog: no warning", () => {
  assert.deepEqual(trainWarnings([], TODAY), []);
  assert.deepEqual(trainWarnings([{ vendor: { slug: "v" }, products: [{ slug: "p" }] }], TODAY), []);
});

test("U3.11 fresh row: as_of 1 month, eol_date 1 year ahead or null: no warning", () => {
  assert.deepEqual(trainWarnings(vendors(row({ eol_date: "2027-12-13" }), row({ train: "7.4" })), TODAY), []);
});

test("U3.11 as_of 10 months old warns, naming product and train", () => {
  const w = trainWarnings(vendors(row({ as_of: "2026-02-10" })), TODAY);
  assert.equal(w.length, 1);
  assert.match(w[0] ?? "", /v-product/);
  assert.match(w[0] ?? "", /7\.2/);
  assert.match(w[0] ?? "", /as_of/);
});

test("U3.11 as_of boundary: exactly 9 months does not warn, one day older does", () => {
  assert.deepEqual(trainWarnings(vendors(row({ as_of: "2026-03-13" })), TODAY), []);
  assert.equal(trainWarnings(vendors(row({ as_of: "2026-03-12" })), TODAY).length, 1);
});

test("U3.11 eol_date 30 days ahead warns", () => {
  const w = trainWarnings(vendors(row({ eol_date: "2027-01-12" })), TODAY);
  assert.equal(w.length, 1);
  assert.match(w[0] ?? "", /eol_date/);
});

test("U3.11 eol_date boundary: 60 days ahead warns, 61 does not", () => {
  assert.equal(trainWarnings(vendors(row({ eol_date: "2027-02-11" })), TODAY).length, 1);
  assert.deepEqual(trainWarnings(vendors(row({ eol_date: "2027-02-12" })), TODAY), []);
});

test("U3.11 a passed eol_date does not warn (it reads as end of life without an edit); today does", () => {
  assert.deepEqual(trainWarnings(vendors(row({ eol_date: "2026-10-01" })), TODAY), []);
  assert.deepEqual(trainWarnings(vendors(row({ status: "end_of_life", eol_date: "2026-12-20" })), TODAY), []);
  assert.equal(trainWarnings(vendors(row({ eol_date: "2026-12-13" })), TODAY).length, 1);
  assert.deepEqual(trainWarnings(vendors(row({ eol_date: "2026-12-12" })), TODAY), []);
});

test("U3.11 month-end: 9 months before 2026-11-30 is 2026-02-28, not rolled to March", () => {
  const eve = new Date("2026-11-30T12:00:00.000Z");
  assert.deepEqual(trainWarnings(vendors(row({ as_of: "2026-02-28" })), eve), []);
  assert.equal(trainWarnings(vendors(row({ as_of: "2026-02-27" })), eve).length, 1);
});

test("U3.11 the * product row counts for staleness", () => {
  const star = row({ train: "*", status: "unknown", source_url: null, as_of: "2026-01-01" });
  assert.equal(trainWarnings(vendors(star), TODAY).length, 1);
});

test("U3.11 a row with both problems gives two warnings", () => {
  assert.equal(trainWarnings(vendors(row({ as_of: "2026-01-01", eol_date: "2027-01-12" })), TODAY).length, 2);
});

test("U3.11 malformed rows do not throw", () => {
  assert.doesNotThrow(() => trainWarnings([null, 5, { products: "x" }, { products: [{ trains: [null, { as_of: 3 }] }] }], TODAY));
});

async function run(vs: readonly unknown[]) {
  const lines: string[] = [];
  const f: FetchLike = async () => new Response(HEALTHY, { status: 200 });
  const code = await runOpsCheck({ supabaseUrl: "https://example-ref.supabase.co", fetch: f, now: () => NOW, log: (l) => lines.push(l), vendors: vs });
  return { code, log: lines.join("\n") };
}

test("U3.11 warnings print WARN and never change the exit code", async () => {
  const r = await run(vendors(row({ as_of: "2025-01-01", eol_date: "2026-12-20" })));
  assert.equal(r.code, 0);
  assert.match(r.log, /WARN .*v-product/);
  assert.match(r.log, /::warning::/);
  assert.doesNotMatch(r.log, /FAIL/);
});

test("U3.11 train warnings are not counted as acknowledged and keep the ok line", async () => {
  const r = await run(vendors(row({ as_of: "2025-01-01" })));
  assert.match(r.log, /ops-check: 0 failing, 0 acknowledged, 1 train warning/);
  assert.match(r.log, /ok ops-check: every rule passed/);
  assert.match(r.log, /WARN train-stale/);
});

test("U3.11 train warnings also print on the status-missing path", async () => {
  const lines: string[] = [];
  const f: FetchLike = async () => new Response("x", { status: 500 });
  const code = await runOpsCheck({
    supabaseUrl: "https://example-ref.supabase.co",
    fetch: f,
    now: () => NOW,
    log: (l) => lines.push(l),
    vendors: vendors(row({ as_of: "2025-01-01" })),
  });
  assert.equal(code, 1);
  assert.match(lines.join("\n"), /WARN train-stale/);
});

test("U3.11 train warnings also print on the config path", async () => {
  const lines: string[] = [];
  const f: FetchLike = async () => new Response(HEALTHY, { status: 200 });
  const code = await runOpsCheck({
    supabaseUrl: undefined,
    fetch: f,
    now: () => NOW,
    log: (l) => lines.push(l),
    vendors: vendors(row({ as_of: "2025-01-01" })),
  });
  assert.equal(code, 1);
  assert.match(lines.join("\n"), /WARN train-stale/);
});

test("U3.11 train warnings also print on the status-unparseable path", async () => {
  const lines: string[] = [];
  const f: FetchLike = async () => new Response("{}", { status: 200 });
  const code = await runOpsCheck({
    supabaseUrl: "https://example-ref.supabase.co",
    fetch: f,
    now: () => NOW,
    log: (l) => lines.push(l),
    vendors: vendors(row({ as_of: "2025-01-01" })),
  });
  assert.equal(code, 1);
  assert.match(lines.join("\n"), /WARN train-stale/);
});

test("U3.11 object slug or train does not stop the status rules", async () => {
  const bad = JSON.parse(
    '[{"products":[{"slug":{"toString":1},"trains":[{"train":{"valueOf":1,"toString":2},"as_of":"2020-01-01"}]}]}]',
  ) as unknown[];
  assert.doesNotThrow(() => trainWarnings(bad, TODAY));
  const r = await run(bad);
  assert.equal(r.code, 0);
  assert.match(r.log, /ok ops-check: every rule passed/);
});

test("U3.11 loadVendors names the failing file", () => {
  const dir = mkdtempSync(join(tmpdir(), "vendors-"));
  writeFileSync(join(dir, "broken.json"), '{"products": [}');
  assert.throws(() => opsCheck.loadVendors(dir), /broken\.json/);
});

test("U3.11 an unreadable catalog is one WARN and the status rules still run", async () => {
  const lines: string[] = [];
  const f: FetchLike = async () => new Response(HEALTHY, { status: 200 });
  const code = await runOpsCheck({
    supabaseUrl: "https://example-ref.supabase.co",
    fetch: f,
    now: () => NOW,
    log: (l) => lines.push(l),
    vendorsError: "Unexpected end of JSON input",
  });
  assert.equal(code, 0);
  assert.match(lines.join("\n"), /WARN train-catalog-unreadable: Unexpected end of JSON input/);
});

test("U3.11 loadVendors reads only .json files, sorted", () => {
  const dir = mkdtempSync(join(tmpdir(), "vendors-"));
  writeFileSync(join(dir, "b.json"), '{"n":"b"}');
  writeFileSync(join(dir, "a.json"), '{"n":"a"}');
  writeFileSync(join(dir, "c.txt"), "not json");
  assert.deepEqual(opsCheck.loadVendors(dir), [{ n: "a" }, { n: "b" }]);
});

test("U3.11 buildDeps loads one entry per catalog/vendors file", () => {
  const dir = fileURLToPath(new URL("../../catalog/vendors", import.meta.url));
  const files = readdirSync(dir).filter((f) => f.endsWith(".json"));
  const d = opsCheck.buildDeps({ SUPABASE_URL: "https://example-ref.supabase.co" });
  assert.ok(files.length > 0);
  assert.equal(d.vendors?.length, files.length);
  assert.ok((d.vendors as { products?: unknown }[]).every((v) => Array.isArray(v.products)));
  assert.equal(d.vendorsError, undefined);
});

test("U3.11 buildDeps turns a catalog read error into vendorsError, not a throw", () => {
  const d = opsCheck.buildDeps({ SUPABASE_URL: "https://example-ref.supabase.co" }, join(tmpdir(), "no-such-vendors-dir"));
  assert.equal(typeof d.vendorsError, "string");
});

test("U3.11 an impossible calendar date does not warn", () => {
  assert.deepEqual(trainWarnings(vendors(row({ as_of: "2020-13-45", eol_date: "2026-99-99" })), TODAY), []);
  assert.deepEqual(trainWarnings(vendors(row({ eol_date: "2026-02-30" })), new Date("2026-02-20T00:00:00Z")), []);
});

test("U3.11 one broken vendor file does not hide the other files' train warnings", () => {
  const dir = mkdtempSync(join(tmpdir(), "vendors-"));
  writeFileSync(join(dir, "a-broken.json"), '{"products": [}');
  writeFileSync(join(dir, "b-good.json"), JSON.stringify(vendors(row({ as_of: "2020-01-01" }))[0]));
  const d = opsCheck.buildDeps({ SUPABASE_URL: "https://example-ref.supabase.co" }, dir);
  assert.equal(d.vendors?.length, 1);
  assert.match(d.vendorsError ?? "", /a-broken\.json/);
  assert.equal(trainWarnings(d.vendors ?? [], TODAY).length, 1);
});

test("U3.11 a throw inside trainWarnings becomes one WARN and the status rules still run", async () => {
  const hostile = [
    new Proxy(
      {},
      {
        get() {
          throw new Error("boom");
        },
      },
    ),
  ];
  const r = await run(hostile);
  assert.equal(r.code, 0);
  assert.match(r.log, /WARN train-catalog-unreadable: .*boom/);
});

test("U3.11 train warnings reach the run summary", async () => {
  const summaries: string[] = [];
  const f: FetchLike = async () => new Response(HEALTHY, { status: 200 });
  const code = await runOpsCheck({
    supabaseUrl: "https://example-ref.supabase.co",
    fetch: f,
    now: () => NOW,
    log: () => {},
    vendors: vendors(row({ as_of: "2020-01-01" })),
    summary: (md) => summaries.push(md),
  });
  assert.equal(code, 0);
  assert.match(summaries.join("\n"), /\| WARN \| train-stale: /);
});

test("U3.11 empty catalog: the healthy run still prints ok", async () => {
  assert.deepEqual(trainWarnings([], NOW), []);
  const r = await run([]);
  assert.equal(r.code, 0);
  assert.match(r.log, /ok ops-check: every rule passed/);
});
