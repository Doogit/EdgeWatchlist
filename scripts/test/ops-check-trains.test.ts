// U3.11 (D-67): the daily ops check warns, never fails, on a stale or near end-of-life catalog train row.
// Offline: the catalog rows and the clock are injected.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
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

test("U3.11 a supported row whose eol_date has passed warns; an end_of_life row does not", () => {
  assert.equal(trainWarnings(vendors(row({ eol_date: "2026-10-01" })), TODAY).length, 1);
  assert.deepEqual(trainWarnings(vendors(row({ status: "end_of_life", eol_date: "2026-10-01" })), TODAY), []);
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

test("U3.11 empty catalog: the healthy run still prints ok", async () => {
  assert.deepEqual(trainWarnings([], NOW), []);
  const r = await run([]);
  assert.equal(r.code, 0);
  assert.match(r.log, /ok ops-check: every rule passed/);
});
