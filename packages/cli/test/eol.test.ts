// U4.13: the `eol` field and banner on each device (D-67). Expected behaviour is written before the code.
// Catalog rows are edited into the check catalog (check-fixtures.ts); the matcher's verdicts are the same
// with and without them. Line 7 (SMA1000 12.4.3-03500) has a not_listed item; lines 2 and 3 are FortiOS.
import { strict as assert } from "node:assert";
import { runCheck } from "../src/check.ts";
import type { CheckDevice, CheckResult } from "../src/check.ts";
import { EOL_BANNER, HARDWARE_NOTE } from "../src/eol.ts";
import { buildClientFiles, exitCodeOf, headerFrom, summaryLines } from "../src/output.ts";
import { readLocalIndex } from "../src/sync.ts";
import schema from "../../../schemas/v1/cli-output.1.0.schema.json" with { type: "json" };
import { checkStore, csv, fresh, HAPPY_ROWS } from "./check-fixtures.ts";
import type { Json } from "./sync-fixtures.ts";

const TODAY = fresh().toISOString().slice(0, 10);
const OLD = `${Number(TODAY.slice(0, 4)) - 2}-01-15`;
const row = (train: string, status: string, as_of: string, eol_date: string | null = null): Json => ({
  train,
  status,
  eol_date,
  source_url: "https://sonicwall.example/eol",
  as_of,
});

type Edit = { sma?: unknown; forti?: unknown; sonicHardwareUrl?: unknown };
const withEol = (e: Edit) => (c: Json) => {
  const sw = c.vendors.find((v: Json) => v.slug === "sonicwall");
  if ("sonicHardwareUrl" in e) sw.hardware_eol_url = e.sonicHardwareUrl;
  if ("sma" in e) sw.products.find((p: Json) => p.slug === "sma1000").trains = e.sma;
  if ("forti" in e) c.vendors.find((v: Json) => v.slug === "fortinet").products.find((p: Json) => p.slug === "fortios").trains = e.forti;
};

async function run(e: Edit): Promise<CheckResult> {
  const out = await runCheck({ csv: csv(HAPPY_ROWS), store: await checkStore({ catalog: withEol(e) }), now: fresh });
  assert.ok(out.ok, out.ok ? "" : out.message);
  return out.result;
}
const at = (r: CheckResult, line: number): CheckDevice => {
  const d = r.devices.find((x) => x.line === line);
  assert.ok(d, `line ${line}`);
  return d;
};
// biome-ignore lint/suspicious/noExplicitAny: test reads the new field before its type is relied on
const eolOf = (r: CheckResult, line: number): any => (at(r, line) as any).eol;

Deno.test("U4.13 (+): a device carries the catalog slugs resolve found, without changing any verdict", async () => {
  const r = await run({});
  assert.equal(at(r, 7).catalogVendor, "sonicwall");
  assert.equal(at(r, 7).catalogProduct, "sma1000");
});

Deno.test("U4.13 (+): end-of-life train and a not_listed item: banner on the device, in the JSON file and in the summary", async () => {
  const r = await run({ sma: [row("12.4", "end_of_life", TODAY, "2024-05-01")] });
  const e = eolOf(r, 7);
  assert.equal(e.status, "end_of_life");
  assert.equal(e.train, "12.4");
  assert.equal(e.stale, false);
  assert.equal(e.banner, EOL_BANNER);
  assert.ok(EOL_BANNER.includes("No listing is not evidence of safety."));
  const idx = readLocalIndex(await checkStore());
  assert.ok(idx);
  const files = await buildClientFiles(r, headerFrom(idx, fresh()));
  const beta = files.find((f) => f.client === "Beta");
  assert.ok(beta);
  const dev = (beta.json.devices as Json[]).find((d) => d.line === 7);
  assert.equal(dev?.eol.status, "end_of_life");
  assert.equal(dev?.eol.banner, EOL_BANNER);
  assert.ok(summaryLines(r).some((l) => l.includes(EOL_BANNER)));
});

Deno.test("U4.13 (-): an end-of-life train with no not_listed item shows the status but no banner", async () => {
  const r = await run({ forti: [row("7.2", "end_of_life", TODAY, "2024-05-01")] });
  assert.equal(at(r, 2).counts.not_listed, 0);
  assert.equal(eolOf(r, 2).status, "end_of_life");
  assert.equal(eolOf(r, 2).banner, null);
});

Deno.test("U4.13 (+): a stale end_of_life row still shows the banner, with its as_of date", async () => {
  const r = await run({ sma: [row("12.4", "end_of_life", OLD, "2023-06-01")] });
  const e = eolOf(r, 7);
  assert.equal(e.status, "end_of_life");
  assert.equal(e.stale, true);
  assert.ok(e.banner.startsWith(EOL_BANNER));
  assert.ok(e.banner.includes(`as of ${OLD}, not re-checked in 12 months`), e.banner);
});

Deno.test("U4.13 (+): a stale supported row shows unknown (stale) with its as_of date, never supported", async () => {
  const r = await run({ sma: [row("12.4", "supported", OLD)] });
  const e = eolOf(r, 7);
  assert.equal(e.status, "unknown");
  assert.equal(e.stale, true);
  assert.equal(e.label, "unknown (stale)");
  assert.equal(e.as_of, OLD);
  assert.equal(e.banner, null);
});

Deno.test("U4.13 (-): no row for the train, no trains at all, or no catalog match: unknown, never blank, never supported", async () => {
  const r = await run({ sma: [row("11.0", "supported", TODAY)] });
  for (const line of [7, 8, 10]) {
    const e = eolOf(r, line);
    assert.equal(e.status, "unknown", `line ${line}`);
    assert.equal(e.banner, null);
    assert.equal(e.label, "unknown");
  }
  const bad = await runCheck({ csv: csv([HAPPY_ROWS[0], "Acme,x,NoSuchVendor,Nothing,1.0.0,,,"]), store: await checkStore(), now: fresh });
  assert.ok(bad.ok);
  const d = bad.result.devices[0];
  // biome-ignore lint/suspicious/noExplicitAny: see eolOf
  assert.equal((d as any).eol.status, "unknown");
});

Deno.test("U4.13 (+): a version reaches its own train's row through trainOf, not a neighbour's", async () => {
  const r = await run({ forti: [row("7.2", "end_of_life", TODAY, "2024-05-01"), row("7.4", "supported", TODAY), row("7.6", "supported", TODAY)] });
  assert.equal(eolOf(r, 2).status, "end_of_life");
  assert.equal(eolOf(r, 2).train, "7.2");
  assert.equal(eolOf(r, 3).status, "supported");
  assert.equal(eolOf(r, 3).train, "7.6");
});

Deno.test("U4.13 (-): missing or malformed eol data gives unknown and the run does not fail", async () => {
  for (const sma of ["nope", 5, [null, 3, "x", { train: 12 }, { train: "12.4", status: 7, as_of: 3 }], [{ train: "12.4", status: "end_of_life", eol_date: "soon", source_url: "javascript:alert(1)", as_of: "yesterday" }]]) {
    const r = await run({ sma });
    const e = eolOf(r, 7);
    assert.ok(e && ["unknown", "end_of_life"].includes(e.status), JSON.stringify(sma));
    assert.notEqual(e.status, "supported");
    assert.ok(e.source_url === null || e.source_url.startsWith("https://"));
  }
});

Deno.test("U4.13 (-): the banner never changes a verdict, a count, the totals or the exit code", async () => {
  const without = await run({});
  const withEolData = await run({ sma: [row("12.4", "end_of_life", TODAY, "2024-05-01")], forti: [row("7.2", "end_of_life", TODAY, "2024-05-01")] });
  // `index` names the catalog file the run read; the eol rows change that file's hash, not a result.
  const strip = ({ index: _i, ...r }: CheckResult) => ({ ...r, devices: r.devices.map(({ eol: _e, ...d }: CheckDevice & { eol?: unknown }) => d) });
  assert.deepEqual(strip(withEolData), strip(without));
  assert.equal(exitCodeOf(withEolData, true), exitCodeOf(without, true));
  assert.equal(exitCodeOf(withEolData, false), exitCodeOf(without, false));
});

Deno.test("U4.13 (+): hardware end of life is stated as not tracked, with the vendor's https link when the catalog has one", async () => {
  const r = await run({ sonicHardwareUrl: "https://sonicwall.example/hw-eol" });
  assert.deepEqual(eolOf(r, 7).hardware, { tracked: false, note: HARDWARE_NOTE, url: "https://sonicwall.example/hw-eol" });
  assert.equal(eolOf(r, 2).hardware.url, null);
  const bad = await run({ sonicHardwareUrl: "javascript:alert(1)" });
  assert.equal(eolOf(bad, 7).hardware.url, null);
  assert.equal(eolOf(bad, 7).hardware.tracked, false);
});

Deno.test("U4.13 (+) schema: every checked device has eol, and the writer emits no eol field the schema does not name", async () => {
  const r = await run({ sma: [row("12.4", "end_of_life", TODAY, "2024-05-01")], sonicHardwareUrl: "https://sonicwall.example/hw-eol" });
  const idx = readLocalIndex(await checkStore());
  assert.ok(idx);
  const files = await buildClientFiles(r, headerFrom(idx, fresh()));
  const sch = schema as Json;
  const devProps = sch.properties.devices.items.properties;
  assert.ok(devProps.eol, "schema names devices[].eol");
  const named = devProps.eol.properties as Record<string, Json>;
  for (const f of files) {
    for (const d of f.json.devices as Json[]) {
      assert.ok(d.eol, "the writer always emits eol on a device");
      for (const k of devProps.eol.required) assert.ok(Object.hasOwn(d.eol, k), `eol.${k}`);
      for (const k of Object.keys(d.eol)) assert.ok(k in named, `eol.${k} not in schema`);
      for (const k of Object.keys(d.eol.hardware)) assert.ok(k in (named.hardware.properties as Json), `eol.hardware.${k} not in schema`);
    }
  }
});
