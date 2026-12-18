// U4.20 set M: metamorphic relations over sets A and G. Each test runs the same inventory twice, once as is and
// once changed in a way that must not move any verdict (csv-spec sections 2, 3 and 5; D-34; D-67), and compares
// device by device. No expected verdict is written down: the relation is the oracle.
import { strict as assert } from "node:assert";
import { type CheckDevice, type CheckResult, runCheck } from "../../src/check.ts";
import type { Store } from "../../src/sync.ts";
import { fresh, HEADER } from "../check-fixtures.ts";
import { catalogFiles, seeded, storeFrom } from "./inventory-fixtures.ts";
import { aRows } from "./set-a.ts";
import { baseRows, csvLine, SEED, spread } from "./set-g.ts";

type Row = { client: string; device: string; vendor: string; product: string; version: string };

async function inventory(): Promise<{ rows: Row[]; store: Store; noTrains: Store }> {
  const a = await aRows();
  const files = await catalogFiles();
  const rows: Row[] = [
    ...a.rows.map((r, i) => ({ client: "Lab-A", device: `a-${i}`, vendor: r.vendor, product: r.product, version: r.label.version })),
    ...spread(baseRows(files).rows),
  ];
  return { rows, store: await storeFrom(a.fixtures, { files }), noTrains: await storeFrom(a.fixtures, { files, trains: false }) };
}

const enc = (s: string) => new TextEncoder().encode(s);
const text = (header: string, lines: string[], eol = "\n") => `${[header, ...lines].join(eol)}${eol}`;

async function run(bytes: Uint8Array, store: Store): Promise<CheckResult> {
  const out = await runCheck({ csv: bytes, store, now: fresh });
  assert.ok(out.ok, out.ok ? "" : out.message);
  return out.result;
}

/** Everything a verdict decides for a device: status, code, counts and each item's verdict, and (unless eol is
 * false) the end-of-life result. Priority is left out. */
const sig = (d: CheckDevice | undefined, eol = true) =>
  d
    ? JSON.stringify([
        d.status,
        d.code,
        d.counts,
        d.items.map((i) => [i.cve, i.verdict, i.code]).sort(),
        eol ? [d.eol.status, d.eol.train, d.eol.banner !== null] : null,
      ])
    : "no device";

const byLine = (r: CheckResult) => new Map(r.devices.map((d) => [d.line, d]));

/** Compare row i of the base run (line i + 2) with the changed run's line for row i. M-EOL passes eol false: removing
 * the train rows is meant to change the end-of-life result. */
function same(base: CheckResult, changed: CheckResult, lineOf: (i: number) => number, n: number, eol = true): string[] {
  const a = byLine(base);
  const b = byLine(changed);
  const diffs: string[] = [];
  for (let i = 0; i < n; i++) {
    const x = sig(a.get(i + 2), eol);
    const y = sig(b.get(lineOf(i)), eol);
    if (x !== y) diffs.push(`row ${i}: ${x} -> ${y}`);
  }
  if (diffs.length === 0) assert.deepEqual(changed.counts, base.counts, "run counts");
  return diffs.slice(0, 5);
}

Deno.test("U4.20 set M: row order, renamed clients and devices, unknown columns, BOM and CRLF, and vendor/product case move nothing", async () => {
  const { rows, store } = await inventory();
  const n = rows.length;
  const base = await run(enc(text(HEADER, rows.map((r) => csvLine(r)))), store);
  assert.equal(base.devices.length, n);

  // Row order: a seeded shuffle.
  const rand = seeded(SEED + 1);
  const perm = rows.map((_, i) => i);
  for (let i = n - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [perm[i], perm[j]] = [perm[j] as number, perm[i] as number];
  }
  const lineAt = new Map(perm.map((src, k) => [src, k + 2]));
  const shuffled = await run(enc(text(HEADER, perm.map((i) => csvLine(rows[i] as Row)))), store);
  assert.deepEqual(same(base, shuffled, (i) => lineAt.get(i) as number, n), [], "row order");

  // Renamed clients and devices (invented names).
  const renamed = await run(enc(text(HEADER, rows.map((r, i) => csvLine({ ...r, client: `Renamed ${r.client.length % 7}`, device: `renamed-${i}` })))), store);
  assert.deepEqual(same(base, renamed, (i) => i + 2, n), [], "renamed clients and devices");

  // Unknown columns, one of them user-reserved (x_), with values.
  const extra = await run(enc(text(`${HEADER},x_notes,site`, rows.map((r) => csvLine(r, ",,,,note text,Site 9")))), store);
  assert.deepEqual(same(base, extra, (i) => i + 2, n), [], "unknown columns");

  // A leading BOM and CRLF line ends.
  const bom = await run(enc(`﻿${text(HEADER, rows.map((r) => csvLine(r)), "\r\n")}`), store);
  assert.deepEqual(same(base, bom, (i) => i + 2, n), [], "BOM and CRLF");

  // Vendor upper case, product lower case.
  const cased = await run(enc(text(HEADER, rows.map((r) => csvLine({ ...r, vendor: r.vendor.toUpperCase(), product: r.product.toLowerCase() })))), store);
  assert.deepEqual(same(base, cased, (i) => i + 2, n), [], "vendor and product case");
});

Deno.test("U4.20 set M: every row repeated gives the same devices, one repeat warning per extra row", async () => {
  const { rows, store } = await inventory();
  const n = rows.length;
  const base = await run(enc(text(HEADER, rows.map((r) => csvLine(r)))), store);
  const twice = await run(enc(text(HEADER, rows.flatMap((r) => [csvLine(r), csvLine(r)]))), store);
  assert.equal(twice.devices.length, n);
  assert.deepEqual(same(base, twice, (i) => 2 * i + 2, n), [], "duplicated rows");
  assert.equal(twice.warnings.filter((w) => w.code === "duplicate_repeat").length, n);
});

// Review r1 N4: only the "moves no verdict" half of "priority only" is shown here; priority.test.ts shows the tag
// moving priority.
Deno.test("U4.20 set M: toggling internet_facing moves no verdict", async () => {
  const { rows, store } = await inventory();
  const n = rows.length;
  const yes = await run(enc(text(HEADER, rows.map((r) => csvLine(r, ",,yes,")))), store);
  const no = await run(enc(text(HEADER, rows.map((r) => csvLine(r, ",,no,")))), store);
  assert.deepEqual(same(yes, no, (i) => i + 2, n), [], "internet_facing");
  // The tag was read on every row both ways, so the relation is not vacuous. The sample signals hold no
  // SSVC row for these CVEs, so the priority level itself does not move here; priority.test.ts covers that.
  const tags = (r: CheckResult) => new Set(r.devices.map((d) => d.row?.internetFacing));
  assert.deepEqual([...tags(yes)], [true]);
  assert.deepEqual([...tags(no)], [false]);
});

Deno.test("U4.20 set M-EOL: train rows change no status or count; the banner is only on not_listed end-of-life devices", async () => {
  const { rows, store, noTrains } = await inventory();
  const n = rows.length;
  const bytes = enc(text(HEADER, rows.map((r) => csvLine(r))));
  const withTrains = await run(bytes, store);
  const without = await run(bytes, noTrains);
  assert.deepEqual(same(withTrains, without, (i) => i + 2, n, false), [], "train rows removed");

  const wrong = withTrains.devices.filter((d) => (d.eol.banner !== null) !== (d.eol.status === "end_of_life" && d.counts.not_listed > 0));
  assert.deepEqual(wrong.map((d) => `line ${d.line}: ${d.eol.status}, not_listed ${d.counts.not_listed}, banner ${d.eol.banner !== null}`), []);
  assert.ok(withTrains.devices.some((d) => d.eol.banner !== null), "no device got the banner, so the rule above was not exercised");
  assert.ok(withTrains.devices.some((d) => d.eol.status === "end_of_life" && d.counts.not_listed === 0), "no end-of-life device without a not_listed item");
  assert.deepEqual(without.devices.filter((d) => d.eol.banner !== null || d.eol.status === "end_of_life").map((d) => d.line), []);
});
