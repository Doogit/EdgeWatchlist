// U4.20 set A (D-49): each labelled pair in docs/labels/labelled-set.json as one CSV row through the CLI's
// check (CSV parse, catalog resolve, vendor-file read, match), on vendor files built from the frozen records in
// packages/matcher/fixtures/labelled-cves.json. The oracle is the label: an advisory quote written by a labeller
// who never reads the matcher (docs/labels/README.md). Nothing here comes from a CLI or matcher run.
//
// Pass rule (D-63 shape): a label `affected` passes on `affected` or `unverified` and fails on `not_listed`,
// `not_affected`, an `out_of_scope` device, or a checked device that does not list the CVE (a drop, rule 2).
// A label `not_affected` that comes out `affected` is a false positive: printed, not failed.
import { strict as assert } from "node:assert";
import type { CheckResult } from "../../src/check.ts";
import { runCheck } from "../../src/check.ts";
import { csv, fresh, HEADER } from "../check-fixtures.ts";
import { cell, storeFrom } from "./inventory-fixtures.ts";
import { aRows } from "./set-a.ts";
import { STATIC_CATALOG, STATIC_FIXTURES, STATIC_LABELS } from "./static-data.ts";

/** D-45: a vendor's verdicts count as validated only with at least this many `affected` labels. */
const D45_MINIMUM = 20;

async function setA() {
  const a = await aRows();
  const store = await storeFrom(a.fixtures, { files: a.files });
  const lines = [HEADER, ...a.rows.map((r, i) => `Lab-A,a-${i},${cell(r.vendor)},${cell(r.product)},${cell(r.label.version)},,,`)];
  const out = await runCheck({ csv: csv(lines), store, now: fresh });
  assert.ok(out.ok, out.ok ? "" : out.message);
  return { ...a, result: out.result };
}

/** What the CLI said for the label's CVE on its row, or why it said nothing. */
function observed(result: CheckResult, line: number, cve: string): string {
  const devices = result.devices.filter((d) => d.line === line);
  if (devices.length !== 1) return `device count ${devices.length}`;
  const d = devices[0] as CheckResult["devices"][number];
  if (d.status === "out_of_scope") return "out_of_scope";
  if (d.status === "unverified") return "unverified";
  const item = d.items.find((i) => i.cve === cve);
  return item ? item.verdict : "CVE missing from a checked device";
}

Deno.test("U4.20 set A: no label `affected` comes out clear (not_listed, not_affected, out of scope or dropped)", async () => {
  const { rows, result } = await setA();
  assert.ok(rows.length > 0, "set A ran no rows");
  const failures: string[] = [];
  const falsePositives: string[] = [];
  const tally = new Map<string, number>();
  rows.forEach((r, i) => {
    const got = observed(result, i + 2, r.label.cve_id);
    tally.set(`${r.label.expected} -> ${got}`, (tally.get(`${r.label.expected} -> ${got}`) ?? 0) + 1);
    const what = `${r.label.cve_id} ${r.label.product} ${r.label.version}: label ${r.label.expected}, CLI ${got}`;
    if (r.label.expected === "affected" && got !== "affected" && got !== "unverified") failures.push(what);
    if (r.label.expected === "not_affected" && got === "affected") falsePositives.push(what);
  });
  console.log(`set A label -> CLI:\n  ${[...tally].sort().map(([k, n]) => `${k}: ${n}`).join("\n  ")}`);
  if (falsePositives.length > 0) console.log(`set A false positives (reported, not failed):\n  ${falsePositives.join("\n  ")}`);
  assert.deepEqual(failures, [], "label affected given a clear verdict");
});

Deno.test("U4.20 set A: every label runs or is skipped with a reason, and each CSV row gives one device", async () => {
  const { labels, rows, skipped, result } = await setA();
  assert.equal(rows.length + skipped.length, labels.length);
  assert.equal(result.devices.length, rows.length);
  // Per-vendor checked counts next to D-45's minimum. Only these rows may be called "checked".
  const vendors = [...new Set(labels.map((l) => l.vendor))].sort();
  const report = vendors.map((v) => {
    const ran = rows.filter((r) => r.label.vendor === v);
    const affected = ran.filter((r) => r.label.expected === "affected").length;
    const skip = skipped.filter((s) => s.label.vendor === v).length;
    return `${v}: ${ran.length} checked (${affected} affected labels; D-45 minimum ${D45_MINIMUM}: ${affected >= D45_MINIMUM ? "met" : "unvalidated"}), ${skip} skipped`;
  });
  console.log(`set A per vendor:\n  ${report.join("\n  ")}`);
  if (skipped.length > 0) console.log(`set A skipped:\n  ${skipped.map((s) => `${s.label.cve_id} ${s.label.product}: ${s.why}`).join("\n  ")}`);
  // A label `affected` that is skipped would leave the gate quietly (review r1 N1).
  const skippedAffected = skipped.filter((s) => s.label.expected === "affected").map((s) => `${s.label.cve_id} ${s.label.product}: ${s.why}`);
  assert.deepEqual(skippedAffected, [], "a label affected was skipped");
});

// Review r1 N2: the pass rule reads only these two values, so any other would be neither failed nor reported.
Deno.test("U4.20 set A: every label's expected value is affected or not_affected", async () => {
  const { labels } = await aRows();
  const other = labels.filter((l) => l.expected !== "affected" && l.expected !== "not_affected").map((l) => `${l.cve_id} ${l.product}: ${l.expected}`);
  assert.deepEqual(other, []);
});

// The net step's sentinel case (sentinel.net.test.ts) reads the same inputs as static imports; they must not drift.
Deno.test("U4.20 static-data.ts imports the same catalog, labels and records as the files on disk", async () => {
  const a = await aRows();
  assert.deepEqual(STATIC_CATALOG, a.files, "STATIC_CATALOG differs from catalog/vendors/*.json (a vendor file added or removed?)");
  assert.deepEqual(STATIC_LABELS, a.labels);
  assert.deepEqual(STATIC_FIXTURES, a.fixtures);
});
