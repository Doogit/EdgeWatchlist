// Set A live run (D-49, 2026-12-22): the comparison of the CLI's output file with the labels, built from small
// rows so each case states only what it reads. The expected values follow the pass rule in set-a.test.ts.
import { strict as assert } from "node:assert";
import { compareLive, type LiveOut } from "./live-set-a.ts";
import type { ARow, Label } from "./set-a.ts";

const label = (o: Partial<Label> = {}): Label => ({ cve_id: "CVE-2025-0001", vendor: "fortinet", product: "fortios", version: "7.2.1", expected: "affected", ...o });
const row = (o: Partial<Label> = {}): ARow => ({ label: label(o), vendor: "Fortinet", product: "FortiOS" });
const out = (o: Partial<LiveOut> = {}): LiveOut => ({ devices: [], rows: [], input_rows: [], ...o });
const who = { vendor: "Fortinet", product: "FortiOS", version: "7.2.1" };
const checked = (line: number, status = "affected") => ({ line, status, ...who });
const input = (line: number, verdict: string) => ({ line, verdict, ...who });
const item = (line: number, verdict: string, cve = "CVE-2025-0001") => ({ line, cve, verdict });

Deno.test("live set A: a label affected passes on an affected or unverified item, or an unverified device", () => {
  const rows = [row(), row(), row()];
  const r = compareLive({ rows, skipped: [] }, out({ devices: [checked(2), checked(3), checked(4, "unverified")], rows: [item(2, "affected"), item(3, "unverified")] }));
  assert.deepEqual(r.failures, []);
  assert.deepEqual(r.tally, { "affected -> affected": 1, "affected -> unverified": 2 });
});

Deno.test("live set A: a label affected fails when the checked device does not list the CVE, is out of scope, or is dropped", () => {
  const rows = [row(), row(), row(), row()];
  const r = compareLive({ rows, skipped: [] }, out({ devices: [checked(2), checked(5)], rows: [item(5, "affected", "CVE-2025-9999")], input_rows: [input(3, "out_of_scope")] }));
  assert.deepEqual(
    r.failures.map((f) => f.got),
    ["not listed (not_listed, not_affected or missing)", "out_of_scope", "no output for the row", "not listed (not_listed, not_affected or missing)"],
  );
});

Deno.test("live set A: an unverified input row passes a label affected", () => {
  const r = compareLive({ rows: [row()], skipped: [] }, out({ input_rows: [input(2, "unverified")] }));
  assert.deepEqual(r.failures, []);
});

Deno.test("live set A: two outputs for one row fail", () => {
  const r = compareLive({ rows: [row()], skipped: [] }, out({ devices: [checked(2)], rows: [item(2, "affected")], input_rows: [input(2, "unverified")] }));
  assert.deepEqual(r.failures.map((f) => f.got), ["2 outputs for the row"]);
});

Deno.test("live set A: a label not_affected that comes out affected is reported, not failed", () => {
  const r = compareLive({ rows: [row({ expected: "not_affected" }), row({ expected: "not_affected" })] , skipped: [] }, out({ devices: [checked(2), checked(3)], rows: [item(2, "affected")] }));
  assert.deepEqual(r.failures, []);
  assert.deepEqual(r.falsePositives.map((f) => f.line), [2]);
});

Deno.test("live set A: a skipped label affected fails, a skipped label not_affected does not", () => {
  const skipped = [{ label: label(), why: "no frozen record" }, { label: label({ expected: "not_affected" }), why: "no frozen record" }];
  const r = compareLive({ rows: [], skipped }, out());
  assert.deepEqual(r.failures.map((f) => f.got), ["skipped: no frozen record"]);
});

Deno.test("live set A: per-vendor counts for the write-up table", () => {
  const rows = [row(), row({ expected: "not_affected" }), row({ vendor: "sonicwall", product: "sonicos" })];
  const r = compareLive({ rows, skipped: [{ label: label({ vendor: "sonicwall" }), why: "x" }] }, out({ devices: [checked(2), checked(3), checked(4)], rows: [item(2, "affected"), item(3, "affected")] }));
  assert.deepEqual(r.vendors, [
    { vendor: "fortinet", checked: 2, affectedLabels: 1, d45: "unvalidated", fails: 0, falsePositives: 1, skipped: 0 },
    { vendor: "sonicwall", checked: 1, affectedLabels: 1, d45: "unvalidated", fails: 2, falsePositives: 0, skipped: 1 },
  ]);
});

Deno.test("live set A: an output line whose vendor, product or version differs from its CSV row fails, even when unverified", () => {
  const rows = [row(), row(), row()];
  const r = compareLive(
    { rows, skipped: [] },
    out({ devices: [{ ...checked(2, "unverified"), version: "7.2.2" }, { ...checked(3), product: "FortiProxy" }], rows: [item(3, "affected")], input_rows: [{ ...input(4, "unverified"), vendor: null }] }),
  );
  assert.deepEqual(r.failures.map((f) => f.got), ["output row is not this CSV row", "output row is not this CSV row", "output row is not this CSV row"]);
});

Deno.test("live set A: a run with no rows, or output lines that do not equal the rows, is a problem", () => {
  assert.deepEqual(compareLive({ rows: [], skipped: [] }, out()).problems, ["set A ran no rows"]);
  const r = compareLive({ rows: [row()], skipped: [] }, out({ devices: [checked(2), checked(3)], rows: [item(2, "affected")] }));
  assert.deepEqual(r.failures, []);
  assert.deepEqual(r.problems, ["the output has 2 lines for 1 CSV rows"]);
  assert.deepEqual(compareLive({ rows: [row()], skipped: [] }, out({ devices: [checked(2)], rows: [item(2, "affected")] })).problems, []);
});

Deno.test("live set A: an output file without the three lists is refused, never read as no findings", () => {
  assert.throws(() => compareLive({ rows: [row()], skipped: [] }, { devices: [] } as unknown as LiveOut), /devices, rows and input_rows/);
});
