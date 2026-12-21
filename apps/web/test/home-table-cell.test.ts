// Expected behaviour: the home table shows fetched cells as the CLI's `safe-versions` does, through the shared
// `show()`: escaped, clipped at 200 characters, and duplicate trains keyed on the escaped text.
import assert from "node:assert/strict";
import { test } from "node:test";
import { tableView } from "../src/home-table.ts";

const AS_OF = "2026-12-02T12:00:00Z";
const row = (over: Record<string, unknown> = {}) => ({
  product: "fortios",
  train: "7.6",
  lowest_clear: "7.6.4",
  lowest_clear_kind: "first_fixed",
  status: "clear_from",
  as_of: AS_OF,
  coverage: { since: "2024-01-01", plus_kev: false },
  ...over,
});
const view = (rows: unknown[]) => {
  const v = tableView({ coverage: { since: "2024-01-01", plus_kev: false }, rows }, "2026-12-21", AS_OF);
  assert.ok(v.ok);
  return v.rows;
};

test("table: product, train and version are escaped as the CLI does", () => {
  const [r] = view([row({ product: "forti\u202Eos", train: "7.\x076", lowest_clear: "7.6.4\u200B" })]);
  assert.equal(r.product, "forti\\u{202e}os");
  assert.equal(r.train, "7.\\x076");
  assert.equal(r.lowest, "7.6.4\\u{200b}");
  assert.equal(r.cause, false);
});

test("table: an EOL as-of that is not a plain date never reaches the cell", () => {
  const [bad, good] = view([
    row({ eol: { status: "supported", eol_date: null, as_of: "2026-01-01\u202E" } }),
    row({ train: "7.4", eol: { status: "supported", eol_date: null, as_of: "2026-01-01" } }),
  ]);
  assert.equal(bad.eol, "Unknown");
  assert.equal(good.eol, "Vendor lists as supported (as of 2026-01-01)");
});

test("table: the coverage window date is escaped", () => {
  const v = tableView({ coverage: { since: "2024\u202E", plus_kev: false }, rows: [row({ coverage: { since: "2024\u202E", plus_kev: false } })] }, "2026-12-21", AS_OF);
  assert.ok(v.ok);
  assert.equal(v.window, "CVEs published since 2024\\u{202e}");
});

test("table: a later_than version is escaped before the word 'after' is added", () => {
  const [r] = view([row({ lowest_clear: "6.4\u202E", lowest_clear_kind: "later_than" })]);
  assert.equal(r.lowest, "after 6.4\\u{202e}");
});

test("table: a long fetched cell is clipped at 200 characters", () => {
  const [r] = view([row({ product: "p".repeat(500), train: "t".repeat(500), lowest_clear: "v".repeat(500) })]);
  for (const [got, c] of [[r.product, "p"], [r.train, "t"], [r.lowest, "v"]]) assert.equal(got, `${c.repeat(200)}...`);
});

test("table: trains that show the same after spaces collapse are duplicates and show Unknown", () => {
  const rows = view([row({ train: "7.6 x" }), row({ train: "7.6   x" }), row({ train: "7.4" })]);
  assert.equal(rows[0].lowest.startsWith("Unknown"), true);
  assert.equal(rows[1].lowest.startsWith("Unknown"), true);
  assert.equal(rows[0].cause && rows[1].cause, true);
  assert.equal(rows[2].lowest, "7.6.4");
});

test("table: trains that look alike only past the clip are duplicates", () => {
  const long = "t".repeat(250);
  const rows = view([row({ train: `${long}a` }), row({ train: `${long}b` })]);
  assert.equal(rows[0].lowest.startsWith("Unknown"), true);
  assert.equal(rows[1].lowest.startsWith("Unknown"), true);
});
