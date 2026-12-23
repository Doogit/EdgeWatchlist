// U6.7 PR 2: the home page's "lowest version with no listed CVE" table and its states (spec "Table states").
// Rows are built here with a builder; each test states only the fields it uses.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { Load } from "../src/data.tsx";
import { SafeTable } from "../src/pages/Home.tsx";

const AS_OF = "2026-12-02T12:00:00Z";
const TODAY = "2026-12-21";
const COVERAGE = { since: "2024-01-01", plus_kev: true };

type Row = Record<string, unknown>;
const row = (over: Row = {}): Row => ({
  product: "fortios",
  train: "7.6",
  lowest_clear: "7.6.4",
  lowest_clear_kind: "first_fixed",
  status: "clear_from",
  cves: 3,
  not_listed: 1,
  as_of: AS_OF,
  coverage: COVERAGE,
  ...over,
});
const eol = (over: Row = {}): Row => ({ status: "supported", eol_date: null, source_url: "https://example.invalid/eol", as_of: "2026-06-01", ...over });

function done(safeVersions: unknown, lastIngest = AS_OF): Load {
  return {
    state: "done",
    result: {
      ok: true,
      index: { schema_version: "1.0", generated_at: lastIngest, seq: 1, rules_format: "1.0", status: { last_ingest_at: lastIngest, ingest_lag_minutes: 0 }, files: [] },
      catalog: null,
      signals: null,
      safeVersions,
      vendors: new Map(),
      unverifiedVendors: new Map(),
      allUnverified: null,
      warnings: [],
    },
  };
}
const table = (rows: unknown[], lastIngest?: string) => done({ schema_version: "1.1", coverage: COVERAGE, rows }, lastIngest);
const html = (load: Load, now = AS_OF) => renderToStaticMarkup(createElement(SafeTable, { load, onRetry: () => {}, today: TODAY, now: () => new Date(now) }));
// The text of each body row's cells, in order (tags stripped, entities kept as rendered).
const bodyRows = (h: string): string[][] =>
  [...(h.split(/<tbody\b[^>]*>/)[1] ?? "").matchAll(/<tr[^>]*>(.*?)<\/tr>/g)].map((m) => [...m[1].matchAll(/<td[^>]*>(.*?)<\/td>/g)].map((c) => c[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim()));

test("T1 (+) loading shows loading text and no table", () => {
  const h = html({ state: "loading" });
  assert.match(h, /Loading the table/);
  assert.doesNotMatch(h, /<table/);
});

test("T2 (+) a failed download shows the fixed failure copy and a retry button", () => {
  const h = html({ state: "done", result: { ok: false, reason: "the data download failed: offline" } });
  assert.match(h, /Could not load the table\. Check your connection; the CLI works offline/);
  assert.match(h, /<button[^>]*type="button"[^>]*>Try again<\/button>/);
  assert.doesNotMatch(h, /<table/);
});

test("T3 (-) a malformed table file is a failure with retry, never an empty table", () => {
  for (const bad of [null, {}, { rows: "x" }, { rows: [1] }]) {
    const h = html(done(bad));
    assert.match(h, /Could not load the table/, JSON.stringify(bad));
    assert.match(h, />Try again</);
    assert.doesNotMatch(h, /<table/);
  }
});

// A row's `as_of` is when its product's data last changed, not when the table was built.
test("T4 (+) the CVE window is shown above the table, with no table date", () => {
  for (const as_of of [AS_OF, "yesterday"]) {
    const h = html(table([row({ as_of })]));
    const window = h.indexOf("<p>CVEs published since 2024-01-01, plus KEV.</p>");
    assert.ok(window >= 0, h);
    assert.ok(window < h.indexOf("<table"));
    assert.doesNotMatch(h, /as of|<time|2026-12-02|yesterday/i);
  }
});

test("T5 (-) rows whose data last changed long before the last ingest give no warning", () => {
  const h = html(table([row(), row({ train: "6.4", as_of: "2026-06-01T00:00:00Z" })], "2026-12-04T12:00:00Z"), "2026-12-04T12:00:00Z");
  assert.match(h, /<table/);
  assert.doesNotMatch(h, /class="notice"|older than the data|rebuilt/);
});

test("T6 (+) the version column is titled 'lowest version with no listed CVE', with an end-of-life column", () => {
  const h = html(table([row()]));
  const heads = [...h.matchAll(/<th\b[^>]*>(.*?)<\/th>/g)].map((m) => m[1]);
  assert.deepEqual(heads, ["Product", "Train", "Lowest version with no listed CVE", "End of life"]);
});

test("T7 (+) first_fixed shows the version; later_than shows 'after' the version (the bound itself is listed)", () => {
  const rows = bodyRows(html(table([row(), row({ train: "6.4", lowest_clear: "6.4.16", lowest_clear_kind: "later_than" })])));
  assert.equal(rows[0][2], "7.6.4");
  assert.equal(rows[1][2], "after 6.4.16");
});

test("T8 (+) an unparsed row shows its cause in words, never an empty cell", () => {
  const rows = bodyRows(html(table([row({ status: "unparsed", lowest_clear: null, lowest_clear_kind: null })])));
  assert.equal(rows[0][2], "Version data could not be read");
});

test("T9 (+) every other known status shows its cause in words", () => {
  const want: Record<string, string> = {
    no_fix: "No fixed version published by vendor",
    enumerated_only: "Records list only exact versions, so no version can be named",
    unmapped: "Some of this vendor's product names are not mapped yet",
    no_data_in_window: "No CVE in the window gives a range or fix for this train",
    pattern_not_set: "This product has no version pattern yet",
  };
  const statuses = Object.keys(want);
  const rows = bodyRows(html(table(statuses.map((status, i) => row({ train: `7.${i}`, status, lowest_clear: null, lowest_clear_kind: null })))));
  assert.deepEqual(
    rows.map((r) => r[2]),
    statuses.map((s) => want[s].replace("'", "&#x27;")),
  );
});

test("T10 (-) unknown status, unusable clear_from and duplicate trains show Unknown; no row is dropped and no version leaks", () => {
  const input = [
    row({ train: "1.0", status: "brand_new_status" }),
    row({ train: "1.1", lowest_clear: null }),
    row({ train: "1.2", lowest_clear: " " }),
    row({ train: "1.3", lowest_clear_kind: "sometime" }),
    row({ train: "1.4", lowest_clear: "1.4.9" }),
    row({ train: "1.4", lowest_clear: "1.4.2" }),
    row({ train: "1.5", product: 7 }),
  ];
  const rows = bodyRows(html(table(input)));
  assert.equal(rows.length, input.length);
  for (const r of rows) assert.equal(r[2], "Unknown: this row could not be read", r.join(" | "));
});

test("T11 (+) the end-of-life cell reads supported, end of life or Unknown", () => {
  const rows = bodyRows(
    html(
      table([
        row({ train: "7.6", eol: eol() }),
        row({ train: "7.4", eol: eol({ status: "end_of_life", eol_date: "2026-03-01" }) }),
        row({ train: "7.2", eol: eol({ status: "unknown", source_url: null }) }),
        row({ train: "7.0" }),
        row({ train: "6.8", eol: eol({ eol_date: "not a date" }) }),
      ]),
    ),
  );
  assert.deepEqual(
    rows.map((r) => r[3]),
    ["Vendor lists as supported (as of 2026-06-01)", "End of life (2026-03-01)", "Unknown", "Unknown", "Unknown"],
  );
});

test("T12 (-) an end-of-life row checked more than 12 months ago adds 'stale' and is never shown as supported", () => {
  const rows = bodyRows(html(table([row({ eol: eol({ as_of: "2025-11-01" }) }), row({ train: "7.4", eol: eol({ status: "end_of_life", eol_date: "2024-01-01", as_of: "2025-11-01" }) })])));
  assert.equal(rows[0][3], "Unknown stale");
  assert.equal(rows[1][3], "End of life (2024-01-01) stale");
});

test("T13 (+) every cell carries its column name, in column order, for the stacked cards below 640px", () => {
  const h = html(table([row({ eol: eol() })]));
  const labels = [...(h.split(/<tbody\b[^>]*>/)[1] ?? "").matchAll(/<td[^>]*data-label="([^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(labels, ["Product", "Train", "Lowest version with no listed CVE", "End of life"]);
});

test("T14 (-) fetched text is rendered as text, never as markup", () => {
  const h = html(table([row({ product: "<img src=x onerror=alert(1)>", train: "<b>7.6</b>" })]));
  assert.doesNotMatch(h, /<img|<b>/);
  assert.match(h, /&lt;img src=x/);
});

// Review round 1 (CLI parity with `safe-versions`, stale data, table semantics).
test("T15 (-) when any row's window differs from the file's, the window is not stated as the file's", () => {
  const h = html(table([row(), row({ train: "6.4", coverage: { since: "2026-06-01", plus_kev: true } })]));
  assert.match(h, /<p>The CVE window differs between rows\.<\/p>/);
  assert.doesNotMatch(h, /CVEs published since 2024-01-01/);
  assert.match(html(table([row(), row({ train: "6.4" })])), /CVEs published since 2024-01-01, plus KEV/);
});

test("T16 (-) a table dated more than 24 hours after the data says its date cannot be trusted", () => {
  assert.match(html(table([row()], "2026-12-01T11:00:00Z")), /dated more than 24 hours after the data; its date cannot be trusted/);
  assert.doesNotMatch(html(table([row()], "2026-12-01T13:00:00Z")), /cannot be trusted/);
});

test("T17 (-) data whose last ingest is more than 24 hours old shows the stale-data warning above the table", () => {
  const h = html(table([row()]), "2026-12-03T12:00:01Z");
  const warn = h.indexOf("data is stale: the last ingest was at 2026-12-02T12:00:00Z");
  assert.ok(warn >= 0, h);
  assert.ok(warn < h.indexOf("<table"));
  assert.doesNotMatch(html(table([row()]), "2026-12-03T11:59:59Z"), /data is stale/);
});

test("T18 (+) the table is named by its heading and keeps table roles when shown as cards", () => {
  const h = html(table([row()]));
  const id = /<h2 id="([^"]+)"[^>]*>Lowest version with no listed CVE<\/h2>/.exec(h)?.[1];
  assert.ok(id, h);
  assert.match(h, new RegExp(`<table[^>]*role="table"[^>]*aria-labelledby="${id}"|<table[^>]*aria-labelledby="${id}"[^>]*role="table"`));
  assert.equal((h.match(/role="rowgroup"/g) ?? []).length, 2);
  assert.equal((h.match(/<tr role="row"/g) ?? []).length, 2);
  assert.equal((h.match(/<th role="columnheader"/g) ?? []).length, 4);
  assert.equal((h.match(/<td role="cell"/g) ?? []).length, 4);
});

test("T19 (+) loading, failure and the table share one container that keeps focus after a retry", () => {
  const region = /<div[^>]*class="safe-table-region"[^>]*tabindex="-1"|<div[^>]*tabindex="-1"[^>]*class="safe-table-region"/;
  assert.match(html({ state: "loading" }), region);
  assert.match(html({ state: "done", result: { ok: false, reason: "offline" } }), region);
  assert.match(html(table([row()])), region);
});
