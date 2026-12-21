// U6.7 PR 3a expected behaviour: the hero, the CLI download as the secondary button, and two table nits.
// The home page renders on the client, so the copy is checked on the server-rendered markup of <Home>, the nav
// source and index.html; e2e/home.spec.ts checks the built page in a browser.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { DataProvider } from "../src/data.tsx";
import { Home, SafeTable } from "../src/pages/Home.tsx";

const read = (p: string) => readFileSync(new URL(p, import.meta.url), "utf8");
const BANNED = /\b(safe|clear|AI-powered|AI)\b/i;
const RELEASES = "https://github.com/Doogit/EdgeWatchlist/releases";
const home = () => renderToStaticMarkup(createElement(DataProvider, null, createElement(Home)));
const visible = (h: string) => h.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

const AS_OF = "2026-12-02T12:00:00Z";
const row = (over: Record<string, unknown> = {}) => ({
  product: "fortios",
  train: "7.6",
  lowest_clear: "7.6.4",
  lowest_clear_kind: "first_fixed",
  status: "clear_from",
  cves: 3,
  not_listed: 1,
  as_of: AS_OF,
  coverage: { since: "2024-01-01", plus_kev: true },
  ...over,
});
const table = (rows: unknown[]) =>
  renderToStaticMarkup(
    createElement(SafeTable, {
      load: {
        state: "done",
        result: {
          ok: true,
          index: { schema_version: "1.0", generated_at: AS_OF, seq: 1, rules_format: "1.0", status: { last_ingest_at: AS_OF, ingest_lag_minutes: 0 }, files: [] },
          catalog: null,
          signals: null,
          safeVersions: { schema_version: "1.1", coverage: { since: "2024-01-01", plus_kev: true }, rows },
          vendors: new Map(),
          unverifiedVendors: new Map(),
          allUnverified: null,
          warnings: [],
        },
      },
      onRetry: () => {},
      today: "2026-12-21",
      now: () => new Date(AS_OF),
    }),
  );

test("P1 (+) the hero is the fixed heading, and the old title is gone", () => {
  const h = home();
  assert.match(h, /<h1[^>]*>Which CVEs apply to the exact version you run\.<\/h1>/);
  assert.doesNotMatch(h, /<h1[^>]*>Edge Watchlist<\/h1>/);
  // The privacy line returned inside the checker it describes (home-checker.test.ts C15); nothing above it says it.
  const checker = h.indexOf('class="checker"');
  assert.ok(checker > 0, "checker present");
  assert.doesNotMatch(visible(h.slice(0, checker)), /device list/);
});

test("P2 (-) the hero, navigation, title and CLI line use none of the banned words", () => {
  assert.match(home(), /Which CVEs apply to the exact version you run\./);
  const nav = /<nav>([\s\S]*?)<\/nav>/.exec(read("../src/App.tsx"))?.[1] ?? "";
  assert.ok(nav.includes("Check devices"), "nav source not found");
  const title = /<title>(.*?)<\/title>/.exec(read("../index.html"))?.[1] ?? "";
  assert.ok(title, "title not found");
  for (const [name, text] of [["home", visible(home())], ["nav", nav.replace(/<[^>]+>|\{[^}]*\}/g, " ")], ["title", title]]) {
    assert.doesNotMatch(text, BANNED, name);
  }
});

test("P3 (+) the CLI download is a secondary-button link to the releases page, after the table, with an offline line", () => {
  const h = home();
  const link = /<a\b[^>]*href="([^"]*)"[^>]*>/.exec(h.slice(h.indexOf("safe-table-region")));
  assert.equal(link?.[1], RELEASES, h);
  assert.match(link?.[0] ?? "", /class="[^"]*\bbutton-secondary\b/);
  assert.match(visible(h), /CLI releases on GitHub/);
  assert.doesNotMatch(visible(h), /Download the CLI/);
  assert.match(visible(h), /The CLI runs offline for lists of devices/);
});

test("P4 (-) the secondary button style exists, uses theme tokens and no green", () => {
  const css = read("../src/styles.css");
  const rule = /\.button-secondary\s*\{([^}]*)\}/.exec(css)?.[1] ?? "";
  assert.match(rule, /var\(--/);
  assert.doesNotMatch(rule, /green|lime|#0f0|#00ff00|rgb\(\s*0\s*,\s*255/i);
});

test("P5 (+) the table date reads as a date and time in UTC and gives the time element an ISO datetime value", () => {
  const h = table([row()]);
  assert.match(h, /Table as of <time[^>]*datetime="2026-12-02T12:00:00\.000Z"[^>]*>2026-12-02 12:00 UTC<\/time>;/i);
  assert.doesNotMatch(visible(h), /2026-12-02T12:00:00Z/);
});

test("P6 (-) an unstated table date is plain text, with no time element", () => {
  assert.match(table([row()]), /<time/);
  const h = table([row({ as_of: "yesterday" })]);
  assert.match(h, /Table as of an unstated date;/);
  assert.doesNotMatch(h, /<time/);
});

test("P7 (+) only a cause sentence gets the body font; a version keeps the readout font", () => {
  const h = table([row(), row({ train: "7.4", status: "no_fix", lowest_clear: null, lowest_clear_kind: null })]);
  const cells = [...h.matchAll(/<td\b([^>]*data-label="Lowest version[^>]*)>/g)].map((m) => m[1]);
  assert.equal(cells.length, 2);
  assert.doesNotMatch(cells[0], /class="[^"]*\bcause\b/);
  assert.match(cells[1], /class="[^"]*\bcause\b/);
  assert.match(read("../src/styles.css"), /\.safe-table td\.cause:nth-child\(3\)\s*\{[^}]*font-family:\s*var\(--sans\)/);
  assert.match(read("../src/styles.css"), /\.safe-table td::before\s*\{[^}]*font-family:\s*var\(--sans\)/);
});
