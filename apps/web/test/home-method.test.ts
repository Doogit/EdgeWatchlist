// U6.7 PR 4 expected behaviour: the dated pilot subline on Home and the method section on the coverage page that
// its link resolves to. The subline's sample size is the 330 October-November records the device counts come from
// (the fixture holds 402; the July records were held out).
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { loadSampleCoverage } from "../src/coverage/fixtures/sample.ts";
import { renderCoverageHtml } from "../src/coverage/prerender.tsx";
import { DataProvider } from "../src/data.tsx";
import { Home } from "../src/pages/Home.tsx";

const SUBLINE =
  "Pilot, 2026-11: two devices (FortiOS 7.6.8, WatchGuard Fireware 2026.4) checked against 330 CVE records (published October-November 2026). FortiOS: 10 CVEs name the product, 1 applies. Fireware: 17 name it, 0 apply. Two devices, not an accuracy measure. Method.";
const FIGURE = /10 CVEs name|1 applies|17 name it|0 apply/g;
const home = () => renderToStaticMarkup(createElement(DataProvider, null, createElement(Home)));
const coverage = () => renderCoverageHtml(loadSampleCoverage(), ['<link rel="stylesheet" crossorigin href="/assets/index-abc123.css">']);
const visible = (h: string) => h.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
// Every element with this class, as its inner markup.
const byClass = (h: string, cls: string) => [...h.matchAll(new RegExp(`<p[^>]*class="${cls}"[^>]*>([\\s\\S]*?)</p>`, "g"))].map((m) => m[1]);

test("M1 (+) Home carries the dated subline word for word: date, sample size, not an accuracy measure", () => {
  const lines = byClass(home(), "pilot-subline");
  assert.equal(lines.length, 1, home());
  assert.equal(visible(lines[0]), SUBLINE);
});

test("M2 (+) the subline's Method link goes to the coverage page's method section, which exists", () => {
  const line = byClass(home(), "pilot-subline")[0] ?? "";
  const link = /<a\b[^>]*href="([^"]*)"[^>]*>([^<]*)<\/a>/.exec(line);
  assert.equal(link?.[2], "Method");
  assert.equal(link?.[1], "/coverage.html#method");
  assert.match(coverage(), /<section\b[^>]*\bid="method"/);
});

test("M3 (+) the subline is outside the hero heading, and the figure is not in the hero", () => {
  const h = home();
  const hero = /<h1[^>]*>([\s\S]*?)<\/h1>/.exec(h)?.[1] ?? "";
  assert.doesNotMatch(hero, FIGURE);
  assert.ok(h.indexOf("</h1>") >= 0 && h.indexOf("pilot-subline") > h.indexOf("</h1>"));
});

test("M4 (-) the pilot figure never appears on Home outside the subline", () => {
  const h = home();
  const outside = h.replace(/<p[^>]*class="pilot-subline"[^>]*>[\s\S]*?<\/p>/, "");
  assert.doesNotMatch(visible(outside), FIGURE);
  assert.ok(visible(h).match(FIGURE), "figure present inside the subline");
});

test("M5 (+) the method section lists the records, the commands and the matcher commit", () => {
  const section = /<section\b[^>]*\bid="method"[^>]*>([\s\S]*?)<\/section>/.exec(coverage())?.[1] ?? "";
  const text = visible(section);
  assert.ok(text.includes(SUBLINE.replace(/ Method\.$/, "")), "the figure keeps its subline text here too");
  for (const s of [
    "packages/matcher/fixtures/pilot-cves.json",
    "402",
    "330",
    "72",
    "npx tsx scripts/proof.ts stats fixtures/pilot-cves.json oct nov jul",
    "npx tsx scripts/proof.ts watch fixtures/pilot-cves.json scripts/sample-watchlist.json oct nov",
    "f441e4ef5d1fdcb6d1de2271c03bff3a3d69dc57",
    "no version pattern for Fireware OS, so today&#x27;s checker shows Fireware 2026.4 as unverified",
  ]) {
    assert.ok(text.includes(s), `method section names ${s}: ${text}`);
  }
  assert.match(section, /href="https:\/\/github\.com\/Doogit\/EdgeWatchlist\/tree\/f441e4ef5d1fdcb6d1de2271c03bff3a3d69dc57\/packages\/matcher"/);
  // (-) On the coverage page the figure appears only inside the method section.
  const outside = coverage().replace(/<section\b[^>]*\bid="method"[^>]*>[\s\S]*?<\/section>/, "");
  assert.doesNotMatch(visible(outside), FIGURE);
});
