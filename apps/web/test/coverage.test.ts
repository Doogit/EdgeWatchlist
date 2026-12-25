// U6.4: the coverage page. It is prerendered at build time into dist/coverage.html, a static page
// with no script, so it reads the same with JavaScript on or off. Until U3.5 publishes data it is
// built from fixtures shaped like the data contract (ARCHITECTURE 4.1) and says so.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkDevices } from "../src/check.ts";
import { parseCoverage } from "../src/coverage/data.ts";
import { loadSampleCoverage } from "../src/coverage/fixtures/sample.ts";
import { prerenderCoverage, renderCoverageHtml } from "../src/coverage/prerender.tsx";
import type { SyncResult } from "../src/sync.ts";
import { corpusSync } from "./cve-helpers.ts";

const webDir = fileURLToPath(new URL("..", import.meta.url));
const fixtureDir = join(webDir, "src", "coverage", "fixtures");
const readFixture = (name: string) => JSON.parse(readFileSync(join(fixtureDir, name), "utf8"));
const cssLink = '<link rel="stylesheet" crossorigin href="/assets/index-abc123.css">';

test("the sample fixtures parse into the page model", () => {
  const data = loadSampleCoverage();
  assert.equal(data.sample, true);
  assert.equal(data.since, "2024-01-01");
  assert.equal(data.plusKev, true);
  assert.match(data.generatedAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.match(data.lastIngestAt, /^\d{4}-\d{2}-\d{2}T/);
  const names = data.vendors.map((v) => v.name);
  assert.deepEqual(names, [...names].sort((a, b) => a.localeCompare(b)), "vendors sorted by name");
  const catalog = readFixture("catalog.json");
  assert.equal(data.vendors.length, catalog.vendors.length);
  for (const v of catalog.vendors) {
    const got = data.vendors.find((d) => d.name === v.name);
    assert.ok(got, `vendor ${v.name} present`);
    assert.equal(got.products, v.products.length);
  }
  const cisco = data.vendors.find((v) => v.name === "Cisco");
  assert.deepEqual(cisco?.outOfScope, [{ product: "Webex Meetings", reason: "Collaboration software, not edge or network gear" }]);
});

test("unknown fields are ignored", () => {
  const index = { ...readFixture("index.json"), new_field: 1 };
  const catalog = readFixture("catalog.json");
  catalog.vendors[0].new_field = "x";
  assert.doesNotThrow(() => parseCoverage(index, catalog, false, readFixture("accuracy.json")));
});

test("malformed input fails the build with a message naming the field", () => {
  const good = () => ({ index: readFixture("index.json"), catalog: readFixture("catalog.json") });
  const cases: [string, (d: ReturnType<typeof good>) => void, RegExp][] = [
    ["schema major 2", (d) => (d.index.schema_version = "2.0.0"), /schema_version/],
    ["no coverage.since", (d) => delete d.index.coverage.since, /coverage\.since/],
    ["since not a date", (d) => (d.index.coverage.since = "Jan 2024"), /coverage\.since/],
    ["plus_kev not boolean", (d) => (d.index.coverage.plus_kev = "yes"), /coverage\.plus_kev/],
    ["bad generated_at", (d) => (d.index.generated_at = "yesterday"), /generated_at/],
    ["bad last_ingest_at", (d) => (d.index.status.last_ingest_at = 5), /status\.last_ingest_at/],
    ["catalog schema major 2", (d) => (d.catalog.schema_version = "2.0.0"), /catalog\.schema_version/],
    ["vendors not an array", (d) => (d.catalog.vendors = {}), /vendors/],
    ["vendor without a name", (d) => delete d.catalog.vendors[0].name, /vendors\[0\]\.name/],
    // r1 review: a missing or renamed list must fail, not drop the out-of-scope section.
    ["no out_of_scope", (d) => delete d.catalog.vendors[0].out_of_scope, /vendors\[0\]\.out_of_scope/],
    ["no vendors", (d) => (d.catalog.vendors = []), /vendors.*at least one/],
    ["since not a real date", (d) => (d.index.coverage.since = "2024-02-30"), /coverage\.since/],
    ["products not an array", (d) => (d.catalog.vendors[0].products = null), /vendors\[0\]\.products/],
    ["out-of-scope alias without a reason", (d) => (d.catalog.vendors[0].out_of_scope = [{ product: "x" }]), /reason/],
  ];
  for (const [name, mutate, message] of cases) {
    const d = good();
    mutate(d);
    assert.throws(() => parseCoverage(d.index, d.catalog, false, readFixture("accuracy.json")), message, name);
  }
});

test("the page states the window, vendors, accuracy, known gaps and freshness", () => {
  const data = loadSampleCoverage();
  const html = renderCoverageHtml(data, [cssLink]);
  assert.match(html, /^<!doctype html>/i);
  assert.match(html, /<html lang="en">/);
  assert.ok(html.includes(cssLink), "links the built stylesheet");
  // D-13 window
  assert.match(html, /published on or after 2024-01-01/);
  assert.match(html, /Known Exploited Vulnerabilities/);
  // vendors and product counts
  for (const v of data.vendors) assert.ok(html.includes(v.name), `names ${v.name}`);
  assert.ok(html.includes("Webex Meetings"), "lists out-of-scope products (D-13)");
  // D-45 accuracy: coverage-accuracy.test.ts
  // D-49 known gaps
  assert.match(html, /Fortinet records that say &quot;all versions&quot;/);
  assert.match(html, /may still be affected/);
  for (const c of ["OpenSSH", "OpenSSL", "FreeBSD"]) assert.ok(html.includes(c), `names ${c}`);
  // freshness
  assert.ok(html.includes(data.generatedAt.slice(0, 10)), "shows the data date");
  // sample notice
  assert.match(html, /Sample data/);
  // back to the checker
  assert.match(html, /href="\/"/);
});

test("the Fortinet gap names both results a later release can show, as a real 'all versions' record does", () => {
  // CVE-2025-62675 says "FortiOS 7.4 all versions"; its rule stops at 7.4.12 and its default status is unaffected.
  const sync = corpusSync(["CVE-2025-62675"]) as unknown as SyncResult;
  const [device] = checkDevices(sync, [{ vendor: "fortinet", product: "fortios", version: "7.4.13" }], () => new Date()).devices;
  assert.equal(device?.items.find((i) => i.cve === "CVE-2025-62675")?.verdict, "not_affected");
  const text = renderCoverageHtml(loadSampleCoverage(), [cssLink]).replace(/\s+/g, " ");
  assert.match(text, /A later release may still be affected, but this tool can show it as not affected or not listed\./);
});

test("the page has no script and no inline style, so it reads the same with JavaScript off under the CSP", () => {
  const html = renderCoverageHtml(loadSampleCoverage(), [cssLink]);
  assert.doesNotMatch(html, /<script/i);
  assert.doesNotMatch(html, /<style/i);
  assert.doesNotMatch(html, /\sstyle=/i);
  assert.doesNotMatch(html, /\son[a-z]+=/i);
});

test("live data has no sample notice; plus_kev false drops the KEV clause", () => {
  const index = readFixture("index.json");
  index.coverage.plus_kev = false;
  const html = renderCoverageHtml(parseCoverage(index, readFixture("catalog.json"), false, readFixture("accuracy.json")), [cssLink]);
  assert.doesNotMatch(html, /Sample data/);
  assert.doesNotMatch(html, /Known Exploited Vulnerabilities/);
});

// U6.12 r1 review: published product strings often start with the vendor, and reasons end with a catalog
// provenance note in brackets (seen on the live catalog, 2026-12-21).
test("out-of-scope items name the vendor once and drop the catalog's provenance note", () => {
  const catalog = readFixture("catalog.json");
  const cisco = catalog.vendors.find((v: { name: string }) => v.name === "Cisco");
  cisco.out_of_scope = [
    { product: "Cisco Webex Meetings", reason: "Collaboration software (U2.4 aliases panel 2026-12-08)" },
    { product: "Analog Telephone Adaptor", reason: "endpoint (D-13; K-CATALOG scope:endpoint-apps)" },
    { product: "Edge Thing", reason: "kept (because of x)" },
  ];
  const html = renderCoverageHtml(parseCoverage(readFixture("index.json"), catalog, false, readFixture("accuracy.json")), [cssLink]);
  assert.ok(html.includes("<li>Cisco Webex Meetings: Collaboration software</li>"), "vendor not repeated, panel note dropped");
  assert.ok(html.includes("<li>Cisco Analog Telephone Adaptor: endpoint</li>"), "vendor added, decision ids dropped");
  assert.ok(html.includes("<li>Cisco Edge Thing: kept (because of x)</li>"), "other brackets kept");
  assert.doesNotMatch(html, /Cisco Cisco|panel 2026|K-CATALOG/);
});

test("text from the data is escaped", () => {
  const catalog = readFixture("catalog.json");
  catalog.vendors[0].name = "<img src=x>";
  const html = renderCoverageHtml(parseCoverage(readFixture("index.json"), catalog, false, readFixture("accuracy.json")), [cssLink]);
  assert.ok(!html.includes("<img src=x>"));
  assert.ok(html.includes("&lt;img src=x&gt;"));
});

test("prerender fails when the linked stylesheet is not in dist", () => {
  const dir = mkdtempSync(join(tmpdir(), "prerender-"));
  try {
    writeFileSync(join(dir, "index.html"), `<html><head>${cssLink}</head></html>`);
    assert.throws(() => prerenderCoverage(dir, loadSampleCoverage()), /index-abc123\.css/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// r1 review: run the real Vite build, so a change in how Vite links the stylesheet fails a test.
test("a real vite build gives a coverage.html whose stylesheet exists", () => {
  const dir = mkdtempSync(join(tmpdir(), "vite-build-"));
  try {
    const vite = join(webDir, "..", "..", "node_modules", "vite", "bin", "vite.js");
    const r = spawnSync(process.execPath, [vite, "build", "--outDir", dir, "--emptyOutDir", "--logLevel", "error"], { cwd: webDir, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    prerenderCoverage(dir, loadSampleCoverage());
    const out = readFileSync(join(dir, "coverage.html"), "utf8");
    const hrefs = [...out.matchAll(/<link rel="stylesheet"[^>]*href="\/([^"]+)"/g)].map((m) => m[1]);
    assert.ok(hrefs.length > 0, "links a stylesheet");
    for (const h of hrefs) assert.ok(existsSync(join(dir, h)), `${h} exists`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("prerender writes dist/coverage.html with the built stylesheet", () => {
  const dir = mkdtempSync(join(tmpdir(), "prerender-"));
  try {
    writeFileSync(join(dir, "index.html"), `<html><head><script type="module" src="/assets/a.js"></script>${cssLink}</head></html>`);
    mkdirSync(join(dir, "assets"));
    writeFileSync(join(dir, "assets", "index-abc123.css"), "body{}");
    prerenderCoverage(dir, loadSampleCoverage());
    const out = readFileSync(join(dir, "coverage.html"), "utf8");
    assert.ok(out.includes(cssLink));
    assert.doesNotMatch(out, /<script/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("prerender fails when the built index.html has no stylesheet link", () => {
  const dir = mkdtempSync(join(tmpdir(), "prerender-"));
  try {
    writeFileSync(join(dir, "index.html"), "<html><head></head></html>");
    assert.throws(() => prerenderCoverage(dir, loadSampleCoverage()), /stylesheet/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the checker links to the coverage page, and the noscript text does too", () => {
  assert.match(readFileSync(join(webDir, "src", "App.tsx"), "utf8"), /href="\/coverage\.html"/);
  assert.match(readFileSync(join(webDir, "index.html"), "utf8"), /<noscript>[\s\S]*href="\/coverage\.html"[\s\S]*<\/noscript>/);
});
