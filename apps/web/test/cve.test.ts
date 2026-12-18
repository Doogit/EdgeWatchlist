// U6.9 expected behaviour: the per-CVE page (spec section 5, tests 1-34). The page has no device version, so it
// shows no verdict: it describes the published rules in words (rule 1), shows what it cannot read as unverified
// (rule 2), sends nothing about the CVE anywhere (rule 3, D-53) and renders every fetched string as text (rule 5).
// Corpus records are named in each test; synthetic data only where the spec says so. Helpers and the module
// contract the tests rely on: cve-helpers.ts.
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { staleWarning } from "../src/check.ts";
import {
  attributes,
  COPY,
  corpusRecord,
  corpusSync,
  FRESH,
  type Json,
  load,
  publishedCve,
  readFixture,
  readSrc,
  realCatalog,
  renderCve,
  STALE,
  section,
  syncOf,
  textOf,
  vendorFile,
} from "./cve-helpers.ts";

const nvd = (id: string) => `https://nvd.nist.gov/vuln/detail/${id}`;
const hasAnchor = (html: string, href: string) => attributes(html).some(([k, v]) => k === "href" && v === href);
const cveOf = (s: Json, vendor: string) => (s.vendors.get(vendor) as Json[])[0].cves[0];

// ---------------------------------------------------------------- section 2 and 3: who is affected, fix

test("4 (-) unverified never shows a fix: CVE-2025-25249's affected ranges with an upper bound beside the override give no fix line", async () => {
  const cve = publishedCve(corpusRecord("CVE-2025-25249", "packages/matcher/fixtures/u2-16-cves.json"), realCatalog(), { override: true });
  assert.ok(cve.entries.some((e: Json) => e.rules.some((r: Json) => r.kind === "range" && r.hi)), "the record has a range with hi");
  const html = await renderCve(syncOf([["fortinet", [vendorFile("fortinet", [cve])]]]), "/cve/CVE-2025-25249");
  assert.ok(!/fixed in|fixed after/.test(textOf(html)));
});

// ---------------------------------------------------------------- unknown, withdrawn and unread states

test("12 (+) unknown ID, fresh data: the pivot copy, the ID as text, the NVD link, no 'may be out of date'", async () => {
  const id = "CVE-2099-0000001";
  const html = await renderCve(corpusSync(["CVE-2026-104286"]), `/cve/${id}`);
  const text = textOf(html);
  assert.ok(text.includes(COPY.unknown));
  assert.ok(text.includes(id));
  assert.ok(hasAnchor(html, nvd(id)));
  const allowed = [nvd(id), `https://www.cve.org/CVERecord?id=${id}`];
  for (const [k, v] of attributes(html).filter(([, x]) => x.includes(id))) {
    assert.ok(k === "href" && allowed.includes(v), `the ID is in no attribute but an NVD or CVE.org link: ${k}=${v}`);
  }
  assert.ok(!text.includes(COPY.maybeOld));
});

test("12a (+) unknown ID, stale data: the unknown copy plus 'The data may be out of date.'", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  s.index.status.last_ingest_at = STALE();
  const text = textOf(await renderCve(s, "/cve/CVE-2099-0000001"));
  assert.ok(text.includes(COPY.unknown));
  assert.ok(text.includes(COPY.maybeOld));
});

test("13 (+) unknown ID with an unverified vendor names it, and does not say 'not in our data'", async () => {
  const s = corpusSync(["CVE-2026-104286"], { unverifiedVendors: new Map([["cisco", "its part set failed its hash check"]]) });
  const text = textOf(await renderCve(s, "/cve/CVE-2099-0000001"));
  assert.ok(text.includes("This CVE is not in the data we could load. The data for cisco could not be checked, so it may be there. Search NVD or the vendor advisory."));
  assert.ok(!text.includes("This CVE is not in our data"));
});

const withdrawn = (): Json => readFixture("withdrawn-CVE-2026-20191.json");
const withdrawnSync = (over: Json = {}) =>
  syncOf([["cisco", [vendorFile("cisco", [{ ...withdrawn(), ...over }])]]], {
    signals: { schema_version: "1.0", cves: [{ id: "CVE-2026-20191", kev: { date_added: "2026-07-02", due_date: "2026-07-23", ransomware: false }, ssvc: { exploitation: "active", automatable: "no", technical_impact: "total" } }] },
  });

test("14 (-) withdrawn (publisher output for CVE-2026-20191): the withdrawn line with its date; no sections 2-5", async () => {
  const html = await renderCve(withdrawnSync(), "/cve/CVE-2026-20191");
  const text = textOf(html);
  assert.ok(text.includes("This CVE was withdrawn by its CNA on 2026-11-25"));
  for (const t of ["fixed", "Per CVSS vector", COPY.cvssNA, "KEV", "SSVC"]) assert.ok(!text.includes(t), t);
  for (const id of ["cve-affected", "cve-fix", "cve-signals", "cve-condition"]) assert.equal(section(html, id), null, id);
  assert.ok(section(html, "cve-links") !== null, "links stay");
});

test("14a (-) withdrawn_at null or not a date: exactly 'This CVE was withdrawn by its CNA.'", async () => {
  for (const at of [null, "yesterday"]) {
    const text = textOf(await renderCve(withdrawnSync({ withdrawn_at: at }), "/cve/CVE-2026-20191"));
    assert.ok(text.includes("This CVE was withdrawn by its CNA."), String(at));
    assert.ok(!text.includes("withdrawn by its CNA on"), String(at));
    assert.ok(!text.includes("yesterday"), "the bad value is not shown");
  }
});

// ---------------------------------------------------------------- fetched text and links

const BIDI = "\u202e";

test("19 (-) the hostile record (committed publisher output): every CVE string is a text node", async () => {
  const f = readFixture("hostile-fortinet-vendor.json");
  assert.equal(f.schema_version, "1.1");
  assert.equal(f.unmapped_products[0].product_raw, `<script>alert('product')</script>${BIDI}`, "the fixture holds the hostile product_raw");
  const s = syncOf([["fortinet", [f]]]);
  const html = await renderCve(s, "/cve/CVE-2026-99999");
  assert.ok(!/<script/i.test(html), "no script element");
  assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"), "the title is escaped text");
  assert.ok(html.includes("&lt;b&gt;notes&lt;/b&gt;"), "the reference name is escaped text");
  for (const [k, v] of attributes(html)) {
    assert.ok(!/^on/i.test(k), `no ${k} attribute`);
    assert.ok(!/^\s*javascript:/i.test(v), `no javascript: in ${k}`);
  }
  // Only the CLI link rule makes a link: the https advisory is one; http and an upper-case scheme are text.
  assert.ok(hasAnchor(html, "https://example.com/advisories/FICTIONAL-2026-0001"));
  assert.ok(!hasAnchor(html, "http://example.com/plain-http"));
  assert.ok(textOf(html).includes("http://example.com/plain-http"));
});

test("20 (-) links rule: only a plain https URL of at most 300 printable characters is a link, same tab, noreferrer", async () => {
  const long = `https://example.com/${"a".repeat(290)}TAIL`;
  const refs = [
    { url: "https://fortiguard.fortinet.com/psirt/FG-IR-26-175", tags: ["vendor-advisory"] },
    { url: "javascript:alert(1)" },
    { url: "http://example.com/a" },
    { url: long },
    { url: "https://example.com/a b" },
    { url: `https://example.com/${BIDI}x` },
  ];
  const s = corpusSync(["CVE-2026-104286"]);
  cveOf(s, "fortinet").references = refs;
  const html = await renderCve(s, "/cve/CVE-2026-104286");
  const links = section(html, "cve-links") ?? "";
  const text = textOf(links);
  assert.match(links, /<a [^>]*href="https:\/\/fortiguard\.fortinet\.com\/psirt\/FG-IR-26-175"[^>]*>/);
  for (const a of links.match(/<a [^>]*>/g) ?? []) {
    assert.match(a, /rel="noreferrer"/, a);
    assert.doesNotMatch(a, /target=/, a);
  }
  for (const bad of ["javascript:alert(1)", "http://example.com/a", long, "https://example.com/a b", `https://example.com/${BIDI}x`]) {
    assert.ok(!hasAnchor(html, bad), `no link for ${bad.slice(0, 30)}`);
  }
  assert.ok(text.includes("javascript:alert(1)") && text.includes("http://example.com/a") && text.includes("https://example.com/a b"));
  assert.ok(text.includes(long.slice(0, 300)) && !text.includes("TAIL"), "cut at 300");
  assert.ok(!html.includes(BIDI) && text.includes("https://example.com/\\u202Ex"));
  assert.ok(!/target=/.test(html), "no target attribute anywhere");
});

// ---------------------------------------------------------------- requests, source and routes

// Comments are stripped first, skipping string text (as check.test.ts does), so a word in a comment neither fails
// the scan nor hides code.
function stripComments(s: string): string {
  let out = "";
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "/" && s[i + 1] === "/") {
      while (i < s.length && s[i] !== "\n") i++;
    } else if (c === "/" && s[i + 1] === "*") {
      const end = s.indexOf("*/", i + 2);
      i = end < 0 ? s.length : end + 2;
    } else if (c === '"' || c === "'" || c === "`") {
      let j = i + 1;
      while (j < s.length && s[j] !== c && !(c !== "`" && s[j] === "\n")) j += s[j] === "\\" ? 2 : 1;
      out += s.slice(i, j + 1);
      i = j + 1;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

const SRC = new URL("../src/", import.meta.url);
function pageSources(): string[] {
  const dir = new URL("templates/", SRC);
  if (!existsSync(dir)) assert.fail("apps/web/src/templates/ does not exist yet");
  const templates = (readdirSync(dir, { recursive: true }) as string[]).map((f) => `templates/${f.replaceAll("\\", "/")}`).filter((f) => /\.tsx?$/.test(f));
  return ["pages/Cve.tsx", "cve-data.ts", "data.tsx", ...templates];
}

test("22 (-) the page modules fetch nothing and keep no state", () => {
  const files = pageSources();
  assert.ok(files.some((f) => f.startsWith("templates/")), "the templates are scanned");
  const DENY = [/\bfetch\s*\(/, /XMLHttpRequest/, /sendBeacon/, /new Image\b/, /<img\b/, /<link\b/, /<script\b/, /\bimport\(/, /localStorage/, /sessionStorage/, /indexedDB/, /document\.title/];
  for (const f of files) {
    const text = stripComments(readSrc(f));
    for (const bad of DENY) assert.ok(!bad.test(text), `${f} matches ${bad}`);
  }
});

test("25 (-) a bad ID shows 'This is not a CVE ID.' with the input escaped and cut at 64", async () => {
  for (const raw of ["<img src=x>", "CVE-26-1", "A".repeat(10_000)]) {
    const html = await renderCve(corpusSync(["CVE-2026-104286"]), `/cve/${raw}`);
    const text = textOf(html);
    assert.ok(text.includes(COPY.notCve), raw.slice(0, 20));
    assert.ok(!/<img/i.test(html));
    assert.ok(text.includes(raw.slice(0, 64)), "the input is shown as text");
    assert.ok(!html.includes("A".repeat(65)), "cut at 64");
    assert.equal(section(html, "cve-affected"), null);
  }
});

const idle = { rows: [], setRows: () => {}, retry: () => {}, cancel: () => {} };

test("30 (+) loading: the download line with Cancel, the ID as the heading, nothing else", async () => {
  const html = await renderCve({ load: { state: "loading" }, ...idle }, "/cve/CVE-2026-104286");
  const text = textOf(html);
  assert.ok(text.includes("Downloading the public data…") && text.includes("Cancel"));
  assert.match(html, /<h1[^>]*>[^<]*CVE-2026-104286/);
  assert.ok(!text.includes("not in our data"));
  for (const id of ["cve-affected", "cve-fix", "cve-signals", "cve-condition"]) assert.equal(section(html, id), null, id);
});

test("30 (+) sync failed: the reason and Try again, never 'not in our data'", async () => {
  const text = textOf(await renderCve({ load: { state: "done", result: { ok: false, reason: "index.json could not be fetched" } }, ...idle }, "/cve/CVE-2026-104286"));
  assert.ok(text.includes("The data could not be loaded, so this page cannot show this CVE: index.json could not be fetched."));
  assert.ok(text.includes("Try again"));
  assert.ok(!text.includes("not in our data"));
});

test("31 (+) stale: last ingest over 24 hours ago shows the checker's warning", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  s.index.status.last_ingest_at = STALE();
  const warning = staleWarning(s.index, () => new Date());
  assert.ok(warning);
  assert.ok(textOf(await renderCve(s, "/cve/CVE-2026-104286")).includes(warning));
  const fresh = corpusSync(["CVE-2026-104286"]);
  fresh.index.status.last_ingest_at = FRESH();
  assert.ok(!textOf(await renderCve(fresh, "/cve/CVE-2026-104286")).includes("data is stale"));
});

test("V2 (-) a withdrawn record also listed under an unmapped product string still shows the withdrawn line", async () => {
  const w = withdrawn();
  const s = syncOf([["cisco", [vendorFile("cisco", [w], [{ product_raw: "Cisco Widget", cves: ["CVE-2026-20191"] }])]]]);
  const text = textOf(await renderCve(s, "/cve/CVE-2026-20191"));
  assert.ok(text.includes("This CVE was withdrawn by its CNA on 2026-11-25"), text.slice(0, 400));
});

test("F3 (-) escapeVisible shows blank letters and variation selectors; an astral code point prints as \\u{XXXXX}", async () => {
  const { escapeVisible } = await load("templates/escape.ts");
  for (const [ch, shown] of [
    ["\u3164", "\\u3164"],
    ["\u115f", "\\u115F"],
    ["\u1160", "\\u1160"],
    ["\uffa0", "\\uFFA0"],
    ["\u2800", "\\u2800"],
    ["\ufe0f", "\\uFE0F"],
    ["\u{e0100}", "\\u{E0100}"],
    ["\u{e0041}", "\\u{E0041}"],
  ]) {
    assert.equal(escapeVisible(`a${ch}b`, 64), `a${shown}b`, `U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase()}`);
  }
  assert.equal(escapeVisible("a\u202eb", 64), "a\\u202Eb", "a BMP escape keeps its four-digit form");
});

// The CLI's link rule (packages/cli/src/eol.ts `link`), restated here as the oracle; the next test pins that the
// CLI still states the same rule.
const CLI_LINK = (v: string) => v.length <= 300 && /^https:\/\/[\x21-\x7e]+$/.test(v);

test("F1 (-) every href links.tsx emits passes the CLI link rule or is the CVE fragment of a validated ID", async () => {
  assert.ok(readFileSync(new URL("../../../packages/cli/src/eol.ts", import.meta.url), "utf8").includes("v.length <= 300 && /^https:\\/\\/[\\x21-\\x7e]+$/.test(v)"), "the CLI rule is unchanged");
  const links = await load("templates/links.tsx");
  const { parseCveId } = await load("cve-data.ts");
  const components = Object.keys(links).filter((k) => /^[A-Z]/.test(k) && typeof links[k] === "function").sort();
  assert.deepEqual(components, ["AdvisoryLink", "CveLink", "CveOrgLink", "FetchedUrl", "Links", "NvdLink"], "a new link component is added to this test");
  const urls: unknown[] = [
    "https://fortiguard.fortinet.com/psirt/FG-IR-26-175",
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)",
    "http://example.com/a",
    "HTTPS://example.com/a",
    "https://example.com/a b",
    `https://example.com/${BIDI}x`,
    `https://example.com/${"a".repeat(300)}`,
    "data:text/html,<script>1</script>",
    "//example.com/a",
    "#/cve/CVE-2026-1",
    " https://example.com/a",
    42,
    null,
  ];
  const ids = ["CVE-2026-104286", "cve-2026-104286", "CVE-2026-1", "<img src=x>", `CVE-2026-1${BIDI}`, "javascript:alert(1)", "CVE-2026-104286/../x", ""];
  const cves = urls.map((url) => ({ references: [{ url, name: "n", tags: ["vendor-advisory"] }] }));
  const h = createElement;
  const trees = [
    ...urls.map((url) => h(links.FetchedUrl, { url, label: "x" })),
    ...ids.flatMap((id) => [h(links.NvdLink, { id }), h(links.CveOrgLink, { id }), h(links.CveLink, { id })]),
    ...ids.flatMap((id) => [null, ...cves].map((cve) => h(links.AdvisoryLink, { id, cve }))),
    ...ids.flatMap((id) => cves.map((cve) => h(links.Links, { id, cve, extra: urls.filter((u) => typeof u === "string" && CLI_LINK(u)).map((url) => ({ label: "x", url })) }))),
  ];
  let seen = 0;
  for (const tree of trees) {
    for (const [k, v] of attributes(renderToStaticMarkup(tree))) {
      if (k !== "href") continue;
      seen++;
      const href = v.replaceAll("&amp;", "&");
      const frag = /^#\/cve\/(.*)$/.exec(href);
      const ok = frag ? parseCveId(frag[1]).ok && parseCveId(frag[1]).id === frag[1] : CLI_LINK(href);
      assert.ok(ok, `links.tsx emitted href=${href.slice(0, 80)}`);
    }
  }
  assert.ok(seen > 20, `the battery made links (${seen})`);
});

// ---------------------------------------------------------------- round 2: D-13, the default-unknown line, hostile sizes

test("VER-3 (+) unknown ID: a vendor with an unmapped string and no CVE list gets its own sentence by name, never 'not in our data'", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  (s.vendors.get("fortinet") as Json[])[0].unmapped_products = [{ product_raw: "FortiY" }];
  const text = textOf(await renderCve(s, "/cve/CVE-2099-0000001"));
  assert.ok(text.includes("Fortinet's data has a product name that is not mapped to our catalog, so this CVE may be listed under it."), text);
  assert.ok(!text.includes("The data for fortinet could not be checked"), "an unmapped name is not unchecked data");
  assert.ok(!text.includes("This CVE is not in our data"));
});

// The bound is generous: it catches work that grows without limit, not a slow machine. The page modules are
