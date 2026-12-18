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
  allMarkup,
  attributes,
  COPY,
  corpusRecord,
  corpusSync,
  count,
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
  sectionText,
  syncOf,
  textOf,
  vendorFile,
} from "./cve-helpers.ts";

const today = () => new Date().toISOString().slice(0, 10);
const nvd = (id: string) => `https://nvd.nist.gov/vuln/detail/${id}`;
const hasAnchor = (html: string, href: string) => attributes(html).some(([k, v]) => k === "href" && v === href);
const noFix = (s: string) => !/fixed (in|after) /.test(s);
const cveOf = (s: Json, vendor: string) => (s.vendors.get(vendor) as Json[])[0].cves[0];

/** A one-CVE fortinet sync with this fortios entry list (synthetic rules where the spec says synthetic). */
function fortiosSync(id: string, entries: Json[], over: Json = {}) {
  const cve = { id, state: "published", title: null, published_at: "2026-11-01T00:00:00.000Z", updated_at: "2026-11-01T00:00:00.000Z", references: [], entries, ...over };
  return syncOf([["fortinet", [vendorFile("fortinet", [cve])]]]);
}
const entry = (rules: Json[], more: Json = {}) => ({
  product: "fortios",
  default_status: "unaffected",
  platforms: [],
  rules,
  has_unparsed: false,
  exact_only: rules.every((r) => r.kind === "exact"),
  ...more,
});
const range = (lo: string | undefined, hi: string | undefined, hiInclusive?: boolean, more: Json = {}) => ({
  kind: "range",
  status: "affected",
  ...(lo === undefined ? {} : { lo }),
  ...(hi === undefined ? {} : { hi }),
  ...(hiInclusive === undefined ? {} : { hiInclusive }),
  parser: "generic:range",
  raw: { version: lo ?? "0", ...(hi ? { upper: hi } : {}) },
  ...more,
});
const exact = (value: string) => ({ kind: "exact", status: "affected", value, parser: "generic:exact", raw: { version: value } });
const CLOSED = range("7.2.0", "7.2.11", false);

// ---------------------------------------------------------------- section 2 and 3: who is affected, fix

test("2 (+) CVE-2025-62675 (Fortinet, 3 products, range and exact): one block per product in entry order", async () => {
  const html = await renderCve(corpusSync(["CVE-2025-62675"]), "/cve/CVE-2025-62675");
  const affected = sectionText(html, "cve-affected") ?? "";
  const at = ["FortiOS", "FortiPAM", "FortiProxy"].map((n) => affected.indexOf(n));
  assert.ok(at.every((n) => n >= 0), "every product is named");
  assert.deepEqual([...at].sort((a, b) => a - b), at, "in entry order");
  assert.ok(affected.includes("version 1.7.0"), "an exact rule reads as one version");
  assert.ok(affected.includes("7.6.0 to 7.6.4 inclusive"));
});

test("3 (+) unverified: CVE-2025-25249 with the U2.16 override rule shows the unverified line, an advisory link and no fix", async () => {
  const rec = corpusRecord("CVE-2025-25249", "packages/matcher/fixtures/u2-16-cves.json");
  const cve = publishedCve(rec, realCatalog(), { override: true });
  assert.ok(cve.entries.every((e: Json) => e.rules.some((r: Json) => r.parser === "u2-16:override")), "the real normaliser added the override rule");
  const html = await renderCve(syncOf([["fortinet", [vendorFile("fortinet", [cve])]]]), "/cve/CVE-2025-25249");
  assert.ok(count(textOf(html), COPY.unverified) >= 2, "a line for each product (FortiSwitchManager, FortiOS)");
  assert.ok(hasAnchor(html, nvd("CVE-2025-25249")), "no reference: the advisory link is NVD");
  assert.ok(noFix(textOf(html)));
});

for (const [name, e, over] of [
  ["an unparsed rule", entry([CLOSED, { kind: "unparsed", status: "affected", parser: "generic:unparsed", raw: { version: "7.x" } }]), {}],
  ["an unspecified rule", entry([CLOSED, { kind: "unspecified", status: "affected", parser: "generic", raw: { version: "n/a" } }]), {}],
  ["rule status unknown", entry([CLOSED, { ...range("7.4.0", "7.4.5", false), status: "unknown" }]), {}],
  ["an unknown rule kind", entry([CLOSED, { kind: "wildcard", status: "affected", parser: "generic", raw: { version: "7.*" } }]), {}],
  ["an unknown rule key (unknownIn)", entry([{ ...CLOSED, loExclusive: true }]), {}],
  ["has_unparsed: true", entry([CLOSED], { has_unparsed: true }), {}],
  ["the vendor in unverifiedVendors", entry([CLOSED]), { unverifiedVendors: new Map([["fortinet", "its file failed its hash check"]]) }],
] as [string, Json, Json][]) {
  test(`3 (+) synthetic unverified trigger: ${name}`, async () => {
    const s = { ...fortiosSync("CVE-2026-90003", [e]), ...over };
    const html = await renderCve(s, "/cve/CVE-2026-90003");
    assert.ok(textOf(html).includes(COPY.unverified), name);
    assert.ok(noFix(sectionText(html, "cve-fix") ?? ""), `${name}: no fix line`);
  });
}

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

test("14b (-) unread record state 'draft': the unread line, every product unverified, no fix", async () => {
  const s = corpusSync(["CVE-2025-62675"]);
  cveOf(s, "fortinet").state = "draft";
  const text = textOf(await renderCve(s, "/cve/CVE-2025-62675"));
  assert.ok(text.includes(COPY.unreadState));
  assert.ok(count(text, COPY.unverified) >= 3, "FortiOS, FortiPAM and FortiProxy");
  assert.ok(noFix(text));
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

test("19a (-) U+202E never reaches the markup: the hostile product_raw in 'only unmapped' and a route ID", async () => {
  const f = readFixture("hostile-fortinet-vendor.json");
  Object.assign(f.cves[0], { title: null, references: [], entries: [] });
  const html = await renderCve(syncOf([["fortinet", [f]]]), "/cve/CVE-2026-99999");
  assert.ok(!html.includes(BIDI));
  assert.ok(textOf(html).includes("The record names a product we have not matched to our catalog: <script>alert('product')</script>\\u202E"));
  assert.ok(!/<script/i.test(html));
  const route = await renderCve(corpusSync(["CVE-2026-104286"]), `/cve/CVE-2026-1${BIDI}`);
  assert.ok(!route.includes(BIDI));
  assert.ok(textOf(route).includes("\\u202E"));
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

// The address replacement itself is checked in a browser-like mount: data-start.test.ts, test 24.
test("24 (+) a lower-case ID is read as the upper-case ID", async () => {
  const html = await renderCve(corpusSync(["CVE-2026-104286"]), "/cve/cve-2026-104286");
  assert.ok(!textOf(html).includes(COPY.notCve));
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("FortiMail"));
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

// ---------------------------------------------------------------- vendor bodies and sync states

test("27 (+) part set: a CVE in part 2 of a two-part Cisco body is found", async () => {
  const p = (n: number, id: string, product: string): Json => ({
    ...vendorFile("cisco", [
      { id, state: "published", title: null, references: [], entries: [{ product, default_status: "unaffected", platforms: [], rules: [exact("17.9.1")], has_unparsed: false, exact_only: true }] },
    ]),
    part: { n, of: 2 },
  });
  const cisco = (realCatalog().vendors as Json[]).find((v) => v.slug === "cisco");
  const product = cisco.products[0];
  const s = syncOf([["cisco", [p(1, "CVE-2026-20001", product.slug), p(2, "CVE-2026-20002", product.slug)]]]);
  const html = await renderCve(s, "/cve/CVE-2026-20002");
  assert.ok(!textOf(html).includes("not in our data"));
  assert.ok((sectionText(html, "cve-affected") ?? "").includes(product.name));
});

test("28 (+) several vendor files: two blocks in index order; differing states give the disagree line and unverified", async () => {
  const forti = publishedCve(corpusRecord("CVE-2026-104286"), realCatalog());
  const sonic = { ...forti, entries: [{ product: "sonicos", default_status: "unaffected", platforms: [], rules: [exact("7.1.1-7019")], has_unparsed: false, exact_only: true }] };
  const two = (state: string) =>
    syncOf([
      ["sonicwall", [vendorFile("sonicwall", [{ ...sonic, state }])]],
      ["fortinet", [vendorFile("fortinet", [forti])]],
    ]);
  const same = sectionText(await renderCve(two("published"), "/cve/CVE-2026-104286"), "cve-affected") ?? "";
  assert.ok(same.indexOf("SonicOS") >= 0 && same.indexOf("SonicOS") < same.indexOf("FortiMail"), "one block per vendor, in index order");
  assert.ok(!same.includes(COPY.disagree));
  const text = textOf(await renderCve(two("withdrawn"), "/cve/CVE-2026-104286"));
  assert.ok(text.includes(COPY.disagree));
  assert.ok(count(text, COPY.unverified) >= 2, "every product shows the unverified line");
  assert.ok(noFix(text));
});

test("(+) a vendor with an unlisted unmapped string adds the note under section 2", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  (s.vendors.get("fortinet") as Json[])[0].unmapped_products = [{ product_raw: "FortiSomething" }];
  const affected = sectionText(await renderCve(s, "/cve/CVE-2026-104286"), "cve-affected") ?? "";
  assert.ok(affected.includes(COPY.unlisted));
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

test("30 (+) rules format newer: the reason, every product unverified, no fix", async () => {
  const s = corpusSync(["CVE-2025-62675"], { allUnverified: "the data uses rules_format 2.0.0, newer than this page reads" });
  const text = textOf(await renderCve(s, "/cve/CVE-2025-62675"));
  assert.ok(text.includes("the data uses rules_format 2.0.0, newer than this page reads"));
  assert.ok(count(text, COPY.unverified) >= 3, "FortiOS, FortiPAM and FortiProxy");
  assert.ok(noFix(text));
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

// ---------------------------------------------------------------- end of life (D-67, Q3)

function eolSync(rules: Json[], trains: Json[]) {
  const s = fortiosSync("CVE-2026-90033", [entry(rules)]);
  const fortios = (s.catalog as Json).vendors.find((v: Json) => v.slug === "fortinet").products.find((p: Json) => p.slug === "fortios");
  fortios.trains = trains;
  return s;
}
const row = (train: string, status: string, as_of: string, eol_date: string | null = null) => ({ train, eol_date, status, source_url: "https://support.fortinet.com/welcome/#/lifecycle", as_of });

test("33 (+) EOL stale and unknown: a row older than 12 months is 'unknown (stale)'; no row is 'unknown', never 'supported'", async () => {
  const s = eolSync([exact("7.2.5"), exact("7.4.1")], [row("7.2", "supported", "2024-01-01")]);
  const affected = sectionText(await renderCve(s, "/cve/CVE-2026-90033"), "cve-affected") ?? "";
  assert.ok(affected.includes("Train 7.2: unknown (stale)"));
  assert.ok(affected.includes("Train 7.4: unknown"));
  assert.ok(!/supported/.test(affected));
});

test("34 (-) EOL only for the trains the rules name (Q3): not a train between the bounds, not one an exclusive hi opens", async () => {
  const trains = [row("7.2", "end_of_life", today(), "2025-03-01"), row("7.3", "end_of_life", today(), "2025-09-01"), row("7.4", "supported", today())];
  const excl = sectionText(await renderCve(eolSync([range("7.2.0", "7.4.0", false)], trains), "/cve/CVE-2026-90033"), "cve-affected") ?? "";
  assert.ok(excl.includes("Train 7.2: end of life"));
  assert.ok(!excl.includes("Train 7.3") && !excl.includes("Train 7.4"));
  assert.ok(excl.includes(COPY.q3));
  const incl = await renderCve(eolSync([range("7.2.0", "7.4.3", true)], trains), "/cve/CVE-2026-90033");
  const inclText = sectionText(incl, "cve-affected") ?? "";
  assert.ok(inclText.includes("Train 7.2: end of life") && inclText.includes("Train 7.4: supported"));
  assert.ok(!inclText.includes("Train 7.3"));
  assert.ok(!/not listed/i.test(textOf(incl)));
});

// ---------------------------------------------------------------- round 1 fixes

test("V2 (-) a withdrawn record also listed under an unmapped product string still shows the withdrawn line", async () => {
  const w = withdrawn();
  const s = syncOf([["cisco", [vendorFile("cisco", [w], [{ product_raw: "Cisco Widget", cves: ["CVE-2026-20191"] }])]]]);
  const text = textOf(await renderCve(s, "/cve/CVE-2026-20191"));
  assert.ok(text.includes("This CVE was withdrawn by its CNA on 2026-11-25"), text.slice(0, 400));
});

test("V4 (+) a found CVE names the vendors whose data could not be checked (unverified, then unreadable)", async () => {
  const unverified = corpusSync(["CVE-2026-104286"], { unverifiedVendors: new Map([["cisco", "its part set failed its hash check"]]) });
  const html = await renderCve(unverified, "/cve/CVE-2026-104286");
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("FortiMail"), "the found block shows");
  assert.match(textOf(html), /The data for cisco could not be checked/);
  const unreadable = corpusSync(["CVE-2026-104286"]);
  unreadable.vendors.set("sonicwall", [{ ...vendorFile("sonicwall", []), cves: "not a list" }]);
  assert.match(textOf(await renderCve(unreadable, "/cve/CVE-2026-104286")), /The data for sonicwall could not be checked/);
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

test("VER-2 (+) a default-unknown entry gets its line in section 2: CVE-2026-15409 (SonicWall SMA1000)", async () => {
  const affected = sectionText(await renderCve(corpusSync(["CVE-2026-15409"]), "/cve/CVE-2026-15409"), "cve-affected") ?? "";
  assert.ok(affected.includes("The record does not say whether versions that no rule names are affected."), affected);
});

test("VER-3 (+) unknown ID: a vendor with an unmapped string and no CVE list gets its own sentence by name, never 'not in our data'", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  (s.vendors.get("fortinet") as Json[])[0].unmapped_products = [{ product_raw: "FortiY" }];
  const text = textOf(await renderCve(s, "/cve/CVE-2099-0000001"));
  assert.ok(text.includes("Fortinet's data has a product name that is not mapped to our catalog, so this CVE may be listed under it."), text);
  assert.ok(!text.includes("The data for fortinet could not be checked"), "an unmapped name is not unchecked data");
  assert.ok(!text.includes("This CVE is not in our data"));
});

// The bound is generous: it catches work that grows without limit, not a slow machine. The page modules are
// loaded before the clock starts, so only the render is timed.
const BOUND_MS = 10_000;
const timed = async (path: string, s: Json) => {
  await load("pages/Cve.tsx");
  await load("data.tsx");
  const t = performance.now();
  const html = await renderCve(s, path);
  return { html, ms: performance.now() - t };
};

test("R4-2 (-) 5000 named trains against 95,000 catalog rows: the train rows are read once, not per named version, in bounded time", async () => {
  // Each lo-only range names its own train ("10.0" to "59.99"); one catalog row names the first.
  const rows = Array.from({ length: 95_000 }, (_, i) => row(`${60 + Math.floor(i / 1000)}.${i % 1000}`, "supported", today()));
  rows.push(row("10.0", "end_of_life", today(), "2025-03-01"));
  const s = eolSync(
    Array.from({ length: 5000 }, (_, i) => range(`${10 + Math.floor(i / 100)}.${i % 100}.0`, undefined)),
    rows,
  );
  const fortios = (s.catalog as Json).vendors.find((v: Json) => v.slug === "fortinet").products.find((p: Json) => p.slug === "fortios");
  let reads = 0;
  Object.defineProperty(fortios, "trains", {
    get: () => {
      reads++;
      return rows;
    },
  });
  const { html, ms } = await timed("/cve/CVE-2026-90033", s);
  assert.ok(ms < BOUND_MS, `rendered in ${ms.toFixed(0)} ms`);
  assert.ok(reads < 10, `the train rows were read ${reads} times`);
  const affected = sectionText(html, "cve-affected") ?? "";
  assert.ok(!affected.includes(COPY.unverified), "the product is read");
  assert.ok(affected.includes("Train 10.0: end of life"));
  assert.ok(affected.includes("Train 59.99: unknown"));
});

/** `n` lo-only ranges, each naming its own train ("10.0" to "59.99" for 5000). */
const loRanges = (n: number) => Array.from({ length: n }, (_, i) => range(`${10 + Math.floor(i / 100)}.${i % 100}.0`, undefined));

test("R5-1 (-) the product-level '*' rows are read a bounded number of times per named train, not all of them per train", async () => {
  // 200 named trains with no row of their own, against 2000 "*" rows: each "*" row counts the reads of its train.
  let reads = 0;
  const star = Array.from({ length: 2000 }, () => {
    const r = row("*", "unknown", today());
    return Object.defineProperty({ ...r }, "train", {
      enumerable: true,
      get: () => {
        reads++;
        return "*";
      },
    });
  });
  const html = await renderCve(eolSync(loRanges(200), star), "/cve/CVE-2026-90033");
  assert.ok(reads < star.length + 10 * 200, `the "*" rows' train was read ${reads} times`);
  const affected = sectionText(html, "cve-affected") ?? "";
  assert.ok(affected.includes("Train 10.0: unknown") && affected.includes("Train 11.99: unknown"));
  assert.ok(!/supported/.test(affected), "a '*' row is never read as supported");
});

test("R5-1 (-) 5000 named trains against 95,000 '*' rows render in bounded time", async () => {
  const star = Array.from({ length: 95_000 }, () => row("*", "supported", today()));
  const { html, ms } = await timed("/cve/CVE-2026-90033", eolSync(loRanges(5000), star));
  assert.ok(ms < BOUND_MS, `rendered in ${ms.toFixed(0)} ms`);
  const affected = sectionText(html, "cve-affected") ?? "";
  assert.ok(affected.includes("Train 10.0: unknown") && affected.includes("Train 59.99: unknown"));
});

test("R5-2 (-) 10 products with 500 named trains, each row with its own source: 5000 links, deduplicated with work linear in the links", async () => {
  const s = fortiosSync("CVE-2026-90033", []);
  const products = (s.catalog as Json).vendors.find((v: Json) => v.slug === "fortinet").products.slice(0, 10);
  assert.equal(products.length, 10);
  const cve = cveOf(s, "fortinet");
  for (const [k, p] of products.entries()) {
    p.version_pattern = "^[0-9.]+$";
    p.trains = loRanges(500).map((r) => ({ ...row(r.lo.split(".").slice(0, 2).join("."), "supported", today()), source_url: `https://s.example/${k}/${r.lo}` }));
    cve.entries.push(entry(loRanges(500), { product: p.slug }));
  }
  await load("pages/Cve.tsx");
  await load("data.tsx");
  // Count every element the array scans visit during the render: a scan of the links so far per link
  // (`extra.some`) visits about 12.5 million for 5000 links; with a set lookup the rest of the render visits
  // about 20 per link.
  let visits = 0;
  // A hand-written `for` loop over the list cannot be counted this way (a known limit; wall-clock was dropped as flaky).
  const scans = ["some", "find", "findIndex", "includes", "indexOf", "lastIndexOf", "filter", "every"] as const;
  const saved = scans.map((m) => Array.prototype[m]);
  for (const [i, m] of scans.entries()) {
    const orig = saved[i] as (this: unknown[], f: (...a: unknown[]) => unknown, t?: unknown) => unknown;
    const byValue = m === "includes" || m === "indexOf" || m === "lastIndexOf";
    Object.defineProperty(Array.prototype, m, {
      configurable: true,
      writable: true,
      value(this: unknown[], f: (...a: unknown[]) => unknown, t?: unknown) {
        if (byValue) {
          visits += this.length; // upper bound: a value search may stop early
          return (orig as (this: unknown[], ...a: unknown[]) => unknown).apply(this, [f, t]);
        }
        return orig.call(this, (...a: unknown[]) => {
          visits++;
          return f.apply(t, a);
        });
      },
    });
  }
  let html: string;
  try {
    html = await renderCve(s, "/cve/CVE-2026-90033");
  } finally {
    for (const [i, m] of scans.entries()) Object.defineProperty(Array.prototype, m, { configurable: true, writable: true, value: saved[i] });
  }
  assert.equal(count(html, "End-of-life source for "), 5000);
  assert.ok(visits < 100 * 5000, `array scans visited ${visits} elements for 5000 links`);
  assert.ok(hasAnchor(html, "https://s.example/9/14.99.0"));
});

test("R6-N1 (-) a source URL that several rows share is listed once; another URL gets its own link", async () => {
  const shared = "https://s.example/shared";
  const trains = ["10.0", "10.1", "10.2"].map((t) => ({ ...row(t, "supported", today()), source_url: shared }));
  trains.push({ ...row("10.3", "supported", today()), source_url: "https://s.example/other" });
  const html = await renderCve(eolSync(loRanges(4), trains), "/cve/CVE-2026-90033");
  assert.ok(sectionText(html, "cve-affected")?.includes("Train 10.3: supported"), "every named train was read");
  assert.equal(count(html, `href="${shared}"`), 1);
  assert.equal(count(html, 'href="https://s.example/other"'), 1);
  assert.equal(count(html, "End-of-life source for "), 2);
});

// ---------------------------------------------------------------- every state (run last: they read every render above)

test("32 (+) the reserved slot is present and empty in every rendered state", () => {
  assert.ok(allMarkup.length >= 30, `the states above rendered (${allMarkup.length})`);
  for (const html of allMarkup) {
    const m = /<([a-z]+)[^>]*data-testid="reserved-slot"[^>]*>([\s\S]*?)<\/\1>/.exec(html);
    assert.ok(m, "the slot is present");
    assert.equal(m?.[2], "", "and empty");
  }
});

test("15 (-) no priority: no rendered state uses a priority label, and the page imports nothing from priority.ts", () => {
  assert.ok(allMarkup.length >= 30, "the states above rendered");
  for (const html of allMarkup) assert.doesNotMatch(textOf(html), /\b(act|schedule|track|urgent|priority)\b/i);
  // The spec bans importing priority.ts, not the word: match the import path in every page module, data.tsx included.
  const PRIORITY_IMPORT = /(?:\bfrom\s*|\bimport\s*\(?\s*)["'`][^"'`]*\bpriority(?:\.tsx?)?["'`]/;
  for (const bad of ['import { level } from "../../packages/display/src/priority.ts";', "await import('./priority')"]) assert.match(bad, PRIORITY_IMPORT, bad);
  assert.doesNotMatch('const note = "no priority here";', PRIORITY_IMPORT);
  for (const f of pageSources()) assert.doesNotMatch(stripComments(readSrc(f)), PRIORITY_IMPORT, f);
});
