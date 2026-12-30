// U6.9 expected behaviour: the per-CVE page (spec section 5, tests 1-34). The page has no device version, so it
// shows no verdict: it describes the published rules in words (rule 1), shows what it cannot read as unverified
// (rule 2), sends nothing about the CVE anywhere (rule 3, D-53) and renders every fetched string as text (rule 5).
// Corpus records are named in each test; synthetic data only where the spec says so. Helpers and the module
// contract the tests rely on: cve-helpers.ts.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { conditionLine } from "../../../packages/display/src/condition.ts";
import { normalizeEntry } from "../../../packages/matcher/src/normalize.ts";
import { staleWarning } from "../src/check.ts";
import { DEFAULT_BASE_URL, pageSyncDeps, syncWithDeadline } from "../src/sync.ts";
import {
  allMarkup,
  attributes,
  COPY,
  corpusRecord,
  corpusSync,
  count,
  type DataValue,
  FRESH,
  type Json,
  load,
  productOf,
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
const noFix = (s: string) => !/fixed (in|after) |listed up to /.test(s);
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
const UNPARSED = { kind: "unparsed", status: "affected", parser: "generic:unparsed", raw: { version: "7.x" } };

/** The text of each explanation of an unresolved scope, in page order. */
const warnings = (html: string): string[] => [...html.matchAll(/<(\w+) data-warning="\w+">([\s\S]*?)<\/\1>/g)].map((m) => textOf(m[2] as string));
/** The one explanation on the page, holding every one of these product names. */
function oneWarning(html: string, names: string[]): string {
  const all = warnings(html);
  assert.equal(all.length, 1, all.join(" | "));
  assert.ok(names.length > 0);
  for (const n of names) assert.ok(all[0]?.includes(n), `${n} is named in: ${all[0]}`);
  return all[0] as string;
}
const ELSEWHERE = 'See "Who is affected".';

// ---------------------------------------------------------------- section 2 and 3: who is affected, fix

test("1 (+) CVE-2026-104286 (Fortinet FortiMail, KEV): range sentences, scoped fix lines, EOL per named train, the Q3 sentence", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  const fortimail = (s.catalog as Json).vendors.find((v: Json) => v.slug === "fortinet").products.find((p: Json) => p.slug === "fortimail");
  // Catalog train rows for two of the named trains; the product's "*" row covers the rest.
  fortimail.trains = [
    { train: "7.2", eol_date: "2025-01-01", status: "end_of_life", source_url: "https://support.fortinet.com/welcome/#/lifecycle", as_of: today() },
    { train: "7.4", eol_date: null, status: "supported", source_url: "https://support.fortinet.com/welcome/#/lifecycle", as_of: today() },
    { train: "*", eol_date: null, status: "unknown", source_url: null, as_of: today() },
  ];
  const html = await renderCve(s, "/cve/CVE-2026-104286");
  const affected = sectionText(html, "cve-affected") ?? "";
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.match(affected, /FortiMail/);
  for (const [lo, hi] of [
    ["8.0.0", "8.0.1"],
    ["7.6.0", "7.6.6"],
    ["7.4.0", "7.4.8"],
    ["7.2.0", "7.2.9"],
    ["7.0.0", "7.0.9"],
  ]) {
    assert.ok(affected.includes(`${lo} to ${hi} inclusive`), `range sentence ${lo}-${hi}`);
    // Inclusive upper bounds: the record names no fixed version; the probe keeps each line (the next version is clear).
    assert.ok(fix.includes(`For versions from ${lo}: listed up to ${hi}; check the advisory for a fixed version`), `scoped fix line for ${lo}`);
  }
  const { deviceEol } = await load("../../../packages/cli/src/eol.ts");
  for (const train of ["8.0", "7.6", "7.4", "7.2", "7.0"]) {
    const label = deviceEol(s.catalog, "fortinet", "fortimail", `${train}.0`, today(), 0).label;
    assert.ok(affected.includes(`Train ${train}: ${label}`), `EOL line for ${train} (${label})`);
  }
  assert.ok(affected.includes("Train 7.2: end of life"));
  assert.ok(affected.includes("Train 7.4: supported"));
  assert.ok(affected.includes(COPY.q3));
});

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
  assert.equal(count(textOf(html), COPY.unverified), 1);
  oneWarning(html, cve.entries.map((e: Json) => productOf(realCatalog(), "fortinet", e.product).name));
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
  // The matcher does not read these exact values as one release (unreadExact), so the page may not either.
  ["an exact value over 64 characters (CVE-2022-40684)", entry([exact("FortiOS 7.2.1, 7.2.0, 7.0.6, 7.0.5, 7.0.4, 7.0.3, 7.0.2, 7.0.1, 7.0.0; FortiSwitchManager 7.2.0, 7.0.0")]), {}],
  ["an exact value that is a wildcard", entry([exact("5.x.x")]), {}],
  ["an unread exact value beside a readable range", entry([CLOSED, exact("5.x.x")]), {}],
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
  assert.ok(noFix(textOf(html)));
});

// The spec expects a fix line per closed range here, but its own probe rule drops each one: the open range
// "11.8 and later" covers every fixed version (and Fireware OS has no version pattern), so the matcher calls each
// fixed version affected or unverified. Fail safe: each range keeps its scope with "No fixed version listed".
test("5 (+) CVE-2026-13050 (WatchGuard, closed ranges beside an open one): every range keeps its scope, no bare product fix", async () => {
  const html = await renderCve(corpusSync(["CVE-2026-13050"]), "/cve/CVE-2026-13050");
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.match(fix, /For versions from 11\.8: No fixed version listed/);
  assert.match(fix, /For versions from 2025\.1: No fixed version listed/);
  assert.equal(count(fix, COPY.noFix), 5, "one line per range rule (3 Default, 1 EUCC, 1 T15/T35)");
  assert.ok(noFix(fix), "the probe drops every fix the open range covers");
  assert.ok(textOf(html).includes("from 2025.1 up to but not including 2026.2.1"), "the range sentence");
});

test("6 (+) no fix, exact only: CVE-2026-126234 (Fortinet, exact 8.0.0, 4 products) shows exactly 'No fixed version listed'", async () => {
  const html = await renderCve(corpusSync(["CVE-2026-126234"]), "/cve/CVE-2026-126234");
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.equal(count(fix, COPY.noFix), 4);
  assert.ok(noFix(fix));
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("version 8.0.0"));
});

test("7 (-) the probe drops a wrong fix: range < 7.2.11 plus exact 7.2.11 affected gives no 'fixed in 7.2.11'", async () => {
  // The synthetic range is the matcher's own published form of "7.2.0 < 7.2.11".
  const n = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", versions: [{ version: "7.2.0", lessThan: "7.2.11", versionType: "semver", status: "affected" }] });
  const { raw: _r, ...rule } = JSON.parse(JSON.stringify(n.rules[0])) as Json;
  const { raw: _c, ...closed } = CLOSED as Json;
  assert.deepEqual(rule, closed);
  const html = await renderCve(fortiosSync("CVE-2026-90007", [entry([CLOSED, exact("7.2.11")])]), "/cve/CVE-2026-90007");
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.ok(!fix.includes("fixed in 7.2.11"));
  assert.ok(fix.includes("For versions from 7.2.0: No fixed version listed"));
});

test("Q7 (+) a range with no lower bound reads 'For versions before <hi>'", async () => {
  const html = await renderCve(fortiosSync("CVE-2026-90008", [entry([range(undefined, "7.2.11", false)])]), "/cve/CVE-2026-90008");
  assert.ok((sectionText(html, "cve-fix") ?? "").includes("For versions before 7.2.11: fixed in 7.2.11"));
});

// ---------------------------------------------------------------- section 4: signals

const SIGNAL = {
  id: "CVE-2026-15409",
  kev: { date_added: "2026-07-20", due_date: "2026-08-10", ransomware: true },
  epss: { score: 0.94352, percentile: 0.99914, date: "2026-12-16" },
  ssvc: { exploitation: "active", automatable: "yes", technical_impact: "partial" },
};

test("8 (+) signals: CVE-2026-15409 (SonicWall SMA1000, corpus kev) shows KEV dates and ransomware, EPSS with its date", async () => {
  const s = corpusSync(["CVE-2026-15409"], { signals: { schema_version: "1.0", cves: [SIGNAL] } });
  const sig = sectionText(await renderCve(s, "/cve/CVE-2026-15409"), "cve-signals") ?? "";
  for (const t of ["2026-07-20", "2026-08-10", "0.94352", "0.99914", "2026-12-16", "active"]) assert.ok(sig.includes(t), t);
  assert.match(sig, /ransomware/i);
  assert.ok(!sig.includes(COPY.signalsNA));
});

test("8a (+) dated KEV negative: CVE-2026-19703 (corpus not KEV) with no signals entry", async () => {
  const s = corpusSync(["CVE-2026-19703"]);
  const sig = sectionText(await renderCve(s, "/cve/CVE-2026-19703"), "cve-signals") ?? "";
  assert.ok(sig.includes(`Not in CISA KEV in the data of ${s.index.status.last_ingest_at}`));
  assert.ok(sig.includes(COPY.ssvcNA));
  assert.ok(!/\b0\.\d/.test(sig), "no EPSS score");
  assert.ok(!sig.includes(COPY.signalsNA));
});

/** Test 29's record: a CVE with no entries, listed under an unmapped product string. */
function onlyUnmapped(productRaw = "Forti Widget") {
  const cve = { id: "CVE-2026-90029", state: "published", title: null, references: [], entries: [] };
  return syncOf([["fortinet", [vendorFile("fortinet", [cve], [{ product_raw: productRaw, cves: ["CVE-2026-90029"] }])]]]);
}

test("8b (-) only unmapped has no KEV negative: 'Signals not available'", async () => {
  const text = textOf(await renderCve(onlyUnmapped(), "/cve/CVE-2026-90029"));
  assert.ok(text.includes(COPY.signalsNA));
  assert.ok(!/Not in (CISA )?KEV/.test(text));
});

test("9 (-) signals table unreadable (an entry with a bad ID): 'Signals not available', never 'Not in KEV'", async () => {
  const s = corpusSync(["CVE-2026-104286"], { signals: { schema_version: "1.0", cves: [{ id: "CVE-2026-104286" }, { id: "bad" }] } });
  const text = textOf(await renderCve(s, "/cve/CVE-2026-104286"));
  assert.ok(text.includes(COPY.signalsNA));
  assert.ok(!/Not in (CISA )?KEV/.test(text));
});

test("10 (-) signals conflict: two different entries for one ID give 'Signals not available'", async () => {
  const a = { id: "CVE-2026-104286", kev: { date_added: "2026-10-02", due_date: "2026-10-23", ransomware: null } };
  const s = corpusSync(["CVE-2026-104286"], { signals: { schema_version: "1.0", cves: [a, { ...a, kev: { ...a.kev, due_date: "2026-10-30" } }] } });
  const text = textOf(await renderCve(s, "/cve/CVE-2026-104286"));
  assert.ok(text.includes(COPY.signalsNA));
  assert.ok(!/Not in (CISA )?KEV/.test(text));
});

test("11 (+) SSVC not assessed: KEV with no ssvc, then one null field", async () => {
  const kev = { date_added: "2026-10-02", due_date: "2026-10-23", ransomware: false };
  const none = corpusSync(["CVE-2026-104286"], { signals: { schema_version: "1.0", cves: [{ id: "CVE-2026-104286", kev }] } });
  assert.ok((sectionText(await renderCve(none, "/cve/CVE-2026-104286"), "cve-signals") ?? "").includes(COPY.ssvcNA));
  const ssvc = { exploitation: "active", automatable: null, technical_impact: "total" };
  const one = corpusSync(["CVE-2026-104286"], { signals: { schema_version: "1.0", cves: [{ id: "CVE-2026-104286", kev, ssvc }] } });
  const sig = sectionText(await renderCve(one, "/cve/CVE-2026-104286"), "cve-signals") ?? "";
  assert.equal(count(sig, "not assessed"), 1, "only the null field");
  assert.ok(sig.includes("active") && sig.includes("total"));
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
  const html = await renderCve(s, "/cve/CVE-2025-62675");
  const text = textOf(html);
  assert.ok(text.includes(COPY.unreadState));
  assert.equal(count(text, COPY.unverified), 1);
  const warning = oneWarning(html, ["FortiOS", "FortiPAM", "FortiProxy"]);
  assert.ok(warning.includes(`${COPY.unverified}. Reason: ${COPY.unreadState} No verified fix`), `the reason is its own sentence: ${warning}`);
  assert.ok(noFix(text));
});

// ---------------------------------------------------------------- section 5: condition

test("16 (-) condition absent when the vector is missing: CVE-2026-104286 (no CVSS) shows exactly 'CVSS vector not available'", async () => {
  const html = await renderCve(corpusSync(["CVE-2026-104286"]), "/cve/CVE-2026-104286");
  assert.equal(sectionText(html, "cve-condition"), COPY.cvssNA);
  assert.ok(!textOf(html).includes("Per CVSS vector"));
});

const VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

test("17 (+) condition uses P3b: a CNA vector gives exactly conditionLine's output", async () => {
  const expected = conditionLine({ vector: VECTOR }, null);
  assert.equal(expected, "Per CVSS vector (CNA): network, no login");
  const s = corpusSync(["CVE-2026-104286"]);
  cveOf(s, "fortinet").cvss_cna = { version: "3.1", score: 9.8, vector: VECTOR };
  assert.equal(sectionText(await renderCve(s, "/cve/CVE-2026-104286"), "cve-condition"), expected);
});

test("18 (-) an invalid CVSS flag on either container gives exactly 'CVSS vector not available'", async () => {
  const adpVector = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H";
  for (const over of [
    { cvss_cna_invalid: true, cvss_adp: { version: "3.1", score: 7.8, vector: adpVector } },
    { cvss_adp_invalid: true, cvss_cna: { version: "3.1", score: 9.8, vector: VECTOR } },
  ]) {
    const s = corpusSync(["CVE-2026-104286"]);
    Object.assign(cveOf(s, "fortinet"), over);
    const cond = sectionText(await renderCve(s, "/cve/CVE-2026-104286"), "cve-condition") ?? "";
    assert.equal(cond, COPY.cvssNA, JSON.stringify(Object.keys(over)));
    for (const t of ["Per CVSS vector", "CISA-ADP", "CNA"]) assert.ok(!cond.includes(t), t);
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

test("19a (-) U+202E never reaches the markup: the hostile product_raw in 'only unmapped' and a route ID", async () => {
  const f = readFixture("hostile-fortinet-vendor.json");
  Object.assign(f.cves[0], { title: null, references: [], entries: [] });
  const html = await renderCve(syncOf([["fortinet", [f]]]), "/cve/CVE-2026-99999");
  assert.ok(!html.includes(BIDI));
  assert.ok(textOf(html).includes("The record names a product we have not matched to our catalog: \"<script>alert('product')</script>\\u202E\"."));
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

const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

/** The published files for a sync result's data, under the page's real base URL. */
function publishedFiles(s: Json): Map<string, Uint8Array> {
  const files = new Map<string, Uint8Array>();
  const entries: Json[] = [];
  const add = (kind: string, name: string, body: unknown) => {
    const b = new TextEncoder().encode(JSON.stringify(body));
    const h = sha(b);
    const path = `v1/${kind === "vendor" ? `vendors/${name}` : kind}.${h.slice(0, 16)}.json`;
    files.set(path, b);
    entries.push({ kind, name, path, sha256: h, bytes: b.byteLength });
  };
  add("catalog", "catalog", s.catalog);
  add("signals", "signals", s.signals);
  add("safe-versions", "safe-versions", s.safeVersions);
  for (const [slug, [body]] of s.vendors) add("vendor", slug, body);
  if (s.texts !== undefined) add("texts", "texts", s.texts);
  const idx = { ...s.index, latest_cli_version: "0.1.0", coverage: { since: "2024-01-01", plus_kev: true }, attribution: "x", files: entries };
  files.set("v1/index.json", new TextEncoder().encode(JSON.stringify(idx)));
  return files;
}

test("21 (-) no request holds the ID: the page's sync fetches the index and its paths only; the page and the checker link fetch nothing", async () => {
  const id = "CVE-2026-104286";
  const texts = { schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, cves: [{ id, description: "From the texts file.", solutions: [], workarounds: [], configurations: [], truncated: false }] };
  const files = publishedFiles(corpusSync([id], { texts } as never));
  const urls: string[] = [];
  const g = globalThis as Record<string, unknown>;
  const saved = g.fetch;
  g.fetch = async (input: unknown) => {
    const url = String(input);
    urls.push(url);
    const body = url.startsWith(DEFAULT_BASE_URL) ? files.get(url.slice(DEFAULT_BASE_URL.length)) : undefined;
    return body ? new Response(new Uint8Array(body), { status: 200 }) : new Response(null, { status: 404 });
  };
  try {
    const result = await syncWithDeadline(pageSyncDeps(), { deadlineMs: 60_000 });
    assert.equal(result.ok, true, result.ok ? "" : result.reason);
    const fetched = urls.length;
    const html = await renderCve(result, `/cve/${id}`);
    assert.ok(section(html, "cve-affected") !== null, "the CVE is shown from the synced data");
    assert.ok(textOf(html).includes("From the texts file."), "the texts file was fetched and its description shown");
    // The checker's result link, then the page reached from it.
    const { Results } = await load("check-page.tsx");
    const { checkDevices } = await load("check.ts");
    const r = checkDevices(result, [{ vendor: "Fortinet", product: "FortiMail", version: "7.2.1" }], () => new Date());
    const list = renderToStaticMarkup(createElement(Results, { devices: r.devices, counts: r.counts }));
    assert.ok(hasAnchor(list, `#/cve/${id}`), "the checker links the CVE by fragment");
    await renderCve(result, `/cve/${id}`);
    assert.equal(urls.length, fetched, "rendering the page and the link fetched nothing");
  } finally {
    g.fetch = saved;
  }
  assert.ok(urls.length > 0);
  assert.ok(urls.some((u) => /\/v1\/texts\.[0-9a-f]{16}\.json$/.test(u)), "the texts file is fetched by its content-addressed path");
  for (const u of urls) {
    assert.ok(u === `${DEFAULT_BASE_URL}v1/index.json` || [...files.keys()].some((p) => u === `${DEFAULT_BASE_URL}${p}`), u);
    assert.ok(!u.toLowerCase().includes(id.toLowerCase()), u);
  }
  const data = readSrc("data.tsx");
  assert.match(data, /syncWithDeadline\(pageSyncDeps\(\)/, "the provider runs the existing sync, which takes no input");
});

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

test("26 (+) checker link: a result row links its CVE to cveHref; the device list lives in the provider", async () => {
  const { cveHref } = await load("cve-data.ts");
  const { Results, CheckPage } = await load("check-page.tsx");
  const { checkDevices } = await load("check.ts");
  const { DataContext } = await load("data.tsx");
  const s = corpusSync(["CVE-2026-104286"]);
  const row = { vendor: "Fortinet", product: "FortiMail", version: "7.2.1" };
  const r = checkDevices(s, [row], () => new Date());
  const items = r.devices[0].items;
  assert.ok(items.length > 0);
  const html = renderToStaticMarkup(createElement(Results, { devices: r.devices, counts: r.counts }));
  for (const it of items) assert.ok(hasAnchor(html, cveHref(it.cve)), it.cve);
  // CheckPage reads the rows from the provider, so leaving /check and coming back keeps them.
  const value: DataValue = { load: { state: "done", result: s }, rows: [row], setRows: () => {}, retry: () => {}, cancel: () => {} };
  const { MemoryRouter } = await import("react-router");
  const page = renderToStaticMarkup(createElement(MemoryRouter, null, createElement(DataContext.Provider, { value }, createElement(CheckPage))));
  assert.match(page, /value="7\.2\.1"/, "the provider's row is shown");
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

test("29 (+) only unmapped: the new line with product_raw, the unverified line and 'Signals not available'", async () => {
  const text = textOf(await renderCve(onlyUnmapped(), "/cve/CVE-2026-90029"));
  assert.ok(text.includes("The record names a product we have not matched to our catalog: \"Forti Widget\"."));
  assert.ok(text.includes("No verified fix is available"));
  assert.ok(text.includes(COPY.signalsNA));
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
  const html = await renderCve(s, "/cve/CVE-2025-62675");
  const text = textOf(html);
  assert.ok(text.includes("the data uses rules_format 2.0.0, newer than this page reads"));
  assert.equal(count(text, COPY.unverified), 1);
  oneWarning(html, ["FortiOS", "FortiPAM", "FortiProxy"]);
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

/** The text of each `<li>` in a section, in order. */
const items = (html: string, id: string): string[] => [...(section(html, id) ?? "").matchAll(/<li[^>]*>([\s\S]*?)<\/li>/g)].map((m) => textOf(m[1] as string));

test("ORC-1 (-) CVE-2026-15409 (SonicWall SMA1000, default unknown): no 'fixed' text, each range keeps 'No fixed version listed'", async () => {
  const rec = corpusRecord("CVE-2026-15409");
  assert.equal(rec.affected[0]?.defaultStatus, "unknown", "the record leaves other versions unknown");
  const html = await renderCve(corpusSync(["CVE-2026-15409"]), "/cve/CVE-2026-15409");
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.ok(!/fixed/i.test(fix.replaceAll(COPY.noFix, "")), `no fix claim: ${fix}`);
  assert.equal(count(fix, COPY.noFix), 2, "one line per affected range");
  assert.ok(noFix(textOf(html)));
});

test("ORC-1 (-) a not_listed probe is not a fix: default unknown, exclusive range, gives no 'fixed in'", async () => {
  const html = await renderCve(fortiosSync("CVE-2026-90101", [entry([CLOSED], { default_status: "unknown" })]), "/cve/CVE-2026-90101");
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.ok(!fix.includes("fixed in 7.2.11"), fix);
  assert.ok(fix.includes("For versions from 7.2.0: No fixed version listed"), fix);
});

test("ORC-1 (+) a not_affected probe keeps the fix: default unknown with 7.2.11 and later stated unaffected", async () => {
  const later = { ...range("7.2.11", undefined), status: "unaffected" };
  const html = await renderCve(fortiosSync("CVE-2026-90102", [entry([CLOSED, later], { default_status: "unknown" })]), "/cve/CVE-2026-90102");
  assert.ok((sectionText(html, "cve-fix") ?? "").includes("For versions from 7.2.0: fixed in 7.2.11"));
});

test("V1 (+) a readable product with only unaffected rules shows exactly 'No fixed version listed'", async () => {
  const only = { ...range("7.2.11", undefined), status: "unaffected" };
  const html = await renderCve(fortiosSync("CVE-2026-90103", [entry([only], { default_status: "affected" })]), "/cve/CVE-2026-90103");
  assert.ok(!textOf(html).includes(COPY.unverified), "the product is readable");
  assert.deepEqual(items(html, "cve-fix"), [COPY.noFix]);
});

test("V2 (-) a withdrawn record also listed under an unmapped product string still shows the withdrawn line", async () => {
  const w = withdrawn();
  const s = syncOf([["cisco", [vendorFile("cisco", [w], [{ product_raw: "Cisco Widget", cves: ["CVE-2026-20191"] }])]]]);
  const text = textOf(await renderCve(s, "/cve/CVE-2026-20191"));
  assert.ok(text.includes("This CVE was withdrawn by its CNA on 2026-11-25"), text.slice(0, 400));
});

test("V3 (+) fix lines name the qualifier: QNAP CVE-2026-22896 gives five distinct scoped lines, one per edition", async () => {
  const html = await renderCve(corpusSync(["CVE-2026-22896"]), "/cve/CVE-2026-22896");
  const lines = items(html, "cve-fix");
  assert.equal(lines.length, 5, lines.join(" | "));
  assert.equal(new Set(lines).size, 5, `no two lines read the same: ${lines.join(" | ")}`);
  for (const q of ["QTS", "QuTS cloud", "QuTS hero"]) assert.ok(lines.some((l) => l.includes(`(${q})`)), `a line names ${q}`);
});

test("V3 (+) fix lines name the platforms: CVE-2026-13050 (WatchGuard) names Default, EUCC and T15/T35 as section 2 does", async () => {
  const html = await renderCve(corpusSync(["CVE-2026-13050"]), "/cve/CVE-2026-13050");
  const lines = items(html, "cve-fix");
  for (const p of ["Default", "EUCC", "T15/T35"]) assert.ok(lines.some((l) => l.includes(`platforms: ${p}`)), `a fix line names platforms: ${p}`);
  assert.ok(lines.every((l) => l.includes("platforms: ")), lines.join(" | "));
});

test("V3 (+) fix lines name the train prefix as the affected sentence does", async () => {
  const html = await renderCve(fortiosSync("CVE-2026-90104", [entry([{ ...CLOSED, prefix: "7.2" }])]), "/cve/CVE-2026-90104");
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("in the 7.2 train"), "the affected sentence names it");
  assert.ok(items(html, "cve-fix").every((l) => l.includes("in the 7.2 train")), items(html, "cve-fix").join(" | "));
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

test("V5 (+) a vendor with only unmatched products is named in section 3 as not shown, beside a vendor with fix lines", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  s.vendors.set("sonicwall", [vendorFile("sonicwall", [], [{ product_raw: "Sonic Widget", cves: ["CVE-2026-104286"] }])]);
  const html = await renderCve(s, "/cve/CVE-2026-104286");
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("Sonic Widget"), "section 2 shows the unmatched product");
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.ok(fix.includes("listed up to"), "FortiMail keeps its fix lines");
  assert.ok(fix.includes(`No fixed version is shown for SonicWall. ${ELSEWHERE}`), fix);
  assert.ok(!fix.includes(COPY.unverified), "the explanation is not repeated");
});

test("a readable product beside an unreadable one: section 3 keeps its fix line and names the product it leaves out", async () => {
  const s = fortiosSync("CVE-2026-90301", [entry([CLOSED, UNPARSED]), entry([CLOSED], { product: "fortiproxy" })]);
  const html = await renderCve(s, "/cve/CVE-2026-90301");
  assert.ok(!oneWarning(html, ["FortiOS"]).includes("FortiProxy"), "the readable product is not in the explanation");
  assert.match(section(html, "cve-affected") ?? "", /<h3>FortiOS<\/h3>/, "the unreadable product is a heading too");
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.ok(fix.includes(`No fixed version is shown for FortiOS. ${ELSEWHERE}`), fix);
  assert.deepEqual(items(html, "cve-fix"), ["For versions from 7.2.0: fixed in 7.2.11"], "only FortiProxy's line");
  assert.ok(!fix.includes(COPY.unverified), "the explanation is not repeated");
});

test("section 3 leaves nothing out when every product is readable, and only points to section 2 when none is", async () => {
  const all = sectionText(await renderCve(fortiosSync("CVE-2026-90302", [entry([CLOSED])]), "/cve/CVE-2026-90302"), "cve-fix") ?? "";
  assert.ok(!all.includes("No fixed version is shown") && !all.includes(ELSEWHERE), all);
  const none = await renderCve(fortiosSync("CVE-2026-90303", [entry([UNPARSED])]), "/cve/CVE-2026-90303");
  assert.equal(sectionText(none, "cve-fix"), ELSEWHERE);
});

test("two unreadable reasons in one vendor give one explanation each, with its own products and an advisory route", async () => {
  const s = fortiosSync("CVE-2026-90304", [
    entry([UNPARSED], { has_unparsed: true }),
    entry([UNPARSED], { product: "fortiproxy", has_unparsed: true }),
    entry([UNPARSED], { product: "fortimail" }),
  ]);
  const html = await renderCve(s, "/cve/CVE-2026-90304");
  const all = warnings(html);
  assert.equal(all.length, 2, all.join(" | "));
  assert.ok(all[0]?.includes("FortiOS") && all[0].includes("FortiProxy") && !all[0].includes("FortiMail"), all[0]);
  assert.ok(all[0]?.includes("Reason: a rule could not be read. No verified fix"), all[0]);
  assert.ok(all[1]?.includes("FortiMail") && !all[1].includes("FortiOS"), all[1]);
  assert.ok(all[1]?.includes("Reason: a rule is not a version statement. No verified fix"), all[1]);
  for (const w of all) assert.ok(w.endsWith("Check the advisory: NVD: CVE-2026-90304"), w);
});

test("a record with no entries says our data has no rules and that we could not decide, with no fix", async () => {
  const html = await renderCve(fortiosSync("CVE-2026-90305", []), "/cve/CVE-2026-90305");
  assert.deepEqual(warnings(html), [
    "Our data has no version rules for this CVE, so we could not decide which versions it affects. No verified fix is available here. Check the advisory: NVD: CVE-2026-90305",
  ]);
  assert.equal(sectionText(html, "cve-fix"), ELSEWHERE);
});

test("an advisory address that is not a link is labelled, so it does not read as the page's own words", async () => {
  const url = "Fixed in 7.4.3. Upgrade now.";
  const id = "CVE-2026-90306";
  const unmatched = fortiosSync(id, [], { references: [{ url }] });
  (unmatched.vendors.get("fortinet") as Json[])[0].unmapped_products = [{ product_raw: "Forti Widget", cves: [id] }];
  for (const s of [fortiosSync(id, [entry([UNPARSED])], { references: [{ url }] }), fortiosSync(id, [], { references: [{ url }] }), unmatched]) {
    const html = await renderCve(s, `/cve/${id}`);
    const warning = oneWarning(html, [url]);
    assert.ok(warning.endsWith(`No verified fix is available here. Check the advisory: ${url}`), warning);
    assert.ok(!hasAnchor(html, url));
    assert.ok(!(sectionText(html, "cve-fix") ?? "").includes("link"), "section 3 promises no link");
  }
});

test("several unmatched labels are quoted, so a label that holds a slash still reads as one", async () => {
  const id = "CVE-2026-90307";
  const s = fortiosSync(id, []);
  (s.vendors.get("fortinet") as Json[])[0].unmapped_products = ["Forti A / Forti B", "Forti C"].map((product_raw) => ({ product_raw, cves: [id] }));
  oneWarning(await renderCve(s, `/cve/${id}`), ['"Forti A / Forti B", "Forti C".']);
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
  assert.deepEqual(components, ["AdvisoryLink", "CveLink", "CveOrgLink", "FetchedUrl", "Links", "MethodLink", "NvdLink", "ReleasesLink"], "a new link component is added to this test");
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
    h(links.ReleasesLink),
    h(links.MethodLink),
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
      // The one same-origin constant: MethodLink's coverage-page anchor (U6.7).
      const ok = frag ? parseCveId(frag[1]).ok && parseCveId(frag[1]).id === frag[1] : href === "/coverage.html#method" || CLI_LINK(href);
      assert.ok(ok, `links.tsx emitted href=${href.slice(0, 80)}`);
    }
  }
  assert.ok(seen > 20, `the battery made links (${seen})`);
});

// ---------------------------------------------------------------- round 2: D-13, the default-unknown line, hostile sizes

test("VER-1 (-) D-13: an unmapped string that lists this CVE makes every product of its vendor unverified, with no fix line", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  (s.vendors.get("fortinet") as Json[])[0].unmapped_products = [{ product_raw: "FortiX", cves: ["CVE-2026-104286"] }];
  const html = await renderCve(s, "/cve/CVE-2026-104286");
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("No verified fix is available"), "FortiMail shows the unverified line");
  assert.ok(!(sectionText(html, "cve-affected") ?? "").includes("inclusive"), "no rule sentence for FortiMail");
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.ok(!fix.includes(COPY.unverified));
  assert.ok(noFix(textOf(html)), "no fix line anywhere");
});

test("VER-1 (-) D-13: an unmapped string with no CVE list makes every product of its vendor unverified", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  (s.vendors.get("fortinet") as Json[])[0].unmapped_products = [{ product_raw: "FortiY" }];
  const html = await renderCve(s, "/cve/CVE-2026-104286");
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("No verified fix is available"));
  assert.ok(noFix(textOf(html)));
});

test("VER-1 (+) an unmapped string that lists another CVE leaves this CVE's products readable", async () => {
  const s = corpusSync(["CVE-2026-104286"]);
  (s.vendors.get("fortinet") as Json[])[0].unmapped_products = [{ product_raw: "FortiX", cves: ["CVE-2026-90999"] }];
  const fix = sectionText(await renderCve(s, "/cve/CVE-2026-104286"), "cve-fix") ?? "";
  assert.ok(fix.includes("listed up to"), fix);
});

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
const ranges = (n: number) => Array.from({ length: n }, (_, i) => range(`7.${i}.0`, `7.${i}.5`, true));

test("PRI-2 (-) a product with a hostile number of rules renders in bounded time, as unverified with no fix line", async () => {
  const { html, ms } = await timed("/cve/CVE-2026-90201", fortiosSync("CVE-2026-90201", [entry(ranges(5000))]));
  assert.ok(ms < BOUND_MS, `rendered in ${ms.toFixed(0)} ms`);
  assert.ok((sectionText(html, "cve-affected") ?? "").includes(COPY.unverified));
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.ok(!fix.includes(COPY.unverified));
  assert.ok(noFix(fix));
});

test("PRI-2 (-) a product spread over a hostile number of entries renders in bounded time, as unverified", async () => {
  const many = Array.from({ length: 30_000 }, (_, i) => entry([exact(`7.${i}.1`)]));
  const { html, ms } = await timed("/cve/CVE-2026-90202", fortiosSync("CVE-2026-90202", many));
  assert.ok(ms < BOUND_MS,`rendered in ${ms.toFixed(0)} ms`);
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("No verified fix is available"));
});

test("PRI-2 (+) a product at the probe-work limit is still read, with its fix lines, in bounded time", async () => {
  const { MAX_PROBE_WORK } = await load("templates/rules.ts");
  assert.equal(MAX_PROBE_WORK, 90_000, "rules.ts exports the probe-work limit");
  // n distinct upper bounds x n rules = 300 x 300: at the limit, not over it.
  const n = Math.floor(Math.sqrt(MAX_PROBE_WORK));
  const { html, ms } = await timed("/cve/CVE-2026-90203", fortiosSync("CVE-2026-90203", [entry(ranges(n))]));
  assert.ok(ms < BOUND_MS, `rendered in ${ms.toFixed(0)} ms`);
  const lines = items(html, "cve-fix");
  assert.equal(lines.length, n);
  assert.ok(lines.includes("For versions from 7.0.0: listed up to 7.0.5; check the advisory for a fixed version"), lines[0]);
});

/** Plausible IOS spellings ("15.2(7)E7"), distinct, as many as asked. */
function iosSpellings(n: number): string[] {
  const out: string[] = [];
  for (const main of ["12.2", "12.4", "15.0", "15.1", "15.2", "15.3", "15.4", "15.5", "15.6", "15.7", "15.8", "15.9"])
    for (let rebuild = 1; rebuild <= 9; rebuild++)
      for (const train of ["E", "M", "T", "S", "SY", "SE", "EY", "EX"])
        for (const n2 of ["", "1", "2", "3", "4", "5", "6", "7", "8", "9"]) if (out.length < n) out.push(`${main}(${rebuild})${train}${n2}`);
  assert.equal(out.length, n, "enough spellings");
  return out;
}
/** A cisco-ios-software record with this many exact affected versions, through the real normaliser (CVE-2025-20169's shape). */
function iosExactSync(id: string, n: number) {
  const rec = {
    id,
    filedBy: "cisco",
    affected: [{ vendor: "Cisco", product: "IOS", defaultStatus: "unaffected", versions: iosSpellings(n).map((version) => ({ version, status: "affected" })) }],
  };
  const cve = publishedCve(rec, realCatalog());
  assert.equal(cve.entries[0].product, "cisco-ios-software");
  assert.equal(cve.entries[0].rules.length, n);
  assert.ok(cve.entries[0].rules.every((r: Json) => r.kind === "exact"), "every rule is an exact version");
  return syncOf([["cisco", [vendorFile("cisco", [cve])]]]);
}

test("R3 (+) a long exact list (2949 versions, the shape of CVE-2025-20169 Cisco IOS) is read: its versions are listed, in bounded time", async () => {
  const { html, ms } = await timed("/cve/CVE-2026-90204", iosExactSync("CVE-2026-90204", 2949));
  assert.ok(ms < BOUND_MS, `rendered in ${ms.toFixed(0)} ms`);
  const affected = sectionText(html, "cve-affected") ?? "";
  assert.ok(!affected.includes(COPY.unverified), affected.slice(0, 300));
  const listed = items(html, "cve-affected").filter((l) => l.startsWith("version "));
  assert.equal(listed.length, 2949);
  assert.ok(listed.includes("version 15.1(7)E1"), listed[0]);
  const fix = items(html, "cve-fix");
  assert.ok(fix.includes("For version 15.1(7)E1: No fixed version listed"), fix[0]);
});

test("R3 (-) one product with 301 distinct upper bounds x 301 rules (over the probe-work limit) is unverified with no fix line", async () => {
  const { html, ms } = await timed("/cve/CVE-2026-90205", fortiosSync("CVE-2026-90205", [entry(ranges(301))]));
  assert.ok(ms < BOUND_MS, `rendered in ${ms.toFixed(0)} ms`);
  assert.ok((sectionText(html, "cve-affected") ?? "").includes(COPY.unverified));
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.ok(!fix.includes(COPY.unverified));
  assert.ok(noFix(fix));
});

test("R3 (-) products each under the probe-work limit but over it together: every product on the page is unverified, no fix line", async () => {
  // 3 products x (200 bounds x 200 rules) = 120,000 > 90,000; each alone is 40,000.
  const s = fortiosSync("CVE-2026-90206", ["fortios", "fortimail", "fortiproxy"].map((product) => entry(ranges(200), { product })));
  const { html, ms } = await timed("/cve/CVE-2026-90206", s);
  assert.ok(ms < BOUND_MS, `rendered in ${ms.toFixed(0)} ms`);
  const fix = sectionText(html, "cve-fix") ?? "";
  assert.equal(count(fix, COPY.unverified), 0);
  assert.ok(noFix(fix));
  assert.equal(count(sectionText(html, "cve-affected") ?? "", COPY.unverified), 1);
  oneWarning(html, ["FortiOS", "FortiMail", "FortiProxy"]);
});

test("R3 (-) one product with 5001 exact rules (over the flat rule limit) is unverified", async () => {
  const { MAX_PRODUCT_RULES } = await load("templates/rules.ts");
  assert.equal(MAX_PRODUCT_RULES, 5000, "rules.ts exports the flat rule limit");
  const { html, ms } = await timed("/cve/CVE-2026-90207", iosExactSync("CVE-2026-90207", 5001));
  assert.ok(ms < BOUND_MS, `rendered in ${ms.toFixed(0)} ms`);
  assert.ok((sectionText(html, "cve-affected") ?? "").includes(COPY.unverified));
  assert.ok((sectionText(html, "cve-affected") ?? "").includes("No verified fix is available"));
});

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

test("CVE header shows calendar dates and a route home", async () => {
  const id = "CVE-2026-104286";
  const html = await renderCve(fortiosSync(id, [entry([CLOSED])]), `/cve/${id}`);
  const header = sectionText(html, "cve-title") ?? "";
  assert.match(header, /Published 2026-11-01\./);
  assert.match(header, /Updated 2026-11-01\./);
  assert.match(header, /Back to Edge Watchlist/);
});

test("CVE references keep the other sources and show the tagged advisory once", async () => {
  const id = "CVE-2026-104286";
  const url = "https://example.org/advisory";
  const other = "https://example.org/report";
  const references = [{ url: other }, { url, tags: ["vendor-advisory"] }, { url }];
  const html = await renderCve(fortiosSync(id, [entry([CLOSED])], { references }), `/cve/${id}`);
  const links = section(html, "cve-links") ?? "";
  assert.ok(hasAnchor(links, other));
  assert.equal(attributes(links).filter(([k, v]) => k === "href" && v === url).length, 1);
});

test("A multi-product CVE explains train limits once", async () => {
  const html = await renderCve(corpusSync(["CVE-2025-62675"]), "/cve/CVE-2025-62675");
  assert.equal(sectionText(html, "cve-affected")?.split(COPY.q3).length, 2);
});

test("combined source label has one explanation, one advisory route and no guessed fix", async () => {
  const id = "CVE-2018-13379";
  const raw = "Fortinet FortiOS, FortiProxy";
  const s = fortiosSync(id, []);
  cveOf(s,"fortinet").references = [];
  (s.vendors.get("fortinet") as Json[])[0].unmapped_products = [{product_raw:raw,cves:[id]}];
  const html = await renderCve(s, "/cve/"+id);
  const affected = section(html,"cve-affected") ?? "";
  assert.equal(count(textOf(html),raw),1);
  assert.equal(count(affected,"<a "),1);
  assert.ok(hasAnchor(affected,nvd(id)));
  assert.match(textOf(affected),/verify affected versions separately/);
  assert.equal(count(textOf(html),"No verified fix is available"),1);
  assert.equal(count(html,"data-warning="),1);
  assert.ok(noFix(textOf(html)));
});
