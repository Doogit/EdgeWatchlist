// U6.7 PR 3b expected behaviour: the single-device checker on the home page and its result states (spec
// "Checker result states"). The verdict comes from the one matcher path (checkDevices); the page only chooses
// the words. States are rendered on the server-rendered markup of the result; e2e/home-checker.spec.ts drives the form.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { DeviceRow } from "../src/check.ts";
import type { Load } from "../src/data.tsx";
import { DataContext } from "../src/data.tsx";
import { Home } from "../src/pages/Home.tsx";
import type { SyncResult } from "../src/sync.ts";

const TODAY = "2026-12-21";
const NOW = () => new Date("2026-12-21T12:00:00Z");
const EXPLAINER = "not_listed means no CVE record names this version, not that it is safe. Unverified means we could not decide.";
const BANNER = "Vendor may no longer assess this release for new CVEs. No listing is not evidence of safety.";
const ROW = (version: string, over: Partial<DeviceRow> = {}): DeviceRow => ({ vendor: "Fortinet", product: "FortiOS", version, ...over });

type Ok = Extract<SyncResult, { ok: true }>;
type Train = Record<string, unknown>;
const train = (over: Train = {}): Train => ({ train: "7.4", status: "supported", eol_date: null, source_url: null, as_of: "2026-06-01", ...over });
const catalog = (trains: Train[] = []) => ({
  schema_version: "1.0",
  vendors: [
    {
      slug: "fortinet",
      name: "Fortinet",
      profile: "fortinet",
      products: [
        {
          slug: "fortios",
          name: "FortiOS",
          kind: null,
          version_pattern: "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}$",
          platforms: [],
          aliases: [{ source: "cna", vendor: "Fortinet", product: "FortiOS" }],
          trains,
        },
      ],
      out_of_scope: [],
    },
  ],
});
const vendorFile = (cves: unknown[]) => ({ schema_version: "1.0", vendor: "fortinet", cves, unmapped_products: [] });
const affectedCve = {
  id: "CVE-2025-00001",
  state: "published",
  entries: [{ product: "fortios", default_status: "unaffected", platforms: [], rules: [{ kind: "range", status: "affected", lo: "7.4.0", hi: "7.4.9", hiInclusive: false, parser: "generic", raw: { version: "7.4.0", upper: "7.4.9" } }] }],
};
const sync = (over: Partial<Ok> = {}, trains: Train[] = [], cves: unknown[] = []): Ok => ({
  ok: true,
  index: { schema_version: "1.0", generated_at: "2026-12-21T11:00:00Z", seq: 1, rules_format: "1.0.0", status: { last_ingest_at: "2026-12-21T11:00:00Z", ingest_lag_minutes: 0 }, files: [] },
  catalog: catalog(trains),
  signals: { schema_version: "1.0", cves: [] },
  safeVersions: { schema_version: "1.0", rows: [] },
  vendors: new Map([["fortinet", [vendorFile(cves)]]]),
  unverifiedVendors: new Map(),
  allUnverified: null,
  warnings: [],
  ...over,
});
const done = (result: SyncResult): Load => ({ state: "done", result });

async function render(load: Load, row: DeviceRow | null): Promise<string> {
  let mod: typeof import("../src/home-checker.tsx");
  try {
    mod = await import("../src/home-checker.tsx");
  } catch {
    assert.fail("apps/web/src/home-checker.tsx does not exist");
  }
  return renderToStaticMarkup(createElement(mod.CheckerResult, { load, row, today: TODAY, now: NOW, onRetry: () => {} }));
}
const visible = (h: string) => h.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

test("C1 no input yet: asks for a product and a version, and gives no verdict", async () => {
  const v = visible(await render(done(sync()), null));
  assert.match(v, /Choose a vendor and a product, and enter a version\./);
  assert.doesNotMatch(v, /Affected|Not listed|Unverified:/);
});

test("C2 loading: says so, and gives no verdict", async () => {
  const v = visible(await render({ state: "loading" }, ROW("7.4.8")));
  assert.match(v, /Loading the data…/);
  assert.doesNotMatch(v, /Not listed|Affected/);
});

test("C3 fetch error: the result is not clean, the reason shows, and Try again is offered", async () => {
  const h = await render(done({ ok: false, reason: "the data download failed: offline" }), ROW("7.4.8"));
  assert.match(visible(h), /The data could not be loaded, so no result can be given: the data download failed: offline\./);
  assert.match(h, /Try again/);
  assert.doesNotMatch(visible(h), /Not listed/);
});

test("C4 catalog loaded but a vendor's data failed: unverified with the reason, never not listed", async () => {
  const v = visible(await render(done(sync({ unverifiedVendors: new Map([["fortinet", "its file failed a check"]]) })), ROW("7.4.8")));
  assert.match(v, /Unverified/);
  assert.match(v, /its file failed a check/);
  assert.doesNotMatch(v, /Not listed:/);
});

test("C5 product not covered: fixed copy", async () => {
  const v = visible(await render(done(sync()), ROW("1.0.0", { vendor: "Acme", product: "Widget" })));
  assert.match(v, /We do not cover this product; this is not a clean result/);
  assert.doesNotMatch(v, /Not listed:/);
});

test("C6 version could not be read: unverified", async () => {
  const v = visible(await render(done(sync()), ROW("banana")));
  assert.match(v, /Unverified: this version could not be read/);
  assert.doesNotMatch(v, /Not listed:/);
});

test("C7 affected: names the CVE and links to its page", async () => {
  const html = await render(done(sync({}, [], [affectedCve])), ROW("7.4.8"));
  const v = visible(html);
  assert.match(v, /Affected:/);
  assert.match(v, /CVE-2025-00001/);
  assert.match(html, /href="#\/cve\/CVE-2025-00001"/);
});

test("C7b affected, inclusive bound: says how far the record lists, and never that a later version is not listed", async () => {
  const [entry] = affectedCve.entries;
  // Two trains: a version after the first bound (7.6.2) is affected too.
  const rules = [["7.4.0", "7.4.9"], ["7.6.0", "7.6.3"]].map(([lo, hi]) => ({ ...entry?.rules[0], lo, hi, hiInclusive: true, raw: { version: lo, upper: hi } }));
  const cve = { ...affectedCve, entries: [{ ...entry, rules }] };
  const at = async (version: string) => visible(await render(done(sync({}, [], [cve])), ROW(version)));
  const v = await at("7.4.8");
  assert.match(v, /listed up to 7\.4\.9; check the advisory for a fixed version/);
  assert.doesNotMatch(v, /later than|is not listed/);
  assert.match(await at("7.6.2"), /Affected:/);
});

test("C8 unverified from the matcher (a CVE it cannot decide)", async () => {
  const hard = { ...affectedCve, entries: [{ product: "fortios", default_status: "unknown", platforms: [], rules: [] }] };
  const v = visible(await render(done(sync({}, [], [hard])), ROW("7.4.8")));
  assert.match(v, /Unverified: we could not decide/);
  assert.doesNotMatch(v, /Not listed:/);
});

test("C9 not_listed: says no CVE record lists this version as affected, with no success styling", async () => {
  const h = await render(done(sync()), ROW("7.4.8"));
  assert.match(visible(h), /Not listed: no CVE record lists this version as affected\./);
  assert.doesNotMatch(h, /green|success|\bok\b|\bgood\b|\bsafe\b[^.]*class/i);
});

test("C10 every result states the explainer", async () => {
  for (const [load, row] of [
    [done(sync()), ROW("7.4.8")],
    [done(sync({}, [], [affectedCve])), ROW("7.4.8")],
    [done(sync()), ROW("banana")],
    [done({ ok: false, reason: "x" }), ROW("7.4.8")],
    [done(sync()), ROW("1.0.0", { vendor: "Acme", product: "Widget" })],
  ] as const) assert.ok(visible(await render(load, row)).includes(EXPLAINER), "explainer present");
});

test("C11 not_listed on an end-of-life train shows the banner above the verdict", async () => {
  const v = visible(await render(done(sync({}, [train({ status: "end_of_life", eol_date: "2025-01-01" })])), ROW("7.4.8")));
  assert.ok(v.includes(BANNER));
  assert.ok(v.indexOf(BANNER) < v.indexOf("Not listed:"), "banner first");
});

test("C12 not_listed with unknown or stale end-of-life status shows it as unknown, with the date", async () => {
  const unknown = visible(await render(done(sync({}, [train({ status: "unknown" })])), ROW("7.4.8")));
  assert.match(unknown, /End-of-life status unknown \(as of 2026-06-01\)/);
  const stale = visible(await render(done(sync({}, [train({ as_of: "2025-01-01" })])), ROW("7.4.8")));
  assert.match(stale, /End-of-life status unknown \(as of 2025-01-01\)/);
  assert.doesNotMatch(unknown, new RegExp(BANNER));
});

test("C13 the banner is not shown for a supported train or for an affected result", async () => {
  assert.ok(!visible(await render(done(sync({}, [train()])), ROW("7.4.8"))).includes(BANNER));
  const eol = [train({ status: "end_of_life", eol_date: "2025-01-01" })];
  assert.ok(!visible(await render(done(sync({}, eol, [affectedCve])), ROW("7.4.8"))).includes(BANNER));
});

test("C14 fetched text renders as text", async () => {
  const h = await render(done(sync({ unverifiedVendors: new Map([["fortinet", "<img src=x onerror=alert(1)>"]]) })), ROW("7.4.8"));
  assert.doesNotMatch(h, /<img/);
});

test("C16 an unmapped product string with no CVE list: unverified, and the CVEs found are still listed", async () => {
  const file = { ...vendorFile([affectedCve]), unmapped_products: [{ product_raw: "FortiThing" }] };
  const h = await render(done(sync({ vendors: new Map([["fortinet", [file]]]) })), ROW("7.4.8"));
  assert.match(visible(h), /Unverified/);
  assert.match(visible(h), /CVE-2025-00001/);
  assert.match(h, /href="#\/cve\/CVE-2025-00001"/);
  assert.doesNotMatch(visible(h), /Not listed:/);
});

test("C17 a stale end-of-life row shows the banner with its date, and never says the status is unknown", async () => {
  const v = visible(await render(done(sync({}, [train({ status: "end_of_life", eol_date: "2024-01-01", as_of: "2024-06-01" })])), ROW("7.4.8")));
  assert.ok(v.includes(BANNER));
  assert.doesNotMatch(v, /End-of-life status unknown/);
});

test("C18 stale data is said beside the result", async () => {
  const old = { status: { last_ingest_at: "2026-12-18T11:00:00Z", ingest_lag_minutes: 0 } };
  const index = { ...sync().index, ...old };
  const v = visible(await render(done(sync({ index })), ROW("7.4.8")));
  assert.match(v, /data is stale/);
});

test("C19 unknown end-of-life status is said beside an affected verdict too", async () => {
  const v = visible(await render(done(sync({}, [train({ status: "unknown" })], [affectedCve])), ROW("7.4.8")));
  assert.match(v, /Affected:/);
  assert.match(v, /End-of-life status unknown \(as of 2026-06-01\)/);
});

test("C22 a stale end-of-life row beside an affected verdict says the status is unknown, with its date", async () => {
  const v = visible(await render(done(sync({}, [train({ status: "end_of_life", eol_date: "2024-01-01", as_of: "2024-06-01" })], [affectedCve])), ROW("7.4.8")));
  assert.match(v, /Affected:/);
  assert.match(v, /End-of-life status unknown \(as of 2024-06-01\)/);
  assert.ok(!v.includes(BANNER));
});

test("C20 the result region is the only live region, so nothing is announced twice", async () => {
  const h = await render(done({ ok: false, reason: "x" }), ROW("7.4.8"));
  assert.doesNotMatch(h, /role="(alert|status)"|aria-live/);
});

test("C21 the checker's Try again button has its own accessible name", async () => {
  const h = await render(done({ ok: false, reason: "x" }), ROW("7.4.8"));
  assert.match(h, /<button[^>]*aria-label="Try again: load the data for the checker"[^>]*>\s*Try again\s*<\/button>/);
});

test("C15 Home shows the checker first, then Active edge threats, then the CLI link, with the privacy line (D-68)", () => {
  const value = { load: { state: "loading" } as Load, rows: [], setRows: () => {}, retry: () => {}, cancel: () => {} };
  const h = renderToStaticMarkup(createElement(DataContext.Provider, { value }, createElement(Home)));
  const at = (s: string) => h.indexOf(s);
  assert.ok(at("Your device list stays in this browser.") > 0, "privacy line");
  assert.match(h, /<div aria-live="polite">/, "the checker's result is one live region");
  assert.ok(at("Check one device") > 0, "checker heading");
  assert.ok(at("Check one device") < at("Active edge threats"), "checker before active threats");
  assert.ok(at("Active edge threats") < at("releases"), "active threats before CLI link");
});
