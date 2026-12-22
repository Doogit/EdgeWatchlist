// U6.3 expected behaviour: the page's device check and device file. Verdicts come from packages/matcher
// only (rule 1); anything the page cannot load or compare is unverified with a reason (rule 2); nothing
// the user types shapes a request, the URL or the history (rule 3, D-53, D-68 canary).
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  type CheckDevice,
  checkDevices,
  type CheckItem,
  type DeviceRow,
  editDevice,
  MAX_DEVICE_FILE_BYTES,
  MAX_DEVICES,
  newItemCache,
  openDeviceFile,
  saveDeviceFile,
  staleWarning,
} from "../src/check.ts";
import { type SyncResult, syncWithDeadline } from "../src/sync.ts";

const NOW = () => new Date("2026-12-16T18:00:00Z");
type Ok = Extract<SyncResult, { ok: true }>;

const catalog = () => ({
  schema_version: "1.0",
  vendors: [
    {
      slug: "fortinet",
      name: "Fortinet",
      profile: "fortinet",
      products: [{ slug: "fortios", name: "FortiOS", kind: null, version_pattern: "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}$", platforms: [], aliases: [{ source: "cna", vendor: "Fortinet", product: "FortiOS" }] }],
      out_of_scope: [],
    },
  ],
});

const fortinetFile = () => ({
  schema_version: "1.0",
  vendor: "fortinet",
  cves: [
    {
      id: "CVE-2025-00001",
      state: "published",
      entries: [{ product: "fortios", default_status: "unaffected", platforms: [], rules: [{ kind: "range", status: "affected", lo: "7.4.0", hi: "7.4.9", hiInclusive: false, parser: "generic", raw: { version: "7.4.0", upper: "7.4.9" } }] }],
    },
  ],
  unmapped_products: [],
});

function syncOf(over: Partial<Ok> = {}): Ok {
  return {
    ok: true,
    index: {
      schema_version: "1.0",
      generated_at: "2026-12-16T17:00:00Z",
      seq: 1,
      rules_format: "1.0.0",
      status: { last_ingest_at: "2026-12-16T17:00:00Z", ingest_lag_minutes: 0 },
      files: [],
    },
    catalog: catalog(),
    signals: { schema_version: "1.0", cves: [] },
    safeVersions: { schema_version: "1.0", rows: [] },
    vendors: new Map([["fortinet", [fortinetFile()]]]),
    unverifiedVendors: new Map(),
    allUnverified: null,
    warnings: [],
    ...over,
  };
}

const ROW: DeviceRow = { vendor: "Fortinet", product: "FortiOS", version: "7.4.8" };

test("a loaded vendor gives the matcher's verdict per CVE", () => {
  const r = checkDevices(syncOf(), [ROW], NOW);
  assert.equal(r.devices.length, 1);
  assert.equal(r.devices[0]?.status, "checked");
  assert.deepEqual(
    r.devices[0]?.items.map((i) => [i.cve, i.verdict]),
    [["CVE-2025-00001", "affected"]],
  );
});

test("a vendor in unverifiedVendors gives unverified with a reason, never not_affected", () => {
  const s = syncOf({ vendors: new Map(), unverifiedVendors: new Map([["fortinet", "its file failed its hash check"]]) });
  const r = checkDevices(s, [ROW], NOW);
  assert.equal(r.devices.length, 1);
  assert.equal(r.devices[0]?.status, "unverified");
  assert.equal(r.devices[0]?.code, "vendor_unverified");
  assert.ok(r.devices[0]?.reason, "a reason is shown");
});

test("a vendor's one file is read as its whole body, even with a part field", () => {
  const r = checkDevices(syncOf({ vendors: new Map([["fortinet", [{ ...fortinetFile(), part: { n: 1, of: 2 } }]]]) }), [ROW], NOW);
  assert.equal(r.devices[0]?.status, "checked");
});

test("an item cache filled from one sync result is not used with another", () => {
  const cache = newItemCache();
  const a = syncOf();
  assert.equal(checkDevices(a, [ROW], NOW, cache).devices[0]?.items[0]?.verdict, "affected");
  const file = fortinetFile();
  file.cves[0].entries[0].rules[0].hi = "7.4.5"; // 7.4.8 is now past the fix
  const b = syncOf({ vendors: new Map([["fortinet", [file]]]) });
  assert.equal(checkDevices(b, [ROW], NOW, cache).devices[0]?.items[0]?.verdict, checkDevices(b, [ROW], NOW).devices[0]?.items[0]?.verdict);
  assert.notEqual(checkDevices(b, [ROW], NOW, cache).devices[0]?.items[0]?.verdict, "affected");
});

test("the page window: 100 a page, clamped when the list shrinks, absolute positions", async () => {
  const { pageWindow } = await import("../src/check-page.tsx");
  assert.deepEqual(pageWindow(0, 0), { at: 0, start: 0, end: 0, pages: 1 });
  assert.deepEqual(pageWindow(100, 0), { at: 0, start: 0, end: 100, pages: 1 });
  assert.deepEqual(pageWindow(101, 1), { at: 1, start: 100, end: 101, pages: 2 });
  assert.deepEqual(pageWindow(150, 5), { at: 1, start: 100, end: 150, pages: 2 }, "a page past the end shows the last page");
  assert.deepEqual(pageWindow(20_000, 199), { at: 199, start: 19_900, end: 20_000, pages: 200 });
});

test("a vendor in neither map gives unverified with a reason", () => {
  const r = checkDevices(syncOf({ vendors: new Map() }), [ROW], NOW);
  assert.equal(r.devices.length, 1);
  assert.equal(r.devices[0]?.status, "unverified");
  assert.equal(r.devices[0]?.code, "vendor_file_missing");
  assert.ok(r.devices[0]?.reason);
});

test("allUnverified makes every device unverified with that reason", () => {
  const r = checkDevices(syncOf({ allUnverified: "the data uses rules_format 2.0.0" }), [ROW, { ...ROW, version: "7.6.1" }], NOW);
  assert.equal(r.devices.length, 2);
  for (const d of r.devices) {
    assert.equal(d.status, "unverified");
    assert.match(d.reason ?? "", /rules_format/);
    assert.equal(d.items.length, 0);
  }
});

test("a failed sync makes every device unverified with the sync's reason", () => {
  const r = checkDevices({ ok: false, reason: "index.json could not be fetched" }, [ROW], NOW);
  assert.equal(r.devices.length, 1);
  assert.equal(r.devices[0]?.status, "unverified");
  assert.equal(r.devices[0]?.code, "data_unavailable");
  assert.match(r.devices[0]?.reason ?? "", /index\.json/);
});

test("a row with a blank or overlong field is unverified with a reason, not dropped", () => {
  const r = checkDevices(syncOf(), [{ ...ROW, version: " " }, { ...ROW, version: "7".repeat(101) }], NOW);
  assert.equal(r.devices.length, 2);
  for (const d of r.devices) {
    assert.equal(d.status, "unverified");
    assert.equal(d.code, "row_invalid");
    assert.ok(d.reason);
  }
});

test("length is counted after the trim and in code points, as in the CLI", () => {
  const r = checkDevices(syncOf(), [{ ...ROW, version: ` ${"7".repeat(100)} ` }, { ...ROW, name: "😀".repeat(200) }, { ...ROW, name: "😀".repeat(201) }], NOW);
  assert.equal(r.devices[0]?.code, "version_pattern_failed", "100 characters inside blanks are not too long");
  assert.equal(r.devices[1]?.status, "checked", "200 emoji are 200 characters, not 400");
  assert.equal(r.devices[2]?.code, "row_invalid");
  assert.match(r.devices[2]?.reason ?? "", /^the name is longer than 200 characters$/);
});

test("staleness: an unreadable time and a time far in the future each give their own warning", () => {
  const at = (last: string) => staleWarning({ status: { last_ingest_at: last, ingest_lag_minutes: 0 } }, NOW);
  assert.match(at("not a time") ?? "", /^the data's last ingest time cannot be read/);
  assert.match(at("2026-12-18T18:00:01Z") ?? "", /more than 24 hours in the future/);
  assert.equal(at("2026-12-17T17:00:00Z"), null, "under 24 hours ahead is no warning");
  assert.match(at("2026-12-15T17:59:59Z") ?? "", /^data is stale: /);
  const s = syncOf();
  s.index.status.last_ingest_at = "not a time";
  const r = checkDevices(s, [ROW], NOW);
  assert.equal(r.stale, at("not a time"));
  assert.ok(r.warnings.includes(r.stale as string), "the stale line is also among the warnings");
});

test("a texts-file warning (vendor text only) is not shown on the device check", () => {
  const r = checkDevices(syncOf({ warnings: ["texts: not found; vendor text is not available"] }), [ROW], NOW);
  assert.ok(!r.warnings.some((w) => /texts/.test(w)));
});

test("data older than 24 hours at render time gives a warning, even if it was fresh at sync time; fresh data gives none", () => {
  const s = syncOf();
  s.index.status.last_ingest_at = "2026-12-14T00:00:00Z";
  const r = checkDevices(s, [ROW], NOW);
  assert.ok(r.warnings.some((w) => /stale/.test(w)), "a staleness warning is shown");
  assert.ok(!checkDevices(syncOf(), [ROW], NOW).warnings.some((w) => /stale/.test(w)));
});

// ---------------------------------------------------------------- the device file

test("a device file saved and opened again gives the same list", () => {
  const list: DeviceRow[] = [ROW, { vendor: "Cisco", product: "Cisco NX-OS Software", version: "9.3(7a)", name: "core-sw-1" }];
  const opened = openDeviceFile(saveDeviceFile(list));
  assert.equal(opened.ok, true, opened.ok ? "" : opened.reason);
  if (opened.ok) {
    assert.deepEqual(opened.devices, list);
    assert.equal(opened.rejected.length, 0);
  }
});

test("a malformed device file is refused with a reason", () => {
  for (const text of ["{not json", "[]", '{"devices":[]}', '{"schema_version":"2.0","devices":[]}', '{"schema_version":"1.0"}']) {
    const r = openDeviceFile(text);
    assert.equal(r.ok, false, text);
    if (!r.ok) assert.ok(r.reason, text);
  }
});

test("an oversized device file is refused with a reason", () => {
  const r = openDeviceFile(" ".repeat(MAX_DEVICE_FILE_BYTES + 1));
  assert.equal(r.ok, false);
  if (!r.ok) assert.match(r.reason, /^the file is too large: \d+ bytes/);
});

test("the size limit counts UTF-8 bytes, not characters", () => {
  const text = "é".repeat(MAX_DEVICE_FILE_BYTES / 2 + 1); // under the limit in characters, over it in bytes
  const r = openDeviceFile(text);
  assert.equal(r.ok, false);
  if (!r.ok) assert.match(r.reason, new RegExp(`^the file is too large: ${MAX_DEVICE_FILE_BYTES + 2} bytes`));
});

test("a device file with more than MAX_DEVICES devices is refused with a reason", () => {
  const r = openDeviceFile(JSON.stringify({ schema_version: "1.0", devices: new Array(MAX_DEVICES + 1).fill(0) }));
  assert.equal(r.ok, false);
  if (!r.ok) assert.match(r.reason, new RegExp(`lists ${MAX_DEVICES + 1} devices, over the limit of ${MAX_DEVICES}`));
  assert.equal(openDeviceFile(JSON.stringify({ schema_version: "1.0", devices: new Array(MAX_DEVICES).fill(0) })).ok, true);
});

test("a row the check accepts survives a save and open: lengths are counted after the trim, in code points", () => {
  const list: DeviceRow[] = [
    { ...ROW, version: `7.4.8${" ".repeat(100)}` },
    { ...ROW, product: "😀".repeat(200) },
    { ...ROW, name: "😀".repeat(200) },
  ];
  for (const d of checkDevices(syncOf(), list, NOW).devices) assert.notEqual(d.code, "row_invalid");
  const r = openDeviceFile(saveDeviceFile(list));
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.deepEqual(r.rejected, []);
    assert.deepEqual(r.devices, list);
  }
});

// A full device file must not freeze the page: with many devices the per-CVE tables are drawn only when a
// device is opened; a short list shows them at once.
test("results for a full device file draw no per-CVE rows until a device is opened; a short list draws them", async () => {
  const { Results } = await import("../src/check-page.tsx");
  const draw = (n: number) => {
    const r = checkDevices(syncOf(), Array.from({ length: n }, () => ROW), NOW);
    return renderToStaticMarkup(createElement(Results, { devices: r.devices, counts: r.counts }));
  };
  const rowsOf = (html: string) => (html.match(/<td[^>]*>CVE-/g) ?? []).length;
  assert.equal(rowsOf(draw(3)), 3, "a short list shows each device's CVEs");
  const big = draw(20_000);
  assert.equal(rowsOf(big), 0, "a full list draws no CVE rows up front");
  assert.equal((big.match(/<summary>/g) ?? []).length, 20_000, "every device is still listed, with its counts");
});

test("an overlong product or name in a device file is flagged with its position", () => {
  const devices = [{ ...ROW, product: "p".repeat(201) }, { ...ROW, name: "n".repeat(201) }, { ...ROW, name: 5 }];
  const r = openDeviceFile(JSON.stringify({ schema_version: "1.0", devices }));
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.equal(r.devices.length, 0);
    assert.deepEqual(
      r.rejected.map((x) => [x.position, /^the (\w+) /.exec(x.reason)?.[1]]),
      [
        [1, "product"],
        [2, "name"],
        [3, "name"],
      ],
    );
  }
});

test("a device file row that fails validation is kept and flagged, not dropped", () => {
  const text = JSON.stringify({ schema_version: "1.0", devices: [ROW, { vendor: 7, product: "FortiOS" }, "x"] });
  const r = openDeviceFile(text);
  assert.equal(r.ok, true, r.ok ? "" : r.reason);
  if (r.ok) {
    assert.equal(r.devices.length, 1);
    assert.equal(r.rejected.length, 2, "every row is accounted for");
    assert.deepEqual(
      r.rejected.map((x) => x.position),
      [2, 3],
    );
    for (const x of r.rejected) assert.ok(x.reason);
  }
});

// ---------------------------------------------------------------- the canary (D-68, rule 3)

const CANARY = "7.4.8-canary-31337";

test("typing a canary version changes no location or history and makes no request", () => {
  const touched: string[] = [];
  const spy = (name: string) =>
    new Proxy(
      {},
      {
        get: (_t, k) => {
          touched.push(`${name}.${String(k)}`);
          return () => {};
        },
        set: (_t, k) => {
          touched.push(`${name}.${String(k)}=`);
          return true;
        },
      },
    );
  const g = globalThis as Record<string, unknown>;
  const saved = { location: g.location, history: g.history, fetch: g.fetch };
  g.location = spy("location");
  g.history = spy("history");
  g.fetch = (...a: unknown[]) => {
    touched.push(`fetch ${String(a[0])}`);
    return Promise.reject(new Error("no request"));
  };
  try {
    let list: DeviceRow[] = [{ vendor: "Fortinet", product: "FortiOS", version: "" }];
    for (let n = 1; n <= CANARY.length; n++) list = editDevice(list, 0, { version: CANARY.slice(0, n) });
    assert.equal(list[0]?.version, CANARY);
    checkDevices(syncOf(), list, NOW);
    saveDeviceFile(list);
  } finally {
    Object.assign(g, saved);
  }
  assert.deepEqual(touched, []);
});

// Comments are stripped first, skipping string and template text (so `//` or `/*` inside a string is not
// taken for a comment), so a word in a comment neither fails the scan nor hides code. Regex literals are not
// tracked; none in the scanned files holds a quote or `//`. sync.ts is the one file that fetches; it takes
// no input from the page (D-53) and has its own tests.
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
const DENY = [
  /\blocation\b/,
  /\bhistory\b/,
  /useNavigate|useSearchParams|navigate\(/,
  /\bfetch\s*[(,);]|[=:]\s*fetch\b|\.fetch\b|\[\s*["'`]fetch["'`]\s*\]/, // a call or a reference, not the word in a message
  /sendBeacon|XMLHttpRequest|WebSocket|EventSource|new Image\b|new Worker\b|\bnavigator\.|window\.open|\bimport\(/,
  /localStorage|sessionStorage|indexedDB|document\.cookie|\bcaches\b/,
  /\bhref=\{|\bsrc=|\baction=|<iframe|<img\b/,
  /dangerouslySetInnerHTML|innerHTML/,
];

// Forms that put a value in an href or the URL, each allowed only in the one file that owns it: links.tsx makes
// every anchor (through its link rule), Cve.tsx replaces a lower-case CVE route, and check-page.tsx's device-file
// download is the one `document.createElement("a")` with an `a.href` (a blob URL). App.tsx's static
// `<a href="/coverage.html">` is not matched: `href=\{` above bans only a computed JSX href.
const SCOPED: [RegExp, string][] = [
  [/(?<!document\.)createElement\(\s*["'`]a["'`]/, "templates/links.tsx"],
  [/\bhref\s*:/, "templates/links.tsx"],
  [/<Navigate\b|\bNavigate\s*[,}]|createElement\(\s*Navigate\b/, "pages/Cve.tsx"],
  [/document\.createElement\(\s*["'`]a["'`]|\.href\s*=(?!=)/, "check-page.tsx"],
];
const scopedHit = (file: string, s: string) => SCOPED.some(([d, owner]) => file !== owner && d.test(stripComments(s)));

test("no page source under src/ but the sync can send a request, change the URL or keep state", () => {
  const dir = new URL("../src/", import.meta.url);
  const files = (readdirSync(dir, { recursive: true }) as string[]).map((f) => f.replaceAll("\\", "/")).filter((f) => /\.tsx?$/.test(f) && f !== "sync.ts" && f !== "vite-env.d.ts");
  assert.ok(files.includes("check.ts") && files.includes("check-page.tsx"), "the check module and its page are scanned");
  for (const [, owner] of SCOPED) assert.ok(files.includes(owner), `${owner} is scanned`);
  for (const f of files) {
    const text = stripComments(readFileSync(new URL(f, dir), "utf8"));
    for (const bad of DENY) assert.ok(!bad.test(text), `${f} matches ${bad}`);
    for (const [bad, owner] of SCOPED) assert.ok(f === owner || !bad.test(text), `${f} matches ${bad} (allowed only in ${owner})`);
  }
  // The one download anchor in check-page.tsx takes a blob URL and nothing else.
  const page = stripComments(readFileSync(new URL("check-page.tsx", dir), "utf8"));
  assert.equal(page.match(/document\.createElement\(\s*["'`]a["'`]/g)?.length, 1);
  assert.deepEqual(page.match(/\.href\s*=(?!=)[^;\n]*/g), [".href = url"]);
  assert.match(page, /const url = URL\.createObjectURL\(blob\);/);
});

test("the source scan catches a request hidden after a comment, and ignores a word inside a comment", () => {
  const hit = (s: string) => DENY.some((d) => d.test(stripComments(s))) || scopedHit("any.tsx", s);
  // The scoped forms are allowed in their owner file only.
  assert.equal(scopedHit("templates/links.tsx", 'createElement("a", { href: to, rel: "noreferrer" }, c)'), false);
  assert.equal(scopedHit("pages/Cve.tsx", "<Navigate to={`/cve/` + id} replace />"), false);
  assert.equal(scopedHit("check-page.tsx", 'const a = document.createElement("a"); a.href = url;'), false);
  assert.equal(scopedHit("check-page.tsx", 'createElement("a", { href: u }, x)'), true, "check-page.tsx owns only the download anchor");
  assert.equal(scopedHit("pages/Cve.tsx", 'createElement("a", { href: u }, x)'), true);
  for (const s of [
    'createElement("a", { href: u }, x)',
    "createElement('a', props)",
    "const p = { href: fetched };",
    "<Navigate to={x} />",
    'import { Navigate, useParams } from "react-router";',
    "createElement(Navigate, { to: x })",
    'const a = document.createElement("a");',
    "a.href = u;",
    "// a.href = u;\nconst x = 1; el.href = u;",
  ]) {
    assert.equal(hit(s), true, s);
  }
  for (const s of ['<a href="/coverage.html">Coverage</a>', "if (a.href === b) x();", "// <Navigate to={x} />"]) {
    assert.equal(hit(s), false, s);
  }
  assert.equal(hit("// fetch is not used here\nconst a = 1;"), false);
  assert.equal(hit("/* history */ const a = 1;"), false);
  assert.equal(hit("const a = 1; /* x */ navigator.sendBeacon(u);"), true);
  assert.equal(hit('const u = "https://x"; fetch(u);'), true);
  assert.equal(hit("<a href={url}>x</a>"), true);
  assert.equal(hit("const deps = { fetch: globalThis.fetch };"), true);
  assert.equal(hit('const m = "reload the page to fetch the data again";'), false);
  assert.equal(hit('const a = "a//b"; fetch(u);'), true, "// inside a string is not a comment");
  assert.equal(hit('const a = "/*"; fetch(u); const b = "*/";'), true, "/* inside a string is not a comment");
  for (const s of ['globalThis["fetch"](u)', '<img src="https://x/a.png" />', "<iframe />", "window.open(u)", "await import(u)", "new Worker(u)", "navigator.clipboard"]) {
    assert.equal(hit(s), true, s);
  }
});

test("every text input on the check page asks the browser not to keep what is typed", () => {
  const text = stripComments(readFileSync(new URL("../src/check-page.tsx", import.meta.url), "utf8"));
  const inputs = text.match(/<input\b[^>]*>/g) ?? [];
  const typed = inputs.filter((i) => !/type="file"/.test(i));
  assert.ok(typed.length >= 3, "the version, name and row version inputs are found");
  for (const i of typed) assert.match(i, /autoComplete="off"/, i);
  for (const f of text.match(/<form\b[^>]*>/g) ?? []) assert.match(f, /autoComplete="off"/, f);
});

// ---------------------------------------------------------------- the sync's deadline and cancel

const hangingFetch = (seen: AbortSignal[]): typeof fetch =>
  ((_url: unknown, init?: RequestInit) => {
    const signal = init?.signal;
    if (signal) seen.push(signal);
    return new Promise((_, reject) => signal?.addEventListener("abort", () => reject(new Error("aborted"))));
  }) as typeof fetch;

test("a sync that passes its overall deadline ends in an error state and aborts its request", async () => {
  const seen: AbortSignal[] = [];
  const r = await syncWithDeadline({ fetch: hangingFetch(seen), baseUrl: "https://data.invalid/", now: NOW }, { deadlineMs: 50 });
  assert.equal(r.ok, false);
  if (!r.ok) assert.match(r.reason, /deadline|took too long/);
  assert.ok(seen.length > 0 && seen.every((s) => s.aborted), "the request in flight is aborted");
});

test("the Fixed version cell names a fixed version only for an exclusive bound; an inclusive bound says how far the record lists", async () => {
  const { Results } = await import("../src/check-page.tsx");
  const cell = (fix: CheckItem["fix"]) => {
    const counts = { affected: 1, unverified: 0, not_listed: 0, not_affected: 0 };
    const items: CheckItem[] = [{ cve: "CVE-2025-62675", verdict: "affected", reason: "r", note: null, code: null, fix }];
    const row = { vendor: "Fortinet", product: "FortiOS", version: "7.4.3" };
    const device: CheckDevice = { row, status: "checked", code: null, reason: null, catalogReason: null, catalogVendor: "fortinet", catalogProduct: "fortios", items, counts };
    return /data-label="Fixed version"[^>]*>(.*?)<\/td>/.exec(renderToStaticMarkup(createElement(Results, { devices: [device], counts })))?.[1];
  };
  assert.equal(cell({ kind: "first_fixed", version: "7.4.4" }), "7.4.4");
  assert.equal(cell({ kind: "later_than", version: "7.4.12" }), "listed up to 7.4.12; check the advisory for a fixed version");
  assert.equal(cell(null), "");
});

test("a cancelled sync ends in an error state and aborts its request", async () => {
  const seen: AbortSignal[] = [];
  const ac = new AbortController();
  const p = syncWithDeadline({ fetch: hangingFetch(seen), baseUrl: "https://data.invalid/", now: NOW }, { deadlineMs: 60_000, signal: ac.signal });
  setTimeout(() => ac.abort(), 20);
  const r = await p;
  assert.equal(r.ok, false);
  if (!r.ok) assert.match(r.reason, /cancel/);
  assert.ok(seen.length > 0 && seen.every((s) => s.aborted));
});
