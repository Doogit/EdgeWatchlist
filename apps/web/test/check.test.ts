// U6.3 expected behaviour: the page's device check and device file. Verdicts come from packages/matcher
// only (rule 1); anything the page cannot load or compare is unverified with a reason (rule 2); nothing
// the user types shapes a request, the URL or the history (rule 3, D-53, D-68 canary).
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import {
  checkDevices,
  type DeviceRow,
  editDevice,
  MAX_DEVICE_FILE_BYTES,
  openDeviceFile,
  saveDeviceFile,
  syncWithDeadline,
} from "../src/check.ts";
import type { SyncResult } from "../src/sync.ts";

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
  if (!r.ok) assert.match(r.reason, /too large|bytes/);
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

test("no page source under src/ reads or writes the URL or history from the device check", () => {
  const dir = new URL("../src/", import.meta.url);
  const files = readdirSync(dir).filter((f) => /^check.*\.tsx?$/.test(f));
  assert.ok(files.length >= 2, "the check module and its page exist");
  for (const f of files) {
    const text = readFileSync(new URL(f, dir), "utf8");
    for (const bad of [/\blocation\b/, /\bhistory\b/, /useNavigate|useSearchParams|navigate\(/, /\bfetch\(/, /dangerouslySetInnerHTML|innerHTML/]) {
      assert.ok(!bad.test(text), `${f} matches ${bad}`);
    }
  }
});

// ---------------------------------------------------------------- the sync's deadline and cancel (P-4)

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
