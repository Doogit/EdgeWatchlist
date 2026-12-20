// U4.18: the CLI adapter from the published vendor-file item, the published signals file and a
// resolved device's tags to P1's `priority(item, device, signals)` (packages/display). Written from
// ARCHITECTURE 4.1 and 6, D-34, D-47, D-54, D-55, csv-spec section 5 and the U4.18 Exp. before the
// code. Oracles: P1 itself (called directly with values built by hand or by P1's own corpus adapter),
// the frozen priority corpus counts from docs/research (53 / 115 / 234 and 8 / 160 / 234 at row-4
// CVSS 9.0), and the published fixtures in schemas/v1/fixtures, which the CLI did not write.
// Rule: priority never changes a verdict or a count, and missing or bad signals never give a lower
// level than the table would (D-54).
import { strict as assert } from "node:assert";
import { pickContainerCvss } from "../../display/src/cvss.ts";
import {
  type CveSignals,
  type PriorityDevice,
  type PriorityResult,
  priority,
  type TableLevel,
} from "../../display/src/priority.ts";
import { type CorpusRecord, loadCorpus } from "../../display/test/corpus-adapter.ts";
import { type DeviceTags, loadSignals, prioritise } from "../src/priority/adapter.ts";
import { memoryStore, type Store } from "../src/sync.ts";
import { syncedStore } from "./local-data.ts";
import { prioritiseAll } from "./store-helpers.ts";
import { encode, HOUR, INGEST_AT, type Json, sample, sha256Hex } from "./sync-fixtures.ts";

const fresh = () => new Date(INGEST_AT + HOUR);

// Devices as U4.4b hands them on (ValidRow's tag fields).
const INTERNET: DeviceTags = { internetFacing: true };
const INTERNAL: DeviceTags = { internetFacing: false };
const UNTAGGED: DeviceTags = {};

// The published fixture items, by id.
function vendorItem(id: string): Json {
  for (const file of [sample.fortinet(), sample.sonicwall()]) {
    const found = file.cves.find((c: Json) => c.id === id);
    if (found) return found;
  }
  throw new Error(`no fixture item ${id}`);
}

// A store a finished sync left, with the signals file replaced by `data` (index entry rewritten to
// its real hash and size, so the shared loader accepts it).
async function storeWithSignals(data: Json): Promise<Store> {
  const bytes = encode(data);
  const hex = await sha256Hex(bytes);
  const path = `v1/signals.${hex.slice(0, 16)}.json`;
  const store = await syncedStore((idx) => {
    const e = idx.files.find((f: { kind: string }) => f.kind === "signals");
    e.sha256 = hex;
    e.bytes = bytes.byteLength;
    e.path = path;
  });
  store.write(path, bytes);
  return store;
}

// A signals file holding only the given entries.
const signalsFile = (cves: Json[]): Json => ({ ...sample.signals(), cves });

// A CVSS metric in P1's shape, built by P1's own per-container pick (not by the adapter).
const metric = (score: number, vector: string) => {
  const version = vector.startsWith("CVSS:3.1/") ? "cvssV3_1" : vector.startsWith("CVSS:4.0/") ? "cvssV4_0" : "cvssV3_0";
  const m = pickContainerCvss([{ [version]: { baseScore: score, vectorString: vector } }]);
  assert.ok(m);
  return m;
};

const P1_DEVICE = (d: DeviceTags): PriorityDevice => ({
  ...(d.internetFacing !== undefined ? { internet_facing: d.internetFacing } : {}),
  ...(d.criticality !== undefined ? { criticality: d.criticality } : {}),
});

const NO_SSVC = { exploitation: null, automatable: null, technical_impact: null };

// ---------------------------------------------------------------------------------------------
// Oracle: the frozen corpus through the published shape.

// A corpus record as U3.5 would publish it: the vendor-file item carries cvss_cna / cvss_adp as
// { score, version, vector } (absent when null); the signals entry carries kev / epss / ssvc, with
// ssvc omitted when every field is null (publish.ts). date_added, percentile and the EPSS date are
// not in P1's input and not in the corpus adapter's output, so fixed placeholders are used.
function publishedItem(r: CorpusRecord): Json {
  const cvss = (m: CveSignals["cvss_cna"]) => (m ? { score: m.score, version: m.version, vector: m.vector } : undefined);
  const item: Json = { ...vendorItem("CVE-2025-43892"), id: r.id };
  delete item.cvss_cna;
  delete item.cvss_adp;
  const cna = cvss(r.signals.cvss_cna);
  const adp = cvss(r.signals.cvss_adp);
  if (cna) item.cvss_cna = cna;
  if (adp) item.cvss_adp = adp;
  return item;
}

function publishedSignals(r: CorpusRecord): Json {
  const s = r.signals;
  const e: Json = { id: r.id };
  if (s.kev) e.kev = { date_added: "2026-12-02", due_date: s.kev.due_date, ransomware: s.kev.ransomware };
  if (s.epss !== null) e.epss = { score: s.epss, percentile: 0.5, date: "2026-12-02" };
  if (s.ssvc.exploitation !== null || s.ssvc.automatable !== null || s.ssvc.technical_impact !== null) e.ssvc = { ...s.ssvc };
  return e;
}

let corpus: CorpusRecord[] | undefined;
const records = () => (corpus ??= loadCorpus());

async function corpusLevels(device: DeviceTags, row4Cvss?: number): Promise<Map<string, string>> {
  const all = records();
  const signals = await loadSignals(await storeWithSignals(signalsFile(all.map(publishedSignals))), fresh);
  const out = new Map<string, string>();
  for (const r of all) {
    const p = prioritise({ verdict: "affected", cve: publishedItem(r) }, device, signals, row4Cvss === undefined ? undefined : { row4Cvss });
    assert.ok(p, r.id);
    out.set(r.id, p.level);
  }
  return out;
}

function tally(m: Map<string, string>): [number, number, number] {
  const t: Record<TableLevel, number> = { act: 0, schedule: 0, track: 0 };
  for (const [id, level] of m) {
    assert.ok(level === "act" || level === "schedule" || level === "track", `${id}: unexpected level ${level}`);
    t[level]++;
  }
  return [t.act, t.schedule, t.track];
}

Deno.test("U4.18 oracle (+): the 402 corpus records through the published shape give the research counts at row-4 CVSS 9.0 (53/115/234 internet-facing, 8/160/234 not)", async () => {
  assert.equal(records().length, 402);
  assert.deepEqual(tally(await corpusLevels(INTERNET, 9.0)), [53, 115, 234]);
  assert.deepEqual(tally(await corpusLevels(INTERNAL, 9.0)), [8, 160, 234]);
});

Deno.test("U4.18 oracle (+): every corpus record gets the level P1's corpus test gives it (default threshold, each device kind)", async () => {
  for (const device of [INTERNET, INTERNAL, UNTAGGED]) {
    const got = await corpusLevels(device);
    const seen = new Set<string>();
    for (const r of records()) {
      const want = priority({ cve_id: r.id, status: "affected" }, P1_DEVICE(device), r.signals).level;
      assert.equal(got.get(r.id), want, `${r.id} ${JSON.stringify(device)}`);
      seen.add(want);
    }
    // The sample covers every table level.
    for (const level of ["act", "schedule", "track"]) assert.ok(seen.has(level), `no ${level} for ${JSON.stringify(device)}`);
  }
});

// ---------------------------------------------------------------------------------------------
// The published fixtures, against P1 computed by hand from the same values.

Deno.test("U4.18 (+): fixture items with the fixture signals give P1's result for the same values, field for field", async () => {
  const signals = await loadSignals(await syncedStore(), fresh);
  const fx = sample.signals().cves;
  const hand: Record<string, CveSignals> = {
    "CVE-2026-104286": {
      status: "ok",
      kev: { due_date: "2026-10-04", ransomware: false },
      epss: 0.48443,
      cvss_cna: metric(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C"),
      cvss_adp: null,
      ssvc: { exploitation: "active", automatable: "yes", technical_impact: "total" },
    },
    "CVE-2025-43892": {
      status: "ok",
      kev: null,
      epss: 0.00336,
      cvss_cna: metric(3.9, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N/E:P/RL:O/RC:C"),
      cvss_adp: null,
      ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" },
    },
    "CVE-2026-15409": {
      status: "ok",
      kev: { due_date: "2026-07-17", ransomware: true },
      epss: 0.91485,
      cvss_cna: null,
      cvss_adp: metric(10, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
      ssvc: { exploitation: "active", automatable: "yes", technical_impact: "total" },
    },
    "CVE-2026-19868": {
      status: "ok",
      kev: { due_date: "2026-11-20", ransomware: false },
      epss: 0.0804,
      cvss_cna: null,
      cvss_adp: metric(7.5, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:L/A:N"),
      ssvc: { exploitation: "active", automatable: "no", technical_impact: "partial" },
    },
  };
  assert.deepEqual(fx.map((e: Json) => e.id).sort(), Object.keys(hand).sort());
  for (const device of [INTERNET, INTERNAL, UNTAGGED, { internetFacing: false, criticality: 3 } as DeviceTags]) {
    for (const [id, s] of Object.entries(hand)) {
      for (const status of ["affected", "unverified"] as const) {
        const want = priority({ cve_id: id, status }, P1_DEVICE(device), s);
        assert.deepEqual(prioritise({ verdict: status, cve: vendorItem(id) }, device, signals), want, `${id} ${status} ${JSON.stringify(device)}`);
      }
    }
  }
});

Deno.test("U4.18 (+): the fixture levels by hand: KEV items are act with their due date and ransomware flag; CVE-2025-43892 is track", async () => {
  const signals = await loadSignals(await syncedStore(), fresh);
  const p = (id: string, d: DeviceTags) => prioritise({ verdict: "affected", cve: vendorItem(id) }, d, signals) as PriorityResult;
  assert.equal(p("CVE-2026-104286", INTERNET).level, "act");
  assert.deepEqual(p("CVE-2026-104286", INTERNET).priority_reasons, ["kev", "ssvc_active", "internet_facing"]);
  assert.equal(p("CVE-2026-104286", INTERNET).urgent, true);
  assert.equal(p("CVE-2026-104286", INTERNET).kev_due_date, "2026-10-04");
  assert.equal(p("CVE-2026-15409", INTERNAL).level, "act");
  assert.equal(p("CVE-2026-15409", INTERNAL).kev_ransomware, true);
  assert.equal(p("CVE-2026-15409", INTERNAL).cvss?.source, "adp");
  assert.equal(p("CVE-2025-43892", INTERNET).level, "track");
  assert.deepEqual(p("CVE-2025-43892", INTERNET).priority_reasons, []);
});

// ---------------------------------------------------------------------------------------------
// Signals file unavailable (D-54): every item is "unknown (signals unavailable)", never lower.

async function assertUnavailable(name: string, store: Store, now: () => Date = fresh) {
  const signals = await loadSignals(store, now);
  for (const id of ["CVE-2026-104286", "CVE-2025-43892", "CVE-2026-15409", "CVE-2026-19868"]) {
    for (const device of [INTERNET, INTERNAL, UNTAGGED]) {
      const a = prioritise({ verdict: "affected", cve: vendorItem(id) }, device, signals) as PriorityResult;
      assert.equal(a.level, "unknown", `${name}: ${id}`);
      assert.equal(a.label, "unknown (signals unavailable)", `${name}: ${id}`);
      assert.ok(a.priority_reasons.includes("signals_unavailable"), `${name}: ${id}`);
      assert.equal(a.urgent, false);
      // An unverified item stays `check` (P1), never a table level.
      const u = prioritise({ verdict: "unverified", cve: vendorItem(id) }, device, signals) as PriorityResult;
      assert.equal(u.level, "check", `${name}: ${id}`);
    }
  }
}

Deno.test("U4.18 (-): no synced data at all gives unknown (signals unavailable)", async () => {
  await assertUnavailable("no data", memoryStore());
});

Deno.test("U4.18 (-): the index lists no signals file gives unknown (signals unavailable)", async () => {
  const store = await syncedStore((idx) => {
    idx.files = idx.files.filter((f: { kind: string }) => f.kind !== "signals");
  });
  await assertUnavailable("not in index", store);
});

Deno.test("U4.18 (-): stale data (last ingest over 24 hours ago, or over 24 hours ahead) gives unknown (signals unavailable)", async () => {
  await assertUnavailable("stale", await syncedStore(), () => new Date(INGEST_AT + 25 * HOUR));
  await assertUnavailable("future", await syncedStore(), () => new Date(INGEST_AT - 25 * HOUR));
});

Deno.test("U4.18 (-): a signals file out of sync with the local index (deleted, or bytes changed: hash failure) gives unknown (signals unavailable)", async () => {
  const gone = await syncedStore();
  const index = gone.read("index.json");
  assert.ok(index);
  const path = JSON.parse(new TextDecoder().decode(index)).files.find((f: { kind: string }) => f.kind === "signals").path;
  gone.remove(path);
  await assertUnavailable("file deleted", gone);

  const changed = await syncedStore();
  const bytes = changed.read(path);
  assert.ok(bytes);
  const flipped = new Uint8Array(bytes);
  // Same length, one digit changed: only the hash can catch it.
  const i = new TextDecoder().decode(flipped).indexOf("0.48443");
  assert.ok(i > 0);
  flipped[i + 2] = "9".charCodeAt(0);
  changed.write(path, flipped);
  await assertUnavailable("hash failure", changed);
});

Deno.test("U4.18 (-): a signals file with a newer schema major gives unknown (signals unavailable)", async () => {
  await assertUnavailable("schema 2.0", await storeWithSignals({ ...sample.signals(), schema_version: "2.0" }));
});

Deno.test("U4.18 (-): a malformed signals file (cves missing or not a list, or an entry that cannot be tied to a CVE) gives unknown (signals unavailable) for every item", async () => {
  const noList = sample.signals();
  delete noList.cves;
  await assertUnavailable("cves missing", await storeWithSignals(noList));
  await assertUnavailable("cves not a list", await storeWithSignals({ ...sample.signals(), cves: { "CVE-2026-104286": {} } }));
  // An entry with no readable id could be the entry for any held CVE; dropping it would make that
  // CVE's signals look absent (a lower level), so the whole file is unusable.
  const kev = { date_added: "2026-10-01", due_date: "2026-10-04", ransomware: false };
  for (const bad of [{ id: 42, kev }, "CVE-2026-104286", null, { id: "cve-2026-104286", kev }, { id: "CVE-2026-1", kev }, { id: "", kev }]) {
    const cves = sample.signals().cves.filter((e: Json) => e.id !== "CVE-2026-104286");
    await assertUnavailable(`entry ${JSON.stringify(bad)}`, await storeWithSignals(signalsFile([...cves, bad])));
  }
});

// ---------------------------------------------------------------------------------------------
// Absent is not zero.

Deno.test("U4.18 (-): KEV without date_added and EPSS with percentile outside 0 to 1 give unknown (signals invalid), as the schema requires", async () => {
  const kev = { due_date: "2026-10-04", ransomware: false };
  for (const bad of [{ kev }, { epss: { score: 0.5, percentile: 2, date: "2026-10-01" } }]) {
    const signals = await loadSignals(await storeWithSignals(signalsFile([{ id: "CVE-2026-104286", ...bad }])), fresh);
    const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2026-104286") }, INTERNET, signals) as PriorityResult;
    assert.equal(got.label, "unknown (signals invalid)", JSON.stringify(bad));
  }
});

Deno.test("U4.18 (+): device_tag_invalid sits before would_be_* in an unverified item's reasons, as P1 orders it", async () => {
  const signals = await loadSignals(await storeWithSignals(signalsFile([ROW2_ENTRY])), fresh);
  const got = prioritise({ verdict: "unverified", cve: vendorItem("CVE-2025-43892") }, { internetFacingInvalid: "maybe" }, signals) as PriorityResult;
  const r: string[] = got.priority_reasons;
  assert.ok(r.includes("device_tag_invalid"));
  assert.equal(r[r.length - 1], `would_be_${got.would_be}`);
  assert.ok(r.indexOf("device_tag_invalid") < r.indexOf(`would_be_${got.would_be}`));
});

Deno.test("U4.18 (-): a CVE with no signals entry has its signals absent (not assessed, floor applies), not zero", async () => {
  const cves = sample.signals().cves.filter((e: Json) => e.id !== "CVE-2026-104286");
  const signals = await loadSignals(await storeWithSignals(signalsFile(cves)), fresh);
  const s: CveSignals = {
    status: "ok",
    kev: null,
    epss: null,
    cvss_cna: metric(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C"),
    cvss_adp: null,
    ssvc: NO_SSVC,
  };
  for (const device of [INTERNET, INTERNAL, UNTAGGED]) {
    const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2026-104286") }, device, signals) as PriorityResult;
    assert.deepEqual(got, priority({ cve_id: "CVE-2026-104286", status: "affected" }, P1_DEVICE(device), s));
    assert.ok(got.priority_reasons.includes("ssvc_not_assessed"));
    assert.equal(got.ssvc_note, "not assessed");
  }
  // Internet-facing, CVSS 9.8, no SSVC: the 2026-11-24 floor gives act. Zeros (EPSS 0, SSVC
  // none/no/partial) would have given schedule.
  const inet = prioritise({ verdict: "affected", cve: vendorItem("CVE-2026-104286") }, INTERNET, signals) as PriorityResult;
  assert.equal(inet.level, "act");
});

Deno.test("U4.18 (-): an entry without epss or ssvc passes them as absent (EPSS null, SSVC not assessed)", async () => {
  const signals = await loadSignals(await storeWithSignals(signalsFile([{ id: "CVE-2026-104286" }])), fresh);
  const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2026-104286") }, INTERNAL, signals) as PriorityResult;
  const s: CveSignals = {
    status: "ok",
    kev: null,
    epss: null,
    cvss_cna: metric(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C"),
    cvss_adp: null,
    ssvc: NO_SSVC,
  };
  assert.deepEqual(got, priority({ cve_id: "CVE-2026-104286", status: "affected" }, { internet_facing: false }, s));
});

Deno.test("U4.18 (-): SSVC fields published as null are passed as missing, so the floor applies", async () => {
  const entry = { id: "CVE-2025-43892", ssvc: { exploitation: "none", automatable: null, technical_impact: "partial" } };
  const signals = await loadSignals(await storeWithSignals(signalsFile([entry])), fresh);
  const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2025-43892") }, INTERNET, signals) as PriorityResult;
  assert.equal(got.ssvc_note, "not assessed");
  assert.ok(got.priority_reasons.includes("ssvc_not_assessed"));
  // The floor itself: CVSS 9.8 AV:N, internet-facing, all SSVC null. Zeros would give schedule or track.
  const allNull = { id: "CVE-2026-104286", ssvc: { exploitation: null, automatable: null, technical_impact: null } };
  const s2 = await loadSignals(await storeWithSignals(signalsFile([allNull])), fresh);
  const lifted = prioritise({ verdict: "affected", cve: vendorItem("CVE-2026-104286") }, INTERNET, s2) as PriorityResult;
  assert.equal(lifted.level, "act");
  assert.ok(lifted.priority_reasons.includes("floor_2026_11_24"));
});

Deno.test("U4.18 (-): only an ADP CVSS 9.8 (no cvss_cna) is used as the ADP score, not as a missing or zero CNA", async () => {
  const item = vendorItem("CVE-2025-43892");
  delete item.cvss_cna;
  item.cvss_adp = { score: 9.8, version: "3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" };
  const entry = {
    id: "CVE-2025-43892",
    epss: { score: 0.001, percentile: 0.1, date: "2026-12-02" },
    ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" },
  };
  const signals = await loadSignals(await storeWithSignals(signalsFile([entry])), fresh);
  const got = prioritise({ verdict: "affected", cve: item }, INTERNAL, signals) as PriorityResult;
  // Row 4: AV:N, PR:N and CVSS >= 7.0. With the ADP score dropped it would be track.
  assert.equal(got.level, "schedule");
  assert.ok(got.priority_reasons.includes("network_no_login_cvss_7"));
  assert.ok(got.priority_reasons.includes("cvss_adp"));
  assert.equal(got.cvss?.score, 9.8);
  assert.equal(got.cvss?.source, "adp");
  // Neither container: no CVSS, passed as absent.
  delete item.cvss_adp;
  const none = prioritise({ verdict: "affected", cve: item }, INTERNAL, signals) as PriorityResult;
  assert.equal(none.cvss, null);
  assert.equal(none.level, "track");
});

Deno.test("U4.18 (-): the legacy single CVSS set (cvss_score, cvss_vector) is not read as cvss_cna", async () => {
  const item = vendorItem("CVE-2025-43892");
  delete item.cvss_cna;
  item.cvss_score = 9.8;
  item.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
  const entry = { id: "CVE-2025-43892", ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" } };
  const signals = await loadSignals(await storeWithSignals(signalsFile([entry])), fresh);
  const got = prioritise({ verdict: "affected", cve: item }, INTERNAL, signals) as PriorityResult;
  assert.equal(got.cvss, null);
});

// ---------------------------------------------------------------------------------------------
// Bad values for one CVE: never clamped into a lower level, never thrown.

const LOWER = new Set(["schedule", "track"]);

Deno.test("U4.18 (-): out-of-range or wrong-type signals for one CVE give unknown for that CVE only, never a lower level", async () => {
  const good = sample.signals().cves.filter((e: Json) => e.id !== "CVE-2026-104286");
  const base = { id: "CVE-2026-104286", ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" } };
  const cases: [string, Json][] = [
    ["EPSS 1.5", { ...base, epss: { score: 1.5, percentile: 0.9, date: "2026-12-02" } }],
    ["EPSS -0.1", { ...base, epss: { score: -0.1, percentile: 0.9, date: "2026-12-02" } }],
    ["EPSS as a string", { ...base, epss: { score: "0.5", percentile: 0.9, date: "2026-12-02" } }],
    ["EPSS not an object", { ...base, epss: 0.5 }],
    ["KEV due date not a date", { ...base, kev: { date_added: "2026-10-01", due_date: "soon", ransomware: false } }],
    ["KEV not an object", { ...base, kev: true }],
    ["KEV ransomware a string", { ...base, kev: { date_added: "2026-10-01", due_date: "2026-10-04", ransomware: "Known" } }],
    ["EPSS score null", { ...base, epss: { score: null, percentile: 0.9, date: "2026-12-02" } }],
    ["EPSS without a score", { ...base, epss: { percentile: 0.9, date: "2026-12-02" } }],
    ["EPSS null", { ...base, epss: null }],
    ["KEV null", { ...base, kev: null }],
    ["SSVC a string", { id: base.id, ssvc: "active" }],
    ["SSVC null", { id: base.id, ssvc: null }],
    ["SSVC an array", { id: base.id, ssvc: ["active", "yes", "total"] }],
    ["SSVC field a number", { id: base.id, ssvc: { exploitation: 1, automatable: "no", technical_impact: "partial" } }],
  ];
  for (const [name, entry] of cases) {
    const signals = await loadSignals(await storeWithSignals(signalsFile([...good, entry])), fresh);
    for (const device of [INTERNET, INTERNAL]) {
      const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2026-104286") }, device, signals) as PriorityResult;
      assert.equal(got.level, "unknown", name);
      assert.equal(got.label, "unknown (signals invalid)", name);
      assert.ok(got.priority_reasons.includes("signals_invalid"), name);
    }
    // The other CVEs keep their own levels.
    const other = prioritise({ verdict: "affected", cve: vendorItem("CVE-2026-15409") }, INTERNET, signals) as PriorityResult;
    assert.equal(other.level, "act", name);
  }
});

Deno.test("U4.18 (-): a bad cvss_cna or cvss_adp (score as a string, -1, 10.5, bad vector, unknown version) gives unknown, never a lower level", async () => {
  const entry = { id: "CVE-2025-43892", ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" } };
  const signals = await loadSignals(await storeWithSignals(signalsFile([entry])), fresh);
  const v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
  const bad: [string, Json][] = [
    ["score as a string", { score: "9.8", version: "3.1", vector: v }],
    ["score -1", { score: -1, version: "3.1", vector: v }],
    ["score 10.5", { score: 10.5, version: "3.1", vector: v }],
    ["vector does not parse", { score: 9.8, version: "3.1", vector: "AV:N/garbage" }],
    ["vector of another version", { score: 9.8, version: "3.1", vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    ["unknown version", { score: 9.8, version: "5.0", vector: v }],
    ["not an object", 9.8],
  ];
  for (const [name, cvss] of bad) {
    for (const key of ["cvss_cna", "cvss_adp"]) {
      const item = vendorItem("CVE-2025-43892");
      delete item.cvss_cna;
      item[key] = cvss;
      // A throw fails the test: bad fetched data must not stop the run.
      const got = prioritise({ verdict: "affected", cve: item }, INTERNAL, signals);
      assert.ok(got, `${key} ${name}`);
      assert.ok(!LOWER.has(got.level), `${key} ${name}: ${got.level}`);
      assert.equal(got.level, "unknown", `${key} ${name}`);
    }
  }
});

// Vendor 1.1 (nit #169 U4.18 r1 mapping-L3): the publisher marks a container whose CVSS it could not publish with
// cvss_cna_invalid / cvss_adp_invalid. That CVE's CVSS is invalid (unknown), never "no CVSS" and never a silent
// fallback to the other container. Only an absent flag (or false) means nothing is wrong.
Deno.test("U4.18 (-): cvss_cna_invalid or cvss_adp_invalid gives unknown (signals invalid), even with the other container's valid CVSS", async () => {
  const entry = { id: "CVE-2025-43892", ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" } };
  const signals = await loadSignals(await storeWithSignals(signalsFile([entry])), fresh);
  const v = { score: 9.8, version: "3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" };
  const cases: [string, (item: Json) => void][] = [
    ["cvss_cna_invalid, no metric at all", (i) => { delete i.cvss_cna; delete i.cvss_adp; i.cvss_cna_invalid = true; }],
    ["cvss_cna_invalid with a valid cvss_adp", (i) => { delete i.cvss_cna; i.cvss_adp = v; i.cvss_cna_invalid = true; }],
    ["cvss_adp_invalid with a valid cvss_cna", (i) => { i.cvss_cna = v; delete i.cvss_adp; i.cvss_adp_invalid = true; }],
    ["cvss_cna_invalid beside a valid cvss_cna", (i) => { i.cvss_cna = v; i.cvss_cna_invalid = true; }],
    ["cvss_adp_invalid of a wrong type", (i) => { i.cvss_cna = v; i.cvss_adp_invalid = "yes"; }],
  ];
  for (const [name, change] of cases) {
    const item = vendorItem("CVE-2025-43892");
    change(item);
    for (const device of [INTERNET, INTERNAL]) {
      const got = prioritise({ verdict: "affected", cve: item }, device, signals) as PriorityResult;
      assert.equal(got.level, "unknown", name);
      assert.equal(got.label, "unknown (signals invalid)", name);
      assert.ok(got.priority_reasons.includes("signals_invalid"), name);
    }
  }
  // false or absent: no change from the metrics alone.
  const item = vendorItem("CVE-2025-43892");
  delete item.cvss_adp;
  item.cvss_cna = v;
  item.cvss_cna_invalid = false;
  const got = prioritise({ verdict: "affected", cve: item }, INTERNAL, signals) as PriorityResult;
  assert.notEqual(got.level, "unknown");
  assert.equal(got.cvss?.score, 9.8);
});

Deno.test("U4.18 (-): two signals entries for the same CVE that disagree give unknown for that CVE, never the lower one", async () => {
  const kev = { id: "CVE-2025-43892", kev: { date_added: "2026-10-01", due_date: "2026-10-04", ransomware: false } };
  const plain = { id: "CVE-2025-43892", ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" } };
  for (const order of [[kev, plain], [plain, kev]]) {
    const signals = await loadSignals(await storeWithSignals(signalsFile(order)), fresh);
    const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2025-43892") }, INTERNET, signals) as PriorityResult;
    assert.ok(!LOWER.has(got.level), got.level);
    assert.equal(got.level, "unknown");
    assert.equal(got.label, "unknown (signals invalid)");
    assert.ok(got.priority_reasons.includes("signals_invalid"));
  }
  // Two identical entries (even with another key order) are one entry, not a conflict.
  const a = { id: "CVE-2025-43892", epss: { score: 0.2, percentile: 0.5, date: "2026-12-02" } };
  const b = { epss: { date: "2026-12-02", percentile: 0.5, score: 0.2 }, id: "CVE-2025-43892" };
  const same = await loadSignals(await storeWithSignals(signalsFile([a, b])), fresh);
  const one = await loadSignals(await storeWithSignals(signalsFile([a])), fresh);
  const item = { verdict: "affected" as const, cve: vendorItem("CVE-2025-43892") };
  assert.deepEqual(prioritise(item, INTERNET, same), prioritise(item, INTERNET, one));
  assert.notEqual((prioritise(item, INTERNET, same) as PriorityResult).level, "unknown");
});

// A schema-allowed KEV entry with null due_date / ransomware is still a KEV entry: act with reason
// kev_no_due_date, no due date derived, ransomware read as not known (maintainer, 2026-12-12; D-34).
Deno.test("U4.18 (-): KEV with due_date and ransomware null (allowed by the schema) ranks act with reason kev_no_due_date, never a lower level", async () => {
  const entry = {
    id: "CVE-2025-43892",
    kev: { date_added: "2026-10-01", due_date: null, ransomware: null },
    ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" },
  };
  const signals = await loadSignals(await storeWithSignals(signalsFile([entry])), fresh);
  const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2025-43892") }, INTERNAL, signals) as PriorityResult;
  assert.ok(!LOWER.has(got.level), got.level);
  assert.equal(got.level, "act");
  assert.equal(got.label, "act");
  assert.ok(got.priority_reasons.includes("kev"));
  assert.ok((got.priority_reasons as string[]).includes("kev_no_due_date"));
  assert.ok(!got.priority_reasons.includes("signals_invalid"));
  assert.equal(got.kev_due_date, null);
  assert.equal(got.kev_ransomware, false);
});

Deno.test("U4.18 (-): an item with a missing, lowercase or malformed id gives unknown (signals invalid), never a lower level", async () => {
  const signals = await loadSignals(await syncedStore(), fresh);
  for (const id of ["cve-2026-104286", "CVE-2026-1", "not an id", undefined, 42]) {
    const item = { ...vendorItem("CVE-2026-104286"), id };
    if (id === undefined) delete item.id;
    const got = prioritise({ verdict: "affected", cve: item }, INTERNAL, signals) as PriorityResult;
    assert.equal(got.level, "unknown", String(id));
    assert.equal(got.label, "unknown (signals invalid)", String(id));
    assert.ok(got.priority_reasons.includes("signals_invalid"), String(id));
  }
});

Deno.test("U4.18 (-): a deeply nested duplicate entry does not throw; the CVE comes out unknown", async () => {
  // Built as text: JSON.stringify of this depth would overflow in the test itself.
  const depth = 200000;
  const deep = "[".repeat(depth) + "]".repeat(depth);
  const text = JSON.stringify({ ...sample.signals(), cves: [{ id: "CVE-2025-43892", x: "__DEEP__" }, { id: "CVE-2025-43892", x: 1 }] }).replace(
    '"__DEEP__"',
    deep,
  );
  const bytes = new TextEncoder().encode(text);
  const hex = await sha256Hex(bytes);
  const path = `v1/signals.${hex.slice(0, 16)}.json`;
  const store = await syncedStore((idx) => {
    const e = idx.files.find((f: { kind: string }) => f.kind === "signals");
    e.sha256 = hex;
    e.bytes = bytes.byteLength;
    e.path = path;
  });
  store.write(path, bytes);
  const signals = await loadSignals(store, fresh);
  const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2025-43892") }, INTERNET, signals) as PriorityResult;
  assert.ok(!LOWER.has(got.level), got.level);
  assert.equal(got.level, "unknown");
});

Deno.test("U4.18 (-): an EPSS entry missing percentile or date gives unknown (signals invalid)", async () => {
  for (const epss of [{ score: 0.5 }, { score: 0.5, percentile: 0.9 }, { score: 0.5, date: "2026-12-02" }]) {
    const signals = await loadSignals(await storeWithSignals(signalsFile([{ id: "CVE-2025-43892", epss }])), fresh);
    const got = prioritise({ verdict: "affected", cve: vendorItem("CVE-2025-43892") }, UNTAGGED, signals) as PriorityResult;
    assert.equal(got.level, "unknown", JSON.stringify(epss));
    assert.equal(got.label, "unknown (signals invalid)", JSON.stringify(epss));
    assert.ok(got.priority_reasons.includes("signals_invalid"), JSON.stringify(epss));
  }
});

// ---------------------------------------------------------------------------------------------
// Device tags (D-34 (c), D-55, csv-spec section 5).

// No KEV, SSVC none / yes / total, EPSS 0.20: rows 2 and 3 fire only for an internet-facing device.
const ROW2_ENTRY = {
  id: "CVE-2025-43892",
  epss: { score: 0.2, percentile: 0.95, date: "2026-12-02" },
  ssvc: { exploitation: "none", automatable: "yes", technical_impact: "total" },
};

Deno.test("U4.18 (+): an untagged device is ranked internet-facing with internet_facing_assumed; tagged no never reaches rows 2 and 3", async () => {
  const signals = await loadSignals(await storeWithSignals(signalsFile([ROW2_ENTRY])), fresh);
  const p = (d: DeviceTags) => prioritise({ verdict: "affected", cve: vendorItem("CVE-2025-43892") }, d, signals) as PriorityResult;
  const untagged = p(UNTAGGED);
  assert.equal(untagged.level, "act");
  assert.ok(untagged.priority_reasons.includes("internet_facing_assumed"));
  assert.ok(!untagged.priority_reasons.includes("internet_facing"));
  const yes = p(INTERNET);
  assert.equal(yes.level, "act");
  assert.ok(yes.priority_reasons.includes("internet_facing"));
  assert.ok(!yes.priority_reasons.includes("internet_facing_assumed"));
  const no = p(INTERNAL);
  assert.equal(no.level, "schedule");
  assert.ok(!no.priority_reasons.includes("internet_facing"));
  assert.ok(!no.priority_reasons.includes("internet_facing_assumed"));
  // Criticality is carried for sorting, never a row.
  const high = p({ internetFacing: false, criticality: 3 });
  assert.equal(high.level, "schedule");
  assert.equal(high.device_criticality, 3);
});

Deno.test("U4.18 (+): each tag stands alone (csv-spec 5): a bad criticality keeps a valid internet_facing=no and adds device_tag_invalid", async () => {
  const signals = await loadSignals(await storeWithSignals(signalsFile([ROW2_ENTRY])), fresh);
  const got = prioritise(
    { verdict: "affected", cve: vendorItem("CVE-2025-43892") },
    { internetFacing: false, criticalityInvalid: "urgent" },
    signals,
  ) as PriorityResult;
  assert.equal(got.level, "schedule");
  assert.ok(got.priority_reasons.includes("device_tag_invalid"));
  assert.ok(!got.priority_reasons.includes("internet_facing_assumed"));
  assert.equal(got.device_criticality, null);
});

Deno.test("U4.18 (+): each tag stands alone (csv-spec 5): a bad internet_facing ranks as untagged (assumed internet-facing) and adds device_tag_invalid; a valid criticality is kept", async () => {
  const signals = await loadSignals(await storeWithSignals(signalsFile([ROW2_ENTRY])), fresh);
  const got = prioritise(
    { verdict: "affected", cve: vendorItem("CVE-2025-43892") },
    { internetFacingInvalid: "maybe", criticality: 3 },
    signals,
  ) as PriorityResult;
  assert.equal(got.level, "act");
  assert.ok(got.priority_reasons.includes("internet_facing_assumed"));
  assert.ok(got.priority_reasons.includes("device_tag_invalid"));
  assert.equal(got.device_criticality, 3);
});

// ---------------------------------------------------------------------------------------------
// Unverified and other verdicts.

Deno.test("U4.18 (+): an unverified item gives check, with the would-be level in priority_reasons", async () => {
  const signals = await loadSignals(await syncedStore(), fresh);
  const got = prioritise({ verdict: "unverified", cve: vendorItem("CVE-2026-104286") }, INTERNET, signals) as PriorityResult;
  assert.equal(got.level, "check");
  assert.equal(got.would_be, "act");
  assert.ok(got.priority_reasons.includes("would_be_act"));
  const track = prioritise({ verdict: "unverified", cve: vendorItem("CVE-2025-43892") }, INTERNET, signals) as PriorityResult;
  assert.equal(track.level, "check");
  assert.ok(track.priority_reasons.includes("would_be_track"));
});

Deno.test("U4.18 (+): not_affected and not_listed items get no priority (null), whatever the signals", async () => {
  for (const store of [await syncedStore(), memoryStore()]) {
    const signals = await loadSignals(store, fresh);
    for (const verdict of ["not_affected", "not_listed"] as const) {
      assert.equal(prioritise({ verdict, cve: vendorItem("CVE-2026-104286") }, INTERNET, signals), null);
    }
  }
});

// ---------------------------------------------------------------------------------------------
// Adapter-level golden: priority never changes a verdict or a count.

Deno.test("U4.18 (-): golden: with signals present and unavailable, the items, their verdicts and the counts are identical; only priority differs", async () => {
  const ids = ["CVE-2026-104286", "CVE-2025-43892", "CVE-2026-15409", "CVE-2026-19868"];
  const verdicts = ["affected", "unverified", "not_affected", "not_listed"] as const;
  const items = ids.flatMap((id, i) =>
    verdicts.map((verdict, j) => ({ verdict, cve: vendorItem(id), device_line: 2 + i * verdicts.length + j }))
  );
  const before = structuredClone(items);
  const count = (xs: readonly { verdict: string }[]) => {
    const c: Record<string, number> = {};
    for (const x of xs) c[x.verdict] = (c[x.verdict] ?? 0) + 1;
    return c;
  };

  const present = prioritiseAll(items, UNTAGGED, await loadSignals(await syncedStore(), fresh));
  const absent = prioritiseAll(items, UNTAGGED, await loadSignals(memoryStore(), fresh));
  assert.deepEqual(items, before, "the input is not changed");
  for (const out of [present, absent]) {
    assert.equal(out.length, items.length);
    const stripped = out.map(({ priority: _p, ...rest }) => rest);
    assert.deepEqual(stripped, before);
    assert.deepEqual(count(out), count(before));
  }
  // Only the priority differs, and only for affected and unverified items.
  for (let i = 0; i < items.length; i++) {
    const v = items[i].verdict;
    if (v === "not_affected" || v === "not_listed") {
      assert.equal(present[i].priority, null);
      assert.equal(absent[i].priority, null);
      continue;
    }
    assert.ok(present[i].priority && absent[i].priority);
    if (v === "affected") {
      assert.equal(absent[i].priority?.level, "unknown");
      assert.notEqual(present[i].priority?.level, "unknown");
    } else {
      assert.equal(present[i].priority?.level, "check");
      assert.equal(absent[i].priority?.level, "check");
    }
  }
});
