// U3.5 expected behaviour: the publish handlers in the worker (ARCHITECTURE 3.5, 4.1, 4.2; D-47, D-50, D-53, D-54).
// Offline: fakes only (fixtures/publish-fake.ts), real CVE JSON 5 records, the real catalog files.
// Run: deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/worker/
//
// ============================================================== CONTRACT for publish.ts (the implementer follows it)
// Module supabase/functions/worker/publish.ts. Runtime-neutral like ingest-cves/parse.ts: no npm:/jsr: imports and
// no Deno globals, so scripts/test/publish-schemas.test.ts can import it under Node (tsx).
//   export const PUBLISH_KINDS: readonly string[]       includes publish_vendor, publish_signals,
//                                                         publish_safe_versions, publish_index, collect_old_files
//                                                         (and any extra kind the implementation queues itself)
//   export const DATA_CACHE_CONTROL = "public, max-age=31536000, immutable"   (D-50)
//   export const INDEX_CACHE_CONTROL: string            "public, max-age=N", N <= 60, never immutable (D-50)
//   export function makePublishHandlers(deps: PublishDeps): Record<string, Handler>   keys == PUBLISH_KINDS
// PublishDeps, PublishDb, PublishStorage, FileRef, IndexRecord and the source row shapes are declared in
// fixtures/publish-fake.ts (structural contract). index.ts registers the handlers next to renormalize_cve only when
// PUBLISH_RELEASED is true (false until U3.7 releases the held jobs, review r1), so a routine worker deploy
// publishes nothing; once registered, claim_jobs p_kinds names every publish kind and the held jobs are released.
//
// Handlers (job payloads as queued today: publish_vendor {vendor: slug} key vendor:<slug> (0007);
// publish_signals {} key signals (0010)):
//   publish_vendor       loadVendor(slug) -> one vendor file v1/vendors/<slug>.<sha16>.json. Unknown slug or a bad
//                        payload throws (never a silent skip). No put when the bytes equal the current file's.
//                        After the upload succeeds (or the bytes were already current), stampPublished for the
//                        publish_log rows the source read (log_ids), never rows ingested after it (review r1).
//                        Queues whatever follows (safe-versions per product not retired, catalog, index) through
//                        db.queue; the index also when the current file is not in the live index (a retry).
//   publish_signals      loadSignals() -> v1/signals.<sha16>.json; vendor files untouched.
//   publish_safe_versions  payload {product: slug}: ONE buildSafeVersionTable call (deps.buildSafeVersionTable)
//                        for that product with knownTrains = source.known_trains and the catalog version_pattern;
//                        saveSafeVersionRows; then writes v1/safe-versions.<sha16>.json from loadSafeVersionRows.
//   publish_index        writes v1/index.json last: seq = db.nextSeq(), files = db.currentFiles(), recordIndex.
//                        Puts nothing else. Puts and records nothing while catalog, signals or safe-versions has
//                        no current file: the CLI refuses an index that lacks any of them (review r4).
//   collect_old_files    deletes a v1/ data file only when no index of the last 7 days names it, the live index
//                        does not name it, and it was written more than 7 days ago. Never v1/index.json, never
//                        anything outside v1/.
// Every handler invocation puts at most one object and calls buildSafeVersionTable at most once (D-53 "each
// publish job writes one file"; CPU limit, nit U3.6 r3 N3). The catalog file is written by a job of its own
// (mechanism free: a payload or an extra kind), never in the same invocation as another file.
// Data files: no generated_at; same input -> byte-identical bytes whatever the clock or DB row order; content type
// exactly application/json; Cache-Control DATA_CACHE_CONTROL; upsert false. <sha16> = first 16 hex of the sha256.
// ====================================================================================================================
import ciscoCat from "../../../catalog/vendors/cisco.json" with { type: "json" };
import fortinetCat from "../../../catalog/vendors/fortinet.json" with { type: "json" };
import sonicwallCat from "../../../catalog/vendors/sonicwall.json" with { type: "json" };
import ciscoRec from "../ingest-cves/fixtures/cisco-CVE-2026-20191.json" with { type: "json" };
import fortinetRec from "../ingest-cves/fixtures/fortinet-CVE-2025-62675.json" with { type: "json" };
import sonicwallRec from "../ingest-cves/fixtures/sonicwall-CVE-2026-107154.json" with { type: "json" };
import rejectedRec from "../ingest-cves/fixtures/synthetic-rejected-CVE-2026-20191.json" with { type: "json" };
import { eolDisplay } from "../../../packages/display/src/eol.ts";
import { evaluate } from "../../../packages/matcher/src/evaluate.ts";
import { normalizeEntry } from "../../../packages/matcher/src/normalize.ts";
import { buildSafeVersionTable, type SafeVersionRow } from "../../../packages/matcher/src/safe-versions.ts";
import type { CnaAffected, NormalizedEntry } from "../../../packages/matcher/src/types.ts";
import { RULES_FORMAT } from "../../../packages/matcher/src/version.ts";
import {
  AS_OF,
  type CatalogFile,
  DAY_MS,
  INGEST_STATUS,
  type PublishDeps,
  queueSignals,
  queueVendor,
  SEQ_START,
  sha256Hex,
  type SignalRow,
  START_MS,
  textOf,
  type World,
  makeWorld,
  bytesOf,
} from "./fixtures/publish-fake.ts";
import { BATCH, type Job, LEASE_SECONDS, type RunOptions, runWorker } from "./loop.ts";
import * as publish from "./publish.ts";
import { DATA_CACHE_CONTROL, INDEX_CACHE_CONTROL, makePublishHandlers, PUBLISH_KINDS } from "./publish.ts";

type Obj = Record<string, unknown>;
const CATALOG = [ciscoCat, fortinetCat, sonicwallCat] as unknown as CatalogFile[];
// These tests start from a catalog with no lifecycle fields (the real files have them since U3.10); the E tests
// below add the rows they need.
for (const f of CATALOG) {
  delete f.vendor.hosts;
  delete f.vendor.hardware_eol_url;
  for (const p of f.products) {
    delete p.trains;
    delete p.upgrade_url;
  }
}
const COVERAGE = { since: "2024-01-01", plus_kev: true };
const SIX = ["publish_vendor", "publish_signals", "publish_catalog", "publish_safe_versions", "publish_index", "collect_old_files"];
// ARCHITECTURE 4.1: the CLI's path allowlist for fetched data kinds (matches packages/cli/src/sync.ts DATA_PATH; U3.12 adds vendor-parts/<slug>.p<n>).
const CLI_PATH = /^v1\/(vendors\/[a-z0-9-]+|vendor-parts\/[a-z0-9-]+\.p[1-9][0-9]?|catalog|signals|safe-versions)\.[0-9a-f]{16}\.json$/;
// Site-only texts path (skipped by CLI via SITE_KINDS).
const TEXTS_PATH = /^v1\/texts\.[0-9a-f]{16}\.json$/;
// U3.12: cisco is published as 8 parts (VENDOR_PARTS); CVE-2026-20191 is in part 1 + 20191 % 8 = 8.
const CISCO_PART = "cisco.p8";
const FORTI = "CVE-2025-62675";
const SONIC = "CVE-2026-107154";
const CISCO = "CVE-2026-20191";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}

const SIGNALS: SignalRow[] = [
  {
    cve_id: FORTI, kev_added: null, kev_due: null, kev_ransomware: null, epss: 0.00123, epss_percentile: 0.4567,
    epss_date: "2026-12-10", ssvc_exploitation: "none", ssvc_automatable: "no", ssvc_technical_impact: "partial",
  },
  {
    cve_id: SONIC, kev_added: "2026-11-20", kev_due: "2026-12-11", kev_ransomware: true, epss: 0.9, epss_percentile: 0.99,
    epss_date: "2026-12-10", ssvc_exploitation: "active", ssvc_automatable: "yes", ssvc_technical_impact: "total",
  },
];

function deps(w: World): PublishDeps {
  return { storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0", buildSafeVersionTable: w.table };
}

// The hosted state U3.5 meets: three vendors' records ingested, their publish_vendor jobs and one publish_signals
// job queued and held, FortiOS with a known train (5.6) that no record names.
async function world(opts: { reverse?: boolean; startMs?: number; catalog?: CatalogFile[] } = {}): Promise<World> {
  const w = makeWorld(opts.catalog ?? CATALOG, opts);
  await w.ingest(fortinetRec, "2026-11-30T10:00:00Z");
  await w.ingest(sonicwallRec, "2026-11-30T11:00:00Z");
  await w.ingest(ciscoRec, "2026-11-30T12:00:00Z");
  for (const s of SIGNALS) w.signals.set(s.cve_id, { ...s });
  w.knownTrains.set("fortios", ["5.6"]);
  for (const v of ["cisco", "fortinet", "sonicwall"]) queueVendor(w, v);
  queueSignals(w);
  return w;
}

async function drained(opts: Parameters<typeof world>[0] = {}) {
  const w = await world(opts);
  const handlers = makePublishHandlers(deps(w));
  const run = await w.drain(handlers);
  const failed = w.jobs.filter((j) => j.status === "failed");
  eq(failed.map((j) => `${j.kind}: ${j.last_error}`), [], "no job failed");
  return { w, handlers, run };
}

function json(w: World, path: string): Obj {
  const o = w.objects.get(path);
  if (!o) throw new Error(`no object ${path}`);
  return JSON.parse(textOf(o.body)) as Obj;
}
const index = (w: World) => json(w, "v1/index.json") as Obj & { files: { kind: string; name: string; path: string; sha256: string; bytes: number }[]; seq: number };
function file(w: World, kind: string, name = kind): Obj {
  const f = index(w).files.find((x) => x.kind === kind && x.name === name);
  if (!f) throw new Error(`index names no ${kind} ${name}`);
  return json(w, f.path);
}
const cveOf = (vendorFile: Obj, id: string) => {
  const c = (vendorFile.cves as Obj[]).find((x) => x.id === id);
  if (!c) throw new Error(`vendor file has no ${id}`);
  return c;
};
function hasKeyDeep(x: unknown, key: string): boolean {
  if (Array.isArray(x)) return x.some((v) => hasKeyDeep(v, key));
  if (x !== null && typeof x === "object") return Object.entries(x).some(([k, v]) => k === key || hasKeyDeep(v, key));
  return false;
}
const job = (kind: string, payload: unknown, id = 900): Job => ({ id, kind, payload, dedup_key: null, attempts: 1, max_attempts: 5 });

// ------------------------------------------------------------------------------------------ kinds and registration

Deno.test("K1 PUBLISH_KINDS names the six publish kinds, and makePublishHandlers has a handler for each", () => {
  for (const k of SIX) ok(PUBLISH_KINDS.includes(k), `PUBLISH_KINDS lacks ${k}`);
  const w = makeWorld(CATALOG);
  const h = makePublishHandlers(deps(w));
  eq(Object.keys(h).sort(), [...PUBLISH_KINDS].sort(), "handler keys == PUBLISH_KINDS");
});

Deno.test("K2 held publish jobs are released: the worker claims with every publish kind, and each held job runs once", async () => {
  const w = await world();
  const held = w.jobs.map((j) => j.id);
  await w.drain(makePublishHandlers(deps(w)));
  ok(w.claimKinds.length > 0, "claimJobs was called");
  for (const kinds of w.claimKinds) for (const k of SIX) ok(kinds.includes(k), `claim_jobs p_kinds lacks ${k}: ${kinds}`);
  for (const id of held) {
    const j = must(w.jobs.find((x) => x.id === id));
    eq([j.status, j.claims], ["done", 1], `held job ${j.kind} ${JSON.stringify(j.payload)}`);
  }
  for (const v of ["fortinet", "sonicwall"]) {
    eq(w.puts.filter((p) => p.path.startsWith(`v1/vendors/${v}.`)).length, 1, `${v} published once`);
  }
  eq(w.puts.filter((p) => p.path.startsWith("v1/vendor-parts/cisco.p")).length, 8, "cisco published once, as its 8 parts");
  eq(w.puts.filter((p) => p.path.startsWith("v1/vendors/cisco.")).length, 0, "no whole cisco file");
  eq(w.jobs.filter((j) => j.status !== "done").map((j) => j.kind), [], "every job drained");
});

Deno.test("K4 PUBLISH_RELEASED is true (U3.7): the worker registers a handler for every publish kind, so held jobs are released", () => {
  const ns = publish as Record<string, unknown>;
  eq(ns.PUBLISH_RELEASED, true, "PUBLISH_RELEASED (U3.7 releases the held publish jobs)");
  const reg = ns.registeredPublishHandlers as ((d: PublishDeps) => Record<string, unknown>) | undefined;
  ok(typeof reg === "function", "publish.ts exports registeredPublishHandlers");
  if (typeof reg !== "function") return;
  eq(Object.keys(reg(deps(makeWorld(CATALOG)))).sort(), [...PUBLISH_KINDS].sort(), "registered keys == PUBLISH_KINDS");
});

Deno.test("K3 the anon-check selftest row (a publish_index job) is never handled, so it publishes nothing", async () => {
  const w = makeWorld(CATALOG);
  w.addJob("publish_index", { selftest: true }, "anon-check-selftest-1");
  const { invocations } = await w.drain(makePublishHandlers(deps(w)));
  eq(invocations.length, 0, "no handler ran");
  eq(w.puts.length, 0, "nothing uploaded");
});

// ------------------------------------------------------------------------------------------------------ index.json

Deno.test("I1 index.json names only files that exist, with their real sha256 and size, at allowlisted paths", async () => {
  const { w } = await drained();
  const idx = index(w);
  eq(idx.files.filter((f) => f.kind === "vendor").map((f) => f.name).sort(), ["fortinet", "sonicwall"], "vendor files");
  eq(idx.files.filter((f) => f.kind === "vendor-part").map((f) => f.name), [1, 2, 3, 4, 5, 6, 7, 8].map((n) => `cisco.p${n}`), "cisco's part files");
  for (const k of ["catalog", "signals", "safe-versions"]) eq(idx.files.filter((f) => f.kind === k).length, 1, `one ${k} file`);
  eq(new Set(idx.files.map((f) => `${f.kind}/${f.name}`)).size, idx.files.length, "(kind, name) unique");
  for (const f of idx.files) {
    const o = w.objects.get(f.path);
    ok(o, `${f.path} exists`);
    const sha = await sha256Hex(must(o).body);
    eq(f.sha256, sha, `${f.path} sha256`);
    eq(f.bytes, must(o).body.length, `${f.path} bytes`);
    if (f.kind === "texts") ok(TEXTS_PATH.test(f.path), `${f.path} matches the texts path form`);
    else ok(CLI_PATH.test(f.path), `${f.path} matches the CLI allowlist`);
    eq(f.path.split(".").slice(-2)[0], sha.slice(0, 16), `${f.path} is named by its own hash`);
    if (f.kind === "vendor") ok(f.path.startsWith(`v1/vendors/${f.name}.`), `${f.path} is under its vendor slug`);
    else if (f.kind === "vendor-part") ok(f.path.startsWith(`v1/vendor-parts/${f.name}.`), `${f.path} is under its part name`);
    else ok(f.path.startsWith(`v1/${f.kind}.`), `${f.path} is under its kind`);
  }
});

Deno.test("I2 every data file is written before any index that names it", async () => {
  const { w } = await drained();
  const indexPuts = w.puts.filter((p) => p.path === "v1/index.json");
  ok(indexPuts.length > 0, "an index was written");
  for (const p of indexPuts) {
    const named = (JSON.parse(textOf(p.body)) as { files: { path: string }[] }).files.map((f) => f.path);
    for (const n of named) ok(p.existing.includes(n), `index put named ${n} before it existed`);
  }
});

Deno.test("I3 a failed data upload is never named by an index", async () => {
  const w = await world();
  w.failPut = (path) => path.startsWith("v1/vendors/fortinet.");
  await w.drain(makePublishHandlers(deps(w)));
  const vj = must(w.jobs.find((j) => j.kind === "publish_vendor" && (j.payload as Obj).vendor === "fortinet"));
  eq(vj.status, "failed", "the fortinet job failed (the fake does not retry)");
  const idx = index(w);
  eq(idx.files.filter((f) => f.kind === "vendor" && f.name === "fortinet").length, 0, "no fortinet entry");
  for (const f of idx.files) ok(w.objects.has(f.path), `${f.path} exists`);
  eq(w.publishLog.filter((r) => r.cve_id === FORTI).map((r) => r.published_at), [null], "the fortinet CVE is not stamped: its file never went up");
});

Deno.test("I6 a retry after the index queue failed still queues the index for the file it made current (review r1)", async () => {
  const w = await world();
  let failNext = true;
  const db = {
    ...w.db,
    queue(kind: string, payload: Record<string, unknown>, key: string) {
      if (kind === "publish_index" && failNext) {
        failNext = false;
        return Promise.reject(new Error("network blip"));
      }
      return w.db.queue(kind, payload, key);
    },
  };
  const h = makePublishHandlers({ ...deps(w), db });
  let threw = false;
  try {
    await h.publish_signals(job("publish_signals", {}));
  } catch {
    threw = true;
  }
  ok(threw, "the first attempt fails at the index queue");
  const current = (await w.db.currentFiles()).find((f) => f.kind === "signals");
  ok(current, "the signals file is current after the first attempt");
  eq(w.jobs.filter((j) => j.kind === "publish_index" && j.status === "pending").length, 0, "no index queued yet");
  await h.publish_signals(job("publish_signals", {}, 901));
  eq(w.jobs.filter((j) => j.kind === "publish_index" && j.status === "pending").length, 1, "the retry queues the index");
  // The index needs a catalog and a safe-versions file too (review r4); these queue the same deduplicated index job.
  await h.publish_catalog(job("publish_catalog", {}, 904));
  await h.publish_safe_versions(job("publish_safe_versions", { product: "fortios" }, 905));
  await h.publish_index(job("publish_index", {}, 902));
  for (const j of w.jobs) if (j.kind === "publish_index" && j.status === "pending") j.status = "done"; // that job ran
  ok(index(w).files.some((f) => f.path === must(current).path), "the index names the signals file");
  const p0 = w.puts.length;
  await h.publish_signals(job("publish_signals", {}, 903));
  eq(w.puts.length, p0, "an unchanged file is not uploaded again");
  eq(w.jobs.filter((j) => j.kind === "publish_index" && j.status === "pending").length, 0, "and no index is queued once the live index names it");
});

// packages/cli/src/sync.ts SINGLE_KINDS: the CLI refuses an index that does not list each of these exactly once.
const SINGLE_KINDS = ["catalog", "signals", "safe-versions"];

Deno.test("I7 every index.json put names catalog, signals and safe-versions exactly once, as the CLI requires (review r4)", async () => {
  const { w } = await drained();
  const indexPuts = w.puts.filter((p) => p.path === "v1/index.json");
  ok(indexPuts.length > 0, "an index was written");
  for (const [n, p] of indexPuts.entries()) {
    const kinds = (JSON.parse(textOf(p.body)) as { files: { kind: string }[] }).files.map((f) => f.kind);
    for (const k of SINGLE_KINDS) eq(kinds.filter((x) => x === k).length, 1, `index put #${n + 1} names one ${k} file (kinds ${kinds})`);
  }
});

Deno.test("I8 publish_index puts and records nothing while catalog, signals or safe-versions has no current file (review r4)", async () => {
  const w = makeWorld(CATALOG);
  const h = makePublishHandlers(deps(w));
  const ref = (kind: string, c: string) => ({ kind, name: kind, path: `v1/${kind}.${c.repeat(16)}.json`, sha256: c.repeat(64), bytes: 2 });
  await w.db.setCurrentFile(ref("signals", "a"));
  // A vendor not split (VENDOR_PARTS): a split vendor's vendor row is never listed (U3.12 review r1).
  await w.db.setCurrentFile({ kind: "vendor", name: "fortinet", path: `v1/vendors/fortinet.${"b".repeat(16)}.json`, sha256: "b".repeat(64), bytes: 2 });
  await h.publish_index(job("publish_index", {}));
  await w.db.setCurrentFile(ref("catalog", "c"));
  await h.publish_index(job("publish_index", {}, 901));
  eq(w.puts.map((p) => p.path), [], "no index without a catalog and a safe-versions file");
  eq(w.indexes.length, 0, "no index recorded either");
  await w.db.setCurrentFile(ref("safe-versions", "d"));
  await h.publish_index(job("publish_index", {}, 902));
  eq(w.puts.map((p) => p.path), ["v1/index.json"], "the index goes up once all three are current");
  eq(index(w).files.map((f) => f.kind).sort(), ["catalog", "safe-versions", "signals", "vendor"], "and names them all");
  eq(w.indexes.length, 1, "and is recorded");
});

Deno.test("I4 index.json carries the 1.x header from ARCHITECTURE 4.1", async () => {
  const { w } = await drained();
  const idx = index(w);
  ok(/^1\.\d+$/.test(String(idx.schema_version)), "schema_version 1.x");
  eq(idx.generated_at, new Date(START_MS).toISOString(), "generated_at is the clock at publish time");
  eq(idx.rules_format, RULES_FORMAT, "rules_format");
  eq(idx.latest_cli_version, "0.1.0", "latest_cli_version from deps");
  eq(idx.coverage, COVERAGE, "coverage");
  eq(idx.status, INGEST_STATUS, "status from ingestStatus()");
  ok(typeof idx.attribution === "string" && /CVE/.test(idx.attribution as string), "attribution names the CVE Program");
  const live = must((await w.db.liveIndex()));
  eq(live.seq, idx.seq, "recordIndex got the index's seq");
  eq([...live.paths].sort(), idx.files.map((f) => f.path).sort(), "recordIndex got every named path");
});

Deno.test("I5 seq comes from publish_seq and only increases", async () => {
  const { w, handlers } = await drained();
  const first = index(w).seq;
  ok(first > SEQ_START, "seq is a publish_seq value, not a counter from 1");
  ok(w.seqIssued.includes(first), "seq was issued by nextSeq()");
  w.signals.set(FORTI, { ...SIGNALS[0], epss: 0.5 });
  queueSignals(w);
  await w.drain(handlers);
  const second = index(w).seq;
  ok(w.seqIssued.includes(second), "second seq issued by nextSeq()");
  ok(second > first, `seq rose: ${first} -> ${second}`);
  const seqs = w.indexes.map((i) => i.seq);
  for (let i = 1; i < seqs.length; i++) ok(seqs[i] > seqs[i - 1], `recorded seqs strictly rise: ${seqs}`);
});

// --------------------------------------------------------------------------------------------- what is rewritten

Deno.test("R1 an EPSS update changes only the signals file and the index; vendor files keep their hash", async () => {
  const { w, handlers } = await drained();
  const before = index(w).files;
  const p0 = w.puts.length;
  w.signals.set(FORTI, { ...SIGNALS[0], epss: 0.5, epss_percentile: 0.9, epss_date: "2026-12-11" });
  queueSignals(w);
  await w.drain(handlers);
  const newPuts = w.puts.slice(p0).map((p) => p.path);
  ok(newPuts.some((p) => /^v1\/signals\.[0-9a-f]{16}\.json$/.test(p)), `a new signals file: ${newPuts}`);
  ok(newPuts.includes("v1/index.json"), "the index is rewritten");
  eq(newPuts.filter((p) => p !== "v1/index.json" && !p.startsWith("v1/signals.")), [], "no other upload");
  const after = index(w).files;
  for (const f of before.filter((x) => x.kind !== "signals")) {
    eq(after.find((x) => x.kind === f.kind && x.name === f.name), f, `${f.kind} ${f.name} unchanged`);
  }
  const sig = must(after.find((x) => x.kind === "signals"));
  ok(sig.sha256 !== must(before.find((x) => x.kind === "signals")).sha256, "signals hash changed");
});

Deno.test("R2 a vendor file is written only when its bytes change", async () => {
  const { w, handlers } = await drained();
  const p0 = w.puts.length;
  queueVendor(w, "fortinet");
  await w.drain(handlers);
  eq(w.puts.slice(p0).filter((p) => p.path.startsWith("v1/vendors/")).map((p) => p.path), [], "no vendor re-upload");
});

Deno.test("R3 a bad publish_vendor payload or an unknown vendor fails the job and uploads nothing", async () => {
  const w = await world();
  const h = makePublishHandlers(deps(w));
  for (const payload of [{ vendor: 5 }, {}, null, { vendor: "no-such-vendor" }]) {
    let threw = false;
    try {
      await h.publish_vendor(job("publish_vendor", payload));
    } catch {
      threw = true;
    }
    ok(threw, `payload ${JSON.stringify(payload)} must throw`);
  }
  eq(w.puts.length, 0, "nothing uploaded");
});

// --------------------------------------------------------------------------------------------- vendor file content

Deno.test("V1 the vendor file carries each CVE as stored, with entries by product slug (ARCHITECTURE 4.1)", async () => {
  const { w } = await drained();
  const src = must((await w.db.loadVendor("fortinet")));
  const stored = must(src.records.find((r) => r.cve_id === FORTI));
  const vf = file(w, "vendor", "fortinet");
  ok(/^1\.\d+$/.test(String(vf.schema_version)), "schema_version 1.x");
  eq(vf.vendor, "fortinet", "vendor slug");
  eq(vf.coverage, COVERAGE, "coverage");
  eq((vf.cves as Obj[]).map((c) => c.id), [FORTI], "only this vendor's CVE");
  const c = cveOf(vf, FORTI);
  eq(
    [c.state, c.title, c.published_at, c.updated_at, c.filed_by, c.filed_by_vendor],
    [stored.state, stored.title, stored.published_at, stored.record_updated_at, stored.filed_by, true],
    "record fields (filed_by_vendor: assignerOrgId is in own_filer_org_ids)",
  );
  eq(
    [c.cvss_version, c.cvss_score, c.cvss_severity, c.cvss_vector, c.cvss_source],
    [stored.cvss_version, stored.cvss_score, stored.cvss_severity, stored.cvss_vector, stored.cvss_source],
    "the stored single CVSS set",
  );
  eq(c.references, stored.refs, "references");
  const entries = c.entries as Obj[];
  eq(entries.map((e) => e.product), ["fortios", "fortipam", "fortiproxy"], "CNA entries by product slug, in row order");
  const cna = src.entries.filter((e) => e.cve_id === FORTI && e.container === "cna").sort((a, b) => a.id - b.id);
  entries.forEach((e, i) => {
    eq(
      [e.default_status, e.platforms, e.rules, e.has_unparsed, e.exact_only],
      [cna[i].default_status, cna[i].platforms, cna[i].rules, cna[i].has_unparsed, cna[i].exact_only],
      `entry ${i}`,
    );
  });
  eq(c.adp_notes, [], "the siemens-SADP entry names another vendor, so it is not a fortinet note");
  eq(vf.unmapped_products, [], "no unmapped product");
  eq(cveOf(file(w, "vendor", "sonicwall"), SONIC).filed_by_vendor, true, "sonicwall filed its own record");
});

Deno.test("V2 an unmapped product string goes to unmapped_products, not entries, and makes the vendor's safe-version rows unmapped", async () => {
  const cat = structuredClone(CATALOG);
  const forti = must(cat.find((f) => f.vendor.slug === "fortinet"));
  must(forti.products.find((p) => p.slug === "fortipam")).aliases = [];
  const { w } = await drained({ catalog: cat });
  const vf = file(w, "vendor", "fortinet");
  eq((cveOf(vf, FORTI).entries as Obj[]).map((e) => e.product), ["fortios", "fortiproxy"], "entries name a product");
  eq(vf.unmapped_products, [{ product_raw: "FortiPAM", cves: [FORTI] }], "unmapped_products (D-13)");
  const rows = (file(w, "safe-versions").rows as SafeVersionRow[]).filter((r) => r.product === "fortios");
  ok(rows.length > 0, "fortios has rows");
  for (const r of rows) eq(r.status, "unmapped", `fortios ${r.train}`);
});

Deno.test("V6 an ADP entry naming the vendor of the record's CNA entry is published as an ADP note; one naming another vendor is not (review r2)", async () => {
  const rec = structuredClone(fortinetRec) as unknown as { containers: { adp: Obj[] } };
  const cisa = must(rec.containers.adp.find((a) => (a.providerMetadata as Obj).shortName === "CISA-ADP"));
  cisa.affected = [
    {
      vendor: "fortinet",
      product: "FortiOS",
      defaultStatus: "unknown",
      versions: [{ version: "7.4.0", lessThan: "7.4.9", status: "affected", versionType: "semver" }],
    },
  ];
  const w = makeWorld(CATALOG);
  await w.ingest(rec, "2026-11-30T10:00:00Z");
  queueVendor(w, "fortinet");
  await w.drain(makePublishHandlers(deps(w)));
  eq(w.jobs.filter((j) => j.status === "failed").map((j) => j.kind), [], "no job failed");
  const stored = must((await w.db.loadVendor("fortinet"))).entries.filter((e) => e.cve_id === FORTI && e.container === "CISA-ADP");
  eq([stored.length, stored[0]?.vendor_id], [1, null], "ingest stores the ADP entry with no vendor id");
  const notes = cveOf(file(w, "vendor", "fortinet"), FORTI).adp_notes as Obj[];
  eq(
    notes.map((n) => [n.container, n.vendor_raw, n.product_raw, n.default_status]),
    [["CISA-ADP", "fortinet", "FortiOS", "unknown"]],
    "the CISA-ADP note is published (vendor string matched without case); the siemens-SADP entry for Siemens is not",
  );
  eq(notes[0].rules, stored[0].rules, "the note carries the stored rules");
  eq((cveOf(file(w, "vendor", "fortinet"), FORTI).entries as Obj[]).length, 3, "an ADP note never becomes an entry");
});

Deno.test("V3 a withdrawn record stays in its vendor file as withdrawn and is never deleted", async () => {
  const { w, handlers } = await drained();
  const firstPath = must(index(w).files.find((f) => f.kind === "vendor-part" && f.name === CISCO_PART)).path;
  eq(cveOf(file(w, "vendor-part", CISCO_PART), CISCO).state, "published", "published first");
  await w.ingest(rejectedRec, "2026-12-01T09:00:00Z");
  queueVendor(w, "cisco");
  await w.drain(handlers);
  const c = cveOf(file(w, "vendor-part", CISCO_PART), CISCO);
  eq([c.state, c.withdrawn_at, c.entries], ["withdrawn", "2026-11-25T10:00:00.000Z", []], "withdrawn, with its date, no entries");
  // 0007 keeps the stored CVSS columns but replaces raw with the REJECTED record, so the per-container views are
  // gone; the stored single set must not survive alone either (review r2).
  eq(
    [c.cvss_version, c.cvss_score, c.cvss_severity, c.cvss_vector, c.cvss_source, "cvss_cna" in c, "cvss_adp" in c],
    [null, null, null, null, null, false, false],
    "a withdrawn record carries no CVSS in either view",
  );
  eq(w.removed, [], "publishing deletes nothing");
  ok(w.objects.has(firstPath), "the earlier cisco file is still there");
});

Deno.test("V3b a withdrawn record keeps its stored entries (0007), yet publishes none and no longer counts in safe-version rows (review r1)", async () => {
  const { w, handlers } = await drained();
  const rowsOf = () => (file(w, "safe-versions").rows as SafeVersionRow[]).filter((r) => r.product === "cisco-catalyst-center");
  ok(rowsOf().some((r) => r.cves > 0), "before: the cisco record counts in a cisco-catalyst-center row");
  await w.ingest(rejectedRec, "2026-12-01T09:00:00Z");
  const src = must((await w.db.loadVendor("cisco")));
  ok(src.entries.some((e) => e.cve_id === CISCO && e.container === "cna"), "the source still carries the withdrawn record's CNA entries");
  queueVendor(w, "cisco");
  await w.drain(handlers);
  eq(w.jobs.filter((j) => j.status === "failed").map((j) => j.kind), [], "no job failed");
  eq(cveOf(file(w, "vendor-part", CISCO_PART), CISCO).entries, [], "no entries published for the withdrawn record");
  for (const r of rowsOf()) eq(r.cves, 0, `cisco-catalyst-center ${r.train} counts no withdrawn CVE`);
});

Deno.test("V4 cvss_cna and cvss_adp come from the raw record with P1's pick; a container with no metric gives no key", async () => {
  const { w } = await drained();
  const fm = must((fortinetRec.containers.cna.metrics as Obj[]).find((m) => m.cvssV3_1)).cvssV3_1 as Obj;
  const f = cveOf(file(w, "vendor", "fortinet"), FORTI);
  eq(f.cvss_cna, { score: fm.baseScore, version: "3.1", vector: fm.vectorString }, "fortinet cvss_cna (CNA cvssV3_1)");
  ok(!("cvss_adp" in f), "fortinet: CISA-ADP has no CVSS metric, so no cvss_adp key (never {} or null)");
  const adp = must((sonicwallRec.containers.adp as Obj[]).find((a) => (a.providerMetadata as Obj).shortName === "CISA-ADP"));
  const sm = must((adp.metrics as Obj[]).find((m) => m.cvssV3_1)).cvssV3_1 as Obj;
  const s = cveOf(file(w, "vendor", "sonicwall"), SONIC);
  eq(s.cvss_adp, { score: sm.baseScore, version: "3.1", vector: sm.vectorString }, "sonicwall cvss_adp (ADP-only record)");
  ok(!("cvss_cna" in s), "sonicwall: the CNA container has no metric, so no cvss_cna key");
  for (const o of [f.cvss_cna, s.cvss_adp]) eq(Object.keys(o as Obj).sort(), ["score", "vector", "version"], "exactly score, version, vector");
});

Deno.test("V7 a container whose picked metric has no vector or no 0..10 score (which schema 1.0 cannot hold) gives no key", async () => {
  for (const metric of [
    { baseScore: 9.8, vectorString: "" },
    { baseScore: 11, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  ]) {
    const rec = structuredClone(fortinetRec) as unknown as { containers: { cna: { metrics: unknown[] } } };
    rec.containers.cna.metrics = [{ cvssV3_1: { version: "3.1", baseSeverity: "CRITICAL", ...metric } }];
    const w = makeWorld(CATALOG);
    await w.ingest(rec, "2026-11-30T10:00:00Z");
    queueVendor(w, "fortinet");
    await w.drain(makePublishHandlers(deps(w)));
    const f = cveOf(file(w, "vendor", "fortinet"), FORTI);
    ok(!("cvss_cna" in f), `${JSON.stringify(metric)}: no cvss_cna key, never a schema-invalid object`);
  }
});

Deno.test("V5 an entry with no stored platforms publishes platforms [] (schema 1.0 requires it), which the matcher reads as product-wide (nit 393)", async () => {
  const { w } = await drained();
  const fe = (cveOf(file(w, "vendor", "fortinet"), FORTI).entries as Obj[])[0];
  eq(fe.platforms, [], "fortios entry platforms");
  const se = (cveOf(file(w, "vendor", "sonicwall"), SONIC).entries as Obj[])[0];
  eq(se.platforms, ["Gen7", "Gen8"], "sonicos entry keeps its platforms");
  const asEntry = (platforms?: string[]): NormalizedEntry => ({
    vendor: "Fortinet", product: "FortiOS", defaultStatus: fe.default_status as NormalizedEntry["defaultStatus"],
    rules: fe.rules as NormalizedEntry["rules"], profile: "fortinet", ...(platforms ? { platforms } : {}),
  });
  const pattern = must(fortinetCat.products.find((p) => p.slug === "fortios")).version_pattern;
  for (const version of ["7.4.3", "7.6.4", "7.2.14"]) {
    const a = evaluate([asEntry([])], { version, platform: "60F", versionPattern: pattern });
    const b = evaluate([asEntry()], { version, platform: "60F", versionPattern: pattern });
    eq(a.status, b.status, `${version}: [] reads as absent`);
  }
});

// ------------------------------------------------------------------------------------------------- signals file

Deno.test("S1 the signals file maps cve_signals to kev, epss and ssvc (D-54)", async () => {
  const { w } = await drained();
  const sf = file(w, "signals");
  ok(/^1\.\d+$/.test(String(sf.schema_version)), "schema_version 1.x");
  eq(sf.coverage, COVERAGE, "coverage");
  const cves = sf.cves as Obj[];
  const f = must(cves.find((c) => c.id === FORTI));
  ok(!("kev" in f), "not in KEV: no kev key");
  eq(f.epss, { score: 0.00123, percentile: 0.4567, date: "2026-12-10" }, "fortinet epss");
  eq(f.ssvc, { exploitation: "none", automatable: "no", technical_impact: "partial" }, "fortinet ssvc");
  const s = must(cves.find((c) => c.id === SONIC));
  eq(s.kev, { date_added: "2026-11-20", due_date: "2026-12-11", ransomware: true }, "sonicwall kev");
  eq(s.epss, { score: 0.9, percentile: 0.99, date: "2026-12-10" }, "sonicwall epss");
});

// The signals file holds only CVEs in a vendor file (0019 publish_signals_source), so a vendor publish that brings a
// CVE in (a rescope, a new catalog entry) must refresh it even when no cve_signals value changed (review r4).
Deno.test("S2 publish_vendor queues publish_signals, so a CVE new to a vendor file gets its KEV flag with no signals change (review r4)", async () => {
  const w = makeWorld(CATALOG);
  await w.ingest(sonicwallRec, "2026-11-30T11:00:00Z");
  w.signals.set(SONIC, { ...SIGNALS[1] });
  queueVendor(w, "sonicwall"); // no publish_signals job: the KEV row did not change
  await w.drain(makePublishHandlers(deps(w)));
  eq(w.jobs.filter((j) => j.status === "failed").map((j) => j.kind), [], "no job failed");
  const s = (file(w, "signals").cves as Obj[]).find((c) => c.id === SONIC);
  eq(s?.kev, { date_added: "2026-11-20", due_date: "2026-12-11", ransomware: true }, "sonicwall kev");
});

// ------------------------------------------------------------------------------------- determinism and headers

Deno.test("D1 data files carry no generated_at, and the same data gives byte-identical files whatever the clock or row order", async () => {
  const a = (await drained()).w;
  const b = (await drained({ reverse: true, startMs: START_MS + 5 * DAY_MS })).w;
  const data = (w: World) => index(w).files.map((f) => `${f.kind}/${f.name} ${f.path} ${f.sha256} ${f.bytes}`).sort();
  eq(data(b), data(a), "same paths, hashes and sizes");
  for (const f of index(a).files) ok(!hasKeyDeep(json(a, f.path), "generated_at"), `${f.path} has no generated_at`);
  ok(index(a).generated_at !== index(b).generated_at, "only the index carries the clock");
});

Deno.test("H1 every upload is exactly application/json; data files are immutable write-once, index.json short-cached", async () => {
  const { w } = await drained();
  eq(DATA_CACHE_CONTROL, "public, max-age=31536000, immutable", "DATA_CACHE_CONTROL (D-50)");
  ok(!/immutable/.test(INDEX_CACHE_CONTROL), "INDEX_CACHE_CONTROL is not immutable");
  const m = /(?:^|[,\s])max-age=(\d+)(?:$|[,\s])/.exec(INDEX_CACHE_CONTROL);
  ok(m && Number(m[1]) <= 60, `INDEX_CACHE_CONTROL max-age <= 60 (D-50): ${INDEX_CACHE_CONTROL}`);
  ok(w.puts.length > 0, "uploads happened");
  for (const p of w.puts) {
    eq(p.opts.contentType, "application/json", `${p.path} content type (nit: bucket allows exactly application/json)`);
    if (p.path === "v1/index.json") eq([p.opts.cacheControl, p.opts.upsert], [INDEX_CACHE_CONTROL, true], "index options");
    else eq([p.opts.cacheControl, p.opts.upsert], [DATA_CACHE_CONTROL, false], `${p.path} options`);
  }
});

// ---------------------------------------------------------------------------------------------------- publish_log

Deno.test("L1 publish_vendor stamps publish_log.published_at for the CVEs its uploaded vendor file holds, and only for them", async () => {
  const w = await world();
  w.logChange("CVE-2026-0001", "2026-11-30T00:00:00Z");
  await w.drain(makePublishHandlers(deps(w)));
  for (const id of [FORTI, SONIC, CISCO]) {
    const row = must(w.publishLog.find((r) => r.cve_id === id));
    ok(row.published_at !== null && !Number.isNaN(Date.parse(row.published_at)), `${id} stamped`);
  }
  eq(must(w.publishLog.find((r) => r.cve_id === "CVE-2026-0001")).published_at, null, "a CVE in no published file stays unstamped");
});

Deno.test("L2 a change ingested after publish_vendor read its source is not stamped by that job (review r1, D-11)", async () => {
  const w = await world();
  const late: { row: { published_at: string | null } | null } = { row: null };
  const storage = {
    ...w.storage,
    async put(path: string, body: Uint8Array, o: Parameters<World["storage"]["put"]>[2]) {
      // Ingest commits a newer change of the fortinet record while the job uploads the file it read before.
      if (path.startsWith("v1/vendors/fortinet.") && late.row === null) late.row = w.logChange(FORTI, "2026-12-01T08:00:00Z");
      return await w.storage.put(path, body, o);
    },
  };
  const h = makePublishHandlers({ ...deps(w), storage });
  await h.publish_vendor(job("publish_vendor", { vendor: "fortinet" }));
  ok(late.row !== null, "the late change was logged during the upload");
  const first = must(w.publishLog.find((r) => r.cve_id === FORTI && r.upstream_at === "2026-11-30T10:00:00Z"));
  ok(first.published_at !== null, "the change the file holds is stamped");
  eq(late.row?.published_at, null, "the later change stays unstamped until a file holding it is uploaded");
});

// ------------------------------------------------------------------------------------------------ safe-versions

function oracleRows(): SafeVersionRow[] {
  const pattern = must(fortinetCat.products.find((p) => p.slug === "fortios")).version_pattern;
  const entries = (fortinetRec.containers.cna.affected as unknown as CnaAffected[])
    .filter((a) => a.product === "FortiOS")
    .map((a) => normalizeEntry(a));
  return buildSafeVersionTable({
    product: { id: "fortios", vendor: "fortinet", versionPattern: pattern },
    cves: [{ id: FORTI, entries }],
    unmappedCount: 0,
    knownTrains: ["5.6"],
    asOf: AS_OF,
    coverage: COVERAGE,
  });
}
const byTrain = (rows: SafeVersionRow[]) => [...rows].sort((a, b) => a.train.localeCompare(b.train));

// knownTrains here come from the fake: 0019 publish_safe_versions_source passes [] until U3.10 stores trains, so this
// pins the plumbing, not a behaviour production has yet (review r4). The row comparison below is by JSON text, so
// it also fails when buildSafeVersionTable adds a field safeVersionsFileBody does not carry (review r4).
Deno.test("SV1 safe-version rows use the catalog's real version_pattern and pass the source's knownTrains through (production: [] until U3.10; nits 668, 674)", async () => {
  const { w } = await drained();
  const pattern = must(fortinetCat.products.find((p) => p.slug === "fortios")).version_pattern;
  ok(pattern !== "^\\d+\\.\\d+\\.\\d+$", "the test uses the real catalog pattern");
  const call = w.tableCalls.find((c) => c.product.id === "fortios");
  ok(call, "buildSafeVersionTable was called for fortios");
  eq(must(call).product.versionPattern, pattern, "versionPattern from the catalog");
  eq(must(call).knownTrains, ["5.6"], "knownTrains from the source");
  const rows = (file(w, "safe-versions").rows as SafeVersionRow[]).filter((r) => r.product === "fortios");
  eq(byTrain(rows), byTrain(oracleRows()), "fortios rows equal the matcher's own table over the raw record");
  eq(rows.find((r) => r.train === "5.6")?.status, "no_data_in_window", "train 5.6 has a row");
  const sf = file(w, "safe-versions");
  ok(/^1\.\d+$/.test(String(sf.schema_version)), "schema_version 1.x");
  eq(sf.coverage, COVERAGE, "coverage");
});

Deno.test("SV2 one file per job: each invocation uploads at most one object and builds at most one product table (nit 669, D-53)", async () => {
  const { run } = await drained();
  ok(run.invocations.some((i) => i.kind === "publish_safe_versions"), "safe-versions jobs ran");
  for (const i of run.invocations) {
    ok(i.puts.length <= 1, `${i.kind} ${JSON.stringify(i.payload)} uploaded ${i.puts.map((p) => p.path)}`);
    ok(i.tableCalls.length <= 1, `${i.kind} ${JSON.stringify(i.payload)} built ${i.tableCalls.length} tables`);
    if (i.kind === "publish_index") for (const p of i.puts) eq(p.path, "v1/index.json", "publish_index uploads only the index");
    if (i.tableCalls.length === 1) eq(i.kind, "publish_safe_versions", "only publish_safe_versions builds a table");
  }
  const products = run.invocations.flatMap((i) => i.tableCalls.map((c) => c.product.id));
  for (const p of ["fortios", "fortipam", "fortiproxy", "sonicos", "cisco-catalyst-center"]) ok(products.includes(p), `${p} table built`);
});

Deno.test("SV3 publish_vendor queues no safe-versions job for a retired product, and its rows are not published (review r1)", async () => {
  const w = makeWorld(CATALOG, { retired: ["fortipam"] });
  await w.ingest(fortinetRec, "2026-11-30T10:00:00Z");
  queueVendor(w, "fortinet");
  const { invocations } = await w.drain(makePublishHandlers(deps(w)));
  eq(w.jobs.filter((j) => j.status === "failed").map((j) => j.kind), [], "no job failed");
  const built = invocations.filter((i) => i.kind === "publish_safe_versions").map((i) => (i.payload as Obj).product);
  ok(built.includes("fortios"), "a product not retired still gets its job");
  ok(!built.includes("fortipam"), `no job for the retired fortipam: ${built}`);
  eq((file(w, "safe-versions").rows as SafeVersionRow[]).filter((r) => r.product === "fortipam"), [], "no fortipam rows");
});

// Two overlapping publish_safe_versions jobs for different products (different dedup keys, so claim_jobs lets them
// run at once). A saves its rows and reads the stored rows before B saves; B then runs to the end. A's file must
// not become current over B's (review r3): the current file keeps both products' rows, and A fails so its retry
// rebuilds from every stored row.
async function overlapSafeVersions(hold: "put" | "rows") {
  const w = makeWorld(CATALOG);
  await w.ingest(fortinetRec, "2026-11-30T10:00:00Z");
  let release: () => void = () => {};
  const gate = new Promise<void>((r) => (release = r));
  let held = 0;
  const storageA = {
    ...w.storage,
    async put(path: string, body: Uint8Array, o: Parameters<typeof w.storage.put>[2]) {
      if (hold === "put" && path.startsWith("v1/safe-versions.") && held++ === 0) await gate;
      return await w.storage.put(path, body, o);
    },
  };
  const dbA = {
    ...w.db,
    async loadSafeVersionRows() {
      const rows = await w.db.loadSafeVersionRows();
      if (hold === "rows" && held++ === 0) await gate;
      return rows;
    },
  };
  const hA = makePublishHandlers({ ...deps(w), storage: storageA, db: dbA });
  const hB = makePublishHandlers(deps(w));
  const a = hA.publish_safe_versions(job("publish_safe_versions", { product: "fortios" }, 1)).then(
    () => null,
    (e: unknown) => e,
  );
  await new Promise((r) => setTimeout(r, 10));
  ok(held === 1, "A is held");
  await hB.publish_safe_versions(job("publish_safe_versions", { product: "fortiproxy" }, 2));
  release();
  const aError = await a;
  const products = async () => {
    const f = (await w.db.currentFiles()).find((x) => x.kind === "safe-versions");
    if (!f) throw new Error("no current safe-versions file");
    return [...new Set((json(w, f.path).rows as SafeVersionRow[]).map((r) => r.product))].sort();
  };
  return { hA, aError, products };
}

for (const hold of ["put", "rows"] as const) {
  Deno.test(`SV4 overlapping safe-versions jobs never drop a product's rows from the current file (held at ${hold}, review r3)`, async () => {
    const { hA, aError, products } = await overlapSafeVersions(hold);
    const now = await products();
    ok(now.includes("fortiproxy"), `the current file lost fortiproxy's rows: ${now}`);
    ok(now.includes("fortios"), `the current file has no fortios rows: ${now}`);
    ok(aError instanceof Error, "the job whose file went stale fails, so the queue retries it");
    await hA.publish_safe_versions(job("publish_safe_versions", { product: "fortios" }, 3));
    eq(await products(), ["fortios", "fortiproxy"], "the retry publishes both products' rows");
  });
}

// ---------------------------------------------------------------------------------------------- collect_old_files

Deno.test("C1 collect_old_files never removes a file a live or recent index names, nor a fresh unnamed file, nor index.json", async () => {
  const w = makeWorld(CATALOG);
  const at = (days: number) => new Date(START_MS - days * DAY_MS).toISOString();
  const plant = (path: string, daysAgo: number) =>
    w.objects.set(path, { body: bytesOf("{}"), opts: { contentType: "application/json", cacheControl: DATA_CACHE_CONTROL, upsert: false }, created_at: at(daysAgo) });
  const A = "v1/vendors/cisco.aaaaaaaaaaaaaaaa.json"; // named only by the live index, which is 30 days old
  const B = "v1/vendors/cisco.bbbbbbbbbbbbbbbb.json"; // named only by an index 8 days old
  const C = "v1/vendors/cisco.cccccccccccccccc.json"; // named by an index 3 days old
  const D = "v1/signals.dddddddddddddddd.json"; // written an hour ago, no index names it yet
  plant(A, 40);
  plant(B, 40);
  plant(C, 40);
  w.objects.set(D, { body: bytesOf("{}"), opts: { contentType: "application/json", cacheControl: DATA_CACHE_CONTROL, upsert: false }, created_at: new Date(START_MS - 3_600_000).toISOString() });
  plant("v1/index.json", 40);
  plant("anon-check/anon.json", 40);
  w.indexes.push({ seq: 50, at: at(8), paths: [B] });
  w.indexes.push({ seq: 51, at: at(3), paths: [C] });
  w.indexes.push({ seq: 52, at: at(30), paths: [A] }); // recorded last: the live index (clock skew must not matter)
  const h = makePublishHandlers(deps(w));
  await h.collect_old_files(job("collect_old_files", {}));
  eq(w.removed, [B], "only the file whose last naming index is over 7 days old and not live");
  for (const p of [A, C, D, "v1/index.json", "anon-check/anon.json"]) ok(w.objects.has(p), `${p} kept`);
});

Deno.test("C2 collect_old_files with no index yet removes nothing", async () => {
  const w = makeWorld(CATALOG);
  w.objects.set("v1/catalog.eeeeeeeeeeeeeeee.json", {
    body: bytesOf("{}"),
    opts: { contentType: "application/json", cacheControl: DATA_CACHE_CONTROL, upsert: false },
    created_at: new Date(START_MS - 30 * DAY_MS).toISOString(),
  });
  await makePublishHandlers(deps(w)).collect_old_files(job("collect_old_files", {}));
  eq(w.removed, [], "nothing removed");
});

Deno.test("C3 after a full publish, collect_old_files keeps every file the index names", async () => {
  const { w, handlers } = await drained();
  w.clock.ms += 30 * DAY_MS;
  await handlers.collect_old_files(job("collect_old_files", {}));
  for (const f of index(w).files) ok(w.objects.has(f.path), `${f.path} kept`);
});

Deno.test("C4 collect_old_files keeps a current file that no index names yet, however old the object (review r1)", async () => {
  const w = makeWorld(CATALOG);
  const old = new Date(START_MS - 40 * DAY_MS).toISOString();
  const E = "v1/signals.eeeeeeeeeeeeeeee.json"; // current (an upload whose index is still queued), object 40 days old
  const F = "v1/signals.ffffffffffffffff.json"; // not current, named by no index, 40 days old
  for (const p of [E, F]) {
    w.objects.set(p, { body: bytesOf("{}"), opts: { contentType: "application/json", cacheControl: DATA_CACHE_CONTROL, upsert: false }, created_at: old });
  }
  await w.db.setCurrentFile({ kind: "signals", name: "signals", path: E, sha256: "e".repeat(64), bytes: 2 });
  w.indexes.push({ seq: 60, at: old, paths: [] });
  await makePublishHandlers(deps(w)).collect_old_files(job("collect_old_files", {}));
  eq(w.removed, [F], "only the old file that is neither current nor named");
  ok(w.objects.has(E), "the current file is kept");
});

Deno.test("C5 collect_old_files keeps an old file that a concurrent upload makes current while it lists the bucket (review r2)", async () => {
  const w = makeWorld(CATALOG);
  const old = new Date(START_MS - 40 * DAY_MS).toISOString();
  const G = "v1/signals.aaaaaaaaaaaaaaaa.json"; // an earlier file whose bytes a writeData brings back (KeyAlreadyExists)
  w.objects.set(G, { body: bytesOf("{}"), opts: { contentType: "application/json", cacheControl: DATA_CACHE_CONTROL, upsert: false }, created_at: old });
  w.indexes.push({ seq: 61, at: old, paths: [] });
  const storage = {
    ...w.storage,
    async list(prefix: string) {
      const out = await w.storage.list(prefix);
      await w.db.setCurrentFile({ kind: "signals", name: "signals", path: G, sha256: "a".repeat(64), bytes: 2 });
      return out;
    },
  };
  await makePublishHandlers({ ...deps(w), storage }).collect_old_files(job("collect_old_files", {}));
  eq(w.removed, [], "the file made current during the listing is not removed");
  ok(w.objects.has(G), "it is still there for the index that will name it");
});

Deno.test("C6 the fake keeps the first object on a write-once repeat put, as Storage does (KeyAlreadyExists, review r5)", async () => {
  const w = makeWorld(CATALOG);
  const P = "v1/signals.aaaaaaaaaaaaaaaa.json";
  const opts = { contentType: "application/json", cacheControl: DATA_CACHE_CONTROL, upsert: false };
  await w.storage.put(P, bytesOf("{}"), opts);
  const first = w.objects.get(P)?.created_at;
  w.clock.ms += 40 * DAY_MS;
  await w.storage.put(P, bytesOf("{}"), opts);
  eq(w.objects.get(P)?.created_at, first, "a repeat of the same bytes does not refresh created_at");
});

// ----------------------------------------------------------------------------------------------------- latency

Deno.test("X1 a safe-versions backlog does not hold back the index or another vendor's publish (review r2, D-11)", async () => {
  const P = publish as unknown as Record<string, unknown>;
  eq(P.HEAVY_KINDS, ["publish_vendor", "publish_vendor_part", "publish_safe_versions", "publish_texts"], "the kinds after which a run stops (index.ts stopAfter)");
  eq(P.CLAIM_LAST_KINDS, ["publish_safe_versions"], "the kinds a run claims only when nothing else is pending (index.ts claimLast)");
  const w = makeWorld(CATALOG);
  await w.ingest(ciscoRec, "2026-11-30T12:00:00Z");
  const h = makePublishHandlers(deps(w));
  // One worker invocation with the shipped settings (index.ts run()); the fake claims in queue order, as run_after does.
  const invoke = () =>
    runWorker(w.jobsDb, {
      batch: BATCH,
      leaseSeconds: LEASE_SECONDS,
      retrySeconds: 300,
      purgeAfterDays: 7,
      handlers: h,
      stopAfter: P.HEAVY_KINDS as string[],
      claimLast: P.CLAIM_LAST_KINDS as string[],
    } as RunOptions);
  const pendingSv = () => w.jobs.filter((j) => j.kind === "publish_safe_versions" && j.status === "pending").length;
  // Steady state: a first full publish has made catalog, signals and safe-versions current, which every index needs
  // (review r4, I7/I8); then a cisco republish queues its per-product backlog.
  queueVendor(w, "cisco");
  queueSignals(w);
  for (let i = 0; i < 200 && w.jobs.some((j) => j.status === "pending"); i++) await invoke();
  eq(w.jobs.filter((j) => j.status === "pending").length, 0, "the first publish drained");
  queueVendor(w, "cisco");
  // U3.12: cisco is split, so its publish_vendor queues 8 part jobs, each a heavy run of its own, ahead of the backlog.
  const partsPending = () => w.jobs.some((j) => (j.kind === "publish_vendor" || j.kind === "publish_vendor_part") && j.status === "pending");
  for (let i = 0; i < 20 && partsPending(); i++) await invoke();
  ok(!partsPending(), "cisco's part jobs ran");
  ok(pendingSv() > 20, `cisco's per-product jobs are queued (${pendingSv()})`);
  await w.ingest(fortinetRec, "2026-11-30T12:05:00Z");
  queueVendor(w, "fortinet"); // ingest queues the next vendor a minute later
  const fortinetIndexed = () => {
    const o = w.objects.get("v1/index.json");
    return o !== undefined && (JSON.parse(textOf(o.body)) as { files: FileRefLike[] }).files.some((f) => f.kind === "vendor" && f.name === "fortinet");
  };
  let n = 0;
  while (!fortinetIndexed() && n < 100) {
    await invoke();
    n++;
  }
  // U6.11: publish_texts is heavy and not claimLast, so cisco's queued texts job adds one run ahead of fortinet.
  ok(n <= 4, `index.json names the fortinet file after ${n} invocations (at most 4, not behind cisco's backlog)`);
  for (let i = 0; i < 200 && pendingSv() > 0; i++) await invoke();
  eq(pendingSv(), 0, "the backlog still drains when nothing else is queued");
  eq(w.jobs.filter((j) => j.status === "failed").map((j) => j.kind), [], "no job failed");
  for (const k of ["catalog", "safe-versions"]) ok(index(w).files.some((f) => f.kind === k), `the index names a ${k} file`);
});
type FileRefLike = { kind: string; name: string };

// ============================================================== U3.7 CONTRACT (the builder follows it)
// publish.ts adds (read through the namespace below, so a missing export fails a test, not the type check):
//   export const PUBLISH_RELEASED = true                                  (K4, test: fix)
//   export function registeredPublishHandlers(deps: PublishDeps): Record<string, Handler>
//       makePublishHandlers(deps) when PUBLISH_RELEASED, else {}; index.ts makeHandlers spreads it (K4)
//   export const CLAIM_FIRST_KINDS = ["renormalize_cve"]   index.ts passes it as RunOptions.claimFirst (DR1)
//   export const PUBLISH_LOCK_TTL_SECONDS: number          >= LEASE_SECONDS (>= 410: 400 s Pro wall clock plus margin), <= 600
//   export function makePublishLock(db: PublishLockDb, holder: string, ttlSeconds?: number): RunLock
//       kinds = PUBLISH_KINDS; acquire() = db.tryLock(holder, ttl); release() = db.releaseLock(holder).
//       index.ts: holder = crypto.randomUUID() per run; db = rpc publish_lock_try / publish_lock_release (0022);
//       passes it as RunOptions.lock.
// loop.ts adds RunOptions.lock?: RunLock { kinds: string[]; acquire(): Promise<boolean>; release(): Promise<void> }
//   (see loop_test.ts LK*), RunOptions.claimFirst?: string[] (P4), and stopAfter kinds are claimed only as the
//   first job of a run (P3).
// cvssOf (V8): among the metrics of the version P1 picks, the first that P1's isValidCvssMetric accepts (a 0..10
//   number score and a vector that parses for that version: prefix and every base metric) is published; when none
//   of that version is valid, the first the 1.0 schema can hold (finite 0..10 score, non-empty vector) is published
//   as filed so the CLI marks the signals invalid (V9); no cvss_cna/cvss_adp key when none can be held (V7; vendor 1.1
//   then writes cvss_<container>_invalid: true, V10) or there is no metric.
// =====================================================================================================
import hostileRec from "../ingest-cves/fixtures/synthetic-hostile-CVE-2026-99999.json" with { type: "json" };
import vendorSchema from "../../../schemas/v1/vendor.1.0.schema.json" with { type: "json" };
import { parseRecord } from "../ingest-cves/parse.ts";

function must<T>(v: T | null | undefined, what = "value"): T {
  if (v === undefined || v === null) throw new Error(`missing ${what}`);
  return v;
}

const P7 = publish as unknown as Record<string, unknown>;
const HOSTILE = "CVE-2026-99999";
// The ingest catalog for a Fortinet FortiOS record (ids do not affect the stored text or references).
const FORTI_CATALOG = {
  vendors: [{ id: 2, slug: "fortinet", name: "Fortinet", vendorStrings: ["Fortinet"], ownFilers: [], ownFilerOrgIds: [] }],
  aliases: [{ vendorId: 2, vendorString: "Fortinet", productString: "FortiOS", productId: 1, outOfScope: false }],
  partialListProductIds: [],
};
const HOSTILE_KEPT = [
  "https://example.com/advisories/FICTIONAL-2026-0001",
  "http://example.com/plain-http",
  "HTTPS://EXAMPLE.COM/upper-case-scheme",
];

Deno.test("HS1 ingest keeps only the http(s) references of the hostile record; every other scheme, a leading space or an over-long URL is dropped (C23)", async () => {
  const out = await parseRecord(JSON.stringify(hostileRec), { cveId: HOSTILE, upstreamAt: "2026-11-30T00:00:00Z" }, FORTI_CATALOG);
  ok(out.kind === "record", `parsed as ${out.kind}`);
  if (out.kind !== "record") return;
  eq(out.row.refs.map((r) => r.url), HOSTILE_KEPT, "kept refs, in record order");
  eq(out.refsDropped, hostileRec.containers.cna.references.length - HOSTILE_KEPT.length, "refsDropped");
});

Deno.test("HS2 the hostile record's text reaches the vendor file as plain JSON strings equal to what ingest stored; refs match the vendor schema's url pattern (C23)", async () => {
  const w = makeWorld(CATALOG);
  await w.ingest(hostileRec, "2026-11-30T10:00:00Z");
  const stored = await parseRecord(JSON.stringify(hostileRec), { cveId: HOSTILE, upstreamAt: "2026-11-30T10:00:00Z" }, FORTI_CATALOG);
  if (stored.kind !== "record") throw new Error("hostile record did not parse");
  queueVendor(w, "fortinet");
  await w.drain(makePublishHandlers(deps(w)));
  eq(w.jobs.filter((j) => j.status === "failed").map((j) => j.last_error), [], "no job failed");
  const put = w.puts.find((p) => p.path.startsWith("v1/vendors/fortinet."));
  if (!put) throw new Error("no fortinet vendor file");
  const vf = JSON.parse(textOf(put.body)) as Obj; // the file is valid JSON
  const c = cveOf(vf, HOSTILE);
  eq(c.title, stored.row.title, "title byte-equal to the stored title (no unescaping, no HTML handling)");
  ok(typeof c.title === "string" && (c.title as string).includes("<script>") && (c.title as string).includes("Ignore previous instructions"), "the text is kept as data");
  eq(c.references, stored.row.refs.map((r) => ({ url: r.url, ...(r.name !== undefined ? { name: r.name } : {}), ...(r.tags !== undefined ? { tags: r.tags } : {}) })), "references as stored");
  // Also against the raw fixture text, so an ingest change that altered the text would show (r2 N3).
  const rawCna = hostileRec.containers.cna as { title: string; references: { url: string; name?: string; tags?: string[] }[] };
  eq(c.title, rawCna.title, "title equals the raw record's title");
  const rawKept = rawCna.references.filter((r) => HOSTILE_KEPT.includes(r.url));
  eq(c.references, rawKept.map((r) => ({ url: r.url, ...(r.name !== undefined ? { name: r.name } : {}), ...(r.tags !== undefined ? { tags: r.tags } : {}) })), "references (url, name, tags) equal the raw record's kept references");
  const src = findUrlPattern(vendorSchema);
  ok(src !== "", "the vendor schema has a references url pattern");
  const pattern = new RegExp(src);
  for (const r of c.references as { url: string }[]) ok(pattern.test(r.url), `schema url pattern rejects ${r.url}`);
  eq((c.entries as Obj[]).map((e) => e.product), ["fortios"], "the FortiOS entry is published; the hostile product string is not an entry");
  const um = (vf.unmapped_products as { product_raw: string }[]).map((u) => u.product_raw);
  ok(um.includes("<script>alert('product')</script>‮"), `hostile product string published verbatim in unmapped_products: ${JSON.stringify(um)}`);
});
function findUrlPattern(x: unknown): string {
  if (Array.isArray(x)) for (const v of x) { const p = findUrlPattern(v); if (p) return p; }
  if (x !== null && typeof x === "object") {
    const o = x as Obj;
    if (o.url && typeof (o.url as Obj).pattern === "string") return (o.url as Obj).pattern as string;
    for (const v of Object.values(o)) { const p = findUrlPattern(v); if (p) return p; }
  }
  return "";
}

Deno.test("V8 a malformed first metric does not hide a valid later one of the same version: cvss_cna is the first valid (nit 1061)", async () => {
  const good = { version: "3.1", baseScore: 7.5, baseSeverity: "HIGH", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" };
  for (const bad of [
    { baseScore: "9.8", vectorString: good.vectorString },
    { baseScore: 9.8, vectorString: "" },
    { baseScore: 9.8, vectorString: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }, // a 3.0 vector filed as cvssV3_1
    { baseScore: 9.8, vectorString: "CVSS:3.1/AV:N" }, // truncated
  ]) {
    const rec = structuredClone(fortinetRec) as unknown as { containers: { cna: { metrics: unknown[] } } };
    rec.containers.cna.metrics = [{ cvssV3_1: { version: "3.1", baseSeverity: "CRITICAL", ...bad } }, { cvssV3_1: good }];
    const w = makeWorld(CATALOG);
    await w.ingest(rec, "2026-11-30T10:00:00Z");
    queueVendor(w, "fortinet");
    await w.drain(makePublishHandlers(deps(w)));
    const f = cveOf(file(w, "vendor", "fortinet"), FORTI);
    eq(f.cvss_cna, { score: 7.5, version: "3.1", vector: good.vectorString }, `${JSON.stringify(bad)} first: the valid second metric`);
  }
});

Deno.test("V9 when no metric of the picked version is valid, the first one the schema can hold is published as filed, so the CLI marks the signals invalid; no metric at all gives no key (review r3 S1)", async () => {
  const publishOne = async (metrics: unknown[]) => {
    const rec = structuredClone(fortinetRec) as unknown as { containers: { cna: { metrics: unknown[] } } };
    rec.containers.cna.metrics = metrics;
    const w = makeWorld(CATALOG);
    await w.ingest(rec, "2026-11-30T10:00:00Z");
    queueVendor(w, "fortinet");
    await w.drain(makePublishHandlers(deps(w)));
    return cveOf(file(w, "vendor", "fortinet"), FORTI);
  };
  const wrongPrefix = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; // a 3.0 vector filed as cvssV3_1
  const truncated = "CVSS:3.1/AV:N";
  for (const vector of [wrongPrefix, truncated]) {
    const f = await publishOne([{ cvssV3_1: { version: "3.1", baseScore: 9.8, vectorString: vector } }]);
    eq(f.cvss_cna, { score: 9.8, version: "3.1", vector }, `${vector}: published as filed, never an absent key`);
  }
  // Two malformed metrics: the first the schema can hold (a string score cannot be published) goes out.
  const two = await publishOne([
    { cvssV3_1: { version: "3.1", baseScore: "9.8", vectorString: wrongPrefix } },
    { cvssV3_1: { version: "3.1", baseScore: 8.1, vectorString: truncated } },
    { cvssV3_1: { version: "3.1", baseScore: 7.0, vectorString: wrongPrefix } },
  ]);
  eq(two.cvss_cna, { score: 8.1, version: "3.1", vector: truncated }, "first schema-holdable malformed metric");
  // A valid metric of a lower-priority version does not replace the picked version's malformed one.
  const lower = await publishOne([
    { cvssV3_1: { version: "3.1", baseScore: 9.8, vectorString: truncated } },
    { cvssV3_0: { version: "3.0", baseScore: 7.5, vectorString: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" } },
  ]);
  eq(lower.cvss_cna, { score: 9.8, version: "3.1", vector: truncated }, "P1's pick stays on 3.1");
  const none = await publishOne([{ other: { type: "x", content: {} } }]);
  ok(!("cvss_cna" in none), "a container with no CVSS metric gives no key");
});

// Nit (#169 U4.18 r1 mapping-L3): when a container has a CVSS metric of the picked version but none that schema 1.x's
// cvss object can hold (no finite 0..10 score, or an empty vector), vendor 1.1 marks it with `cvss_cna_invalid: true`
// / `cvss_adp_invalid: true` instead of publishing nothing, so the CLI can tell "CVSS present but invalid" from "no
// CVSS". The flag is absent in every other case (valid metric, holdable malformed metric, no metric, withdrawn).
Deno.test("V10 a container whose picked-version metrics cannot be held gives cvss_<container>_invalid: true and no metric; otherwise no flag (vendor 1.1)", async () => {
  const forti = async (metrics: unknown[]) => {
    const rec = structuredClone(fortinetRec) as unknown as { containers: { cna: { metrics: unknown[] } } };
    rec.containers.cna.metrics = metrics;
    const w = makeWorld(CATALOG);
    await w.ingest(rec, "2026-11-30T10:00:00Z");
    queueVendor(w, "fortinet");
    await w.drain(makePublishHandlers(deps(w)));
    eq(w.jobs.filter((j) => j.status === "failed").map((j) => j.last_error), [], "no job failed");
    const vf = file(w, "vendor", "fortinet");
    eq(vf.schema_version, "1.1", "vendor schema_version");
    return cveOf(vf, FORTI);
  };
  const v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
  for (const metric of [
    { baseScore: 9.8, vectorString: "" },
    { baseScore: 11, vectorString: v },
    { baseScore: -1, vectorString: v },
    { baseScore: "9.8", vectorString: v },
    { vectorString: v },
  ]) {
    const f = await forti([{ cvssV3_1: { version: "3.1", ...metric } }]);
    ok(!("cvss_cna" in f), `${JSON.stringify(metric)}: no cvss_cna object`);
    eq(f.cvss_cna_invalid, true, `${JSON.stringify(metric)}: cvss_cna_invalid`);
    ok(!("cvss_adp_invalid" in f), `${JSON.stringify(metric)}: the ADP container is not flagged`);
  }
  const notObj = await forti([{ cvssV3_1: "9.8" }]);
  eq([("cvss_cna" in notObj), notObj.cvss_cna_invalid], [false, true], "a picked metric that is not an object is flagged");
  // A lower version's valid metric does not clear the picked version's flag (P1's pick stays on 3.1).
  const lower = await forti([
    { cvssV3_1: { version: "3.1", baseScore: 9.8, vectorString: "" } },
    { cvssV3_0: { version: "3.0", baseScore: 7.5, vectorString: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" } },
  ]);
  eq([("cvss_cna" in lower), lower.cvss_cna_invalid], [false, true], "lower version does not replace the flagged pick");
  // No flag: a valid metric, a holdable malformed one (published as filed, V9), or no CVSS metric at all.
  for (const [label, metrics] of [
    ["valid", [{ cvssV3_1: { version: "3.1", baseScore: 9.8, vectorString: v } }]],
    ["holdable malformed", [{ cvssV3_1: { version: "3.1", baseScore: 9.8, vectorString: "CVSS:3.1/AV:N" } }]],
    ["no metric", [{ other: { type: "x", content: {} } }]],
    ["no metrics", []],
  ] as [string, unknown[]][]) {
    const f = await forti(metrics);
    ok(!("cvss_cna_invalid" in f) && !("cvss_adp_invalid" in f), `${label}: no flag`);
  }

  // The CISA-ADP container: SonicWall carries CVSS only there.
  const rec = structuredClone(sonicwallRec) as unknown as { containers: { adp: { providerMetadata: Obj; metrics?: unknown[] }[] } };
  const cisa = must(rec.containers.adp.find((a) => a.providerMetadata.shortName === "CISA-ADP"));
  cisa.metrics = [...(cisa.metrics ?? []).filter((m) => !(m as Obj).cvssV3_1), { cvssV3_1: { version: "3.1", baseScore: 9.8, vectorString: "" } }];
  const w = makeWorld(CATALOG);
  await w.ingest(rec, "2026-11-30T11:00:00Z");
  queueVendor(w, "sonicwall");
  await w.drain(makePublishHandlers(deps(w)));
  const s = cveOf(file(w, "vendor", "sonicwall"), SONIC);
  eq([("cvss_adp" in s), s.cvss_adp_invalid, ("cvss_cna_invalid" in s)], [false, true, false], "sonicwall: cvss_adp_invalid only");

  // An unholdable and a valid metric of the picked version in one container: the valid object is written, no flag.
  const mixed = await forti([
    { cvssV3_1: { version: "3.1", baseScore: "9.8", vectorString: v } },
    { cvssV3_1: { version: "3.1", baseScore: 9.8, vectorString: v } },
  ]);
  eq(mixed.cvss_cna, { score: 9.8, version: "3.1", vector: v }, "mixed: the valid metric is written");
  ok(!("cvss_cna_invalid" in mixed), "mixed: no flag");

  // A withdrawn record carries no CVSS view and no flag. The fixture's raw is given an unholdable CNA metric, so
  // dropping the withdrawn guard in publish.ts would set the flag and fail this case.
  const rej = structuredClone(rejectedRec) as unknown as { containers: { cna: { metrics?: unknown[] } } };
  rej.containers.cna.metrics = [{ cvssV3_1: { version: "3.1", baseScore: "9.8", vectorString: v } }];
  const { w: cw, handlers } = await drained();
  await cw.ingest(rej, "2026-12-01T09:00:00Z");
  queueVendor(cw, "cisco");
  await cw.drain(handlers);
  // Cisco is published as parts (U3.12); the part body is the vendor 1.1 body.
  const c = cveOf(file(cw, "vendor-part", CISCO_PART), CISCO);
  eq(c.state, "withdrawn", "withdrawn: the part holds the withdrawn record");
  ok(!("cvss_cna_invalid" in c) && !("cvss_adp_invalid" in c), "withdrawn: no flag");
});

Deno.test("DR1 during a re-normalisation drain, renormalize_cve is claimed ahead of publish_vendor (nit 1012)", async () => {
  eq(P7.CLAIM_FIRST_KINDS, ["renormalize_cve"], "CLAIM_FIRST_KINDS (index.ts claimFirst)");
  const w = await world();
  for (let i = 0; i < 5; i++) w.addJob("renormalize_cve", { cve_id: `CVE-2026-9000${i}` }, `renormalize_cve:CVE-2026-9000${i}`);
  const order: string[] = [];
  const h: Record<string, (j: Job) => Promise<void>> = { ...makePublishHandlers(deps(w)) };
  const pv = h.publish_vendor;
  h.publish_vendor = (j) => { order.push("publish_vendor"); return pv(j); };
  h.renormalize_cve = () => { order.push("renormalize_cve"); return Promise.resolve(); };
  for (let i = 0; i < 100 && w.jobs.some((j) => j.status === "pending"); i++) {
    await runWorker(w.jobsDb, {
      batch: BATCH, leaseSeconds: LEASE_SECONDS, retrySeconds: 300, purgeAfterDays: 7, handlers: h,
      stopAfter: P7.HEAVY_KINDS as string[], claimLast: P7.CLAIM_LAST_KINDS as string[], claimFirst: P7.CLAIM_FIRST_KINDS as string[],
    } as RunOptions);
  }
  const firstVendor = order.indexOf("publish_vendor");
  ok(firstVendor > 0, `a vendor publish ran after the drain: ${order.join(",")}`);
  eq(order.slice(0, firstVendor).filter((k) => k === "renormalize_cve").length, 5, "every renormalize_cve job ran before the first publish_vendor");
});

// --------------------------------------------------------------------------------------------- U3.7 publish lock
const lockOf = (w: World, holder: string) =>
  (P7.makePublishLock as (db: unknown, holder: string, ttl?: number) => unknown)(w.lockDb, holder);
const ttl = () => P7.PUBLISH_LOCK_TTL_SECONDS as number;
const PUB = new Set(SIX);
function lockRun(w: World, handlers: Record<string, (j: Job) => Promise<void>>, holder: string) {
  return runWorker(w.jobsDb, {
    batch: BATCH, leaseSeconds: LEASE_SECONDS, retrySeconds: 300, purgeAfterDays: 7, handlers,
    stopAfter: P7.HEAVY_KINDS as string[], claimLast: P7.CLAIM_LAST_KINDS as string[], lock: lockOf(w, holder),
  } as RunOptions);
}

Deno.test("LK1 the lock TTL outlasts the worker's wall budget (400 s Pro wall clock, lease at least 410 s) and is at most 10 minutes", () => {
  ok(typeof P7.makePublishLock === "function", "publish.ts exports makePublishLock");
  ok(LEASE_SECONDS >= 410, `LEASE_SECONDS ${LEASE_SECONDS} must be at least 410 (400 s Pro wall clock plus a margin)`);
  ok(typeof ttl() === "number" && ttl() >= LEASE_SECONDS && ttl() <= 600, `PUBLISH_LOCK_TTL_SECONDS ${ttl()}`);
});

Deno.test("LK2 two overlapping worker runs: the second claims no publish kind (renormalize still runs); the lock is released at the end", async () => {
  const w = await world();
  w.addJob("renormalize_cve", { cve_id: "CVE-2026-90001" }, "renormalize_cve:CVE-2026-90001");
  let open!: () => void;
  const gate = new Promise<void>((r) => (open = r));
  let entered!: () => void;
  const inside = new Promise<void>((r) => (entered = r));
  const base = makePublishHandlers(deps(w));
  const renorm: string[] = [];
  const hA = { ...base, publish_vendor: async (j: Job) => { entered(); await gate; await base.publish_vendor(j); } };
  const hB = { ...base, renormalize_cve: (j: Job) => { renorm.push(String(j.id)); return Promise.resolve(); } };
  const a = lockRun(w, hA, "11111111-1111-4111-8111-111111111111");
  await inside;
  const c0 = w.claimKinds.length;
  await lockRun(w, hB, "22222222-2222-4222-8222-222222222222");
  const bKinds = w.claimKinds.slice(c0);
  ok(bKinds.length > 0, "run B claimed");
  for (const ks of bKinds) eq(ks.filter((k) => PUB.has(k)), [], "run B claims no publish kind");
  eq(renorm.length, 1, "run B still ran the renormalize_cve job");
  open();
  await a;
  eq(w.lock.holder, null, "run A released the lock");
  eq(w.lock.releases, ["11111111-1111-4111-8111-111111111111"], "only the holder released");
});

Deno.test("LK3 the lock is released after a handler throws and after a db error ends the run", async () => {
  const w = await world();
  const h = { ...makePublishHandlers(deps(w)), publish_vendor: () => Promise.reject(new Error("boom")) };
  await lockRun(w, h, "33333333-3333-4333-8333-333333333333");
  eq(w.lock.holder, null, "released after a throwing handler");
  const claim = w.jobsDb.claimJobs;
  w.jobsDb.claimJobs = () => Promise.reject(new Error("db down"));
  let threw = false;
  try {
    await lockRun(w, h, "44444444-4444-4444-8444-444444444444");
  } catch {
    threw = true;
  }
  w.jobsDb.claimJobs = claim;
  ok(threw, "the db error propagates");
  eq(w.lock.holder, null, "released after a db error");
});

Deno.test("LK4 a lock left by a crashed run blocks publishing until its TTL passes, then the next run takes it over", async () => {
  const w = await world();
  await w.lockDb.tryLock("55555555-5555-4555-8555-555555555555", ttl());
  const h = makePublishHandlers(deps(w));
  w.clock.ms += ttl() * 1000 - 1000;
  let c0 = w.claimKinds.length;
  await lockRun(w, h, "66666666-6666-4666-8666-666666666666");
  for (const ks of w.claimKinds.slice(c0)) eq(ks.filter((k) => PUB.has(k)), [], "before expiry: no publish kind claimed");
  w.clock.ms += 2000;
  c0 = w.claimKinds.length;
  await lockRun(w, h, "77777777-7777-4777-8777-777777777777");
  ok(w.claimKinds.slice(c0).some((ks) => ks.includes("publish_vendor")), "after expiry the run claims publish kinds");
  ok(w.jobs.some((j) => j.kind === "publish_vendor" && j.status === "done"), "a publish job ran");
  eq(w.lock.holder, null, "and released the lock");
});

// ------------------------------------------------------------------------------------- U3.11 end-of-life fields
// D-67, D-47: catalog 1.1 carries the lifecycle rows, upgrade_url, hosts and hardware_eol_url; each safe-versions
// row gains `eol` from its train's row, or from the product's "*" row (every train); no row, no key (reads unknown).
// eol never changes a row's other fields. Every catalog train key other than "*" is a known train, so it gets a row.

type Train = { train: string; eol_date: string | null; status: string; source_url: string | null; as_of: string };
const T74: Train = { train: "7.4", eol_date: "2026-01-01", status: "end_of_life", source_url: "https://support.fortinet.com/x", as_of: "2026-12-01" };
const STAR: Train = { train: "*", eol_date: null, status: "unknown", source_url: null, as_of: "2026-12-01" };
const eolOf = (t: Train) => ({ status: t.status, eol_date: t.eol_date, source_url: t.source_url, as_of: t.as_of });

function eolCatalog(trains: Record<string, Train[]>, extra: { hosts?: string[]; hardware_eol_url?: string; upgrade?: Record<string, string> } = {}): CatalogFile[] {
  const forti = structuredClone(fortinetCat) as unknown as CatalogFile;
  if (extra.hosts) forti.vendor.hosts = extra.hosts;
  if (extra.hardware_eol_url) forti.vendor.hardware_eol_url = extra.hardware_eol_url;
  for (const p of forti.products) {
    if (trains[p.slug]) p.trains = structuredClone(trains[p.slug]);
    if (extra.upgrade?.[p.slug]) p.upgrade_url = extra.upgrade[p.slug];
  }
  return [ciscoCat as unknown as CatalogFile, forti, sonicwallCat as unknown as CatalogFile];
}
type Row = SafeVersionRow & { eol?: unknown };
const rowsOf = (w: World) => file(w, "safe-versions").rows as Row[];
const stripEol = (rows: Row[]) => rows.map(({ eol: _e, ...r }) => r);

Deno.test("E1 catalog 1.1: vendor hosts and hardware_eol_url, product trains (five keys, catalog order) and upgrade_url; null when not recorded", async () => {
  const hosts = ["www.fortinet.com", "support.fortinet.com"];
  const hw = "https://support.fortinet.com/Information/ProductLifeCycle.aspx";
  const t72: Train = { train: "7.2", eol_date: null, status: "supported", source_url: "https://support.fortinet.com/y", as_of: "2026-11-01" };
  const { w } = await drained({ catalog: eolCatalog({ fortios: [T74, t72] }, { hosts, hardware_eol_url: hw, upgrade: { fortios: "https://docs.fortinet.com/u" } }) });
  const cat = file(w, "catalog") as Obj & { vendors: (Obj & { products: Obj[] })[] };
  eq(cat.schema_version, "1.1", "catalog schema_version");
  const forti = must(cat.vendors.find((v) => v.slug === "fortinet"));
  eq(forti.hosts, hosts, "hosts");
  eq(forti.hardware_eol_url, hw, "hardware_eol_url");
  const fortios = must(forti.products.find((p) => p.slug === "fortios"));
  eq(fortios.trains, [T74, t72], "trains as the catalog lists them, keys train, eol_date, status, source_url, as_of");
  eq(fortios.upgrade_url, "https://docs.fortinet.com/u", "upgrade_url");
  const pam = must(forti.products.find((p) => p.slug === "fortipam"));
  ok("trains" in pam && pam.trains === null, "a product with no rows publishes trains: null");
  ok("upgrade_url" in pam && pam.upgrade_url === null, "and upgrade_url: null");
  const cisco = must(cat.vendors.find((v) => v.slug === "cisco"));
  ok("hosts" in cisco && cisco.hosts === null && cisco.hardware_eol_url === null, "a vendor with none publishes nulls");
});

Deno.test("E1b an empty trains or hosts array is published as null, one spelling of 'not recorded' (review r2)", async () => {
  const { w } = await drained({ catalog: eolCatalog({ fortios: [] }, { hosts: [] }) });
  const cat = file(w, "catalog") as Obj & { vendors: (Obj & { products: Obj[] })[] };
  const forti = must(cat.vendors.find((v) => v.slug === "fortinet"));
  eq(forti.hosts, null, "hosts [] publishes null");
  eq(must(forti.products.find((p) => p.slug === "fortios")).trains, null, "trains [] publishes null");
});

Deno.test("E2 a malformed train row fails publish_catalog and nothing is uploaded for it (never a schema-invalid file)", async () => {
  const bad = { train: "7.4", eol_date: null, status: "supported", source_url: "https://support.fortinet.com/x" } as unknown as Train;
  const w = await world({ catalog: eolCatalog({ fortios: [bad] }) });
  await w.drain(makePublishHandlers(deps(w)));
  const seen = JSON.stringify(w.jobs.map((j) => [j.kind, j.status]));
  const cat = w.jobs.find((j) => j.kind === "publish_catalog");
  eq(cat?.status, "failed", `publish_catalog fails: ${seen}`);
  ok(/malformed train row/.test(String(cat?.last_error)), `publish_catalog last_error names the row: ${cat?.last_error}`);
  ok(!w.puts.some((p) => p.path.startsWith("v1/catalog.")), "no catalog file uploaded");
  // The safe-versions path has the same guard (review r1): fortios's job fails, and no file carries an eol without as_of.
  const sv = w.jobs.find((j) => j.kind === "publish_safe_versions" && (j.payload as Obj).product === "fortios");
  eq(sv?.status, "failed", `publish_safe_versions fortios fails: ${seen}`);
  ok(/malformed train row/.test(String(sv?.last_error)), `publish_safe_versions last_error names the row: ${sv?.last_error}`);
  for (const p of w.puts.filter((x) => x.path.startsWith("v1/safe-versions."))) {
    const rows = (JSON.parse(textOf(p.body)) as { rows: Row[] }).rows;
    ok(!rows.some((r) => r.eol !== undefined && !("as_of" in (r.eol as Obj))), `${p.path}: no eol without as_of`);
  }
});

Deno.test("E3 safe-versions 1.1: a train's row gives its eol; a '*' row gives every train of the product its eol; no row, no eol key", async () => {
  const { w } = await drained({ catalog: eolCatalog({ fortios: [T74], fortiproxy: [STAR] }) });
  const sf = file(w, "safe-versions");
  eq(sf.schema_version, "1.1", "safe-versions schema_version");
  const rows = rowsOf(w);
  eq(rows.find((r) => r.product === "fortios" && r.train === "7.4")?.eol, eolOf(T74), "fortios 7.4");
  const proxy = rows.filter((r) => r.product === "fortiproxy");
  ok(proxy.length > 0, "fortiproxy has rows");
  for (const r of proxy) eq(r.eol, eolOf(STAR), `fortiproxy ${r.train}`);
  for (const r of rows.filter((x) => x.product !== "fortiproxy" && !(x.product === "fortios" && x.train === "7.4"))) {
    ok(!("eol" in r), `${r.product} ${r.train}: no row, no eol key`);
  }
});

Deno.test("E4 with no catalog rows no safe-versions row carries eol, and the rows equal the matcher's own table", async () => {
  const { w } = await drained();
  const rows = rowsOf(w);
  ok(rows.length > 0, "rows published");
  ok(!rows.some((r) => "eol" in r), "no eol anywhere");
  eq(byTrain(rows.filter((r) => r.product === "fortios")), byTrain(oracleRows()), "fortios rows unchanged");
});

Deno.test("E5 property: eol never changes status, lowest_clear or any count; with and without rows the files are equal apart from eol", async () => {
  // Rows only for trains that already have a table row, so the set of rows is the same in both runs.
  const trains = oracleRows().map((r) => r.train);
  ok(trains.length >= 2, "fortios has several trains");
  const rowsFor = trains.map((t, i): Train => ({ ...T74, train: t, status: i % 2 ? "supported" : "end_of_life" }));
  const without = rowsOf((await drained()).w);
  const withEol = rowsOf((await drained({ catalog: eolCatalog({ fortios: rowsFor, fortiproxy: [STAR], fortipam: [STAR] }) })).w);
  ok(withEol.some((r) => "eol" in r), "the second run did attach eol");
  eq(stripEol(withEol), stripEol(without), "identical apart from the eol key");
});

Deno.test("E6 property over generated inputs: withEol only adds an eol key, from the train's row, else the '*' row, else none", () => {
  const withEol = (publish as unknown as { withEol?: (rows: Row[], trains: Train[] | null | undefined) => Row[] }).withEol;
  ok(typeof withEol === "function", "publish.ts exports withEol");
  let seed = 7;
  const rnd = (n: number) => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed % n;
  };
  const keys = ["5.6", "6.4", "7.0", "7.2", "7.4", "7.10"];
  const statuses = ["supported", "end_of_life", "unknown", "future_value"];
  for (let i = 0; i < 300; i++) {
    const rows: Row[] = keys.filter(() => rnd(2) === 0).map((t) => ({
      product: "p", train: t, lowest_clear: rnd(2) ? `${t}.${rnd(9)}` : null, lowest_clear_kind: rnd(2) ? "first_fixed" : null,
      status: ["clear_from", "no_fix", "unparsed"][rnd(3)], cves: rnd(5), not_listed: rnd(5), as_of: AS_OF, coverage: COVERAGE,
    }) as unknown as Row);
    // The generator records which eol each train should get as it builds the rows, so the oracle never repeats
    // withEol's lookup (review r1): a star run gives every train the star eol; a per-train run only the listed ones.
    const expected = new Map<string, ReturnType<typeof eolOf>>();
    let trains: Train[] | null = null;
    const pick = rnd(4) === 0 ? "none" : rnd(3) === 0 ? "star" : "own";
    if (pick === "star") {
      const star = { ...STAR, as_of: `2026-0${1 + rnd(9)}-01` };
      trains = [star];
      for (const t of keys) expected.set(t, { status: star.status, eol_date: star.eol_date, source_url: star.source_url, as_of: star.as_of });
    } else if (pick === "own") {
      trains = [];
      for (const t of keys) {
        if (rnd(2) !== 0) continue;
        const status = statuses[rnd(4)];
        const eol_date = rnd(2) ? null : "2027-01-01";
        trains.push({ ...T74, train: t, status, eol_date });
        expected.set(t, { status, eol_date, source_url: T74.source_url, as_of: T74.as_of });
      }
    }
    const before = JSON.stringify(rows);
    const out = must(withEol)(rows, trains);
    eq(JSON.stringify(rows), before, "input rows are not mutated");
    eq(stripEol(out), stripEol(rows), "identical apart from eol");
    for (const r of out) {
      eq(r.eol, expected.get(r.train), `train ${r.train} eol`);
      ok(expected.has(r.train) ? "eol" in r : !("eol" in r), "eol key only when a row applies");
    }
  }
});

Deno.test("E7 every catalog train key other than '*' is passed as a known train, so a train with no CVE gets a row and its eol", async () => {
  const t78: Train = { ...T74, train: "7.8", status: "supported", eol_date: null };
  const { w } = await drained({ catalog: eolCatalog({ fortios: [t78, T74], fortiproxy: [STAR] }) });
  const call = must(w.tableCalls.find((c) => c.product.id === "fortios"));
  eq([...(call.knownTrains ?? [])].sort(), ["5.6", "7.4", "7.8"], "source known_trains plus the catalog keys");
  eq(must(w.tableCalls.find((c) => c.product.id === "fortiproxy")).knownTrains, [], "'*' is never a known train");
  const r78 = rowsOf(w).find((r) => r.product === "fortios" && r.train === "7.8");
  eq(r78?.status, "no_data_in_window", "7.8 has a row");
  eq(r78?.eol, eolOf(t78), "with its eol");
  // Review r1: a row present only because of a catalog key (one no bound's train names) never carries a version: with
  // no covering CVE it is no_data_in_window, as here; a covering fix in a later train or spelled as another train
  // gives no_fix or unparsed (matcher safe-versions test "a known train no bound names"). Every other row is unchanged.
  const without = rowsOf((await drained()).w);
  const keyOf = (r: Row) => `${r.product} ${r.train}`;
  const before = new Map(stripEol(without).map((r) => [keyOf(r as Row), JSON.stringify(r)]));
  const added = rowsOf(w).filter((r) => !before.has(keyOf(r)));
  ok(added.length > 0, "the catalog key added a row");
  for (const r of added) eq(r.lowest_clear, null, `${keyOf(r)}: a row added by a catalog key has no version`);
  for (const r of stripEol(rowsOf(w))) {
    const old = before.get(keyOf(r as Row));
    if (old !== undefined) eq(JSON.stringify(r), old, `${keyOf(r as Row)} unchanged`);
  }
});

// Nit retargeted to U3.11: a data file past 70% of the bucket's 10 MiB file_size_limit (0018) warns, so growth (the
// Cisco vendor file was ~7.1 MiB scaled) shows before an upload is refused. A warning only: the job still succeeds.
Deno.test("W1 a data file over 70% of the 10 MiB bucket limit logs a warning naming it; the job still succeeds; a small one does not warn", async () => {
  const w = makeWorld(CATALOG);
  await w.ingest(fortinetRec, "2026-11-30T10:00:00Z");
  const warns: string[] = [];
  const db = {
    ...w.db,
    async loadVendor(slug: string) {
      const src = await w.db.loadVendor(slug);
      if (src) src.records[0].title = "x".repeat(7_400_000); // ~7.06 MiB, over 7 MiB
      return src;
    },
  };
  const h = makePublishHandlers({ ...deps(w), db, warn: (m: string) => warns.push(m) } as PublishDeps);
  await h.publish_vendor(job("publish_vendor", { vendor: "fortinet" }));
  const put = w.puts.find((p) => p.path.startsWith("v1/vendors/fortinet."));
  ok(put, "the large vendor file was still uploaded");
  eq(warns.length, 1, `one warning: ${JSON.stringify(warns)}`);
  ok(warns[0].includes(must(put).path) && /70%/.test(warns[0]), `the warning names the file and the threshold: ${warns[0]}`);
  eq((publish as unknown as { SIZE_WARN_BYTES?: number }).SIZE_WARN_BYTES, Math.floor(0.7 * 10 * 1024 * 1024), "threshold is 70% of 10 MiB");

  const w2 = makeWorld(CATALOG);
  await w2.ingest(fortinetRec, "2026-11-30T10:00:00Z");
  const warns2: string[] = [];
  const h2 = makePublishHandlers({ ...deps(w2), warn: (m: string) => warns2.push(m) } as PublishDeps);
  await h2.publish_vendor(job("publish_vendor", { vendor: "fortinet" }));
  eq(warns2, [], "a small file does not warn");
});

Deno.test("E8 a reader on its own clock: the published end_of_life eol reads end_of_life; a row with no eol reads unknown, never supported", async () => {
  const { w } = await drained({ catalog: eolCatalog({ fortios: [T74], fortiproxy: [STAR] }) });
  const rows = rowsOf(w);
  const r74 = must(rows.find((r) => r.product === "fortios" && r.train === "7.4"));
  eq(eolDisplay(r74.eol as Train, "2026-12-13"), { status: "end_of_life", stale: false }, "7.4");
  // Review r2: an eol the publisher took from a "*" row reads unknown too.
  const proxy = must(rows.find((r) => r.product === "fortiproxy"));
  eq(proxy.eol, eolOf(STAR), "fortiproxy carries the '*' eol");
  eq(eolDisplay(proxy.eol as Train, "2026-12-13").status, "unknown", "a '*' unknown row reads unknown");
  const other = must(rows.find((r) => !("eol" in r)));
  eq(eolDisplay(other.eol as undefined, "2026-12-13").status, "unknown", "no eol reads unknown");
});
