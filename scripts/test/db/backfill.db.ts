// U1.7 backfill against the local Supabase stack: the real ingest_cvelist_apply
// (0007), real rows. Run with `npm run test:db -w scripts`; needs
// SUPABASE_LOCAL_URL and SUPABASE_LOCAL_SERVICE_KEY (CI exports them; see ci.yml, db job).
//
// The count oracle needs a real cvelistV5 checkout and is skipped (with the
// reason printed) unless BACKFILL_ORACLE_CVES points at its cves/ directory:
//   BACKFILL_ORACLE_CVES=<clone>/cves npm run test:db -w scripts
// Its expected numbers are not ours: docs/research/pilot-proof-results.md
// section 1 and the CVE ids in packages/matcher/fixtures/pilot-cves.json.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  backfill,
  type Config,
  DEFAULT_BATCH_BYTES,
  DEFAULT_BATCH_RECORDS,
  dirSource,
  type RecordFile,
  type RecordSource,
  restDb,
} from "../../backfill.ts";
import { seedCatalog } from "../../seed-catalog.ts";

const url = process.env.SUPABASE_LOCAL_URL ?? "";
const key = process.env.SUPABASE_LOCAL_SERVICE_KEY ?? "";
const oracleDir = process.env.BACKFILL_ORACLE_CVES ?? "";
const FIX = fileURLToPath(new URL("../fixtures/backfill/cves", import.meta.url));
const CATALOG_DIR = fileURLToPath(new URL("../../../catalog/vendors", import.meta.url));
const PILOT = fileURLToPath(new URL("../../../packages/matcher/fixtures/pilot-cves.json", import.meta.url));
const CURSOR = "2026-12-01T00:00:00.000Z";
const LAST_OK = "2026-12-01T06:00:00+00:00"; // ingest_state.last_ok_at before each run
const OCT_NOV = ["CVE-2025-62839", "CVE-2026-107154", "CVE-2026-132802", "CVE-2026-92182"];

type Row = Record<string, unknown>;
const headers = () => ({ apikey: key, authorization: `Bearer ${key}` });

async function rest(path: string, init: RequestInit = {}): Promise<Response> {
  const res = await fetch(`${url}/rest/v1/${path}`, { ...init, headers: { ...headers(), ...(init.headers ?? {}) } });
  if (!res.ok) throw new Error(`REST ${init.method ?? "GET"} ${path.split("?")[0]} failed: ${res.status} ${await res.text()}`);
  return res;
}

async function rows(table: string, query: string, order: string): Promise<Row[]> {
  const out: Row[] = [];
  for (let offset = 0; ; offset += 500) {
    const page = (await (await rest(`${table}?${query}&order=${order}&limit=500&offset=${offset}`)).json()) as Row[];
    out.push(...page);
    if (page.length < 500) return out;
  }
}

async function rpc(name: string, body: unknown): Promise<unknown> {
  const res = await rest(`rpc/${name}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const text = await res.text();
  return text === "" ? null : JSON.parse(text);
}

async function clearIngest(cursor: string | null = CURSOR): Promise<void> {
  await rest("cve_records?cve_id=like.CVE*", { method: "DELETE" }); // affected_entries cascade
  for (const t of ["jobs", "publish_log", "ingest_issues", "ingest_runs"]) await rest(`${t}?id=gt.0`, { method: "DELETE" });
  await rest("ingest_state?source=eq.cvelist", { method: "DELETE" });
  await rest("ingest_state", {
    method: "POST",
    headers: { "content-type": "application/json", prefer: "resolution=merge-duplicates" },
    body: JSON.stringify({ source: "cvelist", cursor, locked_until: null, last_ok_at: cursor === null ? null : LAST_OK }),
  });
}

/** A live ingest run that ended ok at LAST_OK (no backfill flag), as ingest_cvelist_apply leaves it; returns its id. */
async function seedLiveRun(): Promise<number> {
  const res = await rest("ingest_runs", {
    method: "POST",
    headers: { "content-type": "application/json", prefer: "return=representation" },
    body: JSON.stringify({ source: "cvelist", status: "ok", stats: { stored: 0 }, started_at: LAST_OK, finished_at: LAST_OK }),
  });
  return ((await res.json()) as Row[])[0].id as number;
}

async function setLastOkAt(at: string | null): Promise<void> {
  await rest("ingest_state?source=eq.cvelist", { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ last_ok_at: at }) });
}

/** Every ingest-side row; with exact = false, ids and server timestamps are left out. */
async function snapshot(exact = true) {
  const drop = (r: Row, keys: string[]) => (exact ? r : Object.fromEntries(Object.entries(r).filter(([k]) => !keys.includes(k))));
  return {
    records: (await rows("cve_records", "select=*", "cve_id")).map((r) => drop(r, ["first_seen_at", "last_changed_at"])),
    entries: (await rows("affected_entries", "select=*", "cve_id,container,entry_sha256")).map((r) => drop(r, ["id", "created_at"])),
    jobs: (await rows("jobs", "select=*", "id")).map((r) => drop(r, ["id", "created_at", "run_after"])),
    publish_log: await rows("publish_log", "select=*", "id"),
    issues: (await rows("ingest_issues", "select=id,kind,cve_id,vendor_raw,product_raw,raw_value,first_seen_at", "id")).map((r) =>
      drop(r, ["id", "first_seen_at"]),
    ),
    state: await rows("ingest_state", "select=source,cursor,locked_until,last_ok_at&source=eq.cvelist", "source"),
  };
}

function cfg(from: string, to: string, over: Partial<Config> = {}): Config {
  return {
    from: `${from}T00:00:00.000Z`,
    to: new Date(Date.parse(`${to}T00:00:00.000Z`) + 86_400_000).toISOString(),
    dir: FIX,
    url,
    key,
    batchRecords: DEFAULT_BATCH_RECORDS,
    batchBytes: DEFAULT_BATCH_BYTES,
    ...over,
  };
}

function run(c: Config, opts: { fetch?: typeof fetch; source?: RecordSource; lines?: string[] } = {}) {
  return backfill(c, {
    db: restDb(c.url, c.key, opts.fetch ?? fetch),
    source: opts.source ?? dirSource(c.dir),
    log: (l) => {
      opts.lines?.push(l);
    },
    sleep: async () => {},
  });
}

function memSource(files: Record<string, string>): RecordSource {
  return {
    async *list(): AsyncIterable<RecordFile> {
      for (const [name, text] of Object.entries(files)) yield { name, size: Buffer.byteLength(text), read: async () => text };
    },
  };
}

const fixtureText = (id: string): string => {
  const [, y, n] = id.split("-");
  return readFileSync(join(FIX, y, `${Math.floor(Number(n) / 1000)}xxx`, `${id}.json`), "utf8");
};

before(async () => {
  assert.ok(url && key, "set SUPABASE_LOCAL_URL and SUPABASE_LOCAL_SERVICE_KEY (from `supabase status -o env`)");
  await clearIngest();
  await seedCatalog({ url, key, dir: CATALOG_DIR });
});

// Leave no CVE rows behind: affected_entries.product_id has no ON DELETE, so
// seed-catalog.db.ts could not reset products after this file (review U1.7-R2).
after(async () => {
  await clearIngest();
});

test("db: Oct 1 - Nov 24 stores the four in-window fixture records with their CNA entries; cursor and last_ok_at unchanged, lock clear, publish_log untouched", async () => {
  await clearIngest();
  const liveId = await seedLiveRun();
  const report = await run(cfg("2026-10-01", "2026-11-24"));
  const s = await snapshot();
  assert.deepEqual(s.records.map((r) => r.cve_id).sort(), [...OCT_NOV].sort());
  assert.ok(s.records.every((r) => r.in_scope === "since_2024" && r.state === "published"));
  const vendors = (await rows("vendors", "select=id,slug", "id")) as { id: number; slug: string }[];
  const slugOf = new Map(vendors.map((v) => [v.id, v.slug]));
  const perVendor: Record<string, number> = {};
  for (const id of OCT_NOV) {
    const vs = new Set(s.entries.filter((e) => e.cve_id === id && e.container === "cna" && e.vendor_id !== null).map((e) => slugOf.get(e.vendor_id as number)));
    for (const v of vs) perVendor[v as string] = (perVendor[v as string] ?? 0) + 1;
  }
  assert.deepEqual(perVendor, { pfsense: 1, qnap: 1, sonicwall: 1, ubiquiti: 1 });
  assert.deepEqual(report.per_vendor, perVendor);
  assert.deepEqual(s.state, [{ source: "cvelist", cursor: CURSOR, locked_until: null, last_ok_at: LAST_OK }], "a backfill does not read as a healthy ingest (R4)");
  assert.deepEqual(s.publish_log, []);
  const jobs = s.jobs.filter((j) => j.kind === "publish_vendor").map((j) => j.dedup_key).sort();
  assert.deepEqual(jobs, ["vendor:pfsense", "vendor:qnap", "vendor:sonicwall", "vendor:ubiquiti"]);
  const runs = (await rows("ingest_runs", "select=id,source,status,stats", "id")).filter((r) => r.id !== liveId);
  assert.ok(runs.length >= 1);
  assert.ok(runs.every((r) => r.source === "cvelist" && r.status === "ok" && (r.stats as Row).backfill === true));
});

test("db: a backfilled record and an ingested record are the same rows (raw is the file's JSON, record_updated_at its dateUpdated)", async () => {
  await clearIngest();
  await run(cfg("2026-10-29", "2026-10-29"));
  const text = fixtureText("CVE-2025-62839");
  const rec = (await rows("cve_records", "select=raw,raw_sha256,published_at,record_updated_at&cve_id=eq.CVE-2025-62839", "cve_id"))[0];
  assert.deepEqual(rec.raw, JSON.parse(text));
  assert.match(String(rec.raw_sha256), /^[0-9a-f]{64}$/);
  assert.equal(new Date(String(rec.record_updated_at)).toISOString(), new Date(JSON.parse(text).cveMetadata.dateUpdated).toISOString());
});

test("db: idempotent: a second run over the same range changes nothing (every row, id and timestamp; no new jobs)", async () => {
  await clearIngest();
  await run(cfg("2026-07-01", "2026-12-04"));
  const first = await snapshot();
  const report = await run(cfg("2026-07-01", "2026-12-04"));
  assert.deepEqual(await snapshot(), first);
  assert.equal(report.written, 0);
});

test("db: resumable: a run stopped after its first batch, then run again, ends exactly as one clean run, with no duplicate jobs", async () => {
  await clearIngest();
  await run(cfg("2026-07-01", "2026-12-04", { batchRecords: 2 }));
  const clean = await snapshot(false);

  await clearIngest();
  let applies = 0;
  const failing = (async (input: string | URL | Request, init?: RequestInit) => {
    if (String(input).endsWith("/rpc/ingest_cvelist_apply") && ++applies === 2) {
      return new Response('{"code":"22023","message":"injected failure"}', { status: 400 });
    }
    return fetch(input, init);
  }) as typeof fetch;
  await assert.rejects(run(cfg("2026-07-01", "2026-12-04", { batchRecords: 2 }), { fetch: failing }));
  const mid = await snapshot(false);
  assert.ok(mid.records.length > 0 && mid.records.length < clean.records.length, "stopped part-way");
  assert.equal(mid.state[0].locked_until, null, "the failed batch released the lock");

  await run(cfg("2026-07-01", "2026-12-04", { batchRecords: 2 }));
  assert.deepEqual(await snapshot(false), clean);
  const keys = clean.jobs.filter((j) => j.status === "pending").map((j) => j.dedup_key);
  assert.equal(new Set(keys).size, keys.length, "one pending job per vendor");
});

test("db: while the scheduled ingest holds the lock, the backfill waits, then fails without writing; cursor and lock untouched", async () => {
  await clearIngest();
  const held = (await rpc("ingest_cvelist_start", {})) as { run_id: number };
  const lockedBefore = (await snapshot()).state;
  await assert.rejects(run(cfg("2026-10-01", "2026-11-24")), (e: unknown) => e instanceof Error && /lock/i.test(e.message));
  const s = await snapshot();
  assert.deepEqual(s.records, []);
  assert.deepEqual(s.state, lockedBefore);
  const runs = await rows("ingest_runs", "select=id,status", "id");
  assert.deepEqual(runs, [{ id: held.run_id, status: "running" }], "the ingest's own run is not touched");
  await rpc("ingest_cvelist_fail", { p_run_id: held.run_id, p_error: "test cleanup", p_stats: {} });
});

test("db: no cvelist cursor yet: refused, nothing written (no ingest run, no rows)", async () => {
  await clearIngest(null);
  await assert.rejects(run(cfg("2026-10-01", "2026-11-24")), (e: unknown) => e instanceof Error && /cursor/i.test(e.message));
  const s = await snapshot();
  assert.deepEqual(s.records, []);
  assert.deepEqual(await rows("ingest_runs", "select=id", "id"), []);
});

test("db: a stored newer version is not overwritten by an older file", async () => {
  await clearIngest();
  const newer = JSON.parse(fixtureText("CVE-2025-62839"));
  newer.cveMetadata.dateUpdated = "2026-12-02T00:00:00.000Z";
  newer.containers.cna.title = "newer upstream title";
  await run(cfg("2026-10-29", "2026-10-29"), { source: memSource({ "CVE-2025-62839.json": JSON.stringify(newer) }) });
  const report = await run(cfg("2026-10-29", "2026-10-29"));
  assert.equal(report.skipped_newer, 1);
  const rec = (await rows("cve_records", "select=title,record_updated_at&cve_id=eq.CVE-2025-62839", "cve_id"))[0];
  assert.equal(rec.title, "newer upstream title");
});

test("db: an out-of-scope record that is not stored costs no ingest run: no lock, no apply, no rows (R5)", async () => {
  await clearIngest();
  const report = await run(cfg("2026-12-04", "2026-12-04")); // CVE-2026-144734, twcert
  assert.equal(report.out_of_scope, 1);
  assert.equal(report.batches, 0);
  assert.deepEqual(await rows("ingest_runs", "select=id", "id"), []);
  const s = await snapshot();
  assert.deepEqual(s.records, []);
  assert.deepEqual(s.state, [{ source: "cvelist", cursor: CURSOR, locked_until: null, last_ok_at: LAST_OK }]);
});

// Review U1.7-R2-1: last_ok_at goes back to the newest live ingest run's stamp, never to one a backfill left.
test("db: last_ok_at (lost response): an apply that commits but loses its response is retried; last_ok_at ends as the live run's", async () => {
  await clearIngest();
  await seedLiveRun();
  let applies = 0;
  const lossy = (async (input: string | URL | Request, init?: RequestInit) => {
    const res = await fetch(input, init);
    if (String(input).endsWith("/rpc/ingest_cvelist_apply") && ++applies === 1) throw new TypeError("response lost");
    return res;
  }) as typeof fetch;
  await run(cfg("2026-10-01", "2026-11-24"), { fetch: lossy });
  assert.equal(applies, 2, "the lost apply and its retry");
  const s = await snapshot();
  assert.deepEqual(s.records.map((r) => r.cve_id).sort(), [...OCT_NOV].sort());
  assert.deepEqual(s.state, [{ source: "cvelist", cursor: CURSOR, locked_until: null, last_ok_at: LAST_OK }]);
});

test("db: last_ok_at (killed run): a stamp left by a backfill killed before its restore is replaced by the live run's on the re-run", async () => {
  await clearIngest();
  await seedLiveRun();
  await setLastOkAt("2026-12-02T00:00:09+00:00"); // the killed backfill's own stamp
  await run(cfg("2026-10-01", "2026-11-24"));
  assert.deepEqual((await snapshot()).state, [{ source: "cvelist", cursor: CURSOR, locked_until: null, last_ok_at: LAST_OK }]);
});

test("db: last_ok_at: with no live ingest run on record, a backfill leaves last_ok_at null", async () => {
  await clearIngest();
  await run(cfg("2026-10-01", "2026-11-24"));
  assert.deepEqual((await snapshot()).state, [{ source: "cvelist", cursor: CURSOR, locked_until: null, last_ok_at: null }]);
});

test("db: a malformed record lands in ingest_issues as invalid_record and the rest of the window is stored", async () => {
  await clearIngest();
  const files: Record<string, string> = { "CVE-2026-99999.json": '{"dataType":"CVE_RECORD", "cveMeta' };
  for (const id of OCT_NOV) files[`${id}.json`] = fixtureText(id);
  const report = await run(cfg("2026-10-01", "2026-11-24"), { source: memSource(files) });
  assert.equal(report.invalid, 1);
  const s = await snapshot();
  assert.equal(s.records.length, 4);
  assert.ok(s.issues.some((i) => i.kind === "invalid_record" && i.cve_id === "CVE-2026-99999"));
});

// ---------------------------------------------------------------- count oracle

// Pilot: NVD API 2.0 records published 1 Oct to 24 Nov 2026 (NVD `published`),
// not Rejected, with an affected entry (any source) whose vendor matched the
// pilot pattern (docs/research/scripts/make_fixtures.py). Backfill: cvelistV5
// cveMetadata.datePublished in the same window, a CNA entry whose vendor the
// catalog matches (parse.ts classifyVendor). Each difference is printed by id.
const PILOT_COUNTS = { cisco: 86, fortinet: 112, pfsense: 19, qnap: 37, sonicwall: 15, ubiquiti: 20, watchguard: 41 };

function pilotIds(): Record<string, string[]> {
  const slugByVendorString = new Map<string, string>();
  for (const f of readdirSync(CATALOG_DIR).filter((n) => n.endsWith(".json"))) {
    const j = JSON.parse(readFileSync(join(CATALOG_DIR, f), "utf8"));
    for (const p of j.products) for (const a of p.aliases) slugByVendorString.set(String(a.vendor).toLowerCase(), j.vendor.slug);
  }
  const out: Record<string, Set<string>> = {};
  for (const r of JSON.parse(readFileSync(PILOT, "utf8")) as { id: string; cohort: string; affected: { vendor: string }[] }[]) {
    if (r.cohort !== "oct" && r.cohort !== "nov") continue;
    for (const a of r.affected) {
      const slug = slugByVendorString.get(String(a.vendor).toLowerCase());
      if (!slug) continue;
      out[slug] = out[slug] ?? new Set();
      out[slug].add(r.id);
    }
  }
  return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, [...v].sort()]));
}

test(
  "db: count oracle: backfilling 1 Oct - 24 Nov 2026 from cvelistV5 gives the pilot's per-vendor counts and CVE ids",
  { skip: oracleDir === "" ? "set BACKFILL_ORACLE_CVES to a cvelistV5 cves/ directory (manual run; docs/ops/backfill-recovery.md)" : false },
  async () => {
    const want = pilotIds();
    assert.deepEqual(
      Object.fromEntries(Object.entries(want).map(([k, v]) => [k, v.length])),
      PILOT_COUNTS,
      "the pilot fixture itself gives the documented counts",
    );
    await clearIngest();
    const lines: string[] = [];
    const report = await run(cfg("2026-10-01", "2026-11-24", { dir: oracleDir }), { lines });
    const vendors = (await rows("vendors", "select=id,slug", "id")) as { id: number; slug: string }[];
    const slugOf = new Map(vendors.map((v) => [v.id, v.slug]));
    const got: Record<string, Set<string>> = {};
    for (const e of await rows("affected_entries", "select=cve_id,vendor_id&container=eq.cna&vendor_id=not.is.null", "id")) {
      const slug = slugOf.get(e.vendor_id as number) as string;
      got[slug] = got[slug] ?? new Set();
      got[slug].add(e.cve_id as string);
    }
    const diff: string[] = [];
    for (const slug of Object.keys(PILOT_COUNTS)) {
      const g = got[slug] ?? new Set<string>();
      const w = new Set(want[slug]);
      for (const id of w) if (!g.has(id)) diff.push(`${slug} missing ${id}`);
      for (const id of g) if (!w.has(id)) diff.push(`${slug} extra ${id}`);
    }
    console.log(`oracle: report ${JSON.stringify(report)}`);
    for (const d of diff) console.log(`oracle: ${d}`);
    assert.deepEqual(report.per_vendor, PILOT_COUNTS);
    assert.deepEqual(diff, [], "every id matches the pilot set (explain any difference before changing this)");
  },
);
