// U3.12 expected behaviour: vendor parts (`vendor-part`), spec docs/plans/2026-12-16-u3-12-spec.md section 3, tests 1-13.
// Offline: fakes only (fixtures/publish-fake.ts). Written before the build, so the new exports (VENDOR_PARTS,
// VENDOR_PART_SCHEMA_VERSION, the publish_vendor_part handler, PublishDeps.vendorParts, loadVendor's part arguments,
// FileRef.parts) are read through untyped access: the file type-checks against today's publish.ts and fails at run time.
// Run: deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/worker/
import ciscoCat from "../../../catalog/vendors/cisco.json" with { type: "json" };
import fortinetCat from "../../../catalog/vendors/fortinet.json" with { type: "json" };
import sonicwallCat from "../../../catalog/vendors/sonicwall.json" with { type: "json" };
import ciscoRec from "../ingest-cves/fixtures/cisco-CVE-2026-20191.json" with { type: "json" };
import fortinetRec from "../ingest-cves/fixtures/fortinet-CVE-2025-62675.json" with { type: "json" };
import sonicwallRec from "../ingest-cves/fixtures/sonicwall-CVE-2026-107154.json" with { type: "json" };
import { type CatalogFile, DAY_MS, type FileRef, makeWorld, sha256Hex, textOf, type World } from "./fixtures/publish-fake.ts";
import type { Job } from "./loop.ts";
import * as publish from "./publish.ts";
import type { StoredCve, StoredEntry, VendorSource } from "./publish.ts";

type Obj = Record<string, unknown>;
type Handler = (job: Job) => Promise<void>;
const P = publish as unknown as Record<string, unknown>;
const CATALOG = [ciscoCat, fortinetCat, sonicwallCat] as unknown as CatalogFile[];
// Today's publish_vendor output for fortinet in the three-record world below (computed 2026-12-16 from c714198, sha
// e7d93be7e8b1be22...; re-pinned after merging vendor 1.1 from 901cd87: the same bytes with schema_version "1.1").
const FORTI_GOLDEN = { path: "v1/vendors/fortinet.1481688fa73c4c8e.json", bytes: 3551, sha256: "1481688fa73c4c8eb105269c85ab4c1bf3b750d0dda800d9c23ee8b1001f824b" };

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}
function must<T>(v: T | null | undefined, what: string): T {
  if (v === null || v === undefined) throw new Error(`missing: ${what}`);
  return v;
}
async function rejects(p: Promise<unknown>, what: string): Promise<void> {
  try {
    await p;
  } catch {
    return;
  }
  throw new Error(`${what}: expected the job to fail`);
}
const job = (kind: string, payload: unknown, id = 900): Job => ({ id, kind, payload, dedup_key: null, attempts: 1, max_attempts: 5 });

interface Spy {
  w: World;
  loads: unknown[][];
  stamps: number[][];
  fileSets: Obj[];
  warns: string[];
  h: Record<string, Handler>;
}

// A world whose loadVendor answers with `src` (whatever part is asked) and records its arguments.
function spyWorld(src: VendorSource | null, vendorParts?: Record<string, number>): Spy {
  const w = makeWorld(CATALOG);
  const loads: unknown[][] = [];
  const stamps: number[][] = [];
  const fileSets: Obj[] = [];
  const warns: string[] = [];
  const db = w.db as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
  db.loadVendor = (...a: unknown[]) => {
    loads.push(a);
    return Promise.resolve(src === null ? null : structuredClone(src));
  };
  const stamp = db.stampPublished;
  db.stampPublished = (ids: unknown, at: unknown) => {
    stamps.push([...(ids as number[])]);
    return stamp(ids, at);
  };
  const set = db.setCurrentFile;
  db.setCurrentFile = (f: unknown, e: unknown) => {
    fileSets.push({ ...(f as Obj) });
    return set(f, e);
  };
  const deps = Object.assign(
    { storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0", buildSafeVersionTable: w.table, warn: (m: string) => warns.push(m) },
    vendorParts === undefined ? {} : { vendorParts },
  );
  const h = publish.makePublishHandlers(deps as unknown as publish.PublishDeps) as Record<string, Handler>;
  return { w, loads, stamps, fileSets, warns, h };
}
const partHandler = (s: Spy): Handler => must(s.h.publish_vendor_part, "publish_vendor_part handler");

// ------------------------------------------------------------------ synthetic sources

function rec(id: string, over: Partial<StoredCve> = {}): StoredCve {
  return {
    cve_id: id, state: "published", withdrawn_at: null, title: `title ${id}`, published_at: "2026-01-02T00:00:00Z",
    record_updated_at: "2026-01-03T00:00:00Z", filed_by: "cisco", filed_by_org_id: null, cvss_version: null, cvss_score: null,
    cvss_severity: null, cvss_vector: null, cvss_source: null, refs: [], raw: {}, ...over,
  };
}
let entryId = 0;
function ent(cve: string, container: string, vendorRaw: string, vendorId: number | null, productId: number | null, over: Partial<StoredEntry> = {}): StoredEntry {
  return {
    id: ++entryId, cve_id: cve, container, vendor_raw: vendorRaw, product_raw: `prod ${entryId}`, vendor_id: vendorId,
    product_id: productId, default_status: "unaffected", platforms: [],
    rules: [{ kind: "range", start: "1.0", end: "1.5", endInclusive: false, status: "affected" } as unknown as StoredEntry["rules"][number]],
    has_unparsed: false, exact_only: false, ...over,
  };
}
const CISCO_ID = 1; // makeWorld: vendor ids are 1-based positions in CATALOG
const PRODUCTS = [
  { id: 101, slug: "ios-xe", retired: false },
  { id: 102, slug: "asa", retired: false },
  { id: 103, slug: "old-box", retired: true },
];
// Two Cisco CVEs (both key 3 of 8: 20186 % 8 = 2, 20194 % 8 = 2), a mapped entry each, log ids out of order.
function partSource(): VendorSource {
  const a = "CVE-2026-20186";
  const b = "CVE-2026-20194";
  return {
    vendor: { id: CISCO_ID, slug: "cisco", own_filer_org_ids: [] },
    products: PRODUCTS,
    records: [rec(b), rec(a)],
    entries: [ent(a, "cna", "Cisco", CISCO_ID, 101), ent(b, "cna", "Cisco", CISCO_ID, 102)],
    unmapped: [{ product_raw: "Cisco Mystery", cve_id: b }],
    log_ids: [9, 3, 5],
  };
}

// ------------------------------------------------------------------ 1, 2: fan-out

Deno.test("U3.12-1 publish_vendor {cisco} with N 8 queues exactly 8 publish_vendor_part jobs and nothing else", async () => {
  eq((P.VENDOR_PARTS as Record<string, number> | undefined)?.cisco, 8, "VENDOR_PARTS.cisco");
  const s = spyWorld(partSource());
  const before = s.w.jobs.length;
  await s.h.publish_vendor(job("publish_vendor", { vendor: "cisco" }));
  const queued = s.w.jobs.slice(before);
  eq(
    queued.map((j) => ({ kind: j.kind, payload: j.payload, key: j.dedup_key })),
    [1, 2, 3, 4, 5, 6, 7, 8].map((n) => ({ kind: "publish_vendor_part", payload: { vendor: "cisco", part: n }, key: `vendor:cisco:p${n}` })),
    "the 8 part jobs, and no other queue",
  );
  eq(s.loads.length, 0, "no loadVendor");
  eq(s.w.puts.length, 0, "no put");
  eq(s.stamps.length, 0, "no stamp");
  eq(s.fileSets.length, 0, "no setCurrentFile");
});

Deno.test("U3.12-2 publish_vendor {fortinet} (not split) writes one vendor file with today's bytes and queues no part job", async () => {
  // Regression guard: passes before the build too (fortinet's path must not change).
  const w = makeWorld(CATALOG);
  await w.ingest(fortinetRec, "2026-11-30T10:00:00Z");
  await w.ingest(sonicwallRec, "2026-11-30T11:00:00Z");
  await w.ingest(ciscoRec, "2026-11-30T12:00:00Z");
  const h = publish.makePublishHandlers({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0", buildSafeVersionTable: w.table });
  await h.publish_vendor(job("publish_vendor", { vendor: "fortinet" }));
  eq(w.puts.length, 1, "one put");
  const p = w.puts[0];
  eq({ path: p.path, bytes: p.body.length, sha256: await sha256Hex(p.body) }, FORTI_GOLDEN, "fortinet file equals the golden");
  eq(w.jobs.filter((j) => j.kind === "publish_vendor_part").length, 0, "no part job");
});

// ------------------------------------------------------------------ 3-8: one part

Deno.test("U3.12-3 part 3 of 8 is written as kind vendor-part, name cisco.p3, parts 8, with the body keys in order", async () => {
  const s = spyWorld(partSource());
  await partHandler(s)(job("publish_vendor_part", { vendor: "cisco", part: 3 }));
  eq(s.loads, [["cisco", 3, 8]], "loadVendor(cisco, 3, 8)");
  eq(s.w.puts.length, 1, "one put");
  const put = s.w.puts[0];
  const sha = await sha256Hex(put.body);
  eq(put.path, `v1/vendor-parts/cisco.p3.${sha.slice(0, 16)}.json`, "part path");
  eq(s.fileSets.length, 1, "one setCurrentFile");
  const f = s.fileSets[0];
  eq({ kind: f.kind, name: f.name, path: f.path, parts: f.parts, sha256: f.sha256, bytes: f.bytes },
    { kind: "vendor-part", name: "cisco.p3", path: put.path, parts: 8, sha256: sha, bytes: put.body.length }, "file row");
  const body = JSON.parse(textOf(put.body)) as Obj;
  eq(Object.keys(body), ["schema_version", "vendor", "coverage", "part", "cves", "unmapped_products"], "body keys in order");
  eq(P.VENDOR_PART_SCHEMA_VERSION, "1.0", "VENDOR_PART_SCHEMA_VERSION");
  eq(body.schema_version, "1.0", "schema_version");
  eq(body.vendor, "cisco", "vendor");
  eq(body.part, { n: 3, of: 8 }, "part");
  // cves and unmapped_products are exactly vendorFileBody's for the part's source.
  const full = publish.vendorFileBody(partSource());
  eq(body.cves, full.cves, "cves as vendorFileBody");
  eq(body.unmapped_products, full.unmapped_products, "unmapped_products as vendorFileBody");
  eq(body.coverage, full.coverage, "coverage");
});

Deno.test("U3.12-4 an ADP note is kept when the vendor's CNA entry is unmapped (rules []); the unmapped entry is not in entries", async () => {
  const id = "CVE-2026-20186";
  const src: VendorSource = {
    vendor: { id: CISCO_ID, slug: "cisco", own_filer_org_ids: [] },
    products: PRODUCTS,
    records: [rec(id)],
    entries: [
      ent(id, "cna", "Cisco Systems", CISCO_ID, null, { rules: [] }),
      ent(id, "adp:CISA-ADP", "  cisco systems ", null, null, { product_raw: "adp product" }),
    ],
    unmapped: [],
    log_ids: [],
  };
  const s = spyWorld(src);
  await partHandler(s)(job("publish_vendor_part", { vendor: "cisco", part: 3 }));
  const body = JSON.parse(textOf(must(s.w.puts[0], "part put").body)) as { cves: Obj[] };
  eq(body.cves.length, 1, "one CVE");
  eq(body.cves[0].entries, [], "the unmapped CNA entry is not an entry");
  eq((body.cves[0].adp_notes as Obj[]).map((n) => n.product_raw), ["adp product"], "the ADP note is kept");
});

Deno.test("U3.12-5 metamorphic: the 0019-shaped and 0025-shaped (filtered) sources give the same body; the part file carries it", async () => {
  const a = "CVE-2026-20186";
  const b = "CVE-2026-20194";
  const OTHER = 2; // fortinet
  const ownMapped = [ent(a, "cna", "Cisco", CISCO_ID, 101), ent(b, "cna", "Cisco", CISCO_ID, 102)];
  const ownUnmapped = ent(b, "cna", "CISCO ", CISCO_ID, null);
  const otherCna = [ent(a, "cna", "Fortinet", OTHER, 201), ent(b, "cna", "Fortinet", OTHER, null)];
  const adp = [ent(a, "adp:CISA-ADP", "cisco", null, null), ent(b, "adp:CISA-ADP", "Fortinet", null, null), ent(b, "adp:CISA-ADP", " cisco", null, null)];
  const base = {
    vendor: { id: CISCO_ID, slug: "cisco", own_filer_org_ids: ["ORG-1"] },
    products: PRODUCTS,
    records: [rec(a, { filed_by_org_id: "org-1" }), rec(b)],
    unmapped: [{ product_raw: "Cisco Mystery", cve_id: b }],
    log_ids: [1],
  };
  const full: VendorSource = { ...base, entries: [...ownMapped, ownUnmapped, ...otherCna, ...adp] };
  const filtered: VendorSource = { ...base, entries: [...ownMapped, { ...ownUnmapped, rules: [] }, ...adp] };
  const want = publish.vendorFileBody(full);
  eq(publish.vendorFileBody(filtered), want, "vendorFileBody(0025 shape) == vendorFileBody(0019 shape)");
  ok((want.cves as Obj[]).some((c) => (c.adp_notes as Obj[]).length > 0), "fixture reaches the ADP filter");
  const s = spyWorld(filtered);
  await partHandler(s)(job("publish_vendor_part", { vendor: "cisco", part: 3 }));
  const body = JSON.parse(textOf(must(s.w.puts[0], "part put").body)) as Obj;
  eq(body.cves, want.cves, "part cves == full-source cves");
  eq(body.unmapped_products, want.unmapped_products, "part unmapped == full-source unmapped");
});

Deno.test("U3.12-6 a part job stamps only its own log_ids (sorted) and queues safe-versions per non-retired product, catalog, signals", async () => {
  const s = spyWorld(partSource());
  const before = s.w.jobs.length;
  await partHandler(s)(job("publish_vendor_part", { vendor: "cisco", part: 3 }));
  eq(s.stamps, [[3, 5, 9]], "stamped log ids");
  const queued = s.w.jobs.slice(before).map((j) => j.dedup_key);
  for (const k of ["safe-versions:asa", "safe-versions:ios-xe", "catalog", "signals", "index"]) ok(queued.includes(k), `queues ${k}`);
  ok(!queued.includes("safe-versions:old-box"), "no safe-versions job for a retired product");
  eq(queued.filter((k) => k?.startsWith("vendor:")), [], "queues no vendor or part job");
});

Deno.test("U3.12-7 negatives: a bad part or slug fails the job; part 9 of 8 or a vendor not split completes with a warning and no write", async () => {
  for (const payload of [{ vendor: "cisco", part: 0 }, { vendor: "cisco", part: "3" }, { vendor: "cisco", part: 1.5 }, { vendor: "Cisco!", part: 1 }, { vendor: "cisco" }]) {
    const s = spyWorld(partSource());
    await rejects(partHandler(s)(job("publish_vendor_part", payload)), JSON.stringify(payload));
    eq(s.w.puts.length, 0, `${JSON.stringify(payload)}: no put`);
  }
  for (const payload of [{ vendor: "cisco", part: 9 }, { vendor: "fortinet", part: 1 }]) {
    const s = spyWorld(partSource());
    await partHandler(s)(job("publish_vendor_part", payload));
    ok(s.warns.length > 0, `${JSON.stringify(payload)}: warns`);
    eq(s.w.puts.length, 0, `${JSON.stringify(payload)}: no put`);
    eq(s.fileSets.length, 0, `${JSON.stringify(payload)}: no file row`);
    eq(s.stamps.length, 0, `${JSON.stringify(payload)}: no stamp`);
  }
  // N comes from the constant, not the payload: a payload `parts` is ignored.
  const s = spyWorld(partSource());
  await partHandler(s)(job("publish_vendor_part", { vendor: "cisco", part: 2, parts: 4 }));
  eq(s.loads, [["cisco", 2, 8]], "N read from VENDOR_PARTS");
});

Deno.test("U3.12-8 a part over SIZE_WARN_BYTES warns, naming its path", async () => {
  const src = partSource();
  src.records[0] = rec(src.records[0].cve_id, { title: "x".repeat(publish.SIZE_WARN_BYTES + 10) });
  const s = spyWorld(src);
  await partHandler(s)(job("publish_vendor_part", { vendor: "cisco", part: 3 }));
  const path = must(s.w.puts[0], "part put").path;
  ok(s.warns.some((m) => m.includes(path)), `a warning names ${path}: ${JSON.stringify(s.warns.map((m) => m.slice(0, 120)))}`);
});

// ------------------------------------------------------------------ 9-11: the index

const hex = (n: number) => n.toString(16).padStart(64, "0");
let shaN = 1000;
function row(kind: string, name: string, extra: Obj = {}): FileRef & Obj {
  const sha = hex(++shaN);
  const m = /^([a-z0-9-]+)\.p(\d+)$/.exec(name);
  const path = kind === "vendor"
    ? `v1/vendors/${name}.${sha.slice(0, 16)}.json`
    : kind === "vendor-part"
    ? `v1/vendor-parts/${name}.${sha.slice(0, 16)}.json`
    : `v1/${kind}.${sha.slice(0, 16)}.json`;
  return { kind, name, path, sha256: sha, bytes: 100, ...(kind === "vendor-part" && m ? { parts: 8 } : {}), ...extra };
}
const parts = (slug: string, n: number, of = n) => Array.from({ length: n }, (_, i) => row("vendor-part", `${slug}.p${i + 1}`, { parts: of }));

async function indexOf(rows: (FileRef & Obj)[], vendorParts?: Record<string, number>): Promise<Obj & { files: Obj[] }> {
  const s = spyWorld(null, vendorParts);
  for (const r of [row("catalog", "catalog"), row("signals", "signals"), row("safe-versions", "safe-versions"), row("vendor", "fortinet"), ...rows]) {
    await s.w.db.setCurrentFile(r);
  }
  await s.h.publish_index(job("publish_index", {}));
  return JSON.parse(textOf(must(s.w.objects.get("v1/index.json"), "index.json").body)) as Obj & { files: Obj[] };
}
const names = (idx: { files: Obj[] }) => idx.files.map((f) => `${f.kind}:${f.name}`);

Deno.test("U3.12-9 a complete set lists its 8 part entries with vendor, part, parts, by part number; index schema_version 1.1", async () => {
  const idx = await indexOf(parts("cisco", 8));
  eq(idx.schema_version, "1.1", "index schema_version");
  eq(names(idx), [
    "catalog:catalog", "vendor:fortinet",
    ...[1, 2, 3, 4, 5, 6, 7, 8].map((n) => `vendor-part:cisco.p${n}`),
    "signals:signals", "safe-versions:safe-versions",
  ], "kind order, then part order");
  const ps = idx.files.filter((f) => f.kind === "vendor-part");
  eq(ps.map((f) => [f.vendor, f.part, f.parts]), [1, 2, 3, 4, 5, 6, 7, 8].map((n) => ["cisco", n, 8]), "vendor, part, parts");
  eq(Object.keys(ps[0]), ["kind", "name", "path", "sha256", "bytes", "vendor", "part", "parts"], "part entry keys");
  eq(Object.keys(idx.files[1]), ["kind", "name", "path", "sha256", "bytes"], "a vendor entry is unchanged");
  // Part number compares as a number: p2 before p10.
  const ten = await indexOf(parts("cisco", 10), { cisco: 10 });
  eq(ten.files.filter((f) => f.kind === "vendor-part").map((f) => f.part), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], "N 10 in numeric order");
});

Deno.test("U3.12-10 an incomplete or mixed set lists no Cisco entry while other files stay listed; a stale p9 row is ignored", async () => {
  const missing5 = parts("cisco", 8).filter((r) => r.name !== "cisco.p5");
  const a = await indexOf(missing5);
  eq(names(a).filter((n) => n.includes("cisco")), [], "p5 missing: no Cisco entry");
  ok(names(a).includes("vendor:fortinet") && names(a).includes("catalog:catalog"), "other files listed");
  const mixed = parts("cisco", 8);
  mixed[3] = { ...mixed[3], parts: 10 };
  const b = await indexOf(mixed);
  eq(names(b).filter((n) => n.includes("cisco")), [], "one row with parts 10: no Cisco entry");
  const c = await indexOf([...parts("cisco", 8), row("vendor-part", "cisco.p9", { parts: 8 })]);
  eq(names(c).filter((n) => n.includes("cisco")), [1, 2, 3, 4, 5, 6, 7, 8].map((n) => `vendor-part:cisco.p${n}`), "stale p9 ignored");
});

Deno.test("U3.12-11 a Cisco vendor row: complete set lists parts only, incomplete lists nothing for Cisco (never its vendor row); a vendor not split never lists parts", async () => {
  const vrow = row("vendor", "cisco");
  const a = await indexOf([vrow, ...parts("cisco", 8)]);
  eq(names(a).filter((n) => n.includes("cisco")), [1, 2, 3, 4, 5, 6, 7, 8].map((n) => `vendor-part:cisco.p${n}`), "complete: parts only");
  // Review r1: the vendor row of a split vendor is frozen (publish_vendor only fans out), so listing it would
  // publish old rules with no warning. An incomplete set lists nothing for the vendor (the CLI: unverified).
  const b = await indexOf([vrow, ...parts("cisco", 7, 8)]);
  eq(names(b).filter((n) => n.includes("cisco")), [], "incomplete: no Cisco entry, not the vendor row");
  const mixed = parts("cisco", 8);
  mixed[2] = { ...mixed[2], parts: 10 };
  const b2 = await indexOf([vrow, ...mixed]);
  eq(names(b2).filter((n) => n.includes("cisco")), [], "one part with another parts value: no Cisco entry, not the vendor row");
  const b3 = await indexOf([vrow]);
  eq(names(b3).filter((n) => n.includes("cisco")), [], "no part rows yet: no Cisco entry, not the vendor row");
  const c = await indexOf(parts("fortinet", 2));
  eq(names(c).filter((n) => n.includes("fortinet")), ["vendor:fortinet"], "fortinet: vendor row, never its part rows");
});

// ------------------------------------------------------------------ 12, 13

Deno.test("U3.12-12 collect_old_files deletes an old unlisted part file and keeps current ones; DATA_PATH admits only well-formed part paths", async () => {
  const s = spyWorld(null);
  const w = s.w;
  const old = new Date(w.clock.ms - 8 * DAY_MS).toISOString();
  const cur = row("vendor-part", "cisco.p1", { parts: 8 });
  const stale = `v1/vendor-parts/cisco.p2.${"ab".repeat(8)}.json`;
  for (const p of [cur.path, stale]) w.objects.set(p, { body: new Uint8Array(1), opts: { contentType: "application/json", cacheControl: "", upsert: false }, created_at: old });
  await w.db.setCurrentFile(cur);
  await w.db.recordIndex({ seq: 50, at: old, paths: [] });
  await s.h.collect_old_files(job("collect_old_files", {}));
  eq(w.removed, [stale], "the old unlisted part file is removed, the current one kept");
  const D = publish.DATA_PATH;
  const h16 = "0123456789abcdef";
  ok(D.test(`v1/vendor-parts/cisco.p1.${h16}.json`), "p1 admitted");
  ok(D.test(`v1/vendor-parts/cisco.p64.${h16}.json`), "p64 admitted");
  for (const bad of [`v1/vendor-parts/cisco.p0.${h16}.json`, `v1/vendor-parts/cisco.p01.${h16}.json`, `v1/vendor-parts/Cisco.p1.${h16}.json`,
    `v1/vendor-parts/cisco.p100.${h16}.json`, `v1/vendor-parts/cisco.${h16}.json`, `v1/vendor-parts/cisco.p1.${h16}.json?x=1`]) {
    ok(!D.test(bad), `${bad} refused`);
  }
});

Deno.test("U3.12-13 PUBLISH_KINDS and HEAVY_KINDS hold publish_vendor_part; the publish lock covers it", () => {
  ok(publish.PUBLISH_KINDS.includes("publish_vendor_part"), "PUBLISH_KINDS");
  ok(publish.HEAVY_KINDS.includes("publish_vendor_part"), "HEAVY_KINDS");
  const lock = publish.makePublishLock({ tryLock: () => Promise.resolve(true), releaseLock: () => Promise.resolve() }, "h");
  ok(lock.kinds.includes("publish_vendor_part"), "lock kinds");
  const w = makeWorld(CATALOG);
  const h = publish.makePublishHandlers({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0" });
  ok(typeof h.publish_vendor_part === "function", "a handler for publish_vendor_part");
});
