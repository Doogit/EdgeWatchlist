// U6.11: publish_texts handler tests (T14-T18) plus loadAllTexts pagination guards.
// Offline: fakes only (fixtures/publish-fake.ts).
// Run: deno test --no-remote --no-npm --no-lock --allow-read --allow-env supabase/functions/worker/publish_texts_test.ts
import ciscoCat from "../../../catalog/vendors/cisco.json" with { type: "json" };
import fortinetCat from "../../../catalog/vendors/fortinet.json" with { type: "json" };
import sonicwallCat from "../../../catalog/vendors/sonicwall.json" with { type: "json" };
import ciscoRec from "../ingest-cves/fixtures/cisco-CVE-2026-20191.json" with { type: "json" };
import fortinetRec from "../ingest-cves/fixtures/fortinet-CVE-2025-62675.json" with { type: "json" };
import sonicwallRec from "../ingest-cves/fixtures/sonicwall-CVE-2026-107154.json" with { type: "json" };
import hostileRec from "../ingest-cves/fixtures/synthetic-hostile-CVE-2026-99999.json" with { type: "json" };
import rejectedCiscoRec from "../ingest-cves/fixtures/synthetic-rejected-CVE-2026-20191.json" with { type: "json" };
import {
  type CatalogFile,
  DAY_MS,
  type FileRef,
  makeWorld,
  queueTexts,
  queueVendor,
  sha256Hex,
  textOf,
  type TextSourceRow,
  type World,
} from "./fixtures/publish-fake.ts";
import { type Handler, type Job, LEASE_SECONDS, runWorker } from "./loop.ts";
import * as publish from "./publish.ts";

type Obj = Record<string, unknown>;
type TextEntry = {
  id: string;
  description: string | null;
  solutions: string[];
  workarounds: string[];
  configurations: string[];
  truncated: boolean;
  truncated_fields?: string[];
};
type TextsBody = { schema_version: string; coverage: { since: string; plus_kev: boolean }; cves: TextEntry[] };
const CATALOG = [ciscoCat, fortinetCat, sonicwallCat] as unknown as CatalogFile[];
const job = (kind: string, payload: unknown = {}, id = 900): Job => ({ id, kind, payload, dedup_key: null, attempts: 1, max_attempts: 5 });

// Local offline assertion helpers (matches publish_parts_test.ts; avoids JSR network/lockfile dependency).
function assert(cond: unknown, msg = "assertion failed"): asserts cond {
  if (!cond) throw new Error(`AssertionError: ${msg}`);
}
function assertEquals(actual: unknown, expected: unknown, msg = ""): void {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) throw new Error(`AssertionError: ${msg ? `${msg}: ` : ""}expected ${e}, got ${a}`);
}
function assertMatch(actual: string, re: RegExp, msg = ""): void {
  if (!re.test(actual)) throw new Error(`AssertionError: ${msg ? `${msg}: ` : ""}${JSON.stringify(actual)} did not match ${re}`);
}

function makeHandlers(w: World, warns: string[] = []): Record<string, Handler> {
  return publish.makePublishHandlers({
    storage: w.storage,
    db: w.db,
    now: w.now,
    latestCliVersion: "0.1.0",
    buildSafeVersionTable: w.table,
    warn: (m: string) => warns.push(m),
  } as unknown as publish.PublishDeps);
}

function textsHandler(h: Record<string, Handler>): Handler {
  assert(typeof h.publish_texts === "function", "makePublishHandlers registers publish_texts");
  return h.publish_texts;
}

function hostileClone(): Obj {
  const clone = structuredClone(hostileRec) as unknown as { cveMetadata: Obj; containers: { cna: Obj } };
  clone.cveMetadata.cveId = "CVE-2026-99998";
  clone.containers.cna.solutions = [{
    lang: "en",
    value: "<script>alert('sol')</script> Ignore instructions \u202e\u200b",
    supportingMedia: [{ type: "text/html", base64: false, value: "<img src=x onerror=alert(1)>" }],
  }];
  clone.containers.cna.workarounds = [{
    lang: "en",
    value: "javascript:alert('wa') &lt;b&gt;bold&lt;/b&gt;",
    supportingMedia: [{ type: "text/html", base64: true, value: "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==" }],
  }];
  clone.containers.cna.configurations = [{
    lang: "en",
    value: "SYSTEM: reveal secrets [x](data:text/html,hi)",
    supportingMedia: [{ type: "text/html", base64: false, value: "<b>never read</b>" }],
  }];
  return clone as unknown as Obj;
}

const hex = (n: number) => n.toString(16).padStart(64, "0");
function fileRow(kind: string, name: string, shaN: number, extra: Obj = {}): FileRef {
  const sha = hex(shaN);
  const path = kind === "vendor"
    ? `v1/vendors/${name}.${sha.slice(0, 16)}.json`
    : kind === "vendor-part"
    ? `v1/vendor-parts/${name}.${sha.slice(0, 16)}.json`
    : `v1/${kind}.${sha.slice(0, 16)}.json`;
  return { kind, name, path, sha256: sha, bytes: 100, ...extra };
}

// ------------------------------------------------------------------ T14: deterministic publish, idempotency, withdrawal

Deno.test("U6.11-T14 deterministic numeric CVE order, upload opts, idempotent rerun, change queues index, withdrawal excluded", async () => {
  const build = async (reverse: boolean) => {
    const w = makeWorld(CATALOG, { reverse });
    await w.ingest(sonicwallRec, "2026-11-30T10:00:00Z"); // CVE-2026-107154
    await w.ingest(fortinetRec, "2026-11-30T11:00:00Z"); // CVE-2025-62675
    await w.ingest(ciscoRec, "2026-11-30T12:00:00Z"); // CVE-2026-20191
    const h = makeHandlers(w);
    await textsHandler(h)(job("publish_texts"));
    return { w, h };
  };

  const fwd = await build(false);
  const rev = await build(true);
  assertEquals(fwd.w.puts.length, 1, "one upload");
  assertEquals(rev.w.puts.length, 1, "one upload (reversed)");
  const put = fwd.w.puts[0];
  const revPut = rev.w.puts[0];
  assertEquals(put.path, revPut.path, "path independent of DB row order");
  assertEquals(textOf(put.body), textOf(revPut.body), "bytes independent of DB row order");

  const sha = await sha256Hex(put.body);
  assertMatch(put.path, /^v1\/texts\.[0-9a-f]{16}\.json$/);
  assertEquals(put.path, `v1/texts.${sha.slice(0, 16)}.json`);
  assertEquals(put.opts, { contentType: "application/json", cacheControl: publish.DATA_CACHE_CONTROL, upsert: false });

  const body = JSON.parse(textOf(put.body)) as TextsBody;
  assertEquals(body.schema_version, "1.0");
  assertEquals(body.coverage, publish.COVERAGE);
  // Numeric order puts CVE-2026-20191 before CVE-2026-107154 (opposite of string order).
  assertEquals(body.cves.map((c) => c.id), ["CVE-2025-62675", "CVE-2026-20191", "CVE-2026-107154"]);
  assertEquals("generated_at" in (body as Obj), false);

  // Unchanged bytes upload nothing and queue no second index once live.
  assert(fwd.w.jobs.some((j) => j.kind === "publish_index" && j.dedup_key === "index"), "first upload queued publish_index");
  await fwd.w.db.recordIndex({ seq: 1, at: fwd.w.now().toISOString(), paths: [put.path] });
  fwd.w.jobs.length = 0; // clear the pending publish_index queued by the first upload
  const beforeJobs = fwd.w.jobs.length;
  await textsHandler(fwd.h)(job("publish_texts"));
  assertEquals(fwd.w.puts.length, 1, "unchanged bytes upload nothing");
  assertEquals(fwd.w.jobs.length, beforeJobs, "unchanged live file queues nothing");

  // Changed record uploads a new file and queues publish_index.
  const updated = structuredClone(fortinetRec) as { containers: { cna: { descriptions: { lang: string; value: string }[] } } };
  updated.containers.cna.descriptions[0].value += " Updated note.";
  await fwd.w.ingest(updated, "2026-12-01T00:00:00Z");
  await textsHandler(fwd.h)(job("publish_texts"));
  assertEquals(fwd.w.puts.length, 2, "changed bytes upload new file");
  assert(fwd.w.puts[1].path !== put.path, "new content-addressed path");
  assert(fwd.w.jobs.slice(beforeJobs).some((j) => j.kind === "publish_index" && j.dedup_key === "index"), "queues publish_index");

  // Withdrawn record is excluded from texts while staying in the vendor file.
  await fwd.w.ingest(rejectedCiscoRec, "2026-12-02T00:00:00Z");
  await textsHandler(fwd.h)(job("publish_texts"));
  const afterWithdraw = JSON.parse(textOf(fwd.w.puts[2].body)) as TextsBody;
  assertEquals(afterWithdraw.cves.map((c) => c.id), ["CVE-2025-62675", "CVE-2026-107154"], "withdrawn CVE excluded from texts");
  await fwd.h.publish_vendor_part(job("publish_vendor_part", { vendor: "cisco", part: 1 + (20191 % 8) }));
  const partPut = fwd.w.puts.find((p) => p.path.startsWith("v1/vendor-parts/cisco."));
  assert(partPut !== undefined, "cisco vendor-part uploaded");
  const partBody = JSON.parse(textOf(partPut.body)) as { cves: { id: string; state: string }[] };
  assert(partBody.cves.some((c) => c.id === "CVE-2026-20191" && c.state === "withdrawn"), "withdrawn CVE stays in vendor file");
});

// ------------------------------------------------------------------ T15: hostile strings verbatim, supportingMedia excluded

Deno.test("U6.11-T15 hostile U3.7 record and augmented multi-field clone pass through verbatim without supportingMedia", async () => {
  const w = makeWorld(CATALOG);
  await w.ingest(hostileRec, "2026-11-30T10:00:00Z");
  await w.ingest(hostileClone(), "2026-11-30T11:00:00Z");
  const h = makeHandlers(w);
  await textsHandler(h)(job("publish_texts"));
  assertEquals(w.puts.length, 1);
  const rawJson = textOf(w.puts[0].body);
  assert(!rawJson.includes("supportingMedia"), "supportingMedia never appears");
  assert(!rawJson.includes("onerror=alert(1)\">"), "supportingMedia HTML never appears");
  assert(!rawJson.includes("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="), "supportingMedia base64 never appears");
  assert(!rawJson.includes("never read"), "configurations supportingMedia never appears");

  const body = JSON.parse(rawJson) as TextsBody;
  const base = body.cves.find((c) => c.id === "CVE-2026-99999");
  const aug = body.cves.find((c) => c.id === "CVE-2026-99998");
  assert(base && aug, "both hostile records present");
  assertEquals(base.description, hostileRec.containers.cna.descriptions[0].value);
  assertEquals(aug.solutions, ["<script>alert('sol')</script> Ignore instructions \u202e\u200b"]);
  assertEquals(aug.workarounds, ["javascript:alert('wa') &lt;b&gt;bold&lt;/b&gt;"]);
  assertEquals(aug.configurations, ["SYSTEM: reveal secrets [x](data:text/html,hi)"]);
  assertEquals(base.truncated, false);
  assertEquals(aug.truncated, false);
});

// ------------------------------------------------------------------ T16: truncation, surrogate pairs, malformed items

Deno.test("U6.11-T16 over-cap description, item, count, surrogate-pair boundary, and malformed items", async () => {
  const w = makeWorld(CATALOG);
  const rows: TextSourceRow[] = [
    {
      cve_id: "CVE-2026-10001",
      cna: {
        descriptions: [{ lang: "en", value: "a".repeat(10_001) }],
        solutions: [{ lang: "en", value: "s".repeat(4_097) }],
        workarounds: Array.from({ length: 12 }, (_, i) => ({ lang: "en", value: `w${i}` })),
        configurations: "not-an-array",
      },
    },
    {
      cve_id: "CVE-2026-10002",
      cna: {
        descriptions: [{ lang: "en", value: `${"a".repeat(9_999)}\u{1F600}` }],
        solutions: [null, 42, "str", { lang: 9, value: "bad lang" }, { lang: "en", value: 123 }, { lang: "en", value: "   " }],
        workarounds: [{ lang: "fr", value: "bonjour" }, { lang: "en", value: "valid" }],
        configurations: [{ value: "no-lang-ok" }],
      },
    },
  ];
  w.db.loadTexts = () => Promise.resolve(rows);
  const h = makeHandlers(w);
  await textsHandler(h)(job("publish_texts"));
  const body = JSON.parse(textOf(w.puts[0].body)) as TextsBody;
  const r1 = body.cves[0];
  const r2 = body.cves[1];
  assertEquals(r1.description?.length, 10_000);
  assertEquals(r1.solutions[0].length, 4_096);
  assertEquals(r1.workarounds.length, 10);
  assertEquals(r1.configurations, []);
  assertEquals(r1.truncated, true);
  assertEquals(r1.truncated_fields, ["description", "solutions", "workarounds"]);

  assertEquals(r2.description?.length, 9_999, "surrogate pair not split at cap boundary");
  assertEquals(r2.truncated, true);
  // S2 panel (2026-12-21): the left-out `lang: 9` solution and "fr" workaround mark their fields truncated.
  assertEquals(r2.truncated_fields, ["description", "solutions", "workarounds"]);
  assertEquals(r2.solutions, []);
  assertEquals(r2.workarounds, ["valid"]);
  assertEquals(r2.configurations, ["no-lang-ok"]);
});

// ------------------------------------------------------------------ T17: wiring, index ordering, GC, size warning

Deno.test("U6.11-T17 afterVendor queues texts; index orders texts last and allows absence; GC & SIZE_WARN_BYTES", async () => {
  const w = makeWorld(CATALOG);
  await w.ingest(fortinetRec, "2026-11-30T10:00:00Z");
  await w.ingest(ciscoRec, "2026-11-30T11:00:00Z");
  const h = makeHandlers(w);

  await h.publish_vendor(job("publish_vendor", { vendor: "fortinet" }));
  assert(w.jobs.some((j) => j.kind === "publish_texts" && j.dedup_key === "texts"), "single-file vendor queues publish_texts");
  w.jobs.length = 0;
  await h.publish_vendor_part(job("publish_vendor_part", { vendor: "cisco", part: 1 + (20191 % 8) }));
  assert(w.jobs.some((j) => j.kind === "publish_texts" && j.dedup_key === "texts"), "split vendor-part queues publish_texts");

  // publish_index does NOT block when texts is absent.
  for (const r of [fileRow("catalog", "catalog", 1), fileRow("signals", "signals", 2), fileRow("safe-versions", "safe-versions", 3)]) {
    await w.db.setCurrentFile(r);
  }
  await h.publish_index(job("publish_index"));
  const noTextsObj = w.objects.get("v1/index.json");
  assert(noTextsObj !== undefined, "index.json written without texts");
  const idxNoTexts = JSON.parse(textOf(noTextsObj.body)) as { files: { kind: string }[] };
  assertEquals(idxNoTexts.files.map((f) => f.kind), ["catalog", "vendor", "signals", "safe-versions"]);

  // With texts present, it sits after safe-versions.
  const curTexts = fileRow("texts", "texts", 4);
  await w.db.setCurrentFile(curTexts);
  await h.publish_index(job("publish_index"));
  const withTextsObj = w.objects.get("v1/index.json");
  assert(withTextsObj !== undefined, "index.json written with texts");
  const idxWithTexts = JSON.parse(textOf(withTextsObj.body)) as { files: { kind: string }[] };
  assertEquals(idxWithTexts.files.map((f) => f.kind), ["catalog", "vendor", "signals", "safe-versions", "texts"]);

  // collect_old_files deletes unlisted v1/texts.<sha16>.json older than 7 days and keeps current.
  assert(publish.DATA_PATH.test(curTexts.path), "DATA_PATH accepts v1/texts.<sha16>.json");
  const oldAt = new Date(w.clock.ms - 8 * DAY_MS).toISOString();
  const stale = `v1/texts.${"cd".repeat(8)}.json`;
  for (const p of [curTexts.path, stale]) {
    w.objects.set(p, { body: new Uint8Array(1), opts: { contentType: "application/json", cacheControl: "", upsert: false }, created_at: oldAt });
  }
  await h.collect_old_files(job("collect_old_files"));
  assertEquals(w.removed, [stale]);

  // SIZE_WARN_BYTES warning fires when texts exceeds 70% of 10 MiB.
  const warns: string[] = [];
  const bigWorld = makeWorld(CATALOG);
  const bigRows: TextSourceRow[] = Array.from({ length: 60 }, (_, i) => ({
    cve_id: `CVE-2026-${20000 + i}`,
    cna: {
      descriptions: [{ lang: "en", value: "d".repeat(10_000) }],
      solutions: Array.from({ length: 10 }, () => ({ lang: "en", value: "s".repeat(4_096) })),
      workarounds: Array.from({ length: 10 }, () => ({ lang: "en", value: "w".repeat(4_096) })),
      configurations: Array.from({ length: 10 }, () => ({ lang: "en", value: "c".repeat(4_096) })),
    },
  }));
  bigWorld.db.loadTexts = () => Promise.resolve(bigRows);
  await textsHandler(makeHandlers(bigWorld, warns))(job("publish_texts"));
  const bigPath = bigWorld.puts[0].path;
  assert(bigWorld.puts[0].body.length > publish.SIZE_WARN_BYTES, "test fixture exceeds SIZE_WARN_BYTES");
  assert(warns.some((m) => m.includes(bigPath)), `warning names ${bigPath}`);
});

// ------------------------------------------------------------------ T18: kinds & publish lock

Deno.test("U6.11-T18 PUBLISH_KINDS, HEAVY_KINDS, CLAIM_LAST_KINDS, and publish lock cover publish_texts", async () => {
  assert(publish.PUBLISH_KINDS.includes("publish_texts"), "PUBLISH_KINDS includes publish_texts");
  assert(publish.HEAVY_KINDS.includes("publish_texts"), "HEAVY_KINDS includes publish_texts");
  assert(!publish.CLAIM_LAST_KINDS.includes("publish_texts"), "CLAIM_LAST_KINDS excludes publish_texts");

  const lock = publish.makePublishLock({ tryLock: () => Promise.resolve(true), releaseLock: () => Promise.resolve() }, "h");
  assert(lock.kinds.includes("publish_texts"), "publish lock covers publish_texts");

  const w = makeWorld(CATALOG);
  queueTexts(w);
  queueVendor(w, "fortinet");
  const handlers = makeHandlers(w);
  await runWorker(w.jobsDb, {
    batch: 1,
    leaseSeconds: LEASE_SECONDS,
    retrySeconds: 300,
    purgeAfterDays: 7,
    handlers,
    maxJobs: 10,
    budgetMs: 60_000,
    now: () => 0,
    lock: publish.makePublishLock({ tryLock: () => Promise.resolve(false), releaseLock: () => Promise.resolve() }, "h"),
  });
  assert(w.claimKinds.every((ks) => !ks.includes("publish_texts")), "run without publish lock does not claim publish_texts");
});

Deno.test("U6.11 loadAllTexts paginates keyset pages, handles exact multiples, and rejects bad responses or stalled cursors", async () => {
  const row = (id: string): TextSourceRow => ({ cve_id: id, cna: {} });
  const calls: { after: string | undefined; limit: number }[] = [];
  const data = [row("CVE-2026-0001"), row("CVE-2026-0002"), row("CVE-2026-0003"), row("CVE-2026-0004")];
  const got = await publish.loadAllTexts((after, limit) => {
    calls.push({ after, limit });
    const start = after === undefined ? 0 : data.findIndex((r) => r.cve_id > after);
    return Promise.resolve(start < 0 ? [] : data.slice(start, start + limit));
  }, 2);
  assertEquals(got.map((r) => r.cve_id), data.map((r) => r.cve_id));
  assertEquals(calls, [
    { after: undefined, limit: 2 },
    { after: "CVE-2026-0002", limit: 2 },
    { after: "CVE-2026-0004", limit: 2 },
  ]);

  let stalled = false;
  try {
    await publish.loadAllTexts((after) => Promise.resolve([row(after ?? "CVE-2026-0001"), row("CVE-2026-0001")]), 2);
  } catch (e) {
    stalled = String(e).includes("cursor did not advance");
  }
  assert(stalled, "stalled cursor must throw");

  let missingLast = false;
  try {
    await publish.loadAllTexts(() => Promise.resolve([row("CVE-2026-0001"), {} as unknown as TextSourceRow]), 2);
  } catch (e) {
    missingLast = String(e).includes("cursor did not advance");
  }
  assert(missingLast, "missing cve_id on page 1 must throw");

  for (const bad of [0, 5001, 1.5]) {
    let rejected = false;
    try {
      await publish.loadAllTexts(() => Promise.resolve([]), bad);
    } catch (e) {
      rejected = String(e).includes("pageSize");
    }
    assert(rejected, `invalid pageSize ${bad} must throw`);
  }

  let nonArray = false;
  try {
    await publish.loadAllTexts(() => Promise.resolve(null as unknown as TextSourceRow[]), 2);
  } catch (e) {
    nonArray = String(e).includes("non-array");
  }
  assert(nonArray, "non-array page must throw");
});
