// U3.5 expected behaviour: the publisher's real output validates against every 1.x schema of its kind (D-47;
// nit U3.4 r1 N5: feed the publisher, not the sample generator, into the every-1.x-schema check).
//
// It runs the real publish handlers (supabase/functions/worker/publish.ts, runtime-neutral, so tsx loads it) over
// the shared in-memory fakes (supabase/functions/worker/fixtures/publish-fake.ts) with real CVE JSON 5 records and
// the real catalog files, drains every job, then validates every uploaded file with check-schemas' validate().
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { validate } from "../check-schemas.ts";
import { type CatalogFile, makeWorld, queueSignals, queueVendor, textOf } from "../../supabase/functions/worker/fixtures/publish-fake.ts";
import type { Handler } from "../../supabase/functions/worker/loop.ts";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const SCHEMA_DIR = join(ROOT, "schemas/v1");
const readJson = (p: string): unknown => JSON.parse(readFileSync(join(ROOT, p), "utf8"));

interface Api {
  makePublishHandlers: (deps: unknown) => Record<string, Handler>;
}

async function api(): Promise<Partial<Api>> {
  try {
    // A URL, not a literal specifier, so the typecheck passes before the module exists.
    return (await import(new URL("../../supabase/functions/worker/publish.ts", import.meta.url).href)) as Partial<Api>;
  } catch {
    return {};
  }
}

function schemasOf(kind: string): string[] {
  const re = new RegExp(`^${kind}\\.1\\.\\d+\\.schema\\.json$`);
  return readdirSync(SCHEMA_DIR).filter((f) => re.test(f)).map((f) => join(SCHEMA_DIR, f));
}

function kindOf(path: string): string {
  if (path === "v1/index.json") return "index";
  if (path.startsWith("v1/vendors/")) return "vendor";
  const m = /^v1\/(catalog|signals|safe-versions)\.[0-9a-f]{16}\.json$/.exec(path);
  if (!m) throw new Error(`unexpected upload path ${path}`);
  return m[1];
}

test("the publisher's real output validates against every 1.x schema of its kind", async () => {
  const { makePublishHandlers } = await api();
  assert.equal(typeof makePublishHandlers, "function", "publish.ts exports makePublishHandlers");

  const catalog = ["cisco", "fortinet", "sonicwall"].map((v) => readJson(`catalog/vendors/${v}.json`)) as CatalogFile[];
  const w = makeWorld(catalog);
  for (const f of ["fortinet-CVE-2025-62675", "sonicwall-CVE-2026-107154", "cisco-CVE-2026-20191"]) {
    await w.ingest(readJson(`supabase/functions/ingest-cves/fixtures/${f}.json`), "2026-11-30T10:00:00Z");
  }
  w.signals.set("CVE-2026-107154", {
    cve_id: "CVE-2026-107154", kev_added: "2026-11-20", kev_due: null, kev_ransomware: null, epss: 0.9, epss_percentile: 0.99,
    epss_date: "2026-12-10", ssvc_exploitation: null, ssvc_automatable: "yes", ssvc_technical_impact: null,
  });
  w.knownTrains.set("fortios", ["5.6"]);
  for (const v of ["cisco", "fortinet", "sonicwall"]) queueVendor(w, v);
  queueSignals(w);
  const handlers = makePublishHandlers?.({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0" });
  await w.drain(handlers as Record<string, Handler>);
  // A withdrawn record must validate too.
  await w.ingest(readJson("supabase/functions/ingest-cves/fixtures/synthetic-rejected-CVE-2026-20191.json"), "2026-12-01T09:00:00Z");
  queueVendor(w, "cisco");
  await w.drain(handlers as Record<string, Handler>);

  assert.deepEqual(w.jobs.filter((j) => j.status === "failed").map((j) => `${j.kind}: ${j.last_error}`), [], "no job failed");
  const seen = new Set<string>();
  assert.ok(w.puts.length > 0, "files were uploaded");
  for (const p of w.puts) {
    const kind = kindOf(p.path);
    seen.add(kind);
    const schemas = schemasOf(kind);
    assert.ok(schemas.length > 0, `a schema exists for ${kind}`);
    const data = JSON.parse(textOf(p.body));
    for (const s of schemas) assert.deepEqual(validate(s, data), [], `${p.path} against ${s}`);
  }
  assert.deepEqual([...seen].sort(), ["catalog", "index", "safe-versions", "signals", "vendor"], "every published kind was checked");
});

// U3.7 (C23): the synthetic hostile record (bad reference schemes, markup, an instruction-shaped sentence, RTL,
// zero-width and control characters) still gives a vendor file that every vendor 1.x schema accepts.
test("U3.7 the hostile record's vendor file validates against every vendor 1.x schema (C23)", async () => {
  const { makePublishHandlers } = await api();
  assert.equal(typeof makePublishHandlers, "function", "publish.ts exports makePublishHandlers");

  const w = makeWorld([readJson("catalog/vendors/fortinet.json")] as CatalogFile[]);
  await w.ingest(readJson("supabase/functions/ingest-cves/fixtures/synthetic-hostile-CVE-2026-99999.json"), "2026-11-30T10:00:00Z");
  queueVendor(w, "fortinet");
  const handlers = makePublishHandlers?.({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0", buildSafeVersionTable: w.table });
  await w.drain(handlers as Record<string, Handler>);

  assert.deepEqual(w.jobs.filter((j) => j.status === "failed").map((j) => `${j.kind}: ${j.last_error}`), [], "no job failed");
  const put = w.puts.find((p) => p.path.startsWith("v1/vendors/fortinet."));
  assert.ok(put, "a fortinet vendor file was uploaded");
  if (!put) return;
  const data = JSON.parse(textOf(put.body)) as { cves: { id: string }[] };
  assert.ok(data.cves.some((c) => c.id === "CVE-2026-99999"), "the vendor file holds the hostile record");
  const schemas = schemasOf("vendor");
  assert.ok(schemas.length > 0, "a vendor schema exists");
  for (const s of schemas) assert.deepEqual(validate(s, data), [], `${put.path} against ${s}`);
});
