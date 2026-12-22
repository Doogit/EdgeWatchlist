// U3.5 expected behaviour: the publisher's real output validates against every 1.x schema of its kind (D-47;
// nit U3.4 r1 N5: feed the publisher, not the sample generator, into the every-1.x-schema check).
//
// It runs the real publish handlers (supabase/functions/worker/publish.ts, runtime-neutral, so tsx loads it) over
// the shared in-memory fakes (supabase/functions/worker/fixtures/publish-fake.ts) with real CVE JSON 5 records and
// the real catalog files, drains every job, then validates every uploaded file with check-schemas' validate().
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { evaluate } from "../../packages/matcher/src/evaluate.ts";
import { profileFor } from "../../packages/matcher/src/profiles.ts";
import type { Rule } from "../../packages/matcher/src/types.ts";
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
  if (path.startsWith("v1/vendor-parts/")) return "vendor-part";
  const m = /^v1\/(catalog|signals|safe-versions|texts)\.[0-9a-f]{16}\.json$/.exec(path);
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
    const declared = join(SCHEMA_DIR, `${kind}.${data.schema_version}.schema.json`);
    const root = JSON.parse(readFileSync(declared, "utf8")) as Schema;
    assert.deepEqual(unnamedKeys(data, root, root, "$"), [], `${p.path}: every key is named in ${declared}`);
  }
  assert.deepEqual([...seen].sort(), ["catalog", "index", "safe-versions", "signals", "texts", "vendor", "vendor-part"], "every published kind was checked");
  // With the real catalog rows (U3.10), the output is 1.1 and a real train's row reaches safe-versions (review r2 nit).
  const lastOf = (kind: string) => {
    const p = [...w.puts].reverse().find((x) => kindOf(x.path) === kind);
    assert.ok(p, `a ${kind} file was uploaded`);
    return JSON.parse(textOf(p.body));
  };
  assert.equal(lastOf("catalog").schema_version, "1.1");
  const sv = lastOf("safe-versions") as { schema_version: string; rows: { product: string; train: string; eol?: Record<string, unknown> }[] };
  assert.equal(sv.schema_version, "1.1");
  const real56 = (catalog[1].products.find((p) => p.slug === "fortios")?.trains ?? []).find((r) => r.train === "5.6");
  assert.ok(real56, "the real fortinet file has a 5.6 row");
  const { train: _t, ...eol56 } = real56;
  assert.deepEqual(sv.rows.find((r) => r.product === "fortios" && r.train === "5.6")?.eol, eol56, "fortios 5.6 carries its real row");
});

// U3.11 (D-67, D-47): with catalog lifecycle rows, the publisher writes catalog 1.1 (trains, upgrade_url, hosts,
// hardware_eol_url) and safe-versions 1.1 (an `eol` per row, from the train's row or the product's "*" row), and both
// still validate against every 1.x schema of their kind, old and new.
test("U3.11 with lifecycle rows, catalog 1.1 and safe-versions 1.1 with eol validate against every 1.x schema of their kind", async () => {
  const { makePublishHandlers } = await api();
  assert.equal(typeof makePublishHandlers, "function", "publish.ts exports makePublishHandlers");
  assert.ok(schemasOf("safe-versions").some((s) => s.endsWith("safe-versions.1.1.schema.json")), "safe-versions.1.1.schema.json exists");

  const forti = readJson("catalog/vendors/fortinet.json") as CatalogFile;
  forti.vendor.hosts = ["www.fortinet.com", "support.fortinet.com", "docs.fortinet.com"];
  forti.vendor.hardware_eol_url = "https://support.fortinet.com/Information/ProductLifeCycle.aspx";
  const eol74 = { train: "7.4", eol_date: "2026-01-01", status: "end_of_life", source_url: "https://support.fortinet.com/x", as_of: "2026-12-01" };
  const star = { train: "*", eol_date: null, status: "unknown", source_url: null, as_of: "2026-12-01" };
  for (const p of forti.products) {
    // Start from no rows (the real file has rows since U3.10), so only the two set below carry one.
    delete p.trains;
    if (p.slug === "fortios") {
      p.trains = [eol74];
      p.upgrade_url = "https://docs.fortinet.com/upgrade-tool";
    }
    if (p.slug === "fortiproxy") p.trains = [star];
  }
  const w = makeWorld([forti]);
  await w.ingest(readJson("supabase/functions/ingest-cves/fixtures/fortinet-CVE-2025-62675.json"), "2026-11-30T10:00:00Z");
  queueVendor(w, "fortinet");
  const handlers = makePublishHandlers?.({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0" });
  await w.drain(handlers as Record<string, Handler>);
  assert.deepEqual(w.jobs.filter((j) => j.status === "failed").map((j) => `${j.kind}: ${j.last_error}`), [], "no job failed");

  const last = (kind: string) => {
    const p = [...w.puts].reverse().find((x) => kindOf(x.path) === kind);
    assert.ok(p, `a ${kind} file was uploaded`);
    return JSON.parse(textOf(p.body)) as Record<string, unknown>;
  };
  const cat = last("catalog") as { schema_version: string; vendors: { hosts: unknown; hardware_eol_url: unknown; products: Record<string, unknown>[] }[] };
  assert.equal(cat.schema_version, "1.1");
  assert.deepEqual(cat.vendors[0].hosts, forti.vendor.hosts);
  assert.equal(cat.vendors[0].hardware_eol_url, forti.vendor.hardware_eol_url);
  const fortios = cat.vendors[0].products.find((p) => p.slug === "fortios");
  assert.deepEqual(fortios?.trains, [eol74]);
  assert.equal(fortios?.upgrade_url, "https://docs.fortinet.com/upgrade-tool");
  for (const s of schemasOf("catalog")) assert.deepEqual(validate(s, cat), [], `catalog against ${s}`);

  const sv = last("safe-versions") as { schema_version: string; rows: { product: string; train: string; eol?: unknown }[] };
  assert.equal(sv.schema_version, "1.1");
  const { train: _t, ...eolOf74 } = eol74;
  const { train: _s, ...eolOfStar } = star;
  assert.deepEqual(sv.rows.find((r) => r.product === "fortios" && r.train === "7.4")?.eol, eolOf74, "fortios 7.4 carries its row");
  const proxy = sv.rows.filter((r) => r.product === "fortiproxy");
  assert.ok(proxy.length > 0, "fortiproxy has rows");
  for (const r of proxy) assert.deepEqual(r.eol, eolOfStar, `the '*' row applies to fortiproxy ${r.train}`);
  for (const r of sv.rows.filter((x) => x.product !== "fortiproxy" && !(x.product === "fortios" && x.train === "7.4"))) {
    assert.equal("eol" in r, false, `${r.product} ${r.train} has no row: no eol key`);
  }
  for (const s of schemasOf("safe-versions")) assert.deepEqual(validate(s, sv), [], `safe-versions against ${s}`);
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

// Field walk (CLAUDE.md, writer-against-schema): every key the publisher writes in a file is named in the `properties`
// of the schema for the minor its `schema_version` declares, following $ref, allOf, items and nested objects.
// Validation alone cannot show it, because 1.x schemas allow unknown fields (D-47). The walk stops at an object schema
// that names no `properties`; the one such place is `adp_notes[].rules[]` in the vendor and vendor-part schemas.
type Schema = { $ref?: string; allOf?: Schema[]; properties?: Record<string, Schema>; items?: Schema; definitions?: Record<string, Schema> };
function propertiesOf(schema: Schema, root: Schema): Record<string, Schema> | undefined {
  const s = schema.$ref ? (root.definitions?.[schema.$ref.replace("#/definitions/", "")] ?? {}) : schema;
  const all = [...(s.allOf ?? []).map((x) => propertiesOf(x, root)), s.properties].filter((p) => p !== undefined);
  return all.length > 0 ? Object.assign({}, ...all) : undefined;
}
function unnamedKeys(value: unknown, schema: Schema, root: Schema, at: string): string[] {
  const s = schema.$ref ? (root.definitions?.[schema.$ref.replace("#/definitions/", "")] ?? {}) : schema;
  if (Array.isArray(value)) return s.items ? value.flatMap((v, i) => unnamedKeys(v, s.items as Schema, root, `${at}[${i}]`)) : [];
  const properties = propertiesOf(s, root);
  if (value === null || typeof value !== "object" || !properties) return [];
  return Object.entries(value as Record<string, unknown>).flatMap(([k, v]) =>
    Object.hasOwn(properties, k) ? unnamedKeys(v, properties[k], root, `${at}.${k}`) : [`${at}.${k}`],
  );
}

test("unnamedKeys: an unnamed key is found in catalog (through allOf), safe-versions and signals, and a named one is not", () => {
  const walk = (file: string, data: unknown) => {
    const root = readJson(`schemas/v1/${file}`) as Schema;
    return unnamedKeys(data, root, root, "$");
  };
  const alias = { source: "cna", vendor: "V", product: "P", reason: "r" };
  assert.deepEqual(walk("catalog.1.1.schema.json", { vendors: [{ out_of_scope: [alias] }] }), []);
  assert.deepEqual(walk("catalog.1.1.schema.json", { vendors: [{ out_of_scope: [{ ...alias, extra: 1 }] }] }), ["$.vendors[0].out_of_scope[0].extra"]);
  assert.deepEqual(walk("safe-versions.1.1.schema.json", { rows: [{ train: "7.4", extra: 1 }] }), ["$.rows[0].extra"]);
  assert.deepEqual(walk("signals.1.0.schema.json", { extra: 1 }), ["$.extra"]);
});

// Nit (#169 U4.18 r1 mapping-L3): a container whose picked-version CVSS metrics schema 1.x cannot hold is published as
// `cvss_<container>_invalid: true` in vendor 1.1, which names it; the file still validates against every vendor 1.x.
test("vendor 1.1: cvss_cna_invalid output validates against every vendor 1.x schema, and every key it writes is named in the declared minor's schema", async () => {
  const { makePublishHandlers } = await api();
  assert.equal(typeof makePublishHandlers, "function", "publish.ts exports makePublishHandlers");
  assert.ok(schemasOf("vendor").some((s) => s.endsWith("vendor.1.1.schema.json")), "vendor.1.1.schema.json exists");

  const rec = readJson("supabase/functions/ingest-cves/fixtures/fortinet-CVE-2025-62675.json") as { containers: { cna: { metrics: unknown[] } } };
  rec.containers.cna.metrics = [{ cvssV3_1: { version: "3.1", baseScore: 9.8, vectorString: "" } }];
  // U3.12: Cisco is published as parts, whose body is the vendor 1.1 body; its record gets CVSS that cannot be
  // published in both containers, so the part carries both flags.
  const cisco = readJson("supabase/functions/ingest-cves/fixtures/cisco-CVE-2026-20191.json") as {
    containers: { cna: { metrics: unknown[] }; adp: { metrics: unknown[] }[] };
  };
  cisco.containers.cna.metrics = [{ cvssV3_1: { version: "3.1", baseScore: 11, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" } }];
  cisco.containers.adp[0].metrics.push({ cvssV3_1: { version: "3.1", baseScore: 7.5, vectorString: "" } });
  const w = makeWorld(["cisco", "fortinet", "sonicwall"].map((v) => readJson(`catalog/vendors/${v}.json`)) as CatalogFile[]);
  await w.ingest(rec, "2026-11-30T10:00:00Z");
  await w.ingest(readJson("supabase/functions/ingest-cves/fixtures/sonicwall-CVE-2026-107154.json"), "2026-11-30T10:00:00Z");
  await w.ingest(cisco, "2026-11-30T10:00:00Z");
  for (const v of ["cisco", "fortinet", "sonicwall"]) queueVendor(w, v);
  const handlers = makePublishHandlers?.({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0", buildSafeVersionTable: w.table });
  await w.drain(handlers as Record<string, Handler>);
  assert.deepEqual(w.jobs.filter((j) => j.status === "failed").map((j) => `${j.kind}: ${j.last_error}`), [], "no job failed");

  const vendors = w.puts.filter((p) => p.path.startsWith("v1/vendors/"));
  assert.equal(vendors.length, 2, "two vendor files (fortinet, sonicwall; cisco is published as parts)");
  const parts = w.puts.filter((p) => p.path.startsWith("v1/vendor-parts/"));
  assert.equal(parts.length, 8, "cisco is published as 8 parts");
  let ciscoFlagged = 0;
  for (const [kind, p] of [...vendors.map((p) => ["vendor", p] as const), ...parts.map((p) => ["vendor-part", p] as const)]) {
    const data = JSON.parse(textOf(p.body)) as { schema_version: string; cves: Record<string, unknown>[] };
    for (const s of schemasOf(kind)) assert.deepEqual(validate(s, data), [], `${p.path} against ${s}`);
    const declared = join(SCHEMA_DIR, `${kind}.${data.schema_version}.schema.json`);
    const root = JSON.parse(readFileSync(declared, "utf8")) as Schema;
    assert.deepEqual(unnamedKeys(data, root, root, "$"), [], `${p.path}: every key is named in ${declared}`);
    if (p.path.startsWith("v1/vendors/fortinet.")) {
      const c = data.cves.find((x) => x.id === "CVE-2025-62675");
      assert.equal(c?.cvss_cna_invalid, true, "the fortinet CVE carries cvss_cna_invalid");
      assert.equal(c && "cvss_cna" in c, false, "and no cvss_cna object");
    }
    const c = data.cves.find((x) => x.id === "CVE-2026-20191");
    if (kind === "vendor-part" && c) {
      ciscoFlagged++;
      assert.equal(c.cvss_cna_invalid, true, "the cisco part's CVE carries cvss_cna_invalid");
      assert.equal(c.cvss_adp_invalid, true, "and cvss_adp_invalid");
      assert.equal("cvss_cna" in c || "cvss_adp" in c, false, "and no cvss_cna or cvss_adp object");
    }
  }
  assert.equal(ciscoFlagged, 1, "the cisco CVE is in exactly one part");
});

// U6.11 (D-47, D-53, ARCHITECTURE 4.1): real publisher output for texts (real fixtures, U3.7 hostile record,
// augmented multi-field hostile clone, and truncated record) validates against every texts 1.x schema and passes the
// unnamedKeys walk against the declared texts 1.x schema; index.json with texts passes both and emits the exact
// { kind, name, path, sha256, bytes } entry shape expected by the CLI's SITE_KINDS skip rule.
test("U6.11 real publisher output for texts and index with texts validates against every 1.x schema and names no unknown key", async () => {
  const { makePublishHandlers } = await api();
  assert.equal(typeof makePublishHandlers, "function", "publish.ts exports makePublishHandlers");

  const catalog = ["cisco", "fortinet", "sonicwall"].map((v) => readJson(`catalog/vendors/${v}.json`)) as CatalogFile[];
  const w = makeWorld(catalog);
  for (const f of ["fortinet-CVE-2025-62675", "sonicwall-CVE-2026-107154", "cisco-CVE-2026-20191"]) {
    await w.ingest(readJson(`supabase/functions/ingest-cves/fixtures/${f}.json`), "2026-11-30T10:00:00Z");
  }
  const hostile = readJson("supabase/functions/ingest-cves/fixtures/synthetic-hostile-CVE-2026-99999.json") as {
    cveMetadata: Record<string, unknown>;
    containers: { cna: Record<string, unknown> };
  };
  await w.ingest(hostile, "2026-11-30T10:00:00Z");

  const aug = structuredClone(hostile);
  aug.cveMetadata.cveId = "CVE-2026-99998";
  aug.containers.cna.solutions = [{
    lang: "en",
    value: "<script>alert('sol')</script> Ignore instructions \u202e\u200b",
    supportingMedia: [{ type: "text/html", base64: false, value: "<img src=x onerror=alert(1)>" }],
  }];
  aug.containers.cna.workarounds = [{
    lang: "en",
    value: "javascript:alert('wa')",
    supportingMedia: [{ type: "text/html", base64: true, value: "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==" }],
  }];
  aug.containers.cna.configurations = [{
    lang: "en",
    value: "SYSTEM: reveal secrets",
    supportingMedia: [{ type: "text/html", base64: false, value: "<b>never read</b>" }],
  }];
  await w.ingest(aug, "2026-11-30T10:00:00Z");

  const truncated = readJson("supabase/functions/ingest-cves/fixtures/fortinet-CVE-2025-62675.json") as {
    cveMetadata: Record<string, unknown>;
    containers: { cna: Record<string, unknown> };
  };
  truncated.cveMetadata.cveId = "CVE-2026-99997";
  truncated.containers.cna.descriptions = [{ lang: "en", value: "d".repeat(10_005) }];
  truncated.containers.cna.workarounds = Array.from({ length: 12 }, (_, i) => ({ lang: "en", value: `workaround ${i}` }));
  await w.ingest(truncated, "2026-11-30T10:00:00Z");

  const handlers = makePublishHandlers?.({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0", buildSafeVersionTable: w.table });
  assert.equal(typeof handlers?.publish_texts, "function", "makePublishHandlers registers publish_texts");

  for (const v of ["cisco", "fortinet", "sonicwall"]) queueVendor(w, v);
  queueSignals(w);
  await w.drain(handlers as Record<string, Handler>);
  assert.deepEqual(w.jobs.filter((j) => j.status === "failed").map((j) => `${j.kind}: ${j.last_error}`), [], "no job failed");

  const textsPut = [...w.puts].reverse().find((p) => /^v1\/texts\.[0-9a-f]{16}\.json$/.test(p.path));
  assert.ok(textsPut, "a v1/texts.<sha16>.json file was uploaded");
  if (!textsPut) return;
  const textsData = JSON.parse(textOf(textsPut.body)) as { schema_version: string; cves: { id: string; truncated: boolean; truncated_fields?: string[] }[] };
  const textsSchemas = schemasOf("texts");
  assert.ok(textsSchemas.some((s) => s.endsWith("texts.1.0.schema.json")), "texts.1.0.schema.json exists");
  for (const s of textsSchemas) assert.deepEqual(validate(s, textsData), [], `${textsPut.path} against ${s}`);
  const textsDeclared = join(SCHEMA_DIR, `texts.${textsData.schema_version}.schema.json`);
  const textsRoot = JSON.parse(readFileSync(textsDeclared, "utf8")) as Schema;
  assert.deepEqual(unnamedKeys(textsData, textsRoot, textsRoot, "$"), [], `${textsPut.path}: every key is named in ${textsDeclared}`);
  assert.deepEqual(
    textsData.cves.map((c) => c.id),
    ["CVE-2025-62675", "CVE-2026-20191", "CVE-2026-99997", "CVE-2026-99998", "CVE-2026-99999", "CVE-2026-107154"],
    "all 6 ingested CVEs (including hostile, augmented hostile, and truncated) appear in numeric order",
  );
  const truncRow = textsData.cves.find((c) => c.id === "CVE-2026-99997");
  assert.equal(truncRow?.truncated, true);
  assert.deepEqual(truncRow?.truncated_fields, ["description", "workarounds"]);
  assert.ok(!textOf(textsPut.body).includes("supportingMedia"), "supportingMedia excluded");

  const indexPut = [...w.puts].reverse().find((p) => p.path === "v1/index.json");
  assert.ok(indexPut, "v1/index.json was uploaded");
  if (!indexPut) return;
  const indexData = JSON.parse(textOf(indexPut.body)) as { schema_version: string; files: Record<string, unknown>[] };
  for (const s of schemasOf("index")) assert.deepEqual(validate(s, indexData), [], `v1/index.json against ${s}`);
  const indexDeclared = join(SCHEMA_DIR, `index.${indexData.schema_version}.schema.json`);
  const indexRoot = JSON.parse(readFileSync(indexDeclared, "utf8")) as Schema;
  assert.deepEqual(unnamedKeys(indexData, indexRoot, indexRoot, "$"), [], `v1/index.json: every key is named in ${indexDeclared}`);

  const sha256 = createHash("sha256").update(textsPut.body).digest("hex");
  const textsIdx = indexData.files.findIndex((f) => f.kind === "texts");
  const svIdx = indexData.files.findIndex((f) => f.kind === "safe-versions");
  assert.ok(textsIdx > svIdx && svIdx >= 0, "texts sits after safe-versions in index.json");
  assert.deepEqual(indexData.files[textsIdx], {
    kind: "texts",
    name: "texts",
    path: textsPut.path,
    sha256,
    bytes: textsPut.body.length,
  });
});

// Item 15 (rule 6, D-47 2026-12-21): an unverified_overrides row gives a listed product with no CNA entry on the CVE
// one override-only entry. The vendor file publishes it as any entry (no new field; every key named in the declared
// minor's schema), it credits no vendor-less ADP entry as a note, every safe-version train of the product is
// unparsed, and evaluate gives unverified for every version. Records are built in code.
test("U15 an override-only entry: vendor file validates and names every key, no ADP note through it, unparsed safe versions, unverified verdicts", async () => {
  const { makePublishHandlers } = await api();
  assert.equal(typeof makePublishHandlers, "function", "publish.ts exports makePublishHandlers");

  const forti = readJson("catalog/vendors/fortinet.json") as CatalogFile;
  const pattern = forti.products.find((p) => p.slug === "fortiproxy")?.version_pattern as string;
  const record = (cveId: string, product: string, adp?: unknown[]) => ({
    dataType: "CVE_RECORD",
    dataVersion: "5.1",
    cveMetadata: { cveId, state: "PUBLISHED", assignerOrgId: forti.vendor.own_filer_org_ids?.[0], assignerShortName: "fortinet", datePublished: "2025-06-10T00:00:00.000Z", dateUpdated: "2026-12-08T00:00:00.000Z" },
    containers: {
      cna: {
        descriptions: [{ lang: "en", value: "test record" }],
        affected: [{ vendor: "Fortinet", product, defaultStatus: "unaffected", versions: [{ version: "7.0.0", lessThan: "7.0.5", status: "affected", versionType: "semver" }] }],
        references: [],
      },
      ...(adp ? { adp } : {}),
    },
  });
  const w = makeWorld([forti], { overrides: [{ cve: "CVE-2025-70101", vendor: "fortinet", products: ["fortiproxy"] }] });
  // A: FortiProxy's own CNA entry, fixed in 7.0.5 (alone it makes train 7.0 clear_from). B: FortiOS only, the row
  // lists FortiProxy, and an ADP container holds an entry with no vendor.
  await w.ingest(record("CVE-2025-70100", "FortiProxy"), "2026-12-08T00:00:00Z");
  const adp = [{ providerMetadata: { orgId: "134c704f-9b21-4f2e-91b3-4a467353bcc0", shortName: "CISA-ADP" }, affected: [{ product: "Some product", defaultStatus: "affected" }] }];
  await w.ingest(record("CVE-2025-70101", "FortiOS", adp), "2026-12-08T00:00:00Z");
  w.knownTrains.set("fortiproxy", ["7.2"]);
  queueVendor(w, "fortinet");
  const handlers = makePublishHandlers?.({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0", buildSafeVersionTable: w.table });
  await w.drain(handlers as Record<string, Handler>);
  assert.deepEqual(w.jobs.filter((j) => j.status === "failed").map((j) => `${j.kind}: ${j.last_error}`), [], "no job failed");

  const last = (prefix: string) => {
    const p = [...w.puts].reverse().find((x) => x.path.startsWith(prefix));
    assert.ok(p, `a ${prefix} file was uploaded`);
    return { path: p.path, data: JSON.parse(textOf(p.body)) };
  };
  const vendor = last("v1/vendors/fortinet.");
  const b = (vendor.data.cves as { id: string; entries: Record<string, unknown>[]; adp_notes: unknown[] }[]).find((c) => c.id === "CVE-2025-70101");
  const only = { product: "fortiproxy", default_status: "unknown", platforms: [], rules: [{ kind: "unparsed", status: "unknown", parser: "u2-16:override", raw: {} }], has_unparsed: false, exact_only: false };
  assert.deepEqual(b?.entries.filter((e) => e.product === "fortiproxy"), [only], "CVE B publishes the override-only fortiproxy entry");
  for (const s of schemasOf("vendor")) assert.deepEqual(validate(s, vendor.data), [], `${vendor.path} against ${s}`);
  const declared = join(SCHEMA_DIR, `vendor.${vendor.data.schema_version}.schema.json`);
  const root = JSON.parse(readFileSync(declared, "utf8")) as Schema;
  assert.deepEqual(unnamedKeys(vendor.data, root, root, "$"), [], `every key is named in ${declared}`);
  assert.deepEqual(b?.adp_notes, [], "the vendor-less ADP entry is not a note through the override-only entry");

  const sv = last("v1/safe-versions.").data as { rows: { product: string; train: string; status: string; lowest_clear: string | null }[] };
  const proxyRows = sv.rows.filter((r) => r.product === "fortiproxy");
  assert.deepEqual(proxyRows.map((r) => r.train).sort(), ["7.0", "7.2"], "fortiproxy rows for the CVE's train and the known one");
  for (const r of proxyRows) assert.deepEqual([r.status, r.lowest_clear], ["unparsed", null], `fortiproxy ${r.train} is unparsed with no safe version`);

  const published = { vendor: "", product: "", defaultStatus: "unknown" as const, rules: only.rules as Rule[], profile: "generic" };
  // The CLI evaluates with the profile of the product's vendor, so check the generic one and the profiles the Fortinet
  // and Cisco strings would pick.
  for (const profile of ["generic", ...["Fortinet", "Cisco", "Ubiquiti"].map((v) => profileFor(v).id)]) {
    for (const v of ["7.0.2", "7.0.5", "7.4.9", "7.0", "not-a-version"]) {
      assert.equal(evaluate([{ ...published, profile }], { version: v, versionPattern: pattern }).status, "unverified", `fortiproxy ${v} under ${profile} is unverified`);
    }
  }
});
