// U3.12 expected behaviour for the data contract (spec docs/plans/2026-12-16-u3-12-spec.md section 3, tests 30-32;
// D-47): the vendor-part 1.0 and index 1.1 schemas and samples, the publisher's real part and index output against
// every 1.x schema of its kind plus a walk that fails on a key the declared minor's schema does not name, and the
// released vendor 1.0 and index 1.0 files unchanged. Written before the build (tests first).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { validate } from "../check-schemas.ts";
import { type CatalogFile, makeWorld, queueSignals, queueVendor, textOf } from "../../supabase/functions/worker/fixtures/publish-fake.ts";
import type { Handler } from "../../supabase/functions/worker/loop.ts";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const SCHEMA_DIR = join(ROOT, "schemas/v1");
const FIXTURES = join(SCHEMA_DIR, "fixtures");
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const readJson = (p: string): unknown => JSON.parse(readFileSync(join(ROOT, p), "utf8"));

function schemasOf(kind: string): string[] {
  const re = new RegExp(`^${kind}\\.1\\.\\d+\\.schema\\.json$`);
  return readdirSync(SCHEMA_DIR).filter((f) => re.test(f)).map((f) => join(SCHEMA_DIR, f));
}

// Every key path in `data` that the schema does not name in a `properties` (followed through local $ref, allOf,
// anyOf, oneOf, items and object-valued additionalProperties). A node with no `properties` names nothing to check.
function unnamedKeys(root: Obj, data: unknown): string[] {
  const out: string[] = [];
  const resolve = (s: unknown): Obj => {
    let n = isObj(s) ? s : {};
    for (let i = 0; i < 20 && typeof n.$ref === "string" && n.$ref.startsWith("#/"); i++) {
      let t: unknown = root;
      for (const part of n.$ref.slice(2).split("/")) t = isObj(t) ? t[part] : undefined;
      n = isObj(t) ? { ...t, ...Object.fromEntries(Object.entries(n).filter(([k]) => k !== "$ref")) } : {};
    }
    return n;
  };
  const branches = (n: Obj): Obj[] => {
    const all: Obj[] = [n];
    for (const k of ["allOf", "anyOf", "oneOf"]) if (Array.isArray(n[k])) for (const b of n[k] as unknown[]) all.push(...branches(resolve(b)));
    if (isObj(n.then)) all.push(...branches(resolve(n.then)));
    if (isObj(n.else)) all.push(...branches(resolve(n.else)));
    return all;
  };
  const walk = (s: unknown, d: unknown, at: string) => {
    const bs = branches(resolve(s));
    if (Array.isArray(d)) {
      for (const b of bs) if (b.items !== undefined) for (const [i, x] of d.entries()) walk(b.items, x, `${at}[${i}]`);
      return;
    }
    if (!isObj(d)) return;
    const props = new Map<string, unknown[]>();
    let named = false;
    const maps: unknown[] = [];
    for (const b of bs) {
      if (isObj(b.properties)) {
        named = true;
        for (const [k, v] of Object.entries(b.properties)) props.set(k, [...(props.get(k) ?? []), v]);
      }
      if (isObj(b.additionalProperties)) maps.push(b.additionalProperties);
    }
    for (const [k, v] of Object.entries(d)) {
      const ps = props.get(k);
      if (ps) for (const p of ps) walk(p, v, `${at}.${k}`);
      else if (maps.length > 0) for (const m of maps) walk(m, v, `${at}.${k}`);
      else if (named) out.push(`${at}.${k}`);
    }
  };
  walk(root, data, "$");
  return [...new Set(out)];
}

// The schema for the minor version a file declares.
function declaredSchema(kind: string, data: unknown): string {
  const sv = isObj(data) ? data.schema_version : undefined;
  assert.equal(typeof sv, "string", `${kind}: schema_version`);
  return join(SCHEMA_DIR, `${kind}.${sv}.schema.json`);
}

// ------------------------------------------------------------------ 30

test("U3.12-30 vendor-part.1.0 and index.1.1 schemas exist, and their samples validate", () => {
  for (const f of ["vendor-part.1.0.schema.json", "index.1.1.schema.json"]) assert.ok(existsSync(join(SCHEMA_DIR, f)), `${f} exists`);
  for (const f of ["vendor-part.1.0.json", "index.1.1.json"]) assert.ok(existsSync(join(FIXTURES, f)), `fixtures/${f} exists`);
  const part = JSON.parse(readFileSync(join(FIXTURES, "vendor-part.1.0.json"), "utf8")) as Obj;
  assert.equal(part.schema_version, "1.0");
  assert.equal(part.vendor, "fortinet");
  assert.deepEqual(part.part, { n: 1, of: 2 }, "the fortinet sample split into 2 parts, part 1");
  assert.deepEqual(Object.keys(part), ["schema_version", "vendor", "coverage", "part", "cves", "unmapped_products"]);
  for (const s of schemasOf("vendor-part")) assert.deepEqual(validate(s, part), [], `vendor-part sample against ${s}`);
  const idx = JSON.parse(readFileSync(join(FIXTURES, "index.1.1.json"), "utf8")) as { schema_version: string; files: Obj[] };
  assert.equal(idx.schema_version, "1.1");
  const parts = idx.files.filter((f) => f.kind === "vendor-part");
  assert.ok(parts.length >= 2, "the index 1.1 sample lists part entries");
  for (const f of parts) {
    assert.equal(f.vendor, "fortinet");
    assert.equal(f.parts, parts.length);
    assert.equal(f.name, `fortinet.p${f.part}`);
  }
  assert.ok(schemasOf("index").length >= 2, "index 1.0 and 1.1 schemas");
  for (const s of schemasOf("index")) assert.deepEqual(validate(s, idx), [], `index 1.1 sample against ${s}`);
});

test("U3.12-30 (-) a vendor-part sample without `part`, or with part.of 1 or part.n 0, fails the vendor-part schema", () => {
  const schema = join(SCHEMA_DIR, "vendor-part.1.0.schema.json");
  assert.ok(existsSync(schema), "vendor-part.1.0.schema.json exists");
  const part = JSON.parse(readFileSync(join(FIXTURES, "vendor-part.1.0.json"), "utf8")) as Obj;
  const { part: _p, ...noPart } = part;
  assert.notDeepEqual(validate(schema, noPart), [], "no part");
  assert.notDeepEqual(validate(schema, { ...part, part: { n: 1, of: 1 } }), [], "part.of 1");
  assert.notDeepEqual(validate(schema, { ...part, part: { n: 0, of: 2 } }), [], "part.n 0");
  assert.notDeepEqual(validate(schema, { ...part, part: { n: 1.5, of: 2 } }), [], "part.n not an integer");
});

// ------------------------------------------------------------------ 31

test("U3.12-31 the publisher's real vendor-part and index output validates against every 1.x schema and names no unknown key", async () => {
  const mod = (await import(new URL("../../supabase/functions/worker/publish.ts", import.meta.url).href)) as {
    makePublishHandlers: (deps: unknown) => Record<string, Handler>;
  };
  const catalog = ["cisco", "fortinet", "sonicwall"].map((v) => readJson(`catalog/vendors/${v}.json`)) as CatalogFile[];
  const w = makeWorld(catalog);
  for (const f of ["fortinet-CVE-2025-62675", "sonicwall-CVE-2026-107154", "cisco-CVE-2026-20191"]) {
    await w.ingest(readJson(`supabase/functions/ingest-cves/fixtures/${f}.json`), "2026-11-30T10:00:00Z");
  }
  for (const v of ["cisco", "fortinet", "sonicwall"]) queueVendor(w, v);
  queueSignals(w);
  await w.drain(mod.makePublishHandlers({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0" }));
  assert.deepEqual(w.jobs.filter((j) => j.status === "failed").map((j) => `${j.kind}: ${j.last_error}`), [], "no job failed");

  const partPuts = w.puts.filter((p) => p.path.startsWith("v1/vendor-parts/"));
  assert.equal(partPuts.length, 8, "cisco is published as 8 parts (VENDOR_PARTS)");
  const lastIndex = [...w.puts].reverse().find((p) => p.path === "v1/index.json");
  assert.ok(lastIndex, "an index was written");
  for (const [kind, put] of [...partPuts.map((p) => ["vendor-part", p] as const), ["index", lastIndex] as const]) {
    const data = JSON.parse(textOf(put.body)) as unknown;
    const schemas = schemasOf(kind);
    assert.ok(schemas.length > 0, `a ${kind} schema exists`);
    for (const s of schemas) assert.deepEqual(validate(s, data), [], `${put.path} against ${s}`);
    const declared = declaredSchema(kind, data);
    assert.ok(existsSync(declared), `${declared} exists`);
    assert.deepEqual(unnamedKeys(JSON.parse(readFileSync(declared, "utf8")) as Obj, data), [], `${put.path}: keys ${declared} does not name`);
  }
  const idx = JSON.parse(textOf(lastIndex.body)) as { files: Obj[] };
  assert.deepEqual(idx.files.filter((f) => f.kind === "vendor-part").map((f) => f.name), [1, 2, 3, 4, 5, 6, 7, 8].map((n) => `cisco.p${n}`));
});

test("U3.12-31 the walker flags a key the schema does not name (self-check)", () => {
  const schema = { type: "object", properties: { a: { type: "object", properties: { b: {} } }, list: { type: "array", items: { $ref: "#/$defs/x" } } }, $defs: { x: { type: "object", properties: { y: {} } } } };
  assert.deepEqual(unnamedKeys(schema, { a: { b: 1 }, list: [{ y: 1 }] }), []);
  assert.deepEqual(unnamedKeys(schema, { a: { b: 1, c: 2 }, list: [{ y: 1, z: 2 }], d: 3 }).sort(), ["$.a.c", "$.d", "$.list[0].z"]);
});

test("U3.12-31 the walker accepts the publisher's vendor file against the declared vendor schema (self-check on real output)", async () => {
  const mod = (await import(new URL("../../supabase/functions/worker/publish.ts", import.meta.url).href)) as {
    makePublishHandlers: (deps: unknown) => Record<string, Handler>;
  };
  const w = makeWorld([readJson("catalog/vendors/fortinet.json")] as CatalogFile[]);
  await w.ingest(readJson("supabase/functions/ingest-cves/fixtures/fortinet-CVE-2025-62675.json"), "2026-11-30T10:00:00Z");
  queueVendor(w, "fortinet");
  await w.drain(mod.makePublishHandlers({ storage: w.storage, db: w.db, now: w.now, latestCliVersion: "0.1.0" }));
  const put = w.puts.find((p) => p.path.startsWith("v1/vendors/fortinet."));
  assert.ok(put, "a fortinet vendor file was uploaded");
  const data = JSON.parse(textOf(put.body)) as unknown;
  const declared = declaredSchema("vendor", data);
  assert.deepEqual(unnamedKeys(JSON.parse(readFileSync(declared, "utf8")) as Obj, data), []);
});

// ------------------------------------------------------------------ 32

// Pinned 2026-12-16 from origin/main c714198: released files never change (check-schemas --base also enforces it in CI).
const FROZEN: Record<string, string> = {
  "vendor.1.0.schema.json": "2ea02d1bda085bc0e4070a08487c2d2b36dc2ea086c984090d10383402919230",
  "index.1.0.schema.json": "d481485c7bbdc3f8a3734a9704b0efb9bc338fd4415cd7495d042b2b56af4453",
  "fixtures/vendor.1.0.json": "a81814ba2bf82c6cee98901f0e1f40b9ca87c9a6acfe1afeeff0e8839997324f",
  "fixtures/index.1.0.json": "5da6fb133c48f2790b0db73d299b0788c530399245a92ae0d37dfab5ab947ff8",
};

test("U3.12-32 vendor.1.0 and index.1.0 schemas and samples are unchanged (regression guard)", () => {
  for (const [f, sha] of Object.entries(FROZEN)) {
    const got = createHash("sha256").update(readFileSync(join(SCHEMA_DIR, f))).digest("hex");
    assert.equal(got, sha, `${f} changed`);
  }
});
