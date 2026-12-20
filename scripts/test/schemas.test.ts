// U3.4 expected behaviour: JSON Schemas for every published file and the CLI output at schema_version 1.x (D-47).
//
// Layout these tests read:
//   schemas/v1/<kind>.1.<minor>.schema.json         one schema per kind and 1.x minor version; a released one is
//                                                   frozen (never edited), the highest minor is the newest
//   schemas/v1/fixtures/<kind>.1.<minor>[.<label>].json
//                                                   samples written by scripts/schema-samples.ts from real data run
//                                                   through the real builders; frozen like the schemas
// Kinds: index, catalog, vendor, vendor-part, signals, safe-versions, texts, cli-output.
//
// The check script, scripts/check-schemas.ts (Ajv lives in the scripts workspace only), exports:
//   validate(schemaPath: string, data: unknown): string[]   error messages; [] means valid
//   checkSchemas(schemaDir?: string): string[]             every check below over a schemas/v1 folder (default the
//                                                           repo's); one message per failure; [] means ok
// and its CLI (`npm run check-schemas -w scripts`) exits 1 when checkSchemas finds anything. ci.yml runs it.
//
// Contract (D-47, ARCHITECTURE 4): within 1.x only fields are added, and consumers ignore unknown fields and unknown
// enum values (in the verdict path the consumer turns an unknown value into unverified). So a 1.x schema allows
// unknown properties at every object level and keeps enums open (any string), types and required fields closed, and
// accepts any 1.x schema_version: output of a later 1.x must still validate against every frozen 1.x schema.
import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { SAFE_VERSION_STATUSES } from "../../packages/matcher/src/safe-versions.ts";
import { buildSamples, FIXTURES_DIR, SAMPLE_KINDS, sampleFileName, sampleText, sampleVersion } from "../schema-samples.ts";

type Obj = Record<string, unknown>;
interface Api {
  validate: (schemaPath: string, data: unknown) => string[];
  checkSchemas: (schemaDir?: string) => string[];
}

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const SCHEMA_DIR = join(ROOT, "schemas/v1");
const SCHEMA_FILE = /^([a-z][a-z-]*)\.1\.(\d+)\.schema\.json$/;
const SAMPLE_FILE = /^([a-z][a-z-]*)\.1\.(\d+)(?:\.([a-z0-9-]+))?\.json$/;

async function api(): Promise<Partial<Api>> {
  try {
    // A URL, not a literal specifier, so the typecheck passes before the script exists.
    return (await import(new URL("../check-schemas.ts", import.meta.url).href)) as Partial<Api>;
  } catch {
    return {};
  }
}

// The first assertion of every test: the check script exists. Before the build it does not, so each test fails here.
async function validator(): Promise<Api["validate"]> {
  const { validate } = await api();
  assert.equal(typeof validate, "function");
  return validate as Api["validate"];
}

const list = (dir: string): string[] => (existsSync(dir) ? readdirSync(dir).sort() : []);
function schemaFiles(kind: string): { minor: number; path: string }[] {
  return list(SCHEMA_DIR)
    .map((f) => SCHEMA_FILE.exec(f))
    .filter((m): m is RegExpExecArray => m !== null && m[1] === kind)
    .map((m) => ({ minor: Number(m[2]), path: join(SCHEMA_DIR, m[0]) }))
    .sort((a, b) => a.minor - b.minor);
}
const newestSchema = (kind: string): string | undefined => schemaFiles(kind).at(-1)?.path;
function sampleFiles(): { kind: string; file: string; path: string }[] {
  return list(FIXTURES_DIR)
    .map((f) => SAMPLE_FILE.exec(f))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => ({ kind: m[1], file: m[0], path: join(FIXTURES_DIR, m[0]) }));
}
const readSample = (file: string): Obj => JSON.parse(readFileSync(join(FIXTURES_DIR, file), "utf8")) as Obj;
const schema10 = (kind: string): string => join(SCHEMA_DIR, `${kind}.1.0.schema.json`);
const clone = <T>(x: T): T => structuredClone(x);

// Path through the sample: object keys separated by dots; at an array, the first element that holds the rest of the path.
function holds(x: unknown, segs: string[]): boolean {
  if (segs.length === 0) return true;
  if (Array.isArray(x)) return x.some((e) => holds(e, segs));
  return typeof x === "object" && x !== null && segs[0] in x && holds((x as Obj)[segs[0]], segs.slice(1));
}
function parentOf(x: unknown, segs: string[]): Obj {
  if (Array.isArray(x)) {
    const e = x.find((y) => holds(y, segs));
    assert.ok(e !== undefined, `sample has no ${segs.join(".")}`);
    return parentOf(e, segs);
  }
  assert.ok(typeof x === "object" && x !== null && segs[0] in x, `sample has no ${segs.join(".")}`);
  return segs.length === 1 ? (x as Obj) : parentOf((x as Obj)[segs[0]], segs.slice(1));
}
function withRemoved(sample: Obj, path: string): Obj {
  const c = clone(sample);
  const segs = path.split(".");
  delete parentOf(c, segs)[segs[segs.length - 1]];
  return c;
}
function withSet(sample: Obj, path: string, value: unknown): Obj {
  const c = clone(sample);
  const segs = path.split(".");
  parentOf(c, segs)[segs[segs.length - 1]] = value;
  return c;
}
// Adds an unknown key to every object in the tree.
function withUnknownEverywhere(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(withUnknownEverywhere);
  if (typeof x !== "object" || x === null) return x;
  const out: Obj = {};
  for (const [k, v] of Object.entries(x)) out[k] = withUnknownEverywhere(v);
  out.x_added_in_a_later_1_x = { note: "unknown field", n: 1 };
  return out;
}

// Required fields: what ARCHITECTURE section 4 lists for each file, plus the Rule fields types.ts requires.
// Optional on purpose: fields marked "absent when ..." (cvss_cna, cvss_adp, the single CVSS set, kev, epss, ssvc and
// each SSVC field, which may be "not assessed"), version_hint, generated_at outside index and CLI output, and in CLI
// output catalog_reason and issue_url (written only where they apply). Client and device are required there: agent
// mode (D-66) swaps names for aliases, the keys stay.
const REQUIRED: Record<string, { sample: string; paths: string[] }> = {
  index: {
    sample: "index.1.0.json",
    paths: [
      "schema_version",
      "generated_at",
      "seq",
      "rules_format",
      "latest_cli_version",
      "coverage",
      "coverage.since",
      "coverage.plus_kev",
      "status",
      "status.last_ingest_at",
      "status.ingest_lag_minutes",
      "attribution",
      "files",
      "files.kind",
      "files.name",
      "files.path",
      "files.sha256",
      "files.bytes",
    ],
  },
  catalog: {
    sample: "catalog.1.0.json",
    paths: [
      "schema_version",
      "coverage",
      "vendors",
      "vendors.slug",
      "vendors.name",
      "vendors.profile",
      "vendors.products",
      "vendors.products.slug",
      "vendors.products.name",
      "vendors.products.version_pattern",
      "vendors.products.platforms",
      "vendors.products.aliases",
      "vendors.products.aliases.vendor",
      "vendors.products.aliases.product",
      "vendors.out_of_scope",
      "vendors.out_of_scope.vendor",
      "vendors.out_of_scope.product",
      "vendors.out_of_scope.reason",
    ],
  },
  vendor: {
    sample: "vendor.1.0.json",
    paths: [
      "schema_version",
      "coverage",
      "vendor",
      "cves",
      "unmapped_products",
      "cves.id",
      "cves.state",
      "cves.title",
      "cves.published_at",
      "cves.updated_at",
      "cves.filed_by",
      "cves.filed_by_vendor",
      "cves.references",
      "cves.references.url",
      "cves.entries",
      "cves.adp_notes",
      "cves.entries.product",
      "cves.entries.default_status",
      "cves.entries.platforms",
      "cves.entries.rules",
      "cves.entries.has_unparsed",
      "cves.entries.exact_only",
      "cves.entries.rules.kind",
      "cves.entries.rules.status",
      "cves.entries.rules.parser",
      "cves.entries.rules.raw",
    ],
  },
  signals: {
    sample: "signals.1.0.json",
    paths: [
      "schema_version",
      "coverage",
      "cves",
      "cves.id",
      "cves.kev.date_added",
      "cves.kev.due_date",
      "cves.kev.ransomware",
      "cves.epss.score",
      "cves.epss.percentile",
      "cves.epss.date",
    ],
  },
  "safe-versions": {
    sample: "safe-versions.1.0.json",
    paths: [
      "schema_version",
      "coverage",
      "rows",
      "rows.product",
      "rows.train",
      "rows.lowest_clear",
      "rows.lowest_clear_kind",
      "rows.status",
      "rows.cves",
      "rows.not_listed",
      "rows.as_of",
      "rows.coverage",
      "rows.coverage.since",
      "rows.coverage.plus_kev",
    ],
  },
  "cli-output": {
    sample: "cli-output.1.0.json",
    paths: [
      "schema_version",
      "generated_at",
      "cli_version",
      "rules_format",
      "data",
      "data.seq",
      "data.age_minutes",
      "coverage",
      "attribution",
      "devices",
      "devices.vendor",
      "devices.product",
      "devices.version",
      "rows.vendor",
      "rows.product",
      "rows.version",
      "rows.fix.kind",
      "rows.fix.version",
      "devices.counts",
      "devices.counts.affected",
      "devices.counts.unverified",
      "devices.counts.not_affected",
      "devices.counts.not_listed",
      "rows",
      "rows.cve",
      "input_rows",
      "input_rows.line",
      "input_rows.verdict",
      "input_rows.reason",
      "rows.verdict",
      "rows.reason",
      "rows.note",
      "rows.fix",
      "rows.priority",
      "rows.priority_reasons",
      "rows.change",
      "rows.first_seen",
      "rows.acknowledged_at",
      "rows.ack_note",
      // r6: every field the writer always writes is required (the optional ones are catalog_reason and issue_url).
      "client",
      "warnings",
      "data.generated_at",
      "data.last_ingest_at",
      "devices.line",
      "devices.client",
      "devices.device",
      "devices.model",
      "devices.status",
      "devices.code",
      "devices.reason",
      "rows.line",
      "rows.client",
      "rows.device",
      "rows.model",
      "rows.code",
      "rows.fix_text",
      "rows.priority_label",
      "input_rows.code",
      "input_rows.client",
      "input_rows.device",
      "input_rows.vendor",
      "input_rows.product",
      "input_rows.version",
      "input_rows.model",
    ],
  },
};

test("every file kind has a 1.0 schema, and every schema kind has a sample", async () => {
  for (const kind of SAMPLE_KINDS) assert.equal(existsSync(schema10(kind)), true, `missing ${schema10(kind)}`);
  const sampled = new Set(sampleFiles().map((s) => s.kind));
  for (const f of list(SCHEMA_DIR)) {
    const m = SCHEMA_FILE.exec(f);
    if (!m) continue;
    assert.ok(sampled.has(m[1]), `${f} has no sample in schemas/v1/fixtures`);
    const s = JSON.parse(readFileSync(join(SCHEMA_DIR, f), "utf8")) as Obj;
    assert.equal(typeof s.$schema, "string", `${f} declares no $schema dialect`);
  }
});

test("the check script exports validate and checkSchemas", async () => {
  const m = await api();
  assert.equal(typeof m.validate, "function");
  assert.equal(typeof m.checkSchemas, "function");
});

for (const s of sampleFiles()) {
  test(`${s.file} validates against the 1.0 ${s.kind} schema`, async () => {
    const validate = await validator();
    const errors = validate(schema10(s.kind), readSample(s.file));
    assert.equal(errors.length, 0, errors.join("; "));
  });
}

for (const [kind, { sample, paths }] of Object.entries(REQUIRED)) {
  test(`${kind}: the sample validates, and with any required field removed it fails`, async () => {
    const validate = await validator();
    const full = readSample(sample);
    assert.equal(validate(schema10(kind), full).length, 0, `${sample} itself does not validate`);
    for (const path of paths) {
      assert.notEqual(validate(schema10(kind), withRemoved(full, path)).length, 0, `${kind} with ${path} removed still validates`);
    }
  });
}

test("unknown fields are allowed at every object level (D-47: consumers ignore them)", async () => {
  const validate = await validator();
  for (const s of sampleFiles()) {
    const errors = validate(schema10(s.kind), withUnknownEverywhere(readSample(s.file)));
    assert.equal(errors.length, 0, `${s.file}: ${errors.join("; ")}`);
  }
});

test("enums are open: an unknown enum value validates; a wrong type still fails", async () => {
  const validate = await validator();
  const unknownValues: [string, string, string][] = [
    ["vendor", "vendor.1.0.json", "cves.state"],
    ["vendor", "vendor.1.0.json", "cves.entries.default_status"],
    ["vendor", "vendor.1.0.json", "cves.entries.rules.kind"],
    ["vendor", "vendor.1.0.json", "cves.entries.rules.status"],
    ["safe-versions", "safe-versions.1.0.json", "rows.status"],
    ["safe-versions", "safe-versions.1.0.json", "rows.lowest_clear_kind"],
    ["index", "index.1.0.json", "files.kind"],
    ["signals", "signals.1.0.json", "cves.ssvc.exploitation"],
    ["cli-output", "cli-output.1.0.json", "rows.verdict"],
    ["cli-output", "cli-output.1.0.json", "rows.priority"],
    ["cli-output", "cli-output.1.0.json", "rows.change"],
  ];
  for (const [kind, sample, path] of unknownValues) {
    const errors = validate(schema10(kind), withSet(readSample(sample), path, "added_in_a_later_1_x"));
    assert.equal(errors.length, 0, `${kind} ${path} = unknown value: ${errors.join("; ")}`);
  }
  const wrongTypes: [string, string, string, unknown][] = [
    ["vendor", "vendor.1.0.json", "cves.entries.rules.kind", 5],
    ["vendor", "vendor.1.0.json", "cves.entries.rules", "not a list"],
    ["index", "index.1.0.json", "files.bytes", "1589"],
    ["index", "index.1.0.json", "seq", "1"],
    ["safe-versions", "safe-versions.1.0.json", "rows.cves", "7"],
    ["cli-output", "cli-output.1.0.json", "rows.priority_reasons", "track"],
  ];
  for (const [kind, sample, path, value] of wrongTypes) {
    assert.notEqual(validate(schema10(kind), withSet(readSample(sample), path, value)).length, 0, `${kind} ${path} = ${JSON.stringify(value)} validates`);
  }
});

test("1.0 schemas accept any 1.x schema_version and refuse any other", async () => {
  const validate = await validator();
  for (const s of sampleFiles()) {
    const sample = readSample(s.file);
    assert.equal(validate(schema10(s.kind), { ...sample, schema_version: "1.7" }).length, 0, `${s.file} at 1.7`);
    for (const bad of ["2.0", "1", "1.0.0", 1, null]) {
      assert.notEqual(validate(schema10(s.kind), { ...sample, schema_version: bad }).length, 0, `${s.file} at ${JSON.stringify(bad)}`);
    }
  }
});

test("vendor: cvss_cna and cvss_adp are optional, but when present hold score, version and vector", async () => {
  const validate = await validator();
  const fortinet = readSample("vendor.1.0.json");
  const sonicwall = readSample("vendor.1.0.sonicwall.json");
  // The real samples carry each object at least once.
  assert.ok((fortinet.cves as Obj[]).some((c) => "cvss_cna" in c), "vendor.1.0.json has no cvss_cna");
  assert.ok((sonicwall.cves as Obj[]).some((c) => "cvss_adp" in c), "vendor.1.0.sonicwall.json has no cvss_adp");
  for (const sample of [fortinet, sonicwall]) {
    assert.equal(validate(schema10("vendor"), sample).length, 0);
    // (+) neither object on any CVE
    const neither = clone(sample);
    for (const c of neither.cves as Obj[]) {
      delete c.cvss_cna;
      delete c.cvss_adp;
    }
    assert.equal(validate(schema10("vendor"), neither).length, 0, "a vendor file with no cvss_* object fails");
  }
  // (-) present but empty, or missing one of its fields
  for (const [sample, key] of [
    [fortinet, "cvss_cna"],
    [sonicwall, "cvss_adp"],
  ] as const) {
    const path = `cves.${key}`;
    assert.notEqual(validate(schema10("vendor"), withSet(sample, path, {})).length, 0, `${key} {} validates`);
    for (const field of ["score", "version", "vector"]) {
      assert.notEqual(validate(schema10("vendor"), withRemoved(sample, `${path}.${field}`)).length, 0, `${key} without ${field} validates`);
    }
  }
});

test("vendor: a withdrawn CVE (state withdrawn, no title, no entries) validates", async () => {
  const validate = await validator();
  const sample = readSample("vendor.1.0.json");
  const c = (sample.cves as Obj[])[0];
  for (const k of Object.keys(c)) if (k.startsWith("cvss")) delete c[k];
  Object.assign(c, { state: "withdrawn", withdrawn_at: "2026-11-30T00:00:00.000Z", title: null, references: [], entries: [], adp_notes: [] });
  const errors = validate(schema10("vendor"), sample);
  assert.equal(errors.length, 0, errors.join("; "));
});

test("safe-versions: every builder status validates as a row status, including pattern_not_set", async () => {
  const validate = await validator();
  const sample = readSample("safe-versions.1.0.json");
  assert.ok(SAFE_VERSION_STATUSES.includes("pattern_not_set"));
  assert.ok((sample.rows as Obj[]).some((r) => r.status === "pattern_not_set"), "sample has no pattern_not_set row");
  for (const status of SAFE_VERSION_STATUSES) {
    const errors = validate(schema10("safe-versions"), withSet(sample, "rows.status", status));
    assert.equal(errors.length, 0, `${status}: ${errors.join("; ")}`);
  }
});

test("two-way (new to frozen): freshly built output validates against every frozen 1.x schema", async () => {
  const validate = await validator();
  for (const s of await buildSamples()) {
    const frozen = schemaFiles(s.kind);
    assert.ok(frozen.length > 0, `no 1.x schema for ${s.kind}`);
    for (const f of frozen) {
      const errors = validate(f.path, s.data);
      assert.equal(errors.length, 0, `new ${s.kind} output against ${f.path}: ${errors.join("; ")}`);
    }
    // Not compared with the committed file: that is frozen, and live catalog data must not turn this red (review r1 M1).
    assert.ok(existsSync(join(FIXTURES_DIR, sampleFileName(s, sampleVersion(s)))), `no committed sample for ${s.kind} ${sampleVersion(s)}`);
  }
});

test("rows and devices in CLI output name vendor, product and version; fix names kind and version", async () => {
  const validate = await validator();
  const sample = readSample("cli-output.1.0.json");
  for (const f of ["vendor", "product", "version"]) {
    assert.notEqual(validate(schema10("cli-output"), withRemoved(sample, `rows.${f}`)).length, 0, `row without ${f} validates`);
    assert.notEqual(validate(schema10("cli-output"), withRemoved(sample, `devices.${f}`)).length, 0, `device without ${f} validates`);
  }
  assert.notEqual(validate(schema10("cli-output"), withSet(sample, "rows.fix", {})).length, 0, "fix {} validates");
  assert.equal(validate(schema10("cli-output"), withSet(sample, "rows.fix", null)).length, 0, "fix null fails");
  assert.notEqual(validate(schema10("cli-output"), withSet(sample, "rules_format", "1")).length, 0, "non-semver rules_format validates");
  assert.notEqual(validate(schema10("index"), withSet(readSample("index.1.0.json"), "rules_format", "v1")).length, 0, "non-semver index rules_format validates");
});

test("signals SSVC fields may be null; vendor entries need a product string; unmapped_products items are typed", async () => {
  const validate = await validator();
  const signals = readSample("signals.1.0.json");
  for (const f of ["exploitation", "automatable", "technical_impact"]) {
    assert.equal(validate(schema10("signals"), withSet(signals, `cves.ssvc.${f}`, null)).length, 0, `ssvc.${f} null fails`);
    assert.notEqual(validate(schema10("signals"), withSet(signals, `cves.ssvc.${f}`, 5)).length, 0, `ssvc.${f} 5 validates`);
  }
  // KEV ransomware is null when not given or unreadable (migration 0010: a new row gets null); a string is wrong.
  assert.equal(validate(schema10("signals"), withSet(signals, "cves.kev.ransomware", null)).length, 0, "kev.ransomware null fails");
  assert.notEqual(validate(schema10("signals"), withSet(signals, "cves.kev.ransomware", "yes")).length, 0, "kev.ransomware string validates");
  assert.notEqual(validate(schema10("signals"), withRemoved(signals, "cves.kev.ransomware")).length, 0, "kev without ransomware validates");
  const vendor = readSample("vendor.1.0.json");
  assert.notEqual(validate(schema10("vendor"), withSet(vendor, "cves.entries.product", null)).length, 0, "entry product null validates");
  assert.notEqual(validate(schema10("vendor"), withSet(vendor, "unmapped_products", [5])).length, 0, "unmapped_products [5] validates");
  assert.equal(validate(schema10("vendor"), withSet(vendor, "unmapped_products", [{ product_raw: "x", cves: ["CVE-2025-1"] }])).length, 0);
  // Freshly built vendor samples never emit a null product (review r1 S1).
  for (const s of await buildSamples()) {
    if (s.kind !== "vendor") continue;
    for (const c of s.data.cves as Obj[]) for (const e of c.entries as Obj[]) assert.equal(typeof e.product, "string");
  }
});

test("data-file samples carry no generated_at, so their hash tracks content only", () => {
  for (const f of ["catalog", "vendor", "vendor.1.0.sonicwall", "vendor-part", "signals", "safe-versions"]) {
    const name = f.includes(".") ? `${f}.json` : `${f}.1.0.json`;
    assert.ok(!("generated_at" in readSample(name)), `${name} has generated_at`);
  }
});

test("checkSchemas reports a misnamed schema or sample instead of skipping it", async () => {
  const { checkSchemas } = await api();
  const check = checkSchemas as Api["checkSchemas"];
  withCopy((dir) => {
    copyFileSync(join(dir, "fixtures", "vendor.1.0.json"), join(dir, "fixtures", "vendor.1.0.Fortinet.json"));
    assert.notEqual(check(dir).length, 0, "misnamed sample passes");
  });
  withCopy((dir) => {
    // A minor no real schema has: on a case-insensitive file system vendor.1.1.schema.JSON would overwrite vendor 1.1.
    copyFileSync(join(dir, "vendor.1.0.schema.json"), join(dir, "vendor.1.99.schema.JSON"));
    assert.notEqual(check(dir).length, 0, "misnamed schema passes");
  });
});

test("two-way (frozen to new): every frozen 1.x sample validates against the newest schema of its kind", async () => {
  const validate = await validator();
  const samples = sampleFiles();
  assert.ok(samples.length >= SAMPLE_KINDS.length);
  for (const s of samples) {
    const newest = newestSchema(s.kind);
    assert.ok(newest, `no schema for ${s.kind}`);
    const errors = validate(newest, readSample(s.file));
    assert.equal(errors.length, 0, `${s.file} against ${newest}: ${errors.join("; ")}`);
  }
});

// A flat copy of schemas/v1 (schemas and fixtures) in a temp folder, removed file by file afterwards.
function withCopy(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "u3-4-schemas-"));
  const fixtures = join(dir, "fixtures");
  mkdirSync(fixtures);
  try {
    for (const f of list(SCHEMA_DIR)) if (f.endsWith(".json")) copyFileSync(join(SCHEMA_DIR, f), join(dir, f));
    for (const f of list(FIXTURES_DIR)) if (f.endsWith(".json")) copyFileSync(join(FIXTURES_DIR, f), join(fixtures, f));
    fn(dir);
  } finally {
    for (const f of list(fixtures)) unlinkSync(join(fixtures, f));
    rmdirSync(fixtures);
    for (const f of list(dir)) unlinkSync(join(dir, f));
    rmdirSync(dir);
  }
}

test("checkSchemas passes on the repo and fails on a broken sample or a sample with no schema", async () => {
  const { checkSchemas } = await api();
  assert.equal(typeof checkSchemas, "function");
  const check = checkSchemas as Api["checkSchemas"];
  assert.deepEqual(check(), []);
  withCopy((dir) => {
    assert.deepEqual(check(dir), []);
    const broken = withRemoved(readSample("vendor.1.0.json"), "cves.entries.rules.kind");
    writeFileSync(join(dir, "fixtures", "vendor.1.0.json"), sampleText(broken));
    assert.notEqual(check(dir).length, 0, "a sample with a rule kind removed passes");
  });
  withCopy((dir) => {
    unlinkSync(join(dir, "signals.1.0.schema.json"));
    assert.notEqual(check(dir).length, 0, "a signals sample with no signals schema passes");
  });
});

test("CLI output carries device-level and input-row unverified items (review r2 M1)", async () => {
  const validate = await validator();
  const sample = readSample("cli-output.1.0.json");
  assert.ok(Array.isArray(sample.input_rows) && sample.input_rows.length > 0, "sample has no input_rows");
  assert.notEqual(validate(schema10("cli-output"), withRemoved(sample, "input_rows")).length, 0, "no input_rows validates");
  // A whole-device verdict: cve null, with a reason.
  const deviceRow = withSet(sample, "rows.cve", null);
  assert.equal(validate(schema10("cli-output"), withSet(deviceRow, "rows.reason", "product name not yet mapped: X")).length, 0);
  assert.notEqual(validate(schema10("cli-output"), withSet(sample, "rows.cve", "not-a-cve")).length, 0, "bad cve validates");
  // An input row whose cells could not be mapped still writes every field (null where unmapped), r6.
  const full = { line: 3, code: null, client: null, device: null, vendor: null, product: null, version: null, model: null, verdict: "unverified", reason: "wrong number of cells" };
  const bare = withSet(sample, "input_rows", [full]);
  assert.equal(validate(schema10("cli-output"), bare).length, 0);
  for (const f of Object.keys(full)) {
    const broken = withSet(sample, "input_rows", [Object.fromEntries(Object.entries(full).filter(([k]) => k !== f))]);
    assert.notEqual(validate(schema10("cli-output"), broken).length, 0, `input row without ${f} validates`);
  }
});

test("references accept only http and https URLs; an ADP note needs its fields; data files declare no generated_at (review r2 S2, N1, N3)", async () => {
  const validate = await validator();
  const vendor = readSample("vendor.1.0.json");
  for (const url of ["javascript:alert(1)", "ftp://example.com/x", "//example.com", "https://"]) {
    assert.notEqual(validate(schema10("vendor"), withSet(vendor, "cves.references.url", url)).length, 0, `${url} validates`);
  }
  for (const url of ["http://example.com/a", "HTTPS://Example.com/a"]) {
    assert.equal(validate(schema10("vendor"), withSet(vendor, "cves.references.url", url)).length, 0, `${url} fails`);
  }
  const note = { container: "CISA-ADP", vendor_raw: "V", product_raw: "P", default_status: "unknown", rules: [] };
  assert.equal(validate(schema10("vendor"), withSet(vendor, "cves.adp_notes", [note])).length, 0);
  assert.notEqual(validate(schema10("vendor"), withSet(vendor, "cves.adp_notes", [{}])).length, 0, "{} adp note validates");
  for (const kind of ["catalog", "vendor", "vendor-part", "signals", "safe-versions"]) {
    const schema = JSON.parse(readFileSync(schema10(kind), "utf8")) as { properties: Obj };
    assert.ok(!("generated_at" in schema.properties), `${kind} schema declares generated_at`);
  }
});

test("frozenViolations flags a modified or deleted file of a released kind and passes additions", async () => {
  const { frozenViolations } = (await api()) as { frozenViolations?: (s: string, released: string[]) => string[] };
  assert.equal(typeof frozenViolations, "function");
  const f = frozenViolations as (s: string, released: string[]) => string[];
  const all = ["vendor", "cli-output", "index"];
  assert.equal(f("A\tschemas/v1/vendor.1.1.schema.json\nA\tschemas/v1/fixtures/vendor.1.1.json\nM\tschemas/v1/README.md\nM\tscripts/check-schemas.ts\n", all).length, 0);
  assert.equal(f("M\tschemas/v1/vendor.1.0.schema.json\n", all).length, 1);
  assert.equal(f("D\tschemas/v1/fixtures/vendor.1.0.sonicwall.json\n", all).length, 1);
  assert.equal(f("M\tschemas/v1/fixtures/cli-output.1.0.json\nM\tschemas/v1/index.1.2.schema.json\n", all).length, 2);
  // A kind not yet released (no publisher has written it) may still be corrected; the freeze starts at its first publish.
  assert.equal(f("M\tschemas/v1/signals.1.0.schema.json\nM\tschemas/v1/fixtures/signals.1.0.json\n", all).length, 0);
  assert.equal(f("M\tschemas/v1/vendor.1.0.schema.json\n", []).length, 0);
});

test("frozenViolations also uses the released list at the base, so a PR cannot unfreeze a kind (review r4 S1)", async () => {
  const { frozenViolations } = (await api()) as { frozenViolations?: (s: string, head: string[], base?: string[]) => string[] };
  const f = frozenViolations as (s: string, head: string[], base?: string[]) => string[];
  // Released at the base, line dropped at HEAD, frozen schema edited in the same change: flagged.
  assert.ok(f("M\tschemas/v1/released.txt\nM\tschemas/v1/vendor.1.0.schema.json\n", [], ["vendor"]).length >= 1);
  // Dropping the line alone is flagged too.
  assert.equal(f("M\tschemas/v1/released.txt\n", [], ["vendor"]).length, 1);
  // Adding a kind passes, and a kind still listed at HEAD is unchanged.
  assert.equal(f("M\tschemas/v1/released.txt\n", ["vendor"], []).length, 0);
  assert.equal(f("M\tschemas/v1/vendor.1.0.schema.json\n", ["vendor"], ["vendor"]).length, 1);
});

test("parseReleased reads kinds and missingAtBase tells an absent file from a real git failure (review r5 N3)", async () => {
  const { parseReleased, missingAtBase } = (await api()) as {
    parseReleased?: (t: string) => string[];
    missingAtBase?: (stderr: string) => boolean;
  };
  assert.equal(typeof parseReleased, "function");
  assert.equal(typeof missingAtBase, "function");
  assert.deepEqual((parseReleased as (t: string) => string[])("# c\nvendor # x\n\n  index  \n"), ["vendor", "index"]);
  const m = missingAtBase as (s: string) => boolean;
  assert.equal(m("fatal: path 'schemas/v1/released.txt' does not exist in 'abc'"), true);
  assert.equal(m("fatal: path 'schemas/v1/released.txt' exists on disk, but not in 'abc'"), true);
  assert.equal(m("fatal: bad object abc"), false);
  assert.equal(m(""), false);
});

test("the cli-output sample lists every affected or unverified device row its counts name (review r4 N1)", () => {
  const s = readSample("cli-output.1.0.json") as { devices: { counts: Obj }[]; rows: unknown[] };
  const n = s.devices.reduce((a, d) => a + (d.counts.affected as number) + (d.counts.unverified as number), 0);
  assert.equal(s.rows.length, n);
});

test("released.txt lists released kinds, none yet, each a known kind", () => {
  const text = readFileSync(join(SCHEMA_DIR, "released.txt"), "utf8");
  const kinds = text.split("\n").map((l) => l.replace(/#.*/, "").trim()).filter(Boolean);
  for (const k of kinds) assert.ok(SAMPLE_KINDS.includes(k as never), `released.txt names unknown kind ${k}`);
});

// U3.9 expected behaviour: catalog 1.1 adds the end-of-life fields (D-67, D-69, F-07). A product may carry trains[]
// rows { train, eol_date | null, status, source_url | null, as_of } and an upgrade_url; a vendor may carry hosts[] and
// a hardware_eol_url. All are optional, so 1.0 output still validates against 1.1; 1.0 is frozen and not edited, and
// as 1.0 allows unknown fields the 1.1 sample still validates against it. The lint (check-catalog, P4) decides the
// values (https, host allowlist, dates, the "*" row); the schema fixes types and the row's required keys.
const CATALOG_11 = join(SCHEMA_DIR, "catalog.1.1.schema.json");
const CATALOG_11_SAMPLE = "catalog.1.1.json";
const AS_OF = "2026-12-11";
const FULL_ROW = { train: "7.4", eol_date: "2027-11-30", status: "supported", source_url: "https://support.example.com/lifecycle", as_of: AS_OF };
const STAR_ROW = { train: "*", eol_date: null, status: "unknown", source_url: null, as_of: AS_OF };
const HOSTS = { hosts: ["support.example.com", "docs.example.com"], hardware_eol_url: "https://support.example.com/hardware" };

// The first assertion of every U3.9 test: the 1.1 schema exists. Before the build it does not.
function catalog11(): string {
  assert.ok(existsSync(CATALOG_11), "schemas/v1/catalog.1.1.schema.json is missing");
  return CATALOG_11;
}

// The frozen 1.0 catalog sample at 1.1, with the first vendor and its first product extended.
function catalogWith(product: Obj, vendor: Obj = {}): Obj {
  const c = clone(readSample("catalog.1.0.json")) as { schema_version: string; vendors: Obj[] };
  c.schema_version = "1.1";
  const v = { ...c.vendors[0], ...vendor };
  const products = clone(v.products as Obj[]);
  products[0] = { ...products[0], ...product };
  c.vendors[0] = { ...v, products };
  return c as unknown as Obj;
}

test("catalog 1.1 (U3.9): the schema exists, and its sample is at 1.1 with a full row, a \"*\" row, upgrade_url, hosts and hardware_eol_url", () => {
  catalog11();
  assert.ok(existsSync(join(FIXTURES_DIR, CATALOG_11_SAMPLE)), `schemas/v1/fixtures/${CATALOG_11_SAMPLE} is missing`);
  const s = readSample(CATALOG_11_SAMPLE) as { schema_version: string; vendors: { hosts?: unknown; hardware_eol_url?: unknown; products: Obj[] }[] };
  assert.equal(s.schema_version, "1.1");
  const products = s.vendors.flatMap((v) => v.products);
  const rows = products.flatMap((p) => (Array.isArray(p.trains) ? (p.trains as Obj[]) : []));
  assert.ok(rows.some((r) => r.train === "*" && r.source_url === null), "no product-level unknown row");
  assert.ok(rows.some((r) => r.train !== "*" && ["train", "eol_date", "status", "source_url", "as_of"].every((k) => k in r)), "no full train row");
  assert.ok(products.some((p) => typeof p.upgrade_url === "string"), "no upgrade_url");
  assert.ok(s.vendors.some((v) => Array.isArray(v.hosts) && typeof v.hardware_eol_url === "string"), "no vendor hosts and hardware_eol_url");
});

test("catalog 1.1 (U3.9): a full train row, an eol_date null row and a \"*\" unknown row with source_url null validate", async () => {
  const s11 = catalog11();
  const validate = await validator();
  const ok = (data: Obj, label: string) => assert.deepEqual(validate(s11, data), [], label);
  ok(catalogWith({ trains: [FULL_ROW], upgrade_url: "https://docs.example.com/upgrade" }, HOSTS), "full row");
  ok(catalogWith({ trains: [{ ...FULL_ROW, eol_date: null, status: "end_of_life" }] }), "eol_date null");
  ok(catalogWith({ trains: [STAR_ROW] }), '"*" row');
  ok(catalogWith({ trains: [] }), "empty trains");
  ok(catalogWith({ upgrade_url: null }, { hosts: [], hardware_eol_url: null }), "null links and empty hosts");
  ok(catalogWith({ trains: null }, { hosts: null }), "null trains and hosts, as the database stores them when not recorded");
});

test("catalog 1.1 (U3.9): every train-row key is required, types are closed, status is an open enum and unknown keys pass", async () => {
  const s11 = catalog11();
  const validate = await validator();
  for (const k of Object.keys(FULL_ROW)) {
    const row: Obj = { ...FULL_ROW };
    delete row[k];
    assert.notEqual(validate(s11, catalogWith({ trains: [row] })).length, 0, `a row without ${k} validates`);
  }
  const bad: [string, Obj, Obj?][] = [
    ["trains an object", { trains: {} }],
    ["a row that is a string", { trains: ["7.4"] }],
    ["train a number", { trains: [{ ...FULL_ROW, train: 7.4 }] }],
    ["eol_date a number", { trains: [{ ...FULL_ROW, eol_date: 2027 }] }],
    ["status null", { trains: [{ ...FULL_ROW, status: null }] }],
    ["source_url a number", { trains: [{ ...FULL_ROW, source_url: 1 }] }],
    ["as_of null", { trains: [{ ...FULL_ROW, as_of: null }] }],
    ["upgrade_url a number", { upgrade_url: 3 }],
    ["hosts a string", {}, { hosts: "support.example.com" }],
    ["a hosts entry a number", {}, { hosts: [3] }],
    ["hardware_eol_url a number", {}, { hardware_eol_url: 3 }],
  ];
  for (const [label, product, vendor] of bad) {
    assert.notEqual(validate(s11, catalogWith(product, vendor)).length, 0, `${label} validates`);
  }
  assert.deepEqual(validate(s11, catalogWith({ trains: [{ ...FULL_ROW, status: "extended_support" }] })), [], "an unknown status fails");
  assert.deepEqual(validate(s11, catalogWith({ trains: [{ ...FULL_ROW, second_date: "2028-01-01" }] })), [], "an unknown row key fails");
});

test("catalog 1.1 two-way (U3.9): the frozen 1.0 sample validates against 1.1, and the 1.1 sample against the frozen 1.0", async () => {
  const s11 = catalog11();
  const validate = await validator();
  assert.deepEqual(validate(s11, readSample("catalog.1.0.json")), [], "catalog.1.0.json against 1.1");
  assert.ok(existsSync(join(FIXTURES_DIR, CATALOG_11_SAMPLE)), `schemas/v1/fixtures/${CATALOG_11_SAMPLE} is missing`);
  assert.deepEqual(validate(schema10("catalog"), readSample(CATALOG_11_SAMPLE)), [], "catalog.1.1.json against 1.0");
  assert.deepEqual(validate(s11, readSample(CATALOG_11_SAMPLE)), [], "catalog.1.1.json against 1.1");
});

// Vendor 1.1 (nit #169 U4.18 r1 mapping-L3): a CVE may carry `cvss_cna_invalid` / `cvss_adp_invalid` (boolean),
// true when that container has CVSS the publisher could not publish. Optional, so 1.0 output validates against 1.1;
// 1.0 is frozen and allows unknown fields, so the 1.1 sample validates against it.
const VENDOR_11 = join(SCHEMA_DIR, "vendor.1.1.schema.json");
const VENDOR_11_SAMPLE = "vendor.1.1.json";

function vendorWith(cve: Obj): Obj {
  const v = clone(readSample("vendor.1.0.json")) as { schema_version: string; cves: Obj[] };
  v.schema_version = "1.1";
  v.cves[0] = { ...v.cves[0], ...cve };
  return v as unknown as Obj;
}

test("vendor 1.1: the schema exists, its sample is at 1.1 with a flagged CVE, and the flags are booleans", async () => {
  assert.ok(existsSync(VENDOR_11), "schemas/v1/vendor.1.1.schema.json is missing");
  const validate = await validator();
  assert.ok(existsSync(join(FIXTURES_DIR, VENDOR_11_SAMPLE)), `schemas/v1/fixtures/${VENDOR_11_SAMPLE} is missing`);
  const s = readSample(VENDOR_11_SAMPLE) as { schema_version: string; cves: Obj[] };
  assert.equal(s.schema_version, "1.1");
  assert.ok(s.cves.some((c) => c.cvss_cna_invalid === true && !("cvss_cna" in c)), "no CVE with cvss_cna_invalid and no cvss_cna");
  for (const k of ["cvss_cna_invalid", "cvss_adp_invalid"]) {
    assert.deepEqual(validate(VENDOR_11, vendorWith({ [k]: true })), [], `${k} true`);
    for (const bad of ["true", 1, null]) assert.notEqual(validate(VENDOR_11, vendorWith({ [k]: bad })).length, 0, `${k} ${JSON.stringify(bad)} validates`);
  }
});

test("vendor 1.1 two-way: the frozen 1.0 samples validate against 1.1, and the 1.1 sample against the frozen 1.0", async () => {
  assert.ok(existsSync(VENDOR_11), "schemas/v1/vendor.1.1.schema.json is missing");
  const validate = await validator();
  for (const f of ["vendor.1.0.json", "vendor.1.0.sonicwall.json"]) assert.deepEqual(validate(VENDOR_11, readSample(f)), [], `${f} against 1.1`);
  assert.deepEqual(validate(schema10("vendor"), readSample(VENDOR_11_SAMPLE)), [], "vendor.1.1.json against 1.0");
  assert.deepEqual(validate(VENDOR_11, readSample(VENDOR_11_SAMPLE)), [], "vendor.1.1.json against 1.1");
});

test("Ajv is a dependency of the scripts workspace only, and CI runs the schema check", async () => {
  const pkg = (p: string): Obj => JSON.parse(readFileSync(join(ROOT, p), "utf8")) as Obj;
  const deps = (p: string): string[] => Object.keys({ ...(pkg(p).dependencies as Obj), ...(pkg(p).devDependencies as Obj) });
  assert.equal(deps("scripts/package.json").includes("ajv"), true);
  assert.equal(typeof (pkg("scripts/package.json").scripts as Obj)["check-schemas"], "string");
  for (const p of ["package.json", "packages/matcher/package.json", "packages/display/package.json"]) {
    assert.ok(!deps(p).some((d) => d.startsWith("ajv")), `${p} depends on Ajv`);
  }
  assert.match(readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8"), /check-schemas/);
});

const CLI_OUTPUT_11 = join(SCHEMA_DIR, "cli-output.1.1.schema.json");

test("cli-output 1.1 adds optional row condition and upgrade_url (U4.14, D-69)", async () => {
  assert.ok(existsSync(CLI_OUTPUT_11), "schemas/v1/cli-output.1.1.schema.json is missing");
  const validate = await validator();
  const sample = readSample("cli-output.1.0.json");
  assert.deepEqual(validate(CLI_OUTPUT_11, sample), [], "1.0 sample against 1.1");
  // The keys are new, so set them on the first row directly (withSet needs the key to exist).
  const rowsWith = (extra: Obj): Obj => {
    const c = clone(sample);
    c.schema_version = "1.1";
    const rows = c.rows as Obj[];
    rows[0] = { ...rows[0], ...extra };
    return c;
  };
  const full = rowsWith({ condition: "Per CVSS vector (CNA): network, no login", upgrade_url: "https://example.com/upgrade" });
  assert.deepEqual(validate(CLI_OUTPUT_11, full), [], "both strings");
  assert.deepEqual(validate(schema10("cli-output"), full), [], "1.1 output against the 1.0 schema");
  assert.deepEqual(validate(CLI_OUTPUT_11, rowsWith({ condition: null, upgrade_url: null })), [], "both null");
  for (const f of ["condition", "upgrade_url"]) {
    assert.notEqual(validate(CLI_OUTPUT_11, rowsWith({ [f]: 5 })).length, 0, `${f} 5 validates`);
  }
});
