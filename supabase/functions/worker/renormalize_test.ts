// U2.12 tests for the renormalize_cve handler. Offline: fakes only, no DB, no env.
// Run: deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/worker/
import fortinetRec from "../ingest-cves/fixtures/fortinet-CVE-2025-62675.json" with { type: "json" };
import { NORMALIZER_VERSION } from "../../../packages/matcher/src/version.ts";
import { type Catalog, parseRecord } from "../ingest-cves/parse.ts";
import type { Job } from "./loop.ts";
import { type ApplyArgs, makeRenormalizeHandler, type RenormalizeDeps } from "./renormalize.ts";

const CVE = "CVE-2025-62675";
const RAW_SHA = "d".repeat(64);
const CATALOG: Catalog = {
  vendors: [{ id: 1, slug: "fortinet", name: "Fortinet", vendorStrings: ["Fortinet"], ownFilers: ["fortinet"], ownFilerOrgIds: [] }],
  aliases: [],
  partialListProductIds: [],
};

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}

function job(payload: unknown, over: Partial<Job> = {}): Job {
  return { id: 41, kind: "renormalize_cve", payload, dedup_key: `renormalize_cve:${CVE}`, attempts: 2, max_attempts: 5, ...over };
}

function deps(version: string, over: Partial<RenormalizeDeps> = {}): RenormalizeDeps & { applied: ApplyArgs[]; loads: string[] } {
  const d = {
    applied: [] as ApplyArgs[],
    loads: [] as string[],
    version,
    loadRecord(cveId: string) {
      d.loads.push(cveId);
      return Promise.resolve({ raw: fortinetRec as unknown, rawSha256: RAW_SHA });
    },
    catalog: CATALOG,
    apply(a: ApplyArgs) {
      d.applied.push(a);
      return Promise.resolve(a.entries.length);
    },
    descope: () => Promise.reject(new Error("descope not expected")),
    ...over,
  };
  return d;
}

async function rejects(p: Promise<unknown>, what: string): Promise<string> {
  try {
    await p;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  throw new Error(`${what}: did not throw`);
}

// A stub throws "not implemented"; that is not the failure these tests want.
function notStub(msg: string): void {
  if (msg === "not implemented") throw new Error("handler is still a stub");
}

// Execution plan U2.12 (owner): a worker whose NORMALIZER_VERSION differs from
// the queued one fails the job and never stamps (review r2 C1 restored this).
Deno.test("E10 a job queued for an older version fails and never calls the stamping RPC", async () => {
  const d = deps("3");
  const msg = await rejects(makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "2" })), "older version");
  notStub(msg);
  if (!msg.includes("normalizer version 2")) throw new Error(`error does not name the job's version: ${msg}`);
  eq(d.applied, [], "apply was never called");
  eq(d.loads, [], "the record was not even read");
});

Deno.test("E10 a payload newer than the worker also fails without stamping (a rolled-back worker never stamps)", async () => {
  const d = deps("2");
  const msg = await rejects(makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "3" })), "newer version");
  notStub(msg);
  eq(d.applied, [], "apply was never called");
  // Review r3 A2: queue_renormalize (0012) matches this text to tell a refused
  // job from a real failure; job-hold.sql uses the same string.
  eq(msg, "renormalize_cve job for normalizer version 3, worker runs 2", "version-mismatch text queue_renormalize matches");
});

// Review r2 A1: a record withdrawn after the job was queued is a no-op, not a
// failure (no false failed_jobs alert). The stored raw is a REJECTED record.
Deno.test("r2 a record withdrawn since the job was queued completes without calling the stamping RPC", async () => {
  const rejected = {
    ...fortinetRec,
    cveMetadata: { ...fortinetRec.cveMetadata, state: "REJECTED", dateRejected: "2026-12-01T00:00:00.000Z" },
    containers: {
      cna: { providerMetadata: fortinetRec.containers.cna.providerMetadata, rejectedReasons: [{ lang: "en", value: "Rejected." }] },
    },
  };
  const ingest = await parseRecord(JSON.stringify(rejected), { cveId: CVE, upstreamAt: "" }, CATALOG);
  if (ingest.kind !== "record" || ingest.row.state !== "withdrawn") {
    throw new Error(`test setup: the rejected fixture did not parse as withdrawn: ${ingest.kind}`);
  }
  const d = deps("2", { loadRecord: () => Promise.resolve({ raw: rejected, rawSha256: RAW_SHA }) });
  await makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "2" }));
  eq(d.applied, [], "apply was never called");
});

Deno.test("E10 a malformed payload fails and never calls the stamping RPC", async () => {
  for (const payload of [null, {}, { cve_id: CVE }, { normalizer_version: "2" }, { cve_id: 5, normalizer_version: "2" }, "x"]) {
    const d = deps("2");
    const msg = await rejects(makeRenormalizeHandler(d)(job(payload)), `payload ${JSON.stringify(payload)}`);
    notStub(msg);
    eq(d.applied, [], `apply was never called for ${JSON.stringify(payload)}`);
  }
});

Deno.test("E10 a missing record fails the job and never calls the stamping RPC", async () => {
  const d = deps("2", { loadRecord: () => Promise.resolve(null) });
  const msg = await rejects(makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "2" })), "missing record");
  notStub(msg);
  eq(d.applied, [], "apply was never called");
});

Deno.test("E8 happy path re-parses the stored record and applies it with the job's own version", async () => {
  // The entries come from the real parser, which stamps the matcher's
  // NORMALIZER_VERSION, so the worker here must run that same version.
  const d = deps(NORMALIZER_VERSION);
  await makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: NORMALIZER_VERSION }));
  eq(d.loads, [CVE], "loaded the record for the job's CVE");
  eq(d.applied.length, 1, "apply called once");
  const a = d.applied[0];
  eq([a.jobId, a.attempts, a.cveId, a.version, a.rawSha256], [41, 2, CVE, NORMALIZER_VERSION, RAW_SHA],
    "job id, claim token, CVE, version and the hash of the raw it parsed");
  if (a.entries.length === 0) throw new Error("no entries re-parsed from the fortinet fixture");
  for (const e of a.entries) eq(e.normalizer_version, NORMALIZER_VERSION, "every entry carries the worker's version");
});

// cve_records.raw is jsonb, which hands keys back shorter first, then by bytes.
function jsonbOrder(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(jsonbOrder);
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).sort((x, y) => x.length - y.length || (x < y ? -1 : x > y ? 1 : 0));
    return Object.fromEntries(keys.map((k) => [k, jsonbOrder(o[k])]));
  }
  return v;
}

Deno.test("r1 a record read back from jsonb re-normalises to exactly what ingest wrote (rules and entry_sha256)", async () => {
  const original = JSON.stringify(fortinetRec);
  const reordered = jsonbOrder(JSON.parse(original));
  if (JSON.stringify(reordered) === original) throw new Error("test setup: jsonb order did not change the key order");
  const d = deps(NORMALIZER_VERSION, { loadRecord: () => Promise.resolve({ raw: reordered, rawSha256: RAW_SHA }) });
  await makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: NORMALIZER_VERSION }));
  const ingest = await parseRecord(original, { cveId: CVE, upstreamAt: "" }, CATALOG);
  if (ingest.kind !== "record") throw new Error(`fixture did not parse: ${ingest.kind}`);
  eq(d.applied[0]?.entries, ingest.row.entries, "entries (with entry_sha256) equal ingest's for the original text");
});

// U2.10 / D-26: re-normalisation uses the catalog's own_filer_org_ids too.
Deno.test("U2.10 a renormalize_cve job for an exact-only record from a non-vendor filer writes the d26 rule", async () => {
  const rec = {
    ...fortinetRec,
    containers: {
      ...fortinetRec.containers,
      cna: {
        ...fortinetRec.containers.cna,
        affected: [{ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unknown", versions: [{ version: "7.6.0", status: "affected" }] }],
      },
    },
  };
  const probe = await parseRecord(JSON.stringify(rec), { cveId: CVE, upstreamAt: "" }, CATALOG);
  if (probe.kind !== "record") throw new Error(`test setup: ${probe.kind}`);
  const d = deps(NORMALIZER_VERSION, { loadRecord: () => Promise.resolve({ raw: rec, rawSha256: RAW_SHA }) });
  await makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: NORMALIZER_VERSION }));
  const cna = d.applied[0].entries.filter((e) => e.container === "cna");
  if (cna.length !== 1) throw new Error(`expected one CNA entry, got ${cna.length}`);
  eq(cna[0].rules.filter((r) => r.parser === "d26:exact-only").length, 1, "one d26 rule");
});

Deno.test("U2.10 a renormalize_cve job for an exact-only record filed by the vendor's own org writes no d26 rule", async () => {
  const rec = {
    ...fortinetRec,
    containers: {
      ...fortinetRec.containers,
      cna: {
        ...fortinetRec.containers.cna,
        affected: [{ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unknown", versions: [{ version: "7.6.0", status: "affected" }] }],
      },
    },
  };
  const orgId = fortinetRec.cveMetadata.assignerOrgId;
  const own: Catalog = { ...CATALOG, vendors: [{ ...CATALOG.vendors[0], ownFilerOrgIds: [orgId] }] };
  const d = deps(NORMALIZER_VERSION, { catalog: own, loadRecord: () => Promise.resolve({ raw: rec, rawSha256: RAW_SHA }) });
  await makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: NORMALIZER_VERSION }));
  const cna = d.applied[0].entries.filter((e) => e.container === "cna");
  if (cna.length !== 1) throw new Error(`expected one CNA entry, got ${cna.length}`);
  eq(cna[0].rules.filter((r) => r.parser === "d26:exact-only").length, 0, "no d26 rule for the vendor's own filer");
});

Deno.test("E10 an RPC refusal fails the job (the error propagates, nothing is swallowed)", async () => {
  const d = deps("2", { apply: () => Promise.reject(new Error("renormalize_cve_apply failed: stale")) });
  const msg = await rejects(makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "2" })), "rpc refusal");
  if (!msg.includes("renormalize_cve_apply failed")) throw new Error(`error not propagated: ${msg}`);
});
