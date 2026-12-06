// U2.12 tests for the renormalize_cve handler. Offline: fakes only, no DB, no env.
// Run: deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/worker/
import fortinetRec from "../ingest-cves/fixtures/fortinet-CVE-2025-62675.json" with { type: "json" };
import type { Catalog } from "../ingest-cves/parse.ts";
import type { Job } from "./loop.ts";
import { type ApplyArgs, makeRenormalizeHandler, type RenormalizeDeps } from "./renormalize.ts";

const CVE = "CVE-2025-62675";
const CATALOG: Catalog = {
  vendors: [{ id: 1, slug: "fortinet", name: "Fortinet", vendorStrings: ["Fortinet"], ownFilers: ["fortinet"], ownFilerOrgIds: [] }],
  aliases: [],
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
      return Promise.resolve(fortinetRec as unknown);
    },
    loadCatalog: () => Promise.resolve(CATALOG),
    apply(a: ApplyArgs) {
      d.applied.push(a);
      return Promise.resolve(a.entries.length);
    },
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

Deno.test("E10 a job queued for another version fails and never calls the stamping RPC", async () => {
  const d = deps("3");
  const msg = await rejects(makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "2" })), "version mismatch");
  notStub(msg);
  if (!/version/i.test(msg)) throw new Error(`error does not name the version: ${msg}`);
  eq(d.applied, [], "apply was never called");
});

Deno.test("E10 a payload newer than the worker also fails (a rolled-back worker never stamps)", async () => {
  const d = deps("2");
  const msg = await rejects(makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "3" })), "newer payload");
  notStub(msg);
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
  const d = deps("2");
  await makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "2" }));
  eq(d.loads, [CVE], "loaded the record for the job's CVE");
  eq(d.applied.length, 1, "apply called once");
  const a = d.applied[0];
  eq([a.jobId, a.attempts, a.cveId, a.version], [41, 2, CVE, "2"], "job id, claim token, CVE and version");
  if (a.entries.length === 0) throw new Error("no entries re-parsed from the fortinet fixture");
  for (const e of a.entries) eq(e.normalizer_version, "2", "every entry carries the worker's version");
});

Deno.test("E10 an RPC refusal fails the job (the error propagates, nothing is swallowed)", async () => {
  const d = deps("2", { apply: () => Promise.reject(new Error("renormalize_cve_apply failed: stale")) });
  const msg = await rejects(makeRenormalizeHandler(d)(job({ cve_id: CVE, normalizer_version: "2" })), "rpc refusal");
  if (!msg.includes("renormalize_cve_apply failed")) throw new Error(`error not propagated: ${msg}`);
});
