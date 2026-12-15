// Review r4 tests S1: the worker's apply must name 0024's 8-argument renormalize_cve_apply. A body without
// p_kev_rev makes PostgREST pick 0012's 7-argument function, which takes no lock and checks no rev, with no
// error. This pins the RPC bodies, null rev included (JSON keeps the key, so the overload is still chosen and the
// database refuses it). Expected behaviour, written before the build (the bodies move out of index.ts, which
// calls Deno.serve at load).
import type { ApplyArgs, DescopeArgs } from "./renormalize.ts";
import { renormalizeRpcs } from "./renormalize.ts";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}

function fakeRpc() {
  const sent: { fn: string; body: string }[] = [];
  const rpc = (fn: string, args: Record<string, unknown>): Promise<unknown> => {
    sent.push({ fn, body: JSON.stringify(args) });
    return Promise.resolve(1);
  };
  return { rpc, sent };
}

const BASE = { jobId: 3, attempts: 1, cveId: "CVE-2017-6739", version: "7", rawSha256: "a".repeat(64), issues: [] };

Deno.test("Q2-RD5 the worker's apply and descope bodies carry p_kev_rev", async () => {
  const { rpc, sent } = fakeRpc();
  const r = renormalizeRpcs(rpc);
  await r.apply({ ...BASE, entries: [], kevRev: "rev-1" } as ApplyArgs);
  await r.descope({ ...BASE, kevRev: "rev-1" } as DescopeArgs);
  eq(sent.map((s) => s.fn), ["renormalize_cve_apply", "renormalize_cve_descope"], "rpc names");
  eq(sent.map((s) => JSON.parse(s.body).p_kev_rev), ["rev-1", "rev-1"], "p_kev_rev");
  eq(Object.keys(JSON.parse(sent[0].body)).sort(), ["p_attempts", "p_cve_id", "p_entries", "p_issues", "p_job_id", "p_kev_rev", "p_raw_sha256", "p_version"], "apply keys (8, so 0024's overload)");
  eq(Object.keys(JSON.parse(sent[1].body)).sort(), ["p_attempts", "p_cve_id", "p_issues", "p_job_id", "p_kev_rev", "p_raw_sha256", "p_version"], "descope keys");
});

Deno.test("Q2-RD6 a null kevRev is still sent as p_kev_rev: null", async () => {
  const { rpc, sent } = fakeRpc();
  const r = renormalizeRpcs(rpc);
  await r.apply({ ...BASE, entries: [], kevRev: null } as ApplyArgs);
  await r.descope({ ...BASE, kevRev: null } as DescopeArgs);
  for (const s of sent) eq(s.body.includes('"p_kev_rev":null'), true, `${s.fn} keeps the key`);
});
