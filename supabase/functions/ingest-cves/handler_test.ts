// U1.4 tests for the request handler, with injected fakes: no env, no network,
// no DB. The secret below is a fake test value, not a real secret.
import fortinetRec from "./fixtures/fortinet-CVE-2025-62675.json" with { type: "json" };
import pfsenseRec from "./fixtures/pfsense-CVE-2026-92182.json" with { type: "json" };
import qnapRec from "./fixtures/qnap-CVE-2025-62839.json" with { type: "json" };
import ubiquitiRec from "./fixtures/ubiquiti-CVE-2026-132802.json" with { type: "json" };
import deltaLog from "./fixtures/synthetic-deltalog.json" with { type: "json" };
import { SECRET_HEADER } from "../_shared/auth.ts";
import { type ApplyArgs, type Db, type Deps, handle, type RunStats } from "./handler.ts";
import { type Catalog, DELTALOG_URL, recordUrl } from "./parse.ts";

const SECRET = "test-only-not-a-secret-u14-deno";
const START_CURSOR = "2026-11-18T17:09:00.000Z";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}
// biome-ignore lint/suspicious/noExplicitAny: tests mutate fixture JSON of arbitrary shape
type Json = any;

const CATALOG: Catalog = {
  vendors: [
    { id: 2, slug: "fortinet", name: "Fortinet", vendorStrings: ["Fortinet"], ownFilers: [], ownFilerOrgIds: [] },
    { id: 3, slug: "pfsense", name: "Netgate (pfSense)", vendorStrings: ["Netgate"], ownFilers: [], ownFilerOrgIds: [] },
    { id: 4, slug: "qnap", name: "QNAP", vendorStrings: ["QNAP Systems Inc."], ownFilers: [], ownFilerOrgIds: [] },
    { id: 6, slug: "ubiquiti", name: "Ubiquiti", vendorStrings: ["Ubiquiti Inc"], ownFilers: [], ownFilerOrgIds: [] },
  ],
  aliases: [
    { vendorId: 2, vendorString: "Fortinet", productString: "FortiOS", productId: 1, outOfScope: false },
    { vendorId: 2, vendorString: "Fortinet", productString: "FortiPAM", productId: 2, outOfScope: false },
    { vendorId: 2, vendorString: "Fortinet", productString: "FortiProxy", productId: 3, outOfScope: false },
    { vendorId: 3, vendorString: "Netgate", productString: "pfSense", productId: 4, outOfScope: false },
    { vendorId: 4, vendorString: "QNAP Systems Inc.", productString: "Hybrid Backup Sync", productId: 5, outOfScope: false },
    { vendorId: 6, vendorString: "Ubiquiti Inc", productString: "UniFi Access Application", productId: 6, outOfScope: false },
  ],
};

interface Calls {
  start: number;
  catalog: number;
  apply: ApplyArgs[];
  fail: { runId: number; error: string; stats: RunStats }[];
  fetched: string[];
  logs: string[];
}

function fakeDeps(opts: {
  secret?: string | undefined;
  log?: unknown;
  locked?: boolean;
  recordStatus?: number;
} = {}): { deps: Deps; calls: Calls } {
  const calls: Calls = { start: 0, catalog: 0, apply: [], fail: [], fetched: [], logs: [] };
  const texts = new Map<string, string>();
  texts.set(DELTALOG_URL, JSON.stringify(opts.log ?? deltaLog));
  for (const rec of [fortinetRec, pfsenseRec, qnapRec, ubiquitiRec] as Json[]) {
    texts.set(recordUrl(rec.cveMetadata.cveId) ?? `bad id ${rec.cveMetadata.cveId}`, JSON.stringify(rec));
  }
  const db: Db = {
    start: () => {
      calls.start++;
      return Promise.resolve(opts.locked ? null : { runId: 77, cursor: START_CURSOR });
    },
    catalog: () => {
      calls.catalog++;
      return Promise.resolve(CATALOG);
    },
    apply: (args) => {
      calls.apply.push(args);
      return Promise.resolve({ records_written: args.records.length });
    },
    fail: (runId, error, stats) => {
      calls.fail.push({ runId, error, stats });
      return Promise.resolve();
    },
  };
  const deps: Deps = {
    secret: "secret" in opts ? opts.secret : SECRET,
    db,
    fetchText: (url) => {
      calls.fetched.push(url);
      const text = texts.get(url);
      if (text === undefined) return Promise.resolve({ status: 404, text: "not found" });
      if (url !== DELTALOG_URL && opts.recordStatus) return Promise.resolve({ status: opts.recordStatus, text: "busy" });
      return Promise.resolve({ status: 200, text });
    },
    log: (line) => calls.logs.push(line),
    maxItems: 10,
  };
  return { deps, calls };
}

function req(secret?: string): Request {
  const headers = new Headers({ "Content-Type": "application/json" });
  if (secret !== undefined) headers.set(SECRET_HEADER, secret);
  return new Request("http://127.0.0.1:54321/functions/v1/ingest-cves", { method: "POST", headers, body: "{}" });
}

function untouched(calls: Calls, what: string): void {
  eq([calls.start, calls.catalog, calls.apply.length, calls.fail.length, calls.fetched.length], [0, 0, 0, 0, 0], `${what}: no DB or fetch call`);
}

Deno.test("H1 a call without the shared secret is rejected", async () => {
  const { deps, calls } = fakeDeps();
  const res = await handle(req(), deps);
  eq(res.status, 401, "status");
  untouched(calls, "no header");
});

Deno.test("H2 a call with a wrong secret is rejected", async () => {
  const { deps, calls } = fakeDeps();
  const res = await handle(req("test-only-wrong-value"), deps);
  eq(res.status, 401, "status");
  untouched(calls, "wrong secret");
});

Deno.test("H3 no configured secret fails closed", async () => {
  const { deps, calls } = fakeDeps({ secret: undefined });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  untouched(calls, "no secret configured");
});

Deno.test("H4 the secret is never in output or logs", async () => {
  for (const variant of [fakeDeps(), fakeDeps({ recordStatus: 503 })]) {
    const res = await handle(req(SECRET), variant.deps);
    const body = await res.text();
    ok(!body.includes(SECRET), "response body has no secret");
    for (const line of variant.calls.logs) ok(!line.includes(SECRET), `log line has no secret: ${line}`);
    for (const f of variant.calls.fail) ok(!f.error.includes(SECRET), "fail text has no secret");
    for (const a of variant.calls.apply) ok(!JSON.stringify(a).includes(SECRET), "apply payload has no secret");
  }
});

Deno.test("H5 a non-empty deltaLog error list fails the run and the cursor does not move", async () => {
  const log: Json[] = structuredClone(deltaLog);
  log[0].error = [{ cveId: "CVE-2026-1001", message: "synthetic upstream error" }];
  log[0].numberOfChanges = 3;
  const { deps, calls } = fakeDeps({ log });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.length, 0, "apply not called, so the cursor does not move");
  eq(calls.fail.length, 1, "fail called once");
  eq(calls.fail[0].runId, 77, "fail names the run");
  ok(calls.fail[0].error.includes("synthetic upstream error"), `error text: ${calls.fail[0].error}`);
  eq((await res.json()).status, "failed", "body status");
});

Deno.test("H6 a run applies the batch and moves the cursor with it", async () => {
  const { deps, calls } = fakeDeps();
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.apply.length, 1, "apply once");
  const a = calls.apply[0];
  eq([a.runId, a.cursorFrom, a.cursorTo], [77, START_CURSOR, "2026-11-20T05:46:00.000Z"], "run and cursors");
  eq(a.records.map((r) => r.cve_id).sort(), ["CVE-2025-62675", "CVE-2025-62839", "CVE-2026-132802"], "records after the cursor");
  eq(a.changes, [
    { cve_id: "CVE-2026-132802", upstream_at: "2026-11-19T19:59:47.836Z" },
    { cve_id: "CVE-2025-62839", upstream_at: "2026-11-20T05:42:53.599Z" },
    { cve_id: "CVE-2025-62675", upstream_at: "2026-10-15T01:09:32.466Z" },
  ], "changes, oldest entry first, all UTC");
  ok(typeof a.stats.duration_ms === "number" && a.stats.duration_ms >= 0, "duration_ms recorded");
  ok("cpu_ms" in a.stats, "cpu_ms key present (null where unavailable)");
  eq([a.stats.entries, a.stats.items, a.stats.fetched, a.stats.stored], [2, 3, 3, 3], "counts");
  const fortinet = a.records.find((r) => r.cve_id === "CVE-2025-62675");
  ok(fortinet?.entries.some((e) => e.container === "siemens-SADP"), "ADP entry carried separately");
});

Deno.test("H7 a failed record fetch fails the run", async () => {
  const { deps, calls } = fakeDeps({ recordStatus: 503 });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.length, 0, "no apply");
  eq(calls.fail.length, 1, "fail once");
});

Deno.test("H8 a malformed deltaLog fails the run", async () => {
  const { deps, calls } = fakeDeps({ log: { not: "an array" } });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, "status");
  eq(calls.apply.length, 0, "no apply");
  eq(calls.fail.length, 1, "fail once");
});

Deno.test("H9 a run that finds the lock held does nothing", async () => {
  const { deps, calls } = fakeDeps({ locked: true });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq((await res.json()).status, "skipped", "body status");
  eq([calls.fetched.length, calls.apply.length, calls.fail.length], [0, 0, 0], "no fetch, apply or fail");
});

Deno.test("H10 the handler fetches only URLs it built", async () => {
  const log: Json[] = structuredClone(deltaLog);
  log[0].updated[0].githubLink = "https://evil.example/steal.json";
  const { deps, calls } = fakeDeps({ log });
  await handle(req(SECRET), deps);
  ok(calls.fetched.length > 0, "something was fetched");
  for (const url of calls.fetched) {
    ok(url === DELTALOG_URL || /^https:\/\/raw\.githubusercontent\.com\/CVEProject\/cvelistV5\/main\/cves\/\d{4}\/\d+xxx\/CVE-\d{4}-\d{4,}\.json$/.test(url),
      `unexpected fetch ${url}`);
  }
});
