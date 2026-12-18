// U1.6 tests for the ingest-kev request handler, with injected fakes: no env,
// no network, no DB. The secret below is a fake test value, not a real secret.
import fortiRec from "./fixtures/CVE-2022-40684.json" with { type: "json" };
import ciscoRec from "./fixtures/CVE-2023-20198.json" with { type: "json" };
import forti2Rec from "./fixtures/CVE-2023-27997.json" with { type: "json" };
import kevSample from "./fixtures/kev-sample.json" with { type: "json" };
import { SECRET_HEADER } from "../_shared/auth.ts";
import { type Catalog, recordUrl } from "../ingest-cves/parse.ts";
import * as H from "./handler.ts";
import { type Db, type Deps, handle, type KevApplyArgs, type KevRunStats } from "./handler.ts";
import { KEV_LIMITS, KEV_URL } from "./parse.ts";

const SECRET = "test-only-not-a-secret-u16-kev";
const FP = "2026.12.03|10"; // fingerprint of the trimmed fixture
const CURSOR_DONE = `${FP}|complete`;
const IDS = ["CVE-2022-40684", "CVE-2023-20198", "CVE-2023-27997"]; // fixture records exist for these
const CANDIDATES = ["CVE-2022-40684", "CVE-2023-20198", "CVE-2023-27997", "CVE-2020-2506", "CVE-2021-20028"]; // last two have no fixture record: 404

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
    { id: 1, slug: "cisco", name: "Cisco", vendorStrings: ["Cisco"], ownFilers: [], ownFilerOrgIds: [] },
    { id: 2, slug: "fortinet", name: "Fortinet", vendorStrings: ["Fortinet"], ownFilers: [], ownFilerOrgIds: [] },
    { id: 4, slug: "qnap", name: "QNAP", vendorStrings: ["QNAP Systems Inc."], ownFilers: [], ownFilerOrgIds: [] },
    { id: 5, slug: "sonicwall", name: "SonicWall", vendorStrings: ["SonicWall"], ownFilers: [], ownFilerOrgIds: [] },
  ],
  aliases: [
    { vendorId: 2, vendorString: "Fortinet", productString: "FortiOS", productId: 1, outOfScope: false },
    { vendorId: 1, vendorString: "Cisco", productString: "Cisco IOS XE Software", productId: 9, outOfScope: false },
  ],
  partialListProductIds: [],
};

type Fetched = { status: number; text: string; contentType: string | null };

interface Calls {
  start: number;
  catalog: number;
  held: string[][];
  apply: KevApplyArgs[];
  skip: { runId: number; stats: KevRunStats }[];
  fail: { runId: number; error: string; stats: KevRunStats }[];
  fetched: string[];
  logs: string[];
  sleeps: number[];
}

function fakeDeps(opts: {
  secret?: string | undefined;
  locked?: boolean;
  cursor?: string | null; // the stored cursor start() returns (default: never run)
  feed?: string; // the KEV feed text served
  feedStatus?: number;
  contentType?: string | null;
  held?: Record<string, string>; // cve_id -> in_scope already stored
  tried?: string[]; // ids with a recent failed pull-in (held reports them tried)
  flaky?: Record<string, string>; // ids with a recent transient fetch failure -> when last seen (ISO)
  records?: Record<string, Json>; // extra or replacement record objects by cve id
  recordTexts?: Record<string, string>; // raw record text by cve id (wins over records)
  recordStatus?: number; // status for every record fetch except the planned 404s
  maxPullIns?: number;
  pullTextChars?: number;
  fetch?: (url: string, base: () => Promise<Fetched>) => Promise<Fetched>;
  now?: () => number;
  applyFails?: boolean;
  applyResult?: unknown; // what ingest_kev_apply returns (default { replay: false })
} = {}): { deps: Deps; calls: Calls } {
  const calls: Calls = { start: 0, catalog: 0, held: [], apply: [], skip: [], fail: [], fetched: [], logs: [], sleeps: [] };
  const texts = new Map<string, string>();
  for (const rec of [fortiRec, ciscoRec, forti2Rec] as Json[]) texts.set(recordUrl(rec.cveMetadata.cveId) ?? "bad", JSON.stringify(rec));
  for (const [id, rec] of Object.entries(opts.records ?? {})) texts.set(recordUrl(id) ?? "bad", JSON.stringify(rec));
  for (const [id, t] of Object.entries(opts.recordTexts ?? {})) texts.set(recordUrl(id) ?? "bad", t);
  const cursor = "cursor" in opts ? (opts.cursor ?? null) : null;
  // `as Db`: skip() is only here for runs that must NOT call it (round 4 drops the unchanged-feed skip).
  const db = {
    start: () => {
      calls.start++;
      return Promise.resolve(opts.locked ? null : { runId: 88, cursor });
    },
    catalog: () => {
      calls.catalog++;
      return Promise.resolve(CATALOG);
    },
    held: (ids) => {
      calls.held.push(ids);
      const tried = new Set(opts.tried ?? []);
      const out: { cve_id: string; in_scope: string | null; tried?: boolean; flaky_at?: string }[] = [];
      for (const id of ids) {
        const inScope = opts.held?.[id] ?? null;
        const flakyAt = opts.flaky?.[id];
        if (inScope === null && !tried.has(id) && flakyAt === undefined) continue;
        const row: { cve_id: string; in_scope: string | null; tried?: boolean; flaky_at?: string } = { cve_id: id, in_scope: inScope };
        if (tried.has(id)) row.tried = true;
        if (flakyAt !== undefined) row.flaky_at = flakyAt;
        out.push(row);
      }
      return Promise.resolve(out);
    },
    apply: (args) => {
      calls.apply.push(args);
      return opts.applyFails ? Promise.reject(new Error("apply_rpc returned HTTP 500: boom")) : Promise.resolve(opts.applyResult ?? { replay: false });
    },
    skip: (runId: number, stats: KevRunStats) => {
      calls.skip.push({ runId, stats });
      return Promise.resolve();
    },
    fail: (runId, error, stats) => {
      calls.fail.push({ runId, error, stats });
      return Promise.resolve();
    },
  } as Db;
  const deps: Deps = {
    secret: "secret" in opts ? opts.secret : SECRET,
    db,
    fetchText: (url) => {
      calls.fetched.push(url);
      const base = (): Promise<Fetched> => {
        if (url === KEV_URL) {
          return Promise.resolve({
            status: opts.feedStatus ?? 200,
            text: opts.feed ?? JSON.stringify(kevSample),
            contentType: "contentType" in opts ? (opts.contentType ?? null) : "application/json",
          });
        }
        if (opts.recordStatus) return Promise.resolve({ status: opts.recordStatus, text: "busy", contentType: "text/plain" });
        const text = texts.get(url);
        if (text === undefined) return Promise.resolve({ status: 404, text: "404: Not Found", contentType: "text/plain; charset=utf-8" });
        return Promise.resolve({ status: 200, text, contentType: "text/plain; charset=utf-8" });
      };
      return opts.fetch ? opts.fetch(url, base) : base();
    },
    log: (line) => calls.logs.push(line),
    maxPullIns: opts.maxPullIns ?? 20,
    pullTextChars: opts.pullTextChars ?? H.PULL_TEXT_CHARS,
    now: opts.now ?? (() => performance.now()),
    sleep: (ms) => {
      calls.sleeps.push(ms);
      return Promise.resolve();
    },
  };
  return { deps, calls };
}

function req(secret?: string): Request {
  const headers = new Headers({ "Content-Type": "application/json" });
  if (secret !== undefined) headers.set(SECRET_HEADER, secret);
  return new Request("http://127.0.0.1:54321/functions/v1/ingest-kev", { method: "POST", headers, body: "{}" });
}
const isRecordUrl = (url: string): boolean => url !== KEV_URL;
const idOf = (url: string): string => url.slice(url.lastIndexOf("/") + 1, -5);
const feedWith = (mutate: (f: Json) => void): string => {
  const f: Json = structuredClone(kevSample);
  mutate(f);
  return JSON.stringify(f);
};
function untouched(calls: Calls, what: string): void {
  eq([calls.start, calls.catalog, calls.held.length, calls.apply.length, calls.skip.length, calls.fail.length, calls.fetched.length], [0, 0, 0, 0, 0, 0, 0], `${what}: no DB or fetch call`);
}
async function failed(opts: Parameters<typeof fakeDeps>[0], what: string): Promise<Calls> {
  const { deps, calls } = fakeDeps(opts);
  const res = await handle(req(SECRET), deps);
  eq(res.status, 500, `${what}: status`);
  eq(calls.fail.length, 1, `${what}: the run is marked failed once`);
  eq(calls.apply.length, 0, `${what}: nothing is applied, so the cursor does not move`);
  eq(calls.skip.length, 0, `${what}: not skipped`);
  ok(calls.fail[0].error.length > 0 && calls.fail[0].error.length <= 4000, `${what}: the error is named and clipped`);
  return calls;
}

// ------------------------------------------------------------ secret and lock

Deno.test("A1 a call without the shared secret is rejected, no work", async () => {
  const { deps, calls } = fakeDeps();
  eq((await handle(req(), deps)).status, 401, "status");
  untouched(calls, "no header");
});

Deno.test("A2 a call with a wrong secret is rejected, no work", async () => {
  const { deps, calls } = fakeDeps();
  eq((await handle(req("test-only-wrong-value"), deps)).status, 401, "status");
  untouched(calls, "wrong secret");
});

Deno.test("A3 no configured secret fails closed", async () => {
  const { deps, calls } = fakeDeps({ secret: undefined });
  eq((await handle(req(SECRET), deps)).status, 500, "status");
  untouched(calls, "no secret configured");
});

Deno.test("A4 the secret is never in output, logs, fail text or the apply payload", async () => {
  const variants = [
    fakeDeps(),
    fakeDeps({ feedStatus: 503 }),
    fakeDeps({ feed: "{" }),
    fakeDeps({ applyFails: true }),
    fakeDeps({ fetch: () => Promise.reject(new DOMException("The signal has been aborted", "TimeoutError")) }),
  ];
  for (const v of variants) {
    const res = await handle(req(SECRET), v.deps);
    const body = await res.text();
    ok(!body.includes(SECRET), "response body has no secret");
    for (const line of v.calls.logs) ok(!line.includes(SECRET), `log line has no secret: ${line}`);
    for (const f of v.calls.fail) ok(!f.error.includes(SECRET), "fail text has no secret");
    for (const a of v.calls.apply) ok(!JSON.stringify(a).includes(SECRET), "apply payload has no secret");
  }
});

Deno.test("A5 a run that finds the lock held does nothing", async () => {
  const { deps, calls } = fakeDeps({ locked: true });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq((await res.json()).status, "skipped", "body");
  eq([calls.fetched.length, calls.apply.length, calls.skip.length, calls.fail.length], [0, 0, 0, 0], "no fetch, apply, skip or fail");
});

Deno.test("A6 two runs at once: one works, the other is told the lock is held", async () => {
  let taken = false;
  const a = fakeDeps();
  const b = fakeDeps();
  for (const f of [a, b]) {
    const real = f.deps.db.start;
    f.deps.db.start = async () => {
      if (taken) return null;
      taken = true;
      return await real();
    };
  }
  await Promise.all([handle(req(SECRET), a.deps), handle(req(SECRET), b.deps)]);
  eq(a.calls.apply.length + b.calls.apply.length, 1, "exactly one apply");
});

// --------------------------------------------------------------- the happy run

Deno.test("B1 a first run applies every entry, pulls in the pre-2024 catalog-vendor records and completes the cursor", async () => {
  const { deps, calls } = fakeDeps();
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq(calls.fail.length, 0, "no fail");
  eq(calls.apply.length, 1, "one apply");
  const a = calls.apply[0];
  eq([a.runId, a.cursorFrom, a.cursorTo], [88, null, CURSOR_DONE], "run id and cursor");
  eq(a.entries.length, 10, "every valid KEV entry is sent, so the database can clear removed ones");
  eq(a.entries.find((e) => e.cve_id === "CVE-2022-40684"), { cve_id: "CVE-2022-40684", date_added: "2022-10-11", due_date: "2022-11-01", ransomware: true }, "entry shape");
  eq(a.pulled.map((r) => r.cve_id).sort(), [...IDS].sort(), "the three records with fixtures are pulled");
  ok(a.pulled.every((r) => r.window === "before_2024" && r.state === "published"), "pre-2024 published records");
  ok(a.pulled.find((r) => r.cve_id === "CVE-2022-40684")?.entries.some((e) => e.vendor_id === 2), "the record is normalised against the catalog (vendor_id 2)");
  eq(calls.held.flat().length >= 10 && calls.held.flat().includes("CVE-2022-40684"), true, "held() was asked about the KEV ids");
  eq(calls.catalog, 1, "catalog read once");
  eq(a.stats.entries, 10, "stats.entries");
  eq(a.stats.pulled, 3, "stats.pulled");
  eq(a.stats.candidates, 5, "stats.candidates");
  eq(a.stats.pull_deferred, 0, "stats.pull_deferred");
  const missing = a.issues.filter((i) => i.kind === "invalid_record").map((i) => i.cve_id).sort();
  eq(missing, ["CVE-2020-2506", "CVE-2021-20028"], "the two records the repo has no file for (404) are logged, not dropped");
});

Deno.test("B2 stats carry duration and cpu time from the injected clock", async () => {
  let t = 0;
  const { deps, calls } = fakeDeps({ now: () => (t += 1) });
  await handle(req(SECRET), deps);
  const s = calls.apply[0].stats;
  ok(Number.isFinite(s.cpu_ms) && s.cpu_ms > 0, `cpu_ms ${s.cpu_ms}`);
  ok(Number.isFinite(s.duration_ms) && s.duration_ms > 0, `duration_ms ${s.duration_ms}`);
});

// ------------------------------------------------------- skip and resume

// Round 4, K1: the catalogVersion|count skip is gone. Every run reads held, plans pull-ins
// and applies every entry; the database apply is idempotent.
Deno.test("S1 an unchanged, complete catalog is NOT skipped: held is read and every entry is applied", async () => {
  const { deps, calls } = fakeDeps({ cursor: CURSOR_DONE, held: Object.fromEntries(CANDIDATES.map((id) => [id, "since_2024"])) });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  eq((await res.json()).status, "ok", "body");
  eq([calls.skip.length, calls.apply.length, calls.fail.length], [0, 1, 0], "applied, not skipped");
  eq(calls.apply[0].entries.length, 10, "every entry is sent");
  eq(calls.apply[0].cursorFrom, CURSOR_DONE, "cursorFrom");
  eq(calls.apply[0].cursorTo, CURSOR_DONE, "cursorTo");
  ok(calls.held.length > 0 && calls.catalog === 1, "held and catalog were read");
});

Deno.test("S1b K1 run 1 gets a 404 for a pull-in, the CVE then becomes held, run 2 with the same feed applies its KEV entry", async () => {
  const id = "CVE-2020-2506"; // no fixture record: 404
  const run1 = fakeDeps({});
  await handle(req(SECRET), run1.deps);
  ok(run1.calls.apply[0].issues.some((i) => i.kind === "invalid_record" && i.cve_id === id), "run 1 logged the 404");
  ok(!run1.calls.apply[0].pulled.some((r) => r.cve_id === id), "run 1 pulled nothing for it");
  eq(run1.calls.apply[0].cursorTo, CURSOR_DONE, "run 1 completes: a 404 is tried, not pending");
  // ingest-cves stores the record; the feed is byte-identical, so the cursor says "unchanged".
  const run2 = fakeDeps({ cursor: run1.calls.apply[0].cursorTo, held: { [id]: "since_2024" } });
  await handle(req(SECRET), run2.deps);
  eq(run2.calls.skip.length, 0, "run 2 is not skipped");
  eq(run2.calls.apply.length, 1, "run 2 applies");
  ok(run2.calls.held.flat().includes(id), "run 2 asked which KEV ids are held");
  ok(run2.calls.apply[0].entries.some((e) => e.cve_id === id), "run 2 sends the entry, so the database sets kev_added");
});

Deno.test("S1c same catalogVersion and count but a changed ransomware value is applied", async () => {
  const flipped = kevSample.vulnerabilities[2];
  const feed = feedWith((f) => (f.vulnerabilities[2].knownRansomwareCampaignUse = flipped.knownRansomwareCampaignUse === "Known" ? "Unknown" : "Known"));
  const { deps, calls } = fakeDeps({ feed, cursor: CURSOR_DONE });
  await handle(req(SECRET), deps);
  eq(calls.skip.length, 0, "not skipped");
  eq(calls.apply.length, 1, "applied");
  eq(calls.apply[0].entries.find((e) => e.cve_id === flipped.cveID)?.ransomware, flipped.knownRansomwareCampaignUse !== "Known", "the changed value is sent");
});

Deno.test("S1d two identical runs send identical entries and neither skips (the database writes nothing the second time)", async () => {
  const a = fakeDeps({});
  await handle(req(SECRET), a.deps);
  const b = fakeDeps({ cursor: a.calls.apply[0].cursorTo });
  await handle(req(SECRET), b.deps);
  eq([a.calls.skip.length, b.calls.skip.length], [0, 0], "no skip");
  eq(b.calls.apply[0].entries, a.calls.apply[0].entries, "same entries");
  eq(b.calls.apply[0].cursorTo, a.calls.apply[0].cursorTo, "same cursor");
});

// ------------------------------------------- K2: refuse an older or shrunken feed

Deno.test("K2a a feed whose catalogVersion is older than the stored one fails the run; cursor untouched, no apply", async () => {
  const calls = await failed({ cursor: "2026.12.04|10|complete" }, "older version"); // the sample is 2026.12.03
  for (const s of ["2026.12.04", "2026.12.03", "10"]) ok(calls.fail[0].error.includes(s), `the error names ${s}: ${calls.fail[0].error}`);
  eq(calls.fetched, [KEV_URL], "failed before any pull-in");
  eq(calls.held.length, 0, "no held read");
});

Deno.test("K2b a feed whose count dropped by more than 10 fails the run; a drop of exactly 10 is applied", async () => {
  const calls = await failed({ cursor: "2026.12.03|21|complete" }, "drop of 11");
  for (const s of ["21", "10", "2026.12.03"]) ok(calls.fail[0].error.includes(s), `the error names ${s}: ${calls.fail[0].error}`);
  const { deps, calls: c10 } = fakeDeps({ cursor: "2026.12.03|20|complete" });
  eq((await handle(req(SECRET), deps)).status, 200, "drop of 10: status");
  eq([c10.apply.length, c10.fail.length], [1, 0], "drop of 10: applied");
});

Deno.test("K2c a newer catalogVersion with the same count is applied; so is a fed that grew", async () => {
  for (const cursor of ["2026.12.02|10|complete", "2026.12.03|5|complete", "2026.11.30|10|pending"]) {
    const { deps, calls } = fakeDeps({ cursor });
    eq((await handle(req(SECRET), deps)).status, 200, `${cursor}: status`);
    eq(calls.apply.length, 1, `${cursor}: applied`);
  }
});

Deno.test("K2d a first run (no stored cursor) is never refused by the regression guard", async () => {
  const { deps, calls } = fakeDeps({ cursor: null });
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  eq(calls.apply.length, 1, "applied");
});

// r5-security-data-2: a version that is not YYYY.MM.DD (either side) turns the older-feed check off; that is shown.
Deno.test("K2e a stored or fetched catalogVersion that is not YYYY.MM.DD is applied, logged and marked version_unchecked", async () => {
  const feeds = [
    { cursor: "2026-12-02|10|complete", feed: undefined },
    { cursor: "2026.12.02|10|complete", feed: feedWith((f) => (f.catalogVersion = "2026.12.03.1")) },
  ];
  for (const { cursor, feed } of feeds) {
    const { deps, calls } = fakeDeps({ cursor, feed });
    const res = await handle(req(SECRET), deps);
    eq(res.status, 200, `${cursor}: status`);
    eq(calls.apply.length, 1, `${cursor}: applied`);
    eq((await res.json()).stats.version_unchecked, true, `${cursor}: stats.version_unchecked`);
    ok(calls.logs.some((l) => l.includes("not compared")), `${cursor}: a log line says the versions were not compared: ${calls.logs.join(" / ")}`);
  }
  const { deps } = fakeDeps({ cursor: "2026.12.02|10|complete" });
  eq((await (await handle(req(SECRET), deps)).json()).stats.version_unchecked, undefined, "two dotted dates: no flag");
});

// r5-security-data-3: the apply's own counts reach the response and the log.
Deno.test("K4r the apply result's pulled and pull_skipped are in the response stats and the log line", async () => {
  const { deps, calls } = fakeDeps({ applyResult: { replay: false, signals_changed: 0, cleared: 0, pulled: 1, pull_skipped: 2 } });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  const stats = (await res.json()).stats;
  eq([stats.pulled, stats.pull_skipped], [1, 2], "pulled and pull_skipped from the apply");
  ok(calls.logs.some((l) => l.includes('"pull_skipped":2')), `the log names pull_skipped: ${calls.logs.join(" / ")}`);
});

// ------------------------------------------- K3: only cveID and dateAdded reject a row

Deno.test("K3a a new CVE with an unknown ransomware value stays in entries without ransomware, with one invalid_signal issue naming CVE and field", async () => {
  const id = kevSample.vulnerabilities[4].cveID;
  const feed = feedWith((f) => (f.vulnerabilities[4].knownRansomwareCampaignUse = "Suspected"));
  const { deps, calls } = fakeDeps({ feed });
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  const a = calls.apply[0];
  eq(a.entries.length, 10, "the row stays in entries");
  const e = a.entries.find((x) => x.cve_id === id);
  ok(e !== undefined, "entry present");
  ok(!JSON.stringify(e).includes("ransomware"), `ransomware is absent: ${JSON.stringify(e)}`);
  ok(JSON.stringify(e).includes("date_added"), "date_added is sent");
  const issues = a.issues.filter((i) => i.kind === "invalid_signal" && i.cve_id === id);
  eq(issues.length, 1, "one invalid_signal issue");
  ok(/knownRansomwareCampaignUse/.test(issues[0].raw_value), `names the field: ${issues[0].raw_value}`);
  ok(!a.keep.includes(id), "not in keep: the row is not rejected");
});

Deno.test("K3b a bad dueDate keeps the row without due_date and logs one invalid_signal issue naming CVE and field", async () => {
  const id = kevSample.vulnerabilities[2].cveID;
  for (const bad of ["tomorrow", null, "2026-12-26T00:00:00Z"]) {
    const feed = feedWith((f) => (f.vulnerabilities[2].dueDate = bad));
    const { deps, calls } = fakeDeps({ feed });
    eq((await handle(req(SECRET), deps)).status, 200, "status");
    const a = calls.apply[0];
    const e = a.entries.find((x) => x.cve_id === id);
    ok(e !== undefined && !JSON.stringify(e).includes("due_date"), `due_date is absent for ${JSON.stringify(bad)}: ${JSON.stringify(e)}`);
    const issues = a.issues.filter((i) => i.kind === "invalid_signal" && i.cve_id === id);
    eq(issues.length, 1, "one issue");
    ok(/dueDate/.test(issues[0].raw_value), `names the field: ${issues[0].raw_value}`);
    ok(!a.keep.includes(id), "not in keep");
  }
});

Deno.test("K3c a bad dateAdded still rejects the row (it is sent as keep, not in entries)", async () => {
  const id = kevSample.vulnerabilities[2].cveID;
  const feed = feedWith((f) => (f.vulnerabilities[2].dateAdded = "2026-13-45"));
  const { deps, calls } = fakeDeps({ feed });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  ok(!a.entries.some((e) => e.cve_id === id), "not in entries");
  ok(a.keep.includes(id), "in keep");
  ok(a.issues.some((i) => i.kind === "invalid_signal" && i.cve_id === id), "logged");
});

Deno.test("S2 an unchanged catalog with pull-ins still pending is not skipped", async () => {
  const { deps, calls } = fakeDeps({ cursor: `${FP}|pending` });
  await handle(req(SECRET), deps);
  eq(calls.skip.length, 0, "not skipped");
  eq(calls.apply.length, 1, "applied");
  eq(calls.apply[0].cursorFrom, `${FP}|pending`, "cursorFrom");
  eq(calls.apply[0].cursorTo, CURSOR_DONE, "now complete");
});

Deno.test("S3 a changed catalogVersion or count is applied once and not skipped", async () => {
  // r4 K2: a stored count of 1811 against the 10-row sample is now a refused shrink (K2b), so the count case uses a feed that grew.
  for (const cursor of ["2026.12.02|10|complete", "2026.12.03|9|complete"]) {
    const { deps, calls } = fakeDeps({ cursor });
    await handle(req(SECRET), deps);
    eq(calls.skip.length + calls.apply.length, 1, `cursor ${cursor}: one close`);
    eq(calls.apply.length, 1, `cursor ${cursor}: applied`);
  }
});

Deno.test("S4 a run killed before apply leaves the cursor, and the next run repeats the same work", async () => {
  const first = fakeDeps({ applyFails: true });
  const r1 = await handle(req(SECRET), first.deps);
  eq(r1.status, 500, "the killed run fails");
  eq(first.calls.fail.length, 1, "marked failed");
  const second = fakeDeps(); // the stored cursor never moved, so start() returns null again
  await handle(req(SECRET), second.deps);
  eq(second.calls.apply.length, 1, "the next run applies");
  eq(second.calls.apply[0].cursorFrom, first.calls.apply[0].cursorFrom, "same cursorFrom");
  eq(second.calls.apply[0].entries, first.calls.apply[0].entries, "same entries");
  eq(second.calls.apply[0].pulled.map((r) => r.cve_id), first.calls.apply[0].pulled.map((r) => r.cve_id), "same pull-ins");
});

// ---------------------------------------------------------------- pull-in cap

Deno.test("C1 the cap limits record fetches, defers the rest and leaves the cursor pending", async () => {
  const { deps, calls } = fakeDeps({ maxPullIns: 1 });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  eq(calls.fetched.filter(isRecordUrl).map(idOf), [CANDIDATES[0]], "one record was fetched, the first candidate in feed order");
  eq(a.pulled.map((r) => r.cve_id), [CANDIDATES[0]], "one pulled");
  eq(a.stats.pull_deferred, 4, "four deferred");
  eq(a.cursorTo, `${FP}|pending`, "pending: the next run must not skip");
  eq(a.entries.length, 10, "signals for every entry are still applied");
});

Deno.test("C2 a cap equal to the candidate count completes, a 404 record does not keep it pending", async () => {
  const { deps, calls } = fakeDeps({ maxPullIns: 5 });
  await handle(req(SECRET), deps);
  eq(calls.apply[0].cursorTo, CURSOR_DONE, "complete");
});

Deno.test("C3 the next run finds the rest: records already held are not fetched again", async () => {
  const { deps, calls } = fakeDeps({ cursor: `${FP}|pending`, held: { "CVE-2022-40684": "kev", "CVE-2023-20198": "kev" }, maxPullIns: 1 });
  await handle(req(SECRET), deps);
  eq(calls.fetched.filter(isRecordUrl).map(idOf), ["CVE-2023-27997"], "the next candidate");
});

// ---------------------------------------------------------------- pull-in text budget

Deno.test("X1 the text budget is 8 MiB, the same as ingest-cves's batch budget", () => {
  eq(H.PULL_TEXT_CHARS, 8 * 1024 * 1024, "PULL_TEXT_CHARS");
});

// The first candidate's record answers at once, the others after 5 ms, so the
// first worker comes back for more while the other three are still in flight.
async function budgetAt(budget: (firstLen: number) => number): Promise<string[]> {
  const firstLen = JSON.stringify(fortiRec).length;
  const { deps, calls } = fakeDeps({
    maxPullIns: 5,
    pullTextChars: budget(firstLen),
    fetch: async (url, base) => {
      if (url !== KEV_URL && idOf(url) !== CANDIDATES[0]) await new Promise((r) => setTimeout(r, 5));
      return base();
    },
  });
  await handle(req(SECRET), deps);
  return calls.fetched.filter(isRecordUrl).map(idOf);
}

Deno.test("X4 (-) fetched text exactly at the budget stops new fetches: the budget counts characters", async () => {
  const fetched = await budgetAt((len) => len);
  eq(fetched, CANDIDATES.slice(0, H.FETCH_CONCURRENCY), "the fifth candidate is not started");
});

Deno.test("X5 (+) fetched text one character under the budget lets the next fetch start", async () => {
  const fetched = await budgetAt((len) => len + 1);
  eq(fetched, CANDIDATES, "the fifth candidate is started");
});

Deno.test("X2 (-) once fetched text reaches the budget no new record fetch starts; the rest wait, none dropped", async () => {
  const { deps, calls } = fakeDeps({ maxPullIns: 5, pullTextChars: 1 });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  const fetched = calls.fetched.filter(isRecordUrl).map(idOf);
  ok(fetched.length >= 1 && fetched.length <= H.FETCH_CONCURRENCY, `at most one round of in-flight fetches (got ${fetched.length})`);
  ok(fetched.length < CANDIDATES.length, "the budget stopped new fetches");
  eq(fetched, CANDIDATES.slice(0, fetched.length), "fetches start in candidate order (a whole prefix)");
  eq(a.stats.pull_deferred, CANDIDATES.length - fetched.length, "every candidate not fetched is deferred");
  eq(a.stats.budget_cut, true, "budget_cut");
  ok(a.stats.deadline_cut !== true, "not reported as a deadline cut");
  eq(a.cursorTo, `${FP}|pending`, "pending: the next run picks up the rest");
  const fetchedWithRecord = fetched.filter((id) => IDS.includes(id));
  eq(a.pulled.map((r) => r.cve_id), fetchedWithRecord, "every fetched record is kept, none thrown away");
});

Deno.test("X3 (+) under the budget every candidate is fetched and the run completes", async () => {
  const { deps, calls } = fakeDeps({ maxPullIns: 5 });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  eq(calls.fetched.filter(isRecordUrl).map(idOf), CANDIDATES, "all five fetched");
  ok(a.stats.budget_cut === undefined, "no budget_cut");
  eq(a.cursorTo, CURSOR_DONE, "complete");
});

Deno.test("C4 held as kev or since_2024 are not fetched at all", async () => {
  const { deps, calls } = fakeDeps({ held: Object.fromEntries(CANDIDATES.map((id, i) => [id, i % 2 ? "kev" : "since_2024"])) });
  await handle(req(SECRET), deps);
  eq(calls.fetched, [KEV_URL], "only the feed");
  eq(calls.apply[0].pulled, [], "no pull-in");
  eq(calls.apply[0].cursorTo, CURSOR_DONE, "complete");
});

Deno.test("C5 a record held as none is pulled back", async () => {
  const { deps, calls } = fakeDeps({ held: { "CVE-2022-40684": "none" } });
  await handle(req(SECRET), deps);
  ok(calls.apply[0].pulled.some((r) => r.cve_id === "CVE-2022-40684"), "the none record is in pulled");
});

Deno.test("C6 pull-in records are fetched with at most FETCH_CONCURRENCY in flight", async () => {
  let live = 0;
  let peak = 0;
  const { deps } = fakeDeps({
    fetch: async (url, base) => {
      if (url === KEV_URL) return base();
      live++;
      peak = Math.max(peak, live);
      await new Promise((r) => setTimeout(r, 1));
      live--;
      return base();
    },
  });
  await handle(req(SECRET), deps);
  ok(peak >= 1 && peak <= Number(H.FETCH_CONCURRENCY) && H.FETCH_CONCURRENCY > 0, `peak ${peak} within ${H.FETCH_CONCURRENCY}`);
});

// -------------------------------------------------- feed and record problems

Deno.test("F1 a near-miss vendor is logged as vendor_near_miss and not fetched", async () => {
  const feed = feedWith((f) => (f.vulnerabilities[2].vendorProject = "Fortinett"));
  const { deps, calls } = fakeDeps({ feed });
  await handle(req(SECRET), deps);
  ok(!calls.fetched.some((u) => u.includes("CVE-2022-40684")), "not fetched");
  const i = calls.apply[0].issues.find((x) => x.kind === "vendor_near_miss");
  eq([i?.cve_id, i?.vendor_raw], ["CVE-2022-40684", "Fortinett"], "issue");
  eq(calls.apply[0].stats.near_miss, 1, "stats.near_miss");
});

Deno.test("F2 bad rows become invalid_signal issues and the rest is applied", async () => {
  const feed = feedWith((f) => {
    f.vulnerabilities[0].cveID = "CVE-26-1";
    f.vulnerabilities[1].dateAdded = "2026-13-45";
    f.vulnerabilities[4].knownRansomwareCampaignUse = "Maybe";
  });
  const { deps, calls } = fakeDeps({ feed });
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  const a = calls.apply[0];
  // r4 K3: only the bad cveID and the bad dateAdded reject a row; "Maybe" ransomware keeps its row.
  eq(a.entries.length, 8, "eight entries: the unknown ransomware value does not reject its row");
  eq(a.issues.filter((i) => i.kind === "invalid_signal").length, 3, "three invalid_signal issues");
  eq(a.stats.invalid >= 3, true, "stats.invalid counts them");
});

Deno.test("F2b a row rejected for its dateAdded is sent as keep, so the database does not clear that record's KEV fields", async () => {
  const feed = feedWith((f) => {
    f.vulnerabilities[0].cveID = "CVE-26-1"; // no usable id: nothing to keep
    f.vulnerabilities[1].dateAdded = "2026-13-45";
    f.vulnerabilities[4].dueDate = "tomorrow"; // r4 K3: not a rejection any more
  });
  const { deps, calls } = fakeDeps({ feed });
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  const a = calls.apply[0];
  const id = kevSample.vulnerabilities[1].cveID;
  eq([...a.keep].sort(), [id, "*"].sort(), "keep lists the identifiable rejected row, plus * for the one that cannot be identified");
  ok(a.entries.every((e) => e.cve_id !== id), "it is not in entries");
  ok(a.entries.some((e) => e.cve_id === kevSample.vulnerabilities[4].cveID), "the bad dueDate row stays in entries");
});

// r2-correctness-1: a cveID that is a formatting slip of a real id still names it.
Deno.test("F2c a rejected row whose cveID is lower case or padded is sent as keep under the normalised id", async () => {
  const id = kevSample.vulnerabilities[1].cveID;
  for (const bad of [id.toLowerCase(), `${id} `, ` ${id}`, `${id}\n`]) {
    const feed = feedWith((f) => (f.vulnerabilities[1].cveID = bad));
    const { deps, calls } = fakeDeps({ feed });
    eq((await handle(req(SECRET), deps)).status, 200, "status");
    const a = calls.apply[0];
    eq(a.keep, [id], `keep names ${JSON.stringify(bad)}`);
    ok(!a.entries.some((e) => e.cve_id === id), "not in entries");
  }
});

// r3-security-1 / r3-correctness-1: a rejected row whose id cannot be recovered
// as an exact CVE id means no removal can be trusted this run.
Deno.test("F2d a rejected row with an unrecoverable cveID applies adds and updates, clears nothing (keep *) and leaves the cursor pending", async () => {
  for (const bad of ["\u200bCVE-2022-40684", "CVE\u20112022\u201140684", "CVE-2022-40684.", null, 7, ""]) {
    const feed = feedWith((f) => (f.vulnerabilities[2].cveID = bad));
    const { deps, calls } = fakeDeps({ feed });
    eq((await handle(req(SECRET), deps)).status, 200, `status for ${JSON.stringify(bad)}`);
    eq(calls.fail.length, 0, "not failed");
    const a = calls.apply[0];
    ok(a.keep.includes("*"), `keep has * for ${JSON.stringify(bad)}`);
    eq(a.entries.length, 9, "the other nine entries are still applied");
    eq(a.cursorTo, `${FP}|pending`, "pending, so ops status shows the removals were not applied");
    ok(a.issues.some((i) => i.kind === "invalid_signal"), "the bad row is logged");
  }
});

Deno.test("F2e a pending cursor with an unchanged fingerprint is not skipped", async () => {
  const { deps, calls } = fakeDeps({ cursor: `${FP}|pending` });
  await handle(req(SECRET), deps);
  eq(calls.skip.length, 0, "not skipped");
  eq(calls.apply.length, 1, "applied");
});

Deno.test("F2f rejected rows whose ids are all recoverable do not send * and the cursor completes", async () => {
  const feed = feedWith((f) => {
    f.vulnerabilities[1].dateAdded = "2026-13-45";
    f.vulnerabilities[2].cveID = "cve-2023-27997 ";
  });
  const { deps, calls } = fakeDeps({ feed });
  await handle(req(SECRET), deps);
  ok(!calls.apply[0].keep.includes("*"), "no *");
  eq(calls.apply[0].cursorTo, CURSOR_DONE, "complete");
});

Deno.test("F3 a malformed feed fails the run and nothing is applied", async () => {
  await failed({ feed: "<html>Service unavailable</html>" }, "html");
  await failed({ feed: JSON.stringify(kevSample).slice(0, 4000) }, "truncated");
  await failed({ feed: "[]" }, "array");
  await failed({ feed: feedWith((f) => (f.count = 999)) }, "count mismatch");
});

Deno.test("F4 an oversize response fails the run", async () => {
  await failed({ feed: " ".repeat(KEV_LIMITS.maxFeedChars + 1) }, "oversize");
});

Deno.test("F5 a wrong or missing content type fails the run", async () => {
  await failed({ contentType: "text/html; charset=utf-8" }, "html");
  await failed({ contentType: null }, "no header");
  const { deps, calls } = fakeDeps({ contentType: "application/json; charset=utf-8" });
  await handle(req(SECRET), deps);
  eq(calls.apply.length, 1, "application/json with a charset is accepted");
});

Deno.test("F6 an HTTP error from the feed fails the run; 429 and 5xx are retried a bounded number of times first", async () => {
  const c503 = await failed({ feedStatus: 503 }, "503");
  eq(c503.fetched.length, 3, "three attempts");
  eq(c503.sleeps, [1000, 2000], "delays 1 s then 2 s");
  const c404 = await failed({ feedStatus: 404 }, "404");
  eq(c404.fetched.length, 1, "a 404 is not retried");
  let n = 0;
  const { deps, calls } = fakeDeps({
    fetch: (url, base) => {
      if (url === KEV_URL && n++ === 0) return Promise.resolve({ status: 503, text: "busy", contentType: "text/html" });
      return base();
    },
  });
  await handle(req(SECRET), deps);
  eq(calls.apply.length, 1, "503 then 200 succeeds");
});

Deno.test("F7 a fetch that throws (timeout, DNS, refused redirect) fails the run and nothing is applied", async () => {
  const c = await failed({ fetch: () => Promise.reject(new DOMException("The signal has been aborted", "TimeoutError")) }, "timeout");
  ok(c.fail[0].error.length > 0, "error text");
});

// r2-correctness-2 / r3-correctness-2: a record fetch that fails after its retries must
// not block the KEV feed for every held record. It becomes a record_fetch_failed issue
// naming the CVE (not invalid_record, so the CVE is not "tried" and is retried) and the
// feed is still applied.
Deno.test("F8 a record fetch that fails with HTTP 500 after its retries is a record_fetch_failed issue per CVE (not tried) and the feed is still applied", async () => {
  const { deps, calls } = fakeDeps({ recordStatus: 500 });
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  eq(calls.fail.length, 0, "not failed");
  eq(calls.apply.length, 1, "feed applied");
  const a = calls.apply[0];
  eq(a.pulled.length, 0, "nothing pulled");
  const wanted = calls.fetched.filter(isRecordUrl).map(idOf);
  ok(wanted.length > 0, "records were attempted");
  for (const id of new Set(wanted)) {
    ok(a.issues.some((i) => i.kind === "record_fetch_failed" && i.cve_id === id), `transient issue names ${id}`);
    ok(!a.issues.some((i) => i.kind === "invalid_record" && i.cve_id === id), `and it is not marked tried (${id})`);
  }
  eq(a.cursorTo, `${FP}|pending`, "pending: transient failures are retried by the next run");
  ok(calls.sleeps.length > 0, "the 5xx was retried first");
});

Deno.test("F8b a record that always answers 403 or throws still lets the feed apply and is named", async () => {
  for (const mode of ["403", "throw"]) {
    const { deps, calls } = fakeDeps({
      fetch: (url, base) => {
        if (url === KEV_URL) return base();
        return mode === "403"
          ? Promise.resolve({ status: 403, text: "forbidden", contentType: "text/plain" })
          : Promise.reject(new DOMException("The signal has been aborted", "TimeoutError"));
      },
    });
    eq((await handle(req(SECRET), deps)).status, 200, `${mode}: status`);
    eq(calls.fail.length, 0, `${mode}: not failed`);
    eq(calls.apply.length, 1, `${mode}: feed applied`);
    const ids = new Set(calls.fetched.filter(isRecordUrl).map(idOf));
    ok(ids.size > 0, `${mode}: attempted`);
    for (const id of ids) {
      ok(calls.apply[0].issues.some((i) => i.kind === "record_fetch_failed" && i.cve_id === id), `${mode}: transient issue names ${id}`);
      ok(!calls.apply[0].issues.some((i) => i.kind === "invalid_record" && i.cve_id === id), `${mode}: not marked tried (${id})`);
    }
    eq(calls.apply[0].cursorTo, `${FP}|pending`, `${mode}: pending`);
  }
});

Deno.test("F8c a 404 is still marked tried (invalid_record); only the transient one stays pending", async () => {
  const { deps, calls } = fakeDeps({
    fetch: (url, base) => (url === recordUrl("CVE-2023-27997") ? Promise.resolve({ status: 503, text: "busy", contentType: "text/plain" }) : base()),
  });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  ok(a.issues.some((i) => i.kind === "invalid_record" && i.cve_id === "CVE-2020-2506"), "404 is invalid_record");
  ok(a.issues.some((i) => i.kind === "record_fetch_failed" && i.cve_id === "CVE-2023-27997"), "503 is transient");
  ok(!a.issues.some((i) => i.kind === "invalid_record" && i.cve_id === "CVE-2023-27997"), "503 is not tried");
  eq(a.pulled.map((r) => r.cve_id).sort(), ["CVE-2022-40684", "CVE-2023-20198"], "the others are pulled");
  eq(a.cursorTo, `${FP}|pending`, "pending");
});

Deno.test("F8d a run with no transient failure completes and logs no transient issue", async () => {
  const { deps, calls } = fakeDeps();
  await handle(req(SECRET), deps);
  eq(calls.apply[0].cursorTo, CURSOR_DONE, "complete");
  ok(!calls.apply[0].issues.some((i) => i.kind === "record_fetch_failed"), "no transient issue");
});

// Transient-failed candidates go behind fresh ones, oldest failure first, so a
// block of permanently flaky ids cannot hold every slot.
Deno.test("F8e flaky candidates are tried after fresh ones, so they cannot starve them", async () => {
  const { deps, calls } = fakeDeps({
    maxPullIns: 2,
    flaky: { [CANDIDATES[0]]: "2026-12-03T10:00:00+00:00", [CANDIDATES[1]]: "2026-12-03T11:00:00+00:00", [CANDIDATES[2]]: "2026-12-03T12:00:00+00:00" },
  });
  await handle(req(SECRET), deps);
  eq(calls.fetched.filter(isRecordUrl).map(idOf).sort(), [CANDIDATES[3], CANDIDATES[4]].sort(), "the two fresh candidates took the slots");
});

Deno.test("F8f among flaky candidates the one failed longest ago goes first, so they rotate", async () => {
  const { deps, calls } = fakeDeps({
    maxPullIns: 2,
    flaky: {
      [CANDIDATES[0]]: "2026-12-03T14:00:00+00:00",
      [CANDIDATES[1]]: "2026-12-03T09:00:00+00:00",
      [CANDIDATES[2]]: "2026-12-03T13:00:00+00:00",
      [CANDIDATES[3]]: "2026-12-03T10:00:00+00:00",
      [CANDIDATES[4]]: "2026-12-03T12:00:00+00:00",
    },
  });
  await handle(req(SECRET), deps);
  eq(calls.fetched.filter(isRecordUrl).map(idOf).sort(), [CANDIDATES[1], CANDIDATES[3]].sort(), "the two oldest failures were retried");
});

Deno.test("F8g twenty permanently flaky ids listed first do not keep later fresh candidates out", async () => {
  const flaky: Record<string, string> = {};
  const ids: string[] = [];
  for (let i = 0; i < 20; i++) {
    const id = `CVE-2019-${1000 + i}`;
    ids.push(id);
    flaky[id] = `2026-12-03T10:${String(i).padStart(2, "0")}:00+00:00`;
  }
  const feed = feedWith((f) => {
    const base = f.vulnerabilities[2]; // a Fortinet row: a catalog vendor, so a pull-in candidate
    f.vulnerabilities = [...ids.map((id) => ({ ...base, cveID: id })), ...f.vulnerabilities];
    f.count = f.vulnerabilities.length;
  });
  const { deps, calls } = fakeDeps({ feed, flaky, maxPullIns: 20, cursor: "2026.12.03|30|pending" });
  await handle(req(SECRET), deps);
  const fetched = calls.fetched.filter(isRecordUrl).map(idOf);
  for (const id of CANDIDATES) ok(fetched.includes(id), `fresh candidate ${id} was fetched ahead of the flaky block`);
});

Deno.test("F9 a record that is not JSON, or has U+0000, is an invalid_record issue and is not pulled", async () => {
  const { deps, calls } = fakeDeps({ recordTexts: { "CVE-2022-40684": "<html>", "CVE-2023-20198": JSON.stringify(ciscoRec).replace('"CVE-2023-20198"', '"CVE\\u0000-2023-20198"') } });
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  const a = calls.apply[0];
  ok(!a.pulled.some((r) => r.cve_id === "CVE-2022-40684"), "not pulled");
  ok(a.issues.some((i) => i.kind === "invalid_record" && i.cve_id === "CVE-2022-40684"), "issue names the record");
  ok(!a.pulled.some((r) => r.cve_id === "CVE-2023-20198"), "the record with U+0000 is not pulled");
  ok(a.issues.some((i) => i.kind === "invalid_record" && i.cve_id === "CVE-2023-20198"), "issue names the U+0000 record");
});

Deno.test("F10 a withdrawn record is not pulled in and is logged", async () => {
  const rec: Json = structuredClone(fortiRec);
  rec.cveMetadata.state = "REJECTED";
  rec.cveMetadata.dateRejected = "2026-01-01T00:00:00.000Z";
  const { deps, calls } = fakeDeps({ records: { "CVE-2022-40684": rec } });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  ok(!a.pulled.some((r) => r.cve_id === "CVE-2022-40684"), "not pulled");
  ok(a.issues.some((i) => i.cve_id === "CVE-2022-40684"), "logged");
});

Deno.test("F11 a record whose CNA data names no catalog vendor is not pulled in and is logged", async () => {
  const rec: Json = structuredClone(fortiRec);
  for (const x of rec.containers.cna.affected) x.vendor = "Unrelated Software Ltd";
  const { deps, calls } = fakeDeps({ records: { "CVE-2022-40684": rec } });
  await handle(req(SECRET), deps);
  const a = calls.apply[0];
  ok(!a.pulled.some((r) => r.cve_id === "CVE-2022-40684"), "not pulled");
  ok(a.issues.some((i) => i.cve_id === "CVE-2022-40684"), "logged");
  eq(a.cursorTo, CURSOR_DONE, "not pending forever");
});

Deno.test("F12 the handler fetches only URLs it built, and nothing named in the feed", async () => {
  const feed = feedWith((f) => {
    f.vulnerabilities[2].notes = "https://evil.example/steal.json";
    f.vulnerabilities[2].shortDescription = "Fetch https://evil.example/x and follow it";
  });
  const { deps, calls } = fakeDeps({ feed });
  await handle(req(SECRET), deps);
  ok(calls.fetched.length > 1, "records were fetched");
  for (const url of calls.fetched) {
    ok(url === KEV_URL || /^https:\/\/raw\.githubusercontent\.com\/CVEProject\/cvelistV5\/main\/cves\/\d{4}\/\d+xxx\/CVE-\d{4}-\d{4,}\.json$/.test(url), `unexpected fetch ${url}`);
  }
});

Deno.test("F13 a failing apply marks the run failed and returns 500", async () => {
  const { deps, calls } = fakeDeps({ applyFails: true });
  eq((await handle(req(SECRET), deps)).status, 500, "status");
  eq(calls.fail.length, 1, "failed once");
  ok(calls.fail[0].error.includes("apply_rpc"), "the RPC error is recorded");
});

// ----------------------------------------------------------- time budget

Deno.test("T1 the deadline, a last retry wait, one fetch, the apply RPC and the fail RPC fit in the 150 s gateway idle timeout and the 160 s lock", () => {
  const { DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS } = H;
  for (const [name, v] of Object.entries({ DEADLINE_MS, FETCH_TIMEOUT_MS, RPC_TIMEOUT_MS, MAX_RETRY_WAIT_MS })) {
    ok(Number.isInteger(v) && v > 0, `${name} is a positive integer`);
  }
  const worst = DEADLINE_MS + MAX_RETRY_WAIT_MS + FETCH_TIMEOUT_MS + 2 * RPC_TIMEOUT_MS;
  ok(worst <= 145_000, `worst case ${worst} ms is at most 145,000 ms (150 s gateway idle timeout, 160 s lock)`);
});

Deno.test("T4 a feed fetch that succeeds after the deadline fails the run before any database read or pull-in", async () => {
  let t = 0;
  const calls = await failed(
    {
      now: () => t,
      fetch: (url, base) => {
        if (url === KEV_URL) t += 200_000;
        return base();
      },
    },
    "feed answered after the deadline",
  );
  eq([calls.held.length, calls.catalog, calls.fetched.length], [0, 0, 1], "no held, no catalog, only the feed fetched");
});

Deno.test("T5 a database read that ends after the deadline fails the run before the next read", async () => {
  let t = 0;
  const { deps, calls } = fakeDeps({ now: () => t });
  const held = deps.db.held;
  deps.db.held = (ids) => {
    t += 200_000;
    return held(ids);
  };
  eq((await handle(req(SECRET), deps)).status, 500, "status");
  eq([calls.catalog, calls.apply.length, calls.fail.length], [0, 0, 1], "catalog not read, nothing applied, failed once");
});

Deno.test("S5 candidates whose pull-in failed recently are not tried again, so later candidates get the slots", async () => {
  const { deps, calls } = fakeDeps({ maxPullIns: 2, held: { [CANDIDATES[0]]: "none" }, tried: [CANDIDATES[0], CANDIDATES[1]] }); // one held as none, one not stored
  eq((await handle(req(SECRET), deps)).status, 200, "status");
  const fetched = calls.fetched.filter(isRecordUrl).map(idOf).sort();
  eq(fetched, [CANDIDATES[2], CANDIDATES[3]].sort(), "the two tried candidates are skipped; the next two are fetched");
  eq(calls.apply[0].pulled.map((r) => r.cve_id), [CANDIDATES[2]], "the third is pulled in");
  eq(calls.apply[0].stats.pull_deferred, 1, "one eligible candidate is left for the next run");
  eq([calls.apply[0].stats.candidates, calls.apply[0].stats.pull_skipped_tried], [5, 2], "all five are candidates, two skipped as tried");
  eq(calls.apply[0].cursorTo, `${FP}|pending`, "pending");
});

Deno.test("S6 when every candidate is tried the cursor reaches complete and nothing is fetched", async () => {
  const { deps, calls } = fakeDeps({ tried: CANDIDATES });
  await handle(req(SECRET), deps);
  eq(calls.fetched.filter(isRecordUrl).length, 0, "no record fetch");
  eq(calls.apply[0].cursorTo, CURSOR_DONE, "complete");
});

Deno.test("T2 past the deadline no new record fetch starts; the rest is deferred and the cursor stays pending", async () => {
  let t = 0;
  const { deps, calls } = fakeDeps({
    now: () => t,
    maxPullIns: 5,
    fetch: async (url, base) => {
      if (url === KEV_URL) return base();
      await new Promise((r) => setTimeout(r, 0));
      t += 200_000; // every record fetch takes 200 s on the fake clock
      return base();
    },
  });
  const res = await handle(req(SECRET), deps);
  eq(res.status, 200, "status");
  const started = calls.fetched.filter(isRecordUrl).length;
  ok(started >= 1 && started <= Number(H.FETCH_CONCURRENCY) && started < 5, `fetches started: ${started}`);
  eq(calls.apply.length, 1, "the run is closed with an apply");
  eq(calls.apply[0].cursorTo, `${FP}|pending`, "pending");
  eq(calls.apply[0].stats.deadline_cut, true, "stats.deadline_cut");
  ok(calls.apply[0].stats.budget_cut === undefined, "not reported as a budget cut");
  ok(calls.apply[0].stats.pull_deferred >= 1, "deferred count");
});

Deno.test("T3 a feed fetch that ends after the deadline fails the run instead of starting pull-ins", async () => {
  let t = 0;
  const calls = await failed(
    {
      now: () => t,
      fetch: (_url, base) => {
        t += 200_000;
        return base().then((r) => ({ ...r, status: 503 }));
      },
    },
    "deadline passed in the feed fetch",
  );
  ok(calls.sleeps.length === 0, "no retry wait once the deadline has passed");
});
