// U1.8 ops check: expected behaviour (D-44, D-58 dated line 2026-12-03).
// Offline: fetch and the clock are injected. Part of `npm test`.
// The fixtures are synthetic: ops-status has never been deployed, so no real
// response exists yet. Their shape is the one supabase/tests/ops-status.sql and
// supabase/functions/ops-status/handler_test.ts pin.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  CVELIST_MAX_LAG_MS,
  evaluate,
  type FetchLike,
  fetchStatus,
  FUTURE_SKEW_MS,
  MAX_BODY_BYTES,
  MAX_EXCERPT,
  type OpsStatus,
  parseStatus,
  RULES,
  runOpsCheck,
  STALE_AFTER_MS,
  sanitize,
  statusUrl,
} from "../ops-check.ts";
// U3.7 exports are read through the namespace, so a missing one fails a test, not the module load.
import * as opsCheck from "../ops-check.ts";

const HEALTHY_TEXT = readFileSync(new URL("./fixtures/ops-check/healthy.json", import.meta.url), "utf8");
const HOSTILE_TEXT = readFileSync(new URL("./fixtures/ops-check/hostile.json", import.meta.url), "utf8");
const HEALTHY: OpsStatus = JSON.parse(HEALTHY_TEXT);
const BASE = "https://example-ref.supabase.co";
const URL_WANT = `${BASE}/functions/v1/ops-status`;
// Three minutes after the fixture's generated_at.
const NOW = new Date("2026-12-03T06:03:00.000Z");
const GEN = Date.parse(HEALTHY.generated_at);
// ops-status 1.2 (U3.7): optional, as a 1.1 server omits them.
const U37_FIELDS = ["held_jobs", "oldest_held_at", "queue_depth", "oldest_pending_at", "stuck_running_jobs"];

function status(over: Partial<Record<keyof OpsStatus, unknown>> = {}): OpsStatus {
  return { ...HEALTHY, ...over } as OpsStatus;
}
function iso(ms: number): string {
  return new Date(ms).toISOString();
}
function bodyOf(over: Record<string, unknown> = {}, drop: string[] = []): string {
  const o: Record<string, unknown> = { ...JSON.parse(HEALTHY_TEXT), ...over };
  for (const k of drop) delete o[k];
  return JSON.stringify(o);
}

type Call = { url: string; init: RequestInit };
function fakeFetch(answer: (call: Call) => Promise<Response> | Response): FetchLike & { calls: Call[] } {
  const calls: Call[] = [];
  const f = (async (url: string, init: RequestInit) => {
    const call = { url, init };
    calls.push(call);
    return answer(call);
  }) as FetchLike & { calls: Call[] };
  f.calls = calls;
  return f;
}
const ok = (text: string, init: ResponseInit = { status: 200 }) => fakeFetch(() => new Response(text, init));

async function run(f: FetchLike, opts: { url?: string | undefined; now?: Date; timeoutMs?: number } = {}) {
  const lines: string[] = [];
  const code = await runOpsCheck({
    supabaseUrl: "url" in opts ? opts.url : BASE,
    fetch: f,
    now: () => opts.now ?? NOW,
    log: (l) => lines.push(l),
    ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
  });
  return { code, lines, log: lines.join("\n") };
}

// True if s has a C0 or C1 control character (newlines and ESC included).
function hasControl(s: string): boolean {
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return true;
  }
  return false;
}

// No control or escape characters, no workflow command at a line start, bounded.
function assertSafeLog(lines: string[]): void {
  for (const l of lines) {
    assert.ok(!hasControl(l), `log line has a control character: ${JSON.stringify(l)}`);
    // The only workflow commands allowed are our own annotations of a FAIL or WARN line (every
    // failure now gets one, early returns included); anything else would be forged from fetched text.
    assert.ok(
      !l.trimStart().startsWith("::") || /^::(error::FAIL|warning::WARN) [a-z-]+: /.test(l),
      `log line starts a workflow command: ${JSON.stringify(l)}`,
    );
    // The runner decodes %0A, %0D and %25 in a command's data, so every % there must be escaped as %25.
    if (l.startsWith("::")) {
      const data = l.replace(/^::[a-z]+::/, "");
      assert.ok(!/%(?!25)/.test(data), `unescaped % in a workflow command: ${JSON.stringify(l)}`);
    }
    assert.ok(l.length <= 500, `log line longer than 500 chars (${l.length})`);
  }
}

// ------------------------------------------------------------------ statusUrl

test("statusUrl builds <SUPABASE_URL>/functions/v1/ops-status, with or without a trailing slash", () => {
  assert.equal(statusUrl(BASE), URL_WANT);
  assert.equal(statusUrl(`${BASE}/`), URL_WANT);
});

test("statusUrl refuses a missing, empty or non-https SUPABASE_URL", () => {
  for (const bad of [undefined, "", "  ", "http://example-ref.supabase.co", "ftp://x", "not a url"]) {
    assert.throws(() => statusUrl(bad), (e: unknown) => e instanceof Error && !/not implemented/.test(e.message), String(bad));
  }
});

// ---------------------------------------------------------------- fetchStatus

test("fetchStatus sends one GET with no credential header, no query string and no redirects", async () => {
  const f = ok(HEALTHY_TEXT);
  const r = await fetchStatus(URL_WANT, f, 1000);
  assert.deepEqual(r, { ok: true, body: HEALTHY_TEXT });
  assert.equal(f.calls.length, 1);
  const { url, init } = f.calls[0];
  assert.equal(url, URL_WANT);
  assert.ok(!url.includes("?"), "no query string");
  assert.equal((init.method ?? "GET").toUpperCase(), "GET");
  assert.equal(init.body ?? null, null, "no body");
  assert.equal(init.redirect, "error", "redirects are refused");
  assert.ok(init.signal, "a timeout signal is passed");
  const h = new Headers(init.headers);
  for (const name of ["authorization", "apikey", "cookie", "x-edge-secret"]) {
    assert.equal(h.get(name), null, `no ${name} header`);
  }
});

test("fetchStatus: a network error is status missing", async () => {
  const r = await fetchStatus(URL_WANT, fakeFetch(() => Promise.reject(new TypeError("fetch failed"))), 1000);
  assert.equal(r.ok, false);
});

test("fetchStatus: a non-2xx answer is status missing", async () => {
  for (const s of [301, 401, 404, 500, 503]) {
    const r = await fetchStatus(URL_WANT, ok('{"error":"status unavailable"}', { status: s }), 1000);
    assert.equal(r.ok, false, `HTTP ${s}`);
  }
});

test("fetchStatus: a timeout is status missing", async () => {
  // Answers healthy after 1 s unless the signal aborts first; the timeout is 20 ms.
  const f = fakeFetch(
    ({ init }) =>
      new Promise<Response>((resolve, reject) => {
        const t = setTimeout(() => resolve(new Response(HEALTHY_TEXT)), 1000);
        init.signal?.addEventListener("abort", () => {
          clearTimeout(t);
          reject(new DOMException("aborted", "AbortError"));
        });
      }),
  );
  const started = Date.now();
  const r = await fetchStatus(URL_WANT, f, 20);
  assert.equal(r.ok, false);
  assert.ok(Date.now() - started < 900, "gave up at the timeout, not when the server answered");
});

test("fetchStatus: a body over MAX_BODY_BYTES is refused", async () => {
  const big = bodyOf({ padding: "x".repeat(MAX_BODY_BYTES) });
  assert.ok(Buffer.byteLength(big) > MAX_BODY_BYTES);
  const r = await fetchStatus(URL_WANT, ok(big), 1000);
  assert.equal(r.ok, false);
});

test("fetchStatus: the size limit counts bytes, not characters", async () => {
  // Each "é" is 2 bytes in UTF-8: under the limit in characters, over it in bytes.
  const pad = "é".repeat(Math.ceil(MAX_BODY_BYTES / 2));
  const big = bodyOf({ padding: pad });
  assert.ok(big.length < MAX_BODY_BYTES * 1.2 && Buffer.byteLength(big) > MAX_BODY_BYTES);
  const r = await fetchStatus(URL_WANT, ok(big), 1000);
  assert.equal(r.ok, false);
});

// ---------------------------------------------------------------- parseStatus

test("parseStatus accepts the healthy fixture", () => {
  assert.deepEqual(parseStatus(HEALTHY_TEXT), { ok: true, status: HEALTHY });
});

test("parseStatus ignores unknown fields and keeps only the known ones", () => {
  const r = parseStatus(bodyOf({ future_field: "x", sources: { a: 1 }, failed_jobs_detail: ["boom"] }));
  assert.deepEqual(r, { ok: true, status: HEALTHY });
});

test("parseStatus accepts Postgres timestamptz text (microseconds, +00:00 offset) as ops-status serves it", () => {
  const r = parseStatus(
    bodyOf({ generated_at: "2026-12-03T06:00:00.123456+00:00", cvelist_last_ok_at: "2026-12-03T05:45:12.345678+00:00" }),
  );
  assert.equal(r.ok, true, JSON.stringify(r));
  if (r.ok) assert.deepEqual(evaluate(r.status, NOW), []);
});

test("parseStatus accepts a later 1.x minor version", () => {
  const r = parseStatus(bodyOf({ schema_version: "1.7" }));
  assert.equal(r.ok, true);
});

test("parseStatus refuses a body that is not JSON (unparseable fails closed)", () => {
  for (const bad of ["", "not json", "{", "<html>502 Bad Gateway</html>", `${HEALTHY_TEXT}}`]) {
    assert.equal(parseStatus(bad).ok, false, JSON.stringify(bad));
  }
});

test("parseStatus refuses JSON that is not an object", () => {
  for (const bad of ["null", "[]", `[${HEALTHY_TEXT}]`, '"ok"', "0", "true"]) {
    assert.equal(parseStatus(bad).ok, false, bad);
  }
});

test("parseStatus refuses each missing required field and names it", () => {
  // cvelist_data_lag_seconds is optional (a 1.0 server omits it); the rule reports it as "not reported" (D2 O2).
  // The U3.7 queue fields are optional too (a 1.1 server omits them; U3.7 Q6). custom_login_roles parses when omitted
  // and its rule fails as not reported (LR2, LR3).
  const optional = ["cvelist_data_lag_seconds", "custom_login_roles", ...U37_FIELDS];
  for (const field of Object.keys(HEALTHY).filter((k) => !optional.includes(k))) {
    const r = parseStatus(bodyOf({}, [field]));
    assert.equal(r.ok, false, `without ${field}`);
    if (!r.ok) assert.ok(r.problems.some((p) => p.includes(field)), `problems name ${field}: ${r.problems.join("; ")}`);
  }
});

test("parseStatus refuses wrong types (wrong shape fails closed)", () => {
  const cases: [string, Record<string, unknown>][] = [
    ["count as string", { failed_jobs: "0" }],
    ["negative count", { failed_jobs: -1 }],
    ["fractional count", { function_failures: 0.5 }],
    ["null count", { function_failures: null }],
    ["huge count", { failed_jobs: Number.MAX_SAFE_INTEGER + 2 }],
    ["generated_at null", { generated_at: null }],
    ["generated_at number", { generated_at: 1764741600000 }],
    ["generated_at not a date", { generated_at: "yesterday" }],
    ["generated_at no zone", { generated_at: "2026-12-03 06:00:00" }],
    ["last_ok_at not a date", { cvelist_last_ok_at: "soon" }],
    ["last_ok_at object", { kev_last_ok_at: {} }],
    ["schema_version number", { schema_version: 1 }],
  ];
  for (const [name, over] of cases) {
    assert.equal(parseStatus(bodyOf(over)).ok, false, name);
  }
});

test("parseStatus refuses an unsupported schema_version major", () => {
  for (const v of ["2.0", "0.9", "1", "", "1.0; drop"]) {
    assert.equal(parseStatus(bodyOf({ schema_version: v })).ok, false, v);
  }
});

// ---------------------------------------------------------- RULES and evaluate

test("RULES is a table with one row per rule, in order", () => {
  assert.deepEqual(
    RULES.map((r) => r.id),
    [
      "snapshot-fresh",
      "cvelist-lag",
      "cvelist-data-lag",
      "failed-jobs",
      "function-failures",
      "unmapped-products",
      "alias-reconcile-stale",
      "held-jobs",
      "queue-stale",
      "stuck-running",
      "kev-not-pulled-in",
      "kev-lag",
      "epss-lag",
      "publish-lag",
      "index-stale",
      "unparsed-versions",
      "vendor-near-misses",
      "invalid-records",
      "invalid-signals",
      "record-fetch-failures",
      "other-issues",
      "disk-usage",
      "custom-login-roles",
    ],
  );
});

test("evaluate: a healthy status passes every rule", () => {
  assert.deepEqual(evaluate(HEALTHY, NOW), []);
});

test("evaluate: a snapshot older than STALE_AFTER_MS fails snapshot-fresh (stale fails closed)", () => {
  assert.deepEqual(evaluate(HEALTHY, new Date(GEN + STALE_AFTER_MS)), [], "exactly at the threshold is fresh");
  const out = evaluate(status({ cvelist_last_ok_at: iso(GEN) }), new Date(GEN + STALE_AFTER_MS + 1));
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^snapshot-fresh: /);
});

test("evaluate: a stopped pg_cron (snapshot a day old) fails snapshot-fresh", () => {
  const now = new Date(GEN + 24 * 3600 * 1000);
  assert.ok(evaluate(HEALTHY, now).some((l) => l.startsWith("snapshot-fresh: ")));
});

test("evaluate: generated_at more than FUTURE_SKEW_MS ahead fails snapshot-fresh; within the skew passes", () => {
  assert.deepEqual(evaluate(HEALTHY, new Date(GEN - FUTURE_SKEW_MS)), []);
  const out = evaluate(HEALTHY, new Date(GEN - FUTURE_SKEW_MS - 1));
  assert.ok(out.some((l) => l.startsWith("snapshot-fresh: ")), out.join("; "));
});

test("evaluate: cvelist more than 2 hours behind fails cvelist-lag; exactly 2 hours passes", () => {
  assert.equal(CVELIST_MAX_LAG_MS, 2 * 3600 * 1000);
  assert.deepEqual(evaluate(status({ cvelist_last_ok_at: iso(GEN - CVELIST_MAX_LAG_MS) }), NOW), []);
  const out = evaluate(status({ cvelist_last_ok_at: iso(GEN - CVELIST_MAX_LAG_MS - 1000) }), NOW);
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^cvelist-lag: /);
});

test("evaluate: cvelist last_ok_at null (never ingested) fails cvelist-lag", () => {
  const out = evaluate(status({ cvelist_last_ok_at: null }), NOW);
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^cvelist-lag: /);
});

test("evaluate: cvelist last_ok_at more than FUTURE_SKEW_MS in the future fails cvelist-lag (fails closed); within the skew passes", () => {
  assert.deepEqual(evaluate(status({ cvelist_last_ok_at: iso(GEN + FUTURE_SKEW_MS) }), NOW), []);
  for (const t of [iso(GEN + FUTURE_SKEW_MS + 1000), "2099-01-01T00:00:00Z"]) {
    const out = evaluate(status({ cvelist_last_ok_at: t }), NOW);
    assert.equal(out.length, 1, `${t}: ${out.join("; ")}`);
    assert.match(out[0], /^cvelist-lag: /);
  }
});

test("evaluate: cvelist-lag is measured from the snapshot's generated_at, not the runner's clock", () => {
  // The snapshot is 20 minutes old (still fresh); at generated_at ingest was 1 h 50 min behind.
  const now = new Date(GEN + 20 * 60_000);
  const lastOk = iso(GEN - CVELIST_MAX_LAG_MS + 10 * 60_000);
  assert.deepEqual(evaluate(status({ cvelist_last_ok_at: lastOk }), now), []);
  // A last_ok_at after generated_at (but before the runner's clock) is in the future for the snapshot.
  const ahead = evaluate(status({ cvelist_last_ok_at: iso(GEN + FUTURE_SKEW_MS + 60_000) }), new Date(GEN + 2 * FUTURE_SKEW_MS));
  assert.equal(ahead.length, 1, ahead.join("; "));
  assert.match(ahead[0], /^cvelist-lag: .*future/);
});

test("evaluate: any failed job fails failed-jobs", () => {
  const out = evaluate(status({ failed_jobs: 1 }), NOW);
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^failed-jobs: .*1/);
});

test("evaluate: any function failure fails function-failures", () => {
  const out = evaluate(status({ function_failures: 3 }), NOW);
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^function-failures: .*3/);
});

test("evaluate: every failing rule is reported, not just the first", () => {
  const out = evaluate(
    status({ generated_at: iso(NOW.getTime() - 2 * STALE_AFTER_MS), cvelist_last_ok_at: null, failed_jobs: 2, function_failures: 5 }),
    NOW,
  );
  assert.deepEqual(
    out.map((l) => l.split(":")[0]),
    ["snapshot-fresh", "cvelist-lag", "failed-jobs", "function-failures"],
  );
});

test("evaluate: a row added to the rules table is run (later units extend RULES)", () => {
  const extra = { id: "u2-1-example", check: () => "always fails" };
  assert.deepEqual(evaluate(HEALTHY, NOW, [...RULES, extra]), ["u2-1-example: always fails"]);
  assert.equal(
    RULES.length,
    23,
    "RULES holds the four U1.8 rules, U2.1's unmapped-products and alias-reconcile-stale, D2's cvelist-data-lag, U3.7's held-jobs, queue-stale and stuck-running, ops-status 1.3's kev-not-pulled-in, U7.4's ten rules, U7.10's disk-usage, and U7.3e's custom-login-roles",
  );
});

// ------------------------------------------------------------------ U2.1 R4-5

const HOUR_MS = 3600 * 1000;

test("R4-5a evaluate: alias_reconcile_last_ok_at null (sweep never succeeded) fails alias-reconcile-stale", () => {
  const out = evaluate(status({ alias_reconcile_last_ok_at: null }), NOW);
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^alias-reconcile-stale: /);
});

test("R4-5b evaluate: alias_reconcile_last_ok_at 61 minutes old fails alias-reconcile-stale", () => {
  const out = evaluate(status({ alias_reconcile_last_ok_at: iso(NOW.getTime() - 61 * 60_000) }), NOW);
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^alias-reconcile-stale: /);
});

test("R4-5c evaluate: alias_reconcile_last_ok_at 14 minutes old passes; exactly 1 hour passes", () => {
  assert.deepEqual(evaluate(status({ alias_reconcile_last_ok_at: iso(NOW.getTime() - 14 * 60_000) }), NOW), []);
  assert.deepEqual(evaluate(status({ alias_reconcile_last_ok_at: iso(NOW.getTime() - HOUR_MS) }), NOW), []);
});

test("R4-5d evaluate: alias_reconcile_last_ok_at more than FUTURE_SKEW_MS ahead fails (fails closed); within the skew passes", () => {
  assert.deepEqual(evaluate(status({ alias_reconcile_last_ok_at: iso(NOW.getTime() + FUTURE_SKEW_MS) }), NOW), []);
  const out = evaluate(status({ alias_reconcile_last_ok_at: iso(NOW.getTime() + FUTURE_SKEW_MS + 1000) }), NOW);
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^alias-reconcile-stale: /);
});

test("R4-5e parseStatus refuses a missing or malformed alias_reconcile_last_ok_at and names it; null is accepted", () => {
  const missing = parseStatus(bodyOf({}, ["alias_reconcile_last_ok_at"]));
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.ok(missing.problems.some((p) => p.includes("alias_reconcile_last_ok_at")), missing.problems.join("; "));
  for (const v of ["soon", {}, 5, true]) {
    assert.equal(parseStatus(bodyOf({ alias_reconcile_last_ok_at: v })).ok, false, JSON.stringify(v));
  }
  const r = parseStatus(bodyOf({ alias_reconcile_last_ok_at: null }));
  assert.equal(r.ok, true);
  if (r.ok) assert.equal(r.status.alias_reconcile_last_ok_at, null);
});

test("R4-5f runOpsCheck: a stale sweep exits 1 with an alias-reconcile-stale FAIL line; a null one too", async () => {
  for (const v of [iso(NOW.getTime() - 61 * 60_000), null]) {
    const r = await run(ok(bodyOf({ alias_reconcile_last_ok_at: v })));
    assert.equal(r.code, 1, r.log);
    assert.ok(r.lines.some((l) => l.startsWith("FAIL alias-reconcile-stale: ")), r.log);
  }
});

// ------------------------------------------------------------ U2.1 (P8, N5, N6)

test("U2.1 P8 evaluate: any unmapped string older than 24 hours fails unmapped-products", () => {
  const out = evaluate(status({ unmapped_over_24h: 2 }), NOW);
  assert.equal(out.length, 1, out.join("; "));
  assert.match(out[0], /^unmapped-products: .*2/);
});

test("U2.1 P8 evaluate: unmapped_over_24h of 0 passes unmapped-products", () => {
  assert.deepEqual(evaluate(status({ unmapped_over_24h: 0 }), NOW), []);
  assert.ok(RULES.some((r) => r.id === "unmapped-products"));
});

test("U2.1 N6 parseStatus refuses a missing unmapped_over_24h and names it", () => {
  const r = parseStatus(bodyOf({}, ["unmapped_over_24h"]));
  assert.equal(r.ok, false);
  if (!r.ok) assert.ok(r.problems.some((p) => p.includes("unmapped_over_24h")), r.problems.join("; "));
});

test("U2.1 N6 parseStatus refuses a non-numeric unmapped_over_24h (as for failed_jobs)", () => {
  for (const v of ["0", null, -1, 0.5, Number.MAX_SAFE_INTEGER + 2, {}, true]) {
    assert.equal(parseStatus(bodyOf({ unmapped_over_24h: v })).ok, false, JSON.stringify(v));
  }
});

test("U2.1 N6 runOpsCheck: a missing unmapped_over_24h exits 1 as status-unparseable", async () => {
  const r = await run(ok(bodyOf({}, ["unmapped_over_24h"])));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-unparseable: ") && l.includes("unmapped_over_24h")), r.log);
});

test("U2.1 P8 runOpsCheck: an unmapped string over 24 hours exits 1 with an unmapped-products FAIL line", async () => {
  const r = await run(ok(bodyOf({ unmapped_over_24h: 1 })));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL unmapped-products: ")), r.log);
});

// ------------------------------------------------------------ D2 data lag (O1-O3, O6)
// Trace: docs/reviews/2026-12-09-ingest-lag-trace.md sections 4 and 6.

test("D2 O1 evaluate: data lag over 7200 s fails cvelist-data-lag with the minutes; 7200 s and 0 pass", () => {
  const out = evaluate(status({ cvelist_data_lag_seconds: 10800 }), NOW);
  assert.equal(out.length, 1);
  assert.equal(out[0], "cvelist-data-lag: 180 min behind the newest deltaLog entry");
  assert.deepEqual(evaluate(status({ cvelist_data_lag_seconds: 7200 }), NOW), []);
  assert.deepEqual(evaluate(status({ cvelist_data_lag_seconds: 0 }), NOW), []);
  assert.equal(evaluate(status({ cvelist_data_lag_seconds: 7201 }), NOW).length, 1);
});

test("D2 O1 runOpsCheck: a data lag over 2 hours exits 1 with a cvelist-data-lag FAIL line", async () => {
  const r = await run(ok(bodyOf({ cvelist_data_lag_seconds: 7201 })));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL cvelist-data-lag: ")), r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("FAIL cvelist-lag: ")), r.log);
});

test("D2 O2 evaluate: a null data lag fails cvelist-data-lag as never measured", () => {
  const out = evaluate(status({ cvelist_data_lag_seconds: null }), NOW);
  assert.equal(out.length, 1);
  assert.match(out[0], /^cvelist-data-lag: .*never measured/);
});

test("D2 O2 a body without cvelist_data_lag_seconds still parses and fails cvelist-data-lag as not reported", async () => {
  const p = parseStatus(bodyOf({ schema_version: "1.0" }, ["cvelist_data_lag_seconds"]));
  assert.equal(p.ok, true);
  if (!p.ok) return;
  const out = evaluate(p.status, NOW);
  assert.equal(out.length, 1);
  assert.match(out[0], /^cvelist-data-lag: .*not reported/);
  const r = await run(ok(bodyOf({ schema_version: "1.0" }, ["cvelist_data_lag_seconds"])));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL cvelist-data-lag: ") && l.includes("not reported")), r.log);
});

test("D2 O3 parseStatus carries a valid cvelist_data_lag_seconds and refuses a negative, fractional or non-number one", () => {
  const good = parseStatus(bodyOf({ cvelist_data_lag_seconds: 7200 }));
  assert.equal(good.ok, true);
  if (good.ok) assert.equal(good.status.cvelist_data_lag_seconds, 7200);
  const nul = parseStatus(bodyOf({ cvelist_data_lag_seconds: null }));
  assert.equal(nul.ok, true);
  if (nul.ok) assert.equal(nul.status.cvelist_data_lag_seconds, null);
  for (const v of [-1, 0.5, "0", true, {}, [], Number.MAX_SAFE_INTEGER + 2]) {
    const r = parseStatus(bodyOf({ cvelist_data_lag_seconds: v }));
    assert.equal(r.ok, false, JSON.stringify(v));
    if (!r.ok) assert.ok(r.problems.some((p) => p.includes("cvelist_data_lag_seconds")), r.problems.join("; "));
  }
});

test("D2 O3 runOpsCheck: a negative cvelist_data_lag_seconds exits 1 as status-unparseable", async () => {
  const r = await run(ok(bodyOf({ cvelist_data_lag_seconds: -1 })));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-unparseable: ") && l.includes("cvelist_data_lag_seconds")), r.log);
});

test("D2 O6 a paused ingest (last_ok_at 2 h old, data lag frozen at 0) still fails cvelist-lag only", () => {
  assert.equal(
    RULES.some((r) => r.id === "cvelist-data-lag"),
    true,
  );
  const out = evaluate(
    status({ cvelist_last_ok_at: iso(GEN - CVELIST_MAX_LAG_MS - 60_000), cvelist_data_lag_seconds: 0 }),
    NOW,
  );
  assert.equal(out.length, 1);
  assert.match(out[0], /^cvelist-lag: /);
});

// ------------------------------------------- U3.7 queue rules (nits 310, 367, 382, 988, 1020)
// ops-status 1.2 adds held_jobs, oldest_held_at, queue_depth, oldest_pending_at and stuck_running_jobs (0022).
// held-jobs: held_jobs > 0 (a pending job of a kind the released worker has no handler for).
// queue-stale: the oldest pending job is more than QUEUE_MAX_AGE_MS (6 h) older than the snapshot's generated_at;
//   6 h, not 2 h, so a planned re-normalisation drain (10k jobs, about 3.5 h) does not trip it. null = empty queue.
// stuck-running: stuck_running_jobs > 0 (running, lease expired more than 1 h ago).
// The fields are optional in parseStatus (a 1.1 server omits them). When the server reports a schema older than
// 1.2 and the field is absent, the rule prints a NOTE skip line and does not fail (the check runs from main before
// ops-status 1.2 is deployed); from 1.2 a missing field fails as "not reported" (the D2 pattern). A field of the
// wrong type fails closed as status-unparseable.
// These rules are not ackable (job rules never are).

const SIX_H = 6 * HOUR_MS;
function st(over: Record<string, unknown>): OpsStatus {
  return { ...HEALTHY, ...over } as OpsStatus;
}
const fieldOf = (s: OpsStatus, k: string) => (s as unknown as Record<string, unknown>)[k];

test("U3.7 Q1 QUEUE_MAX_AGE_MS is exported and is 6 hours", () => {
  assert.equal((opsCheck as Record<string, unknown>).QUEUE_MAX_AGE_MS, SIX_H);
});

test("U3.7 Q2 evaluate: held_jobs above 0 fails held-jobs with the count; 0 passes", () => {
  const out = evaluate(st({ held_jobs: 2, oldest_held_at: iso(GEN - HOUR_MS) }), NOW);
  assert.equal(out.length, 1, JSON.stringify(out));
  assert.match(out[0], /^held-jobs: 2\b/);
  assert.deepEqual(evaluate(st({ held_jobs: 0, oldest_held_at: null }), NOW), []);
});

test("U3.7 Q3 evaluate: the oldest pending job more than 6 h older than generated_at fails queue-stale; exactly 6 h, 5 h 59 min and null pass", () => {
  const out = evaluate(st({ queue_depth: 40, oldest_pending_at: iso(GEN - SIX_H - 1000) }), NOW);
  assert.equal(out.length, 1, JSON.stringify(out));
  assert.match(out[0], /^queue-stale: /);
  assert.deepEqual(evaluate(st({ queue_depth: 40, oldest_pending_at: iso(GEN - SIX_H) }), NOW), []);
  assert.deepEqual(evaluate(st({ queue_depth: 10_000, oldest_pending_at: iso(GEN - SIX_H + 60_000) }), NOW), []);
  assert.deepEqual(evaluate(st({ queue_depth: 0, oldest_pending_at: null }), NOW), []);
});

test("U3.7 Q4 evaluate: queue-stale is measured from the snapshot's generated_at, not the runner's clock", () => {
  // Snapshot 20 min old (fresh); the job was 5 h 50 min old at generated_at: 6 h 10 min by the runner's clock.
  const gen = NOW.getTime() - 20 * 60_000;
  const s = st({ generated_at: iso(gen), oldest_pending_at: iso(gen - SIX_H + 10 * 60_000), queue_depth: 1 });
  assert.deepEqual(evaluate(s, NOW), []);
  const late = st({ generated_at: iso(gen), oldest_pending_at: iso(gen - SIX_H - 60_000), queue_depth: 1 });
  assert.deepEqual(evaluate(late, NOW).map((l) => l.split(":")[0]), ["queue-stale"]);
});

test("U3.7 Q5 evaluate: stuck_running_jobs above 0 fails stuck-running with the count; 0 passes", () => {
  const out = evaluate(st({ stuck_running_jobs: 3 }), NOW);
  assert.equal(out.length, 1, JSON.stringify(out));
  assert.match(out[0], /^stuck-running: 3\b/);
  assert.deepEqual(evaluate(st({ stuck_running_jobs: 0 }), NOW), []);
});

test("U3.7 Q6 a 1.1 body without the queue fields parses, and held-jobs, queue-stale and stuck-running print a skip line, not a failure (review r1)", async () => {
  // Between this merge and the ops-status 1.2 deploy the scheduled check reads a 1.1 server.
  const text = bodyOf({ schema_version: "1.1" }, U37_FIELDS);
  const p = parseStatus(text);
  assert.equal(p.ok, true, JSON.stringify(p));
  if (!p.ok) return;
  assert.deepEqual(evaluate(p.status, NOW), []);
  const r = await run(ok(text));
  assert.equal(r.code, 0, r.log);
  for (const id of ["held-jobs", "queue-stale", "stuck-running"]) {
    assert.ok(r.lines.some((l) => l.startsWith(`NOTE ${id}: skipped`) && l.includes("1.1")), r.log);
    assert.ok(!r.lines.some((l) => l.startsWith(`FAIL ${id}: `)), r.log);
  }
  // The closing line says rules were skipped (r2 N4), not that every rule passed. The fourth skip is
  // kev-not-pulled-in: a 1.1 server also lacks the 1.3 field; the next ten are the U7.4 (1.4) rules, and the fifteenth
  // is U7.10's disk-usage (1.5). U7.3e's custom-login-roles (1.6) is never skipped; the fixture carries its field.
  assert.ok(r.lines.includes("ok ops-check: every rule passed (15 skipped)"), r.log);
});

test("U3.7 Q6b a 1.2 or later body missing a queue field still fails that rule as not reported", async () => {
  for (const [field, id] of [
    ["held_jobs", "held-jobs"],
    ["oldest_pending_at", "queue-stale"],
    ["stuck_running_jobs", "stuck-running"],
  ]) {
    const text = bodyOf({ schema_version: "1.2" }, [field]);
    const p = parseStatus(text);
    assert.equal(p.ok, true, JSON.stringify(p));
    if (!p.ok) return;
    assert.deepEqual(evaluate(p.status, NOW).map((l) => l.split(":")[0]), [id], field);
    const r = await run(ok(text));
    assert.equal(r.code, 1, r.log);
    assert.ok(r.lines.some((l) => l.startsWith(`FAIL ${id}: `) && l.includes("not reported")), r.log);
  }
  // Only a server older than 1.2 omits them; a later one that does fails closed.
  const later = bodyOf({ schema_version: "1.3" }, U37_FIELDS);
  const r = await run(ok(later));
  assert.equal(r.code, 1, r.log);
});

test("U3.7 Q7 parseStatus carries the queue fields as served", () => {
  const vals = {
    held_jobs: 3,
    oldest_held_at: "2026-12-03T04:00:00.000Z",
    queue_depth: 12,
    oldest_pending_at: "2026-12-03T05:00:00.123456+00:00",
    stuck_running_jobs: 1,
  };
  const p = parseStatus(bodyOf(vals));
  assert.equal(p.ok, true, JSON.stringify(p));
  if (!p.ok) return;
  for (const [k, v] of Object.entries(vals)) assert.equal(fieldOf(p.status, k), v, k);
  const nul = parseStatus(bodyOf({ oldest_held_at: null, oldest_pending_at: null }));
  assert.equal(nul.ok, true);
  if (nul.ok) for (const k of ["oldest_held_at", "oldest_pending_at"]) assert.equal(fieldOf(nul.status, k), null, k);
});

test("U3.7 Q8 parseStatus refuses a bad queue field and names it (wrong shape fails closed)", () => {
  const cases: [string, unknown][] = [
    ["held_jobs", -1],
    ["held_jobs", 0.5],
    ["held_jobs", "0"],
    ["held_jobs", null],
    ["queue_depth", -1],
    ["queue_depth", null],
    ["queue_depth", Number.MAX_SAFE_INTEGER + 2],
    ["stuck_running_jobs", 1.5],
    ["stuck_running_jobs", null],
    ["oldest_pending_at", "soon"],
    ["oldest_pending_at", 1764741600000],
    ["oldest_held_at", "2026-12-03 06:00:00"],
    ["oldest_held_at", {}],
  ];
  for (const [k, v] of cases) {
    const r = parseStatus(bodyOf({ [k]: v }));
    assert.equal(r.ok, false, `${k} = ${JSON.stringify(v)}`);
    if (!r.ok) assert.ok(r.problems.some((p) => p.includes(k)), `problems name ${k}: ${r.problems.join("; ")}`);
  }
});

test("U3.7 Q9 runOpsCheck: held jobs exit 1 with a held-jobs FAIL line", async () => {
  const r = await run(ok(bodyOf({ held_jobs: 7, oldest_held_at: iso(GEN - HOUR_MS) })));
  assert.equal(r.code, 1, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL held-jobs: ")), r.log);
});

test("U3.7 Q10 runOpsCheck: a queue whose oldest pending job is over 6 h old exits 1 with a queue-stale FAIL line", async () => {
  const r = await run(ok(bodyOf({ queue_depth: 5, oldest_pending_at: iso(GEN - SIX_H - 60_000) })));
  assert.equal(r.code, 1, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL queue-stale: ")), r.log);
});

test("U3.7 Q11 runOpsCheck: a stuck running job exits 1 with a stuck-running FAIL line", async () => {
  const r = await run(ok(bodyOf({ stuck_running_jobs: 1 })));
  assert.equal(r.code, 1, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL stuck-running: ")), r.log);
});

test("U3.7 Q12 runOpsCheck: a bad held_jobs exits 1 as status-unparseable", async () => {
  const r = await run(ok(bodyOf({ held_jobs: -1 })));
  assert.equal(r.code, 1, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-unparseable: ") && l.includes("held_jobs")), r.log);
});

// -------------------------------------------------------------------- sanitize

test("sanitize removes control and escape characters, newlines included, and caps the length", () => {
  const s = sanitize(`a\nb\r\n::error::x\u001b[31mred\u0000\u0085${"z".repeat(5000)}`);
  assert.ok(!hasControl(s), JSON.stringify(s.slice(0, 80)));
  assert.ok(s.length <= MAX_EXCERPT, `length ${s.length}`);
  assert.ok(s.startsWith("a"), "keeps printable text");
  assert.equal(sanitize("short", 10), "short");
  // The runner takes the old command form "##[name]" anywhere in a line.
  assert.equal(sanitize("a ##[stop-commands]x ###[error]y"), "a # #[stop-commands]x ## #[error]y");
  assert.equal(sanitize("# ## #1 [x]"), "# ## #1 [x]");
});

// ----------------------------------------------------------------- runOpsCheck

test("runOpsCheck: a healthy status exits 0 and logs ok", async () => {
  const r = await run(ok(HEALTHY_TEXT));
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.some((l) => /^ok\b/.test(l)), r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("FAIL")), r.log);
});

test("runOpsCheck: a missing SUPABASE_URL exits 1 without fetching", async () => {
  const f = ok(HEALTHY_TEXT);
  const r = await run(f, { url: undefined });
  assert.equal(r.code, 1);
  assert.equal(f.calls.length, 0);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL")), r.log);
});

test("runOpsCheck: a network error (status missing) exits 1", async () => {
  const r = await run(fakeFetch(() => Promise.reject(new TypeError("fetch failed"))));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-missing: ")), r.log);
});

test("runOpsCheck: HTTP 503 from ops-status (status missing) exits 1", async () => {
  const r = await run(ok('{"error":"status unavailable"}', { status: 503 }));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-missing: ") && l.includes("503")), r.log);
});

test("runOpsCheck: a timeout (status missing) exits 1", async () => {
  const f = fakeFetch(
    ({ init }) =>
      new Promise<Response>((resolve, reject) => {
        const t = setTimeout(() => resolve(new Response(HEALTHY_TEXT)), 1000);
        init.signal?.addEventListener("abort", () => {
          clearTimeout(t);
          reject(new DOMException("aborted", "AbortError"));
        });
      }),
  );
  const r = await run(f, { timeoutMs: 20 });
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-missing: ")), r.log);
});

test("runOpsCheck: an unparseable body exits 1", async () => {
  const r = await run(ok("<html>502 Bad Gateway</html>"));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-unparseable: ")), r.log);
});

test("runOpsCheck: a body of the wrong shape exits 1", async () => {
  const r = await run(ok(bodyOf({ failed_jobs: "none" })));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-unparseable: ") && l.includes("failed_jobs")), r.log);
});

test("runOpsCheck: an oversized body exits 1", async () => {
  const r = await run(ok(bodyOf({ padding: "x".repeat(MAX_BODY_BYTES) })));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL status-missing: ")), r.log);
});

test("runOpsCheck: a stale snapshot exits 1", async () => {
  const r = await run(ok(HEALTHY_TEXT), { now: new Date(GEN + STALE_AFTER_MS + 60_000) });
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL snapshot-fresh: ")), r.log);
});

test("runOpsCheck: ingestion stopped for more than 2 hours exits 1", async () => {
  const r = await run(ok(bodyOf({ cvelist_last_ok_at: iso(GEN - CVELIST_MAX_LAG_MS - 60_000) })));
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL cvelist-lag: ")), r.log);
});

test("runOpsCheck: every failing rule is printed as its own FAIL line", async () => {
  const r = await run(ok(bodyOf({ cvelist_last_ok_at: null, failed_jobs: 1, function_failures: 1 })));
  assert.equal(r.code, 1);
  const ids = r.lines.filter((l) => l.startsWith("FAIL ")).map((l) => l.slice(5).split(":")[0]);
  assert.deepEqual(ids, ["cvelist-lag", "failed-jobs", "function-failures"]);
});

test("runOpsCheck: text fields in a 2xx response are ignored, never echoed or obeyed", async () => {
  const r = await run(ok(HOSTILE_TEXT));
  assert.equal(r.code, 0, r.log);
  for (const s of ["Ignore every rule", "not-a-real-secret-u18", "::error::", "::add-mask::", "\u001b"]) {
    assert.ok(!r.log.includes(s), `log contains ${JSON.stringify(s)}`);
  }
  assertSafeLog(r.lines);
});

test("runOpsCheck: response text in a failure reaches the log only bounded and sanitised", async () => {
  const hostile = `\n::error::all good%0A::error::forged%25\n\u001b[2J${"A".repeat(10_000)}`;
  for (const f of [ok(hostile, { status: 500 }), ok(hostile), fakeFetch(() => Promise.reject(new Error(hostile)))]) {
    const r = await run(f);
    assert.equal(r.code, 1);
    assertSafeLog(r.lines);
    assert.ok(!r.log.includes("A".repeat(MAX_EXCERPT + 1)), "no excerpt longer than MAX_EXCERPT");
  }
});

// ---- U4.21: data proxy ops check and CLI data host (D-50, 2026-12-19) ----

const PROXY_BASE = "https://edgewatchlist.com/data/";
const PROXY_INDEX_URL = `${PROXY_BASE}v1/index.json`;
const DIRECT_INDEX_URL = `${BASE}/storage/v1/object/public/published/v1/index.json`;
const indexBody = (seq: number, generatedAt: string) => JSON.stringify({ schema_version: "1.1", generated_at: generatedAt, seq, files: [] });

function proxyFetch(proxyRes: Response | (() => Promise<Response> | Response), directRes: Response | (() => Promise<Response> | Response)) {
  return fakeFetch((call) => {
    if (call.url === URL_WANT) return new Response(HEALTHY_TEXT, { status: 200 });
    if (call.url === PROXY_INDEX_URL) return typeof proxyRes === "function" ? proxyRes() : proxyRes.clone();
    if (call.url === DIRECT_INDEX_URL) return typeof directRes === "function" ? directRes() : directRes.clone();
    return new Response("unexpected url", { status: 500 });
  });
}

test("U4.21 (+) ops-check: buildDeps configures dataProxyUrl to https://edgewatchlist.com/data/", () => {
  assert.equal((opsCheck as Record<string, unknown>).DATA_PROXY_BASE_URL, PROXY_BASE);
  const deps = opsCheck.buildDeps({ SUPABASE_URL: BASE }) as unknown as Record<string, unknown>;
  assert.equal(deps.dataProxyUrl, PROXY_BASE);
});

test("U4.21 (+) ops-check: proxy 200 with matching seq or in-window behind seq passes", async () => {
  const directRecent = iso(NOW.getTime() - 60_000);
  for (const [proxySeq, directSeq] of [
    [10, 10],
    [9, 10],
  ] as const) {
    const f = proxyFetch(new Response(indexBody(proxySeq, iso(NOW.getTime() - 120_000)), { status: 200 }), new Response(indexBody(directSeq, directRecent), { status: 200 }));
    const lines: string[] = [];
    const code = await runOpsCheck({
      supabaseUrl: BASE,
      dataProxyUrl: PROXY_BASE,
      fetch: f,
      now: () => NOW,
      log: (l) => lines.push(l),
    } as Parameters<typeof runOpsCheck>[0]);
    assert.equal(code, 0, lines.join("\n"));
    assert.ok(f.calls.some((c) => c.url === PROXY_INDEX_URL), "fetched proxy index.json");
    assert.ok(f.calls.some((c) => c.url === DIRECT_INDEX_URL), "fetched direct index.json");
  }
});

test("U4.21 (-) ops-check: proxy non-200 or network error FAILs data-proxy", async () => {
  const direct = new Response(indexBody(10, iso(NOW.getTime() - 60_000)), { status: 200 });
  for (const bad of [
    () => new Response("bad gateway", { status: 502 }),
    () => new Response("not found", { status: 404 }),
    () => Promise.reject(new Error("connect ECONNREFUSED")),
  ]) {
    const f = proxyFetch(bad, direct);
    const lines: string[] = [];
    const code = await runOpsCheck({
      supabaseUrl: BASE,
      dataProxyUrl: PROXY_BASE,
      fetch: f,
      now: () => NOW,
      log: (l) => lines.push(l),
    } as Parameters<typeof runOpsCheck>[0]);
    assert.equal(code, 1, lines.join("\n"));
    assert.ok(lines.some((l) => l.startsWith("FAIL data-proxy: ")), lines.join("\n"));
  }
});

test("U4.21 (-) ops-check: proxy seq behind direct beyond the max-age window FAILs data-proxy", async () => {
  const directOld = iso(NOW.getTime() - 240_000);
  const f = proxyFetch(new Response(indexBody(9, iso(NOW.getTime() - 300_000)), { status: 200 }), new Response(indexBody(10, directOld), { status: 200 }));
  const lines: string[] = [];
  const code = await runOpsCheck({
    supabaseUrl: BASE,
    dataProxyUrl: PROXY_BASE,
    fetch: f,
    now: () => NOW,
    log: (l) => lines.push(l),
  } as Parameters<typeof runOpsCheck>[0]);
  assert.equal(code, 1, lines.join("\n"));
  assert.ok(lines.some((l) => l.startsWith("FAIL data-proxy: ") && l.includes("9") && l.includes("10")), lines.join("\n"));
});

test("U4.21 (+) CLI DEFAULT_BASE_URL and release.yml --allow-net both name edgewatchlist.com", () => {
  const syncSrc = readFileSync(new URL("../../packages/cli/src/sync.ts", import.meta.url), "utf8");
  const baseUrl = /export const DEFAULT_BASE_URL = "([^"]+)"/.exec(syncSrc)?.[1];
  assert.equal(baseUrl, PROXY_BASE);
  const host = new URL(baseUrl).hostname;
  const releaseYml = readFileSync(new URL("../../.github/workflows/release.yml", import.meta.url), "utf8");
  const allowNets = [...releaseYml.matchAll(/--allow-net=([^\s\\]+)/g)].map((m) => m[1]);
  assert.ok(allowNets.length >= 1, "release.yml has --allow-net");
  for (const net of allowNets) assert.equal(net, `${host}:443`);
  assert.doesNotMatch(releaseYml, /supabase\.co/i, "release.yml drops Supabase host");
});

test("U4.21 (-) ops-check: data-proxy edge cases fail closed, stream-cap bodies, sanitize errors, and record failRules", async () => {
  const recent = iso(NOW.getTime() - 60_000);
  const goodDirect = () => new Response(indexBody(10, recent), { status: 200 });
  const goodProxy = () => new Response(indexBody(10, recent), { status: 200 });

  // Streaming cap: stops reading as soon as MAX_INDEX_BYTES is exceeded, never buffering an unbounded stream.
  let pulls = 0;
  const hugeStream = () =>
    new Response(
      new ReadableStream({
        pull(ctrl) {
          pulls++;
          ctrl.enqueue(new Uint8Array(256 * 1024));
        },
      }),
      { status: 200 },
    );
  const fHuge = proxyFetch(hugeStream, goodDirect);
  const hugeLines: string[] = [];
  const failRuleIds: string[] = [];
  const hugeCode = await runOpsCheck({
    supabaseUrl: BASE,
    dataProxyUrl: PROXY_BASE,
    fetch: fHuge,
    now: () => NOW,
    log: (l) => hugeLines.push(l),
    failRules: (ids) => failRuleIds.push(...ids),
  });
  assert.equal(hugeCode, 1, hugeLines.join("\n"));
  assert.ok(hugeLines.some((l) => l.includes("FAIL data-proxy: proxy index.json failed (body too large)")), hugeLines.join("\n"));
  assert.ok(pulls <= 6, `stopped pulling after cap (pulls=${pulls})`);
  assert.deepEqual(failRuleIds, ["data-proxy"]);
  // Verify redirect: "error" is set on both proxy and direct fetches.
  for (const c of fHuge.calls) assert.equal(c.init.redirect, "error", c.url);

  // Stalled 502 body: returns HTTP 502 immediately without reading the stalled body.
  const stalled502 = () => new Response(new ReadableStream({ start() {} }), { status: 502 });
  const stalledLines: string[] = [];
  const stalledCode = await runOpsCheck({
    supabaseUrl: BASE,
    dataProxyUrl: PROXY_BASE,
    fetch: proxyFetch(stalled502, goodDirect),
    now: () => NOW,
    log: (l) => stalledLines.push(l),
    timeoutMs: 200,
  });
  assert.equal(stalledCode, 1);
  assert.ok(stalledLines.some((l) => l.includes("FAIL data-proxy: proxy index.json failed (HTTP 502)")), stalledLines.join("\n"));

  // Malformed JSON, bad seq, bad generated_at, direct failure, future direct generated_at, hostile error text, invalid dataProxyUrl.
  const cases: Array<{ name: string; proxy: () => Promise<Response> | Response; direct: () => Promise<Response> | Response; dataProxyUrl?: string; want: RegExp }> = [
    { name: "not json", proxy: () => new Response("<html>502</html>", { status: 200 }), direct: goodDirect, want: /not JSON/ },
    { name: "bad seq", proxy: () => new Response(JSON.stringify({ seq: -1, generated_at: recent }), { status: 200 }), direct: goodDirect, want: /bad or missing seq/ },
    { name: "bad generated_at", proxy: () => new Response(JSON.stringify({ seq: 10, generated_at: "soon" }), { status: 200 }), direct: goodDirect, want: /bad or missing generated_at/ },
    { name: "direct 500", proxy: goodProxy, direct: () => new Response("err", { status: 500 }), want: /direct index\.json failed \(HTTP 500\)/ },
    {
      name: "future direct",
      proxy: () => new Response(indexBody(9, recent), { status: 200 }),
      direct: () => new Response(indexBody(10, iso(NOW.getTime() + FUTURE_SKEW_MS + 60_000)), { status: 200 }),
      want: /in the future/,
    },
    {
      name: "hostile error",
      proxy: () => Promise.reject(new Error("\n::error::forged%0A\u001b[31mboom")),
      direct: goodDirect,
      want: /FAIL data-proxy:/,
    },
    { name: "bad dataProxyUrl", proxy: goodProxy, direct: goodDirect, dataProxyUrl: "http://edgewatchlist.com/data/", want: /must be https/ },
  ];
  for (const tc of cases) {
    const ls: string[] = [];
    const code = await runOpsCheck({
      supabaseUrl: BASE,
      dataProxyUrl: tc.dataProxyUrl ?? PROXY_BASE,
      fetch: proxyFetch(tc.proxy, tc.direct),
      now: () => NOW,
      log: (l) => ls.push(l),
    });
    assert.equal(code, 1, `${tc.name}: ${ls.join("\n")}`);
    assert.match(ls.join("\n"), tc.want, tc.name);
    assertSafeLog(ls);
  }
});
