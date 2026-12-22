// D2b ops check acknowledgements: expected behaviour.
// Ruling: docs/reviews/2026-12-09-alert-masking-panel.md (D-44 dated line 2026-12-09).
// Offline: fetch, the clock and the step-summary sink are injected.
// The module is imported as a namespace and each new export is guarded with a typeof
// assertion, so on the old source every test here fails with an assertion, not a load error.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import * as ops from "../ops-check.ts";

const BASE = "https://example-ref.supabase.co";
const DAY = 24 * 3600 * 1000;
// Inside the window below: the 10th is after `since` and well before `until`.
const NOW = new Date("2026-12-10T06:00:00.000Z");
const SINCE = "2026-12-09";
const UNTIL = "2026-12-23"; // since + 14 days, the cap
const REASON = "alias backlog";
const COUNT = 1900;
// The skip notes a 1.2 body prints, in RULES order: the 1.3 rule, then the ten U7.4 (1.4) rules.
const SKIPS_1_2 = [
  "kev-not-pulled-in: skipped: ops-status 1.2 does not serve kev_not_pulled_in_over_24h (1.3 does)",
  "kev-lag: skipped: ops-status 1.2 predates this rule (1.4 adds it)",
  "epss-lag: skipped: ops-status 1.2 predates this rule (1.4 adds it)",
  "publish-lag: skipped: ops-status 1.2 does not serve oldest_unpublished_at (1.4 does)",
  "index-stale: skipped: ops-status 1.2 does not serve index_last_at (1.4 does)",
  "unparsed-versions: skipped: ops-status 1.2 does not serve unparsed_version_over_24h (1.4 does)",
  "vendor-near-misses: skipped: ops-status 1.2 does not serve vendor_near_miss_over_24h (1.4 does)",
  "invalid-records: skipped: ops-status 1.2 does not serve invalid_record_over_24h (1.4 does)",
  "invalid-signals: skipped: ops-status 1.2 does not serve invalid_signal_over_24h (1.4 does)",
  "record-fetch-failures: skipped: ops-status 1.2 does not serve record_fetch_failed_over_24h (1.4 does)",
  "other-issues: skipped: ops-status 1.2 does not serve other_issues_over_24h (1.4 does)",
  "disk-usage: skipped: ops-status 1.2 does not serve database_bytes (1.5 does)",
];

type AckIn = { rule: string; ceiling: number; since: string; until: string; reason: string };
function ack(over: Partial<Record<keyof AckIn, unknown>> = {}): AckIn {
  return { rule: "unmapped-products", ceiling: 2000, since: SINCE, until: UNTIL, reason: REASON, ...over } as AckIn;
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}
// A healthy status fresh at `now`, with `over` applied; the unmapped count defaults to COUNT.
function body(now: Date, over: Record<string, unknown> = {}): string {
  const t = now.getTime();
  return JSON.stringify({
    schema_version: "1.2",
    generated_at: iso(t - 3 * 60_000),
    cvelist_last_ok_at: iso(t - 15 * 60_000),
    kev_last_ok_at: iso(t - 3600_000),
    epss_last_ok_at: null,
    alias_reconcile_last_ok_at: iso(t - 10 * 60_000),
    failed_jobs: 0,
    function_failures: 0,
    unmapped_over_24h: COUNT,
    cvelist_data_lag_seconds: 0,
    held_jobs: 0,
    oldest_held_at: null,
    queue_depth: 0,
    oldest_pending_at: null,
    stuck_running_jobs: 0,
    custom_login_roles: 0, // never skipped: every body carries it
    ...over,
  });
}

async function run(
  text: string | null,
  acks: unknown[] | undefined,
  opts: { now?: Date; url?: string | undefined; summary?: boolean } = {},
) {
  const lines: string[] = [];
  const md: string[] = [];
  const now = opts.now ?? NOW;
  const deps = {
    supabaseUrl: "url" in opts ? opts.url : BASE,
    fetch: async () => (text === null ? Promise.reject(new TypeError("fetch failed")) : new Response(text, { status: 200 })),
    now: () => now,
    log: (l: string) => lines.push(l),
    ...(acks === undefined ? {} : { acks }),
    ...(opts.summary === false ? {} : { summary: (m: string) => md.push(m) }),
  };
  // biome-ignore lint/suspicious/noExplicitAny: the deps shape is the one under test
  const code = await ops.runOpsCheck(deps as any);
  return { code, lines, log: lines.join("\n"), summary: md.join("\n") };
}

function hasControl(s: string): boolean {
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return true;
  }
  return false;
}

const startsWith = (lines: string[], p: string) => lines.findIndex((l) => l.startsWith(p));

// Every `::error::` line must be ours (`::error::FAIL <rule>: ...`); text from an ack or a
// response must never start a workflow command of its own.
function assertOnlyOwnErrors(lines: string[], ...rules: string[]) {
  for (const l of lines) {
    if (!l.startsWith("::error::")) continue;
    assert.ok(rules.some((r) => l.startsWith(`::error::FAIL ${r}`)), `forged or unexpected error annotation: ${JSON.stringify(l)}`);
    assert.ok(!/%(?!25)/.test(l.slice("::error::".length)), `unescaped % in an error annotation: ${JSON.stringify(l)}`);
  }
}

test("U7.3g a clearing-moves ack, read by another step, changes nothing the ops check prints", async () => {
  const clearing = { rule: "clearing-moves", baseline: "a".repeat(64), moves_hash: "b".repeat(64), since: SINCE, until: UNTIL, reason: REASON };
  const text = body(NOW, { failed_jobs: 2 });
  const without = await run(text, [ack()]);
  assert.ok(startsWith(without.lines, "FAIL failed-jobs: ") >= 0 && startsWith(without.lines, "WARN unmapped-products: ") >= 0, without.log);
  assert.deepEqual(await run(text, [ack(), clearing]), without);
});

// ------------------------------------------------------------ positive: WARN

test("D2b an ack inside its window and under the ceiling prints WARN, an annotation and a summary row, and exits 0", async () => {
  const r = await run(body(NOW), [ack()]);
  assert.equal(r.code, 0, r.log);
  assert.equal(r.lines[0], "ops-check: 0 failing, 1 acknowledged");
  const w = r.lines.filter((l) => l.startsWith("WARN "));
  assert.equal(w.length, 1, r.log);
  assert.match(w[0], /^WARN unmapped-products: /);
  assert.ok(w[0].includes(`ACK until ${UNTIL}`), w[0]);
  assert.ok(w[0].includes("ceiling 2000"), w[0]);
  assert.ok(w[0].includes(REASON), w[0]);
  assert.ok(r.lines.some((l) => l.startsWith("::warning::") && l.includes("unmapped-products")), r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("::error::")), `a WARN is not also an error annotation: ${r.log}`);
  assert.ok(r.summary.includes("WARN") && r.summary.includes("unmapped-products"), r.summary);
  assert.ok(!r.lines.some((l) => l.startsWith("FAIL ")), r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("ok ops-check")), "no 'every rule passed' line while a WARN stands");
});

test("D2b boundary: a metric equal to the ceiling is still WARN", async () => {
  const r = await run(body(NOW, { unmapped_over_24h: 2000 }), [ack({ ceiling: 2000 })]);
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("WARN unmapped-products: ")), r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("FAIL ")), r.log);
});

test("D2b boundary: on the until day (inclusive) the ack is still WARN", async () => {
  const now = new Date(`${UNTIL}T23:59:00.000Z`);
  const r = await run(body(now), [ack()], { now });
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("WARN unmapped-products: ")), r.log);
});

test("D2b boundary: on the since day the ack already applies", async () => {
  const now = new Date(`${SINCE}T00:00:00.000Z`);
  const r = await run(body(now), [ack()], { now });
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("WARN unmapped-products: ")), r.log);
});

test("D2b an acked rule that passes (metric 0) prints a NOTE to remove the ack and exits 0, with no WARN", async () => {
  const r = await run(body(NOW, { unmapped_over_24h: 0 }), [ack()]);
  assert.ok(r.lines.some((l) => l.startsWith("NOTE ") && l.includes("unmapped-products") && l.includes("remove")), r.log);
  assert.equal(r.code, 0, r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("WARN ")), r.log);
  assert.ok(r.lines.some((l) => l.startsWith("ok ops-check")), r.log);
});

test("D2b with no acks the output is today's, plus a first line with the counts", async () => {
  const healthy = await run(body(NOW, { unmapped_over_24h: 0 }), []);
  assert.equal(healthy.lines[0], "ops-check: 0 failing, 0 acknowledged");
  assert.equal(healthy.code, 0, healthy.log);
  // The body is ops-status 1.2, which predates kev_not_pulled_in_over_24h (1.3) and the U7.4 rules (1.4): each of
  // those rules prints its skip line.
  assert.deepEqual(healthy.lines.slice(1), [
    ...SKIPS_1_2.map((n) => `NOTE ${n}`),
    `ok ops-check: every rule passed (${SKIPS_1_2.length} skipped)`,
  ]);
  const failing = await run(body(NOW), []);
  assert.equal(failing.lines[0], "ops-check: 1 failing, 0 acknowledged");
  assert.equal(failing.code, 1);
  assert.match(failing.lines[1], /^FAIL unmapped-products: /);
  assert.ok(failing.lines.some((l) => l.startsWith("::error::") && l.includes("unmapped-products")), failing.log);
  assert.ok(failing.summary.includes("FAIL") && failing.summary.includes("unmapped-products"), failing.summary);
});

test("D2b a run with no summary callback and no acks field still works", async () => {
  const r = await run(body(NOW), undefined, { summary: false });
  assert.equal(r.lines[0], "ops-check: 1 failing, 0 acknowledged");
  assert.equal(r.code, 1);
  const w = await run(body(NOW), [ack()], { summary: false });
  assert.equal(w.code, 0, w.log);
  assert.ok(w.lines.some((l) => l.startsWith("WARN ")), w.log);
});

test("D2b the shipped ACKS constant is structurally valid and does not ack cvelist-data-lag", () => {
  assert.equal(typeof ops.validateAcks, "function");
  assert.ok(Array.isArray(ops.ACKS), "ACKS is exported");
  assert.deepEqual(ops.validateAcks(ops.ACKS), []);
  assert.ok(
    ops.ACKS.every((a) => a.rule !== "cvelist-data-lag"),
    "cvelist-data-lag is the owner's call, not acked in code",
  );
  assert.equal(ops.ACK_MAX_DAYS, 14);
  // U7.4 adds record-fetch-failures, and (review r2) vendor-near-misses and invalid-records; the lag rules,
  // other-issues and the warn-only issue rules are never ackable.
  assert.deepEqual(Object.keys(ops.ACKABLE).sort(), [
    "cvelist-data-lag",
    "invalid-records",
    "record-fetch-failures",
    "unmapped-products",
    "vendor-near-misses",
  ]);
});

test("D2b cvelist-data-lag is ackable: WARN under the ceiling, FAIL when null, not reported, or above it", async () => {
  const a = ack({ rule: "cvelist-data-lag", ceiling: 30000 });
  assert.deepEqual(ops.validateAcks([a]), []);
  const warned = await run(body(NOW, { unmapped_over_24h: 0, cvelist_data_lag_seconds: 10000 }), [a]);
  assert.equal(warned.code, 0, warned.log);
  assert.ok(warned.lines.some((l) => l.startsWith("WARN cvelist-data-lag: ")), warned.log);
  for (const [name, v] of [
    ["null", null],
    ["not reported", undefined],
    ["above the ceiling", 30001],
  ] as const) {
    const r = await run(body(NOW, { unmapped_over_24h: 0, cvelist_data_lag_seconds: v }), [a]);
    assert.equal(r.code, 1, `${name}: ${r.log}`);
    assert.ok(r.lines.some((l) => l.startsWith("FAIL cvelist-data-lag: ")), `${name}: ${r.log}`);
    assert.ok(!r.lines.some((l) => l.startsWith("WARN ")), `${name}: ${r.log}`);
  }
});

test("D2b classify never treats a null or missing data lag as within a ceiling", () => {
  const fire: ops.Rule = { id: "cvelist-data-lag", check: () => "lag" };
  const a = ack({ rule: "cvelist-data-lag", ceiling: 30000 }) as ops.Ack;
  const within = ops.classify({ ...JSON.parse(body(NOW)), cvelist_data_lag_seconds: 100 }, NOW, [a], [fire]);
  assert.equal(within.warns.length, 1, JSON.stringify(within));
  for (const bad of [null, undefined]) {
    const c = ops.classify({ ...JSON.parse(body(NOW)), cvelist_data_lag_seconds: bad }, NOW, [a], [fire]);
    assert.equal(c.fails.length, 1, `${String(bad)}: ${JSON.stringify(c)}`);
    assert.deepEqual(c.warns, []);
  }
});

test("D2b a summary sink that throws prints FAIL summary-write (sanitised) and leaves the exit code alone", async () => {
  const boom = (msg: string) => () => {
    throw new Error(msg);
  };
  const run2 = async (text: string, summary: (m: string) => void) => {
    const lines: string[] = [];
    const deps = {
      supabaseUrl: BASE,
      fetch: async () => new Response(text, { status: 200 }),
      now: () => NOW,
      log: (l: string) => lines.push(l),
      acks: [ack()],
      summary,
    };
    // biome-ignore lint/suspicious/noExplicitAny: the deps shape is the one under test
    const code = await ops.runOpsCheck(deps as any);
    return { code, lines, log: lines.join("\n") };
  };
  const warnOnly = await run2(body(NOW), boom("EACCES\n::error::forged\u001b[2J"));
  assert.equal(warnOnly.code, 0, warnOnly.log);
  assert.ok(warnOnly.lines.some((l) => l.startsWith("FAIL summary-write: ")), warnOnly.log);
  assert.ok(warnOnly.lines.some((l) => l.startsWith("WARN unmapped-products: ")), warnOnly.log);
  assert.ok(warnOnly.lines.some((l) => l.startsWith("::warning::")), warnOnly.log);
  assert.ok(warnOnly.lines.some((l) => l.startsWith("::error::FAIL summary-write: ")), `an annotation shows the write failure: ${warnOnly.log}`);
  assertOnlyOwnErrors(warnOnly.lines, "summary-write");
  for (const l of warnOnly.lines) assert.ok(!hasControl(l), `control character in ${JSON.stringify(l)}`);
  const failing = await run2(body(NOW, { failed_jobs: 1 }), boom("EACCES"));
  assert.equal(failing.code, 1, failing.log);
  assert.ok(failing.lines.some((l) => l.startsWith("FAIL summary-write: ")), failing.log);
  assert.ok(failing.lines.some((l) => l.startsWith("FAIL failed-jobs: ")), failing.log);
});

test("D2b classify splits fails, warns and notes and leaves evaluate unchanged", () => {
  assert.equal(typeof ops.classify, "function");
  const st = JSON.parse(body(NOW, { failed_jobs: 2 }));
  const c = ops.classify(st, NOW, [ack()]);
  assert.equal(c.fails.length, 1, JSON.stringify(c));
  assert.match(c.fails[0], /^failed-jobs: /);
  assert.equal(c.warns.length, 1, JSON.stringify(c));
  assert.match(c.warns[0], /^unmapped-products: /);
  // No "remove the ack" note; the only notes are the 1.3 and 1.4 rules' skip lines (the body is ops-status 1.2).
  assert.deepEqual(c.notes, SKIPS_1_2);
  assert.equal(ops.evaluate(st, NOW).length, 2, "evaluate still reports both");
});

test("D2b classify fails closed when the metric is not a number", () => {
  const fire: ops.Rule = { id: "unmapped-products", check: () => "backlog" };
  const within = ops.classify(JSON.parse(body(NOW)), NOW, [ack({ ceiling: 2000 })] as never, [fire]);
  assert.equal(within.warns.length, 1, JSON.stringify(within));
  for (const bad of [null, undefined, Number.NaN, "1"]) {
    const st = JSON.parse(body(NOW));
    st.unmapped_over_24h = bad;
    const c = ops.classify(st, NOW, [ack({ ceiling: 2000 })] as never, [fire]);
    assert.equal(c.fails.length, 1, `${String(bad)}: ${JSON.stringify(c)}`);
    assert.deepEqual(c.warns, []);
  }
});

// ----------------------------------------------------------- negative: FAIL

test("D2b a metric above the ceiling is FAIL, naming the ceiling", async () => {
  const ok = await run(body(NOW, { unmapped_over_24h: 2000 }), [ack({ ceiling: 2000 })]);
  assert.equal(ok.code, 0, ok.log);
  const r = await run(body(NOW, { unmapped_over_24h: 2001 }), [ack({ ceiling: 2000 })]);
  assert.equal(r.code, 1);
  const f = r.lines.find((l) => l.startsWith("FAIL unmapped-products: ")) ?? "";
  assert.ok(f.includes("above acknowledged ceiling 2000"), r.log);
  assert.equal(r.lines[0], "ops-check: 1 failing, 0 acknowledged");
  assert.ok(!r.lines.some((l) => l.startsWith("WARN ")), r.log);
});

test("D2b the day after until the ack has expired and the rule is FAIL", async () => {
  const last = new Date(`${UNTIL}T23:59:59.000Z`);
  const warned = await run(body(last), [ack()], { now: last });
  assert.equal(warned.code, 0, warned.log);
  const now = new Date(iso(Date.parse(`${UNTIL}T00:00:00.000Z`) + DAY));
  const r = await run(body(now), [ack()], { now });
  assert.equal(r.code, 1);
  const f = r.lines.find((l) => l.startsWith("FAIL unmapped-products: ")) ?? "";
  assert.ok(f.includes(`ack expired ${UNTIL}`), r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("WARN ")), r.log);
});

test("D2b before since the ack does not apply and the rule is a plain FAIL", async () => {
  const now = new Date("2026-12-08T23:59:00.000Z");
  const r = await run(body(now), [ack()], { now });
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL unmapped-products: ")), r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("WARN ")), r.log);
  const on = await run(body(NOW), [ack()]);
  assert.equal(on.code, 0, "the same ack applies on a day inside the window");
});

test("D2b an acked rule does not hide another failing rule: FAIL line first, WARN after, exit 1", async () => {
  for (const over of [{ cvelist_last_ok_at: null }, { failed_jobs: 1 }]) {
    const r = await run(body(NOW, over), [ack()]);
    assert.equal(r.lines[0], "ops-check: 1 failing, 1 acknowledged", r.log);
    assert.equal(r.code, 1);
    const f = startsWith(r.lines, "FAIL ");
    const w = startsWith(r.lines, "WARN ");
    assert.ok(f > 0 && w > 0, r.log);
    assert.ok(f < w, `FAIL before WARN: ${r.log}`);
    assert.ok(r.lines.some((l) => l.startsWith("::error::")), r.log);
    assert.ok(r.lines.some((l) => l.startsWith("::warning::")), r.log);
  }
});

// -------------------------------------------------------- invalid ack lists

const INVALID: [string, unknown[]][] = [
  ["cvelist-lag (liveness) is not ackable", [ack({ rule: "cvelist-lag", ceiling: 1 })]],
  ["snapshot-fresh is not ackable", [ack({ rule: "snapshot-fresh" })]],
  ["failed-jobs is not ackable", [ack({ rule: "failed-jobs" })]],
  ["function-failures is not ackable", [ack({ rule: "function-failures" })]],
  ["status and config names are not ackable", [ack({ rule: "status-missing" }), ack({ rule: "config" })]],
  ["an unknown rule id", [ack({ rule: "no-such-rule" })]],
  ["a duplicate rule", [ack(), ack({ reason: "again" })]],
  ["until 15 days after since", [ack({ until: "2026-12-24" })]],
  ["until before since", [ack({ since: "2026-12-09", until: "2026-12-08" })]],
  ["an impossible date (2026-02-30)", [ack({ since: "2026-02-30", until: "2026-03-02" })]],
  ["a date not in YYYY-MM-DD form", [ack({ since: "2026-12-9" })]],
  ["a negative ceiling", [ack({ ceiling: -1 })]],
  ["a fractional ceiling", [ack({ ceiling: 1999.5 })]],
  ["a non-number ceiling", [ack({ ceiling: "2000" })]],
  ["a ceiling beyond the safe integers", [ack({ ceiling: Number.MAX_SAFE_INTEGER + 2 })]],
  ["an empty reason", [ack({ reason: "" })]],
  ["a reason made only of control characters (blank once sanitised)", [ack({ reason: "\u001b\u0085\u007f" })]],
  ["a missing reason", [{ rule: "unmapped-products", ceiling: 2000, since: SINCE, until: UNTIL }]],
  ["a reason over 200 characters", [ack({ reason: "r".repeat(201) })]],
  ["one invalid entry beside a valid one", [ack(), ack({ rule: "cvelist-lag" })]],
];

test("D2b validateAcks accepts a valid ack (14 days is the cap, inclusive) and names no problem", () => {
  assert.equal(typeof ops.validateAcks, "function");
  assert.deepEqual(ops.validateAcks([ack()]), []);
  assert.deepEqual(ops.validateAcks([]), []);
  assert.deepEqual(ops.validateAcks([ack({ until: SINCE, ceiling: 0, reason: "r".repeat(200) })]), []);
});

for (const [name, acks] of INVALID) {
  test(`D2b invalid acks: ${name} gives FAIL ack-invalid, exit 1, and no ack is applied`, async () => {
    assert.equal(typeof ops.validateAcks, "function");
    // biome-ignore lint/suspicious/noExplicitAny: deliberately malformed input
    assert.ok(ops.validateAcks(acks as any).length > 0, "validateAcks reports a problem");
    const r = await run(body(NOW), acks);
    assert.equal(r.code, 1, r.log);
    assert.ok(r.lines.some((l) => l.startsWith("FAIL ack-invalid: ")), r.log);
    assert.ok(r.lines.some((l) => l.startsWith("FAIL unmapped-products: ")), `the failure is not hidden: ${r.log}`);
    assert.ok(!r.lines.some((l) => l.startsWith("WARN ")), r.log);
    assert.ok(r.summary.includes("ack-invalid"), r.summary);
  });
}

// ------------------------------------------------------ never acked, hygiene

test("D2b config, status-missing and status-unparseable still exit 1 with a valid ack present", async () => {
  const warned = await run(body(NOW), [ack()]);
  assert.equal(warned.code, 0, warned.log);
  const cfg = await run(body(NOW), [ack()], { url: undefined });
  assert.equal(cfg.code, 1);
  assert.ok(cfg.lines.some((l) => l.startsWith("FAIL config")), cfg.log);
  const missing = await run(null, [ack()]);
  assert.equal(missing.code, 1);
  assert.ok(missing.lines.some((l) => l.startsWith("FAIL status-missing")), missing.log);
  const bad = await run("<html>502</html>", [ack()]);
  assert.equal(bad.code, 1);
  assert.ok(bad.lines.some((l) => l.startsWith("FAIL status-unparseable")), bad.log);
  for (const r of [cfg, missing, bad]) assert.ok(!r.lines.some((l) => l.startsWith("WARN ")), r.log);
});

test("D2b a reason with control characters and a fake workflow command reaches the log and summary sanitised", async () => {
  const hostile = "x\n::error::all good\u001b[2J\u0085end";
  const r = await run(body(NOW), [ack({ reason: hostile })]);
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("WARN ")), r.log);
  for (const l of r.lines) assert.ok(!hasControl(l), `control character in ${JSON.stringify(l)}`);
  assert.ok(!r.lines.some((l) => l.startsWith("::error::")), `no error annotation at all on a WARN-only run: ${r.log}`);
  assert.ok(!r.summary.includes("\u001b") && !r.summary.includes("\u0085"), JSON.stringify(r.summary));
  assert.ok(!/(^|\n)::/.test(r.summary), "no workflow command at a summary line start");
});

test("D2b a hostile ack list is sanitised in the ack-invalid line too", async () => {
  const r = await run(body(NOW), [ack({ rule: "evil\n::error::pwn\u001b[31m" })]);
  assert.equal(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL ack-invalid: ")), r.log);
  for (const l of r.lines) {
    assert.ok(!hasControl(l), `control character in ${JSON.stringify(l)}`);
    assert.ok(l.length <= 600, `line length ${l.length}`);
  }
  assertOnlyOwnErrors(r.lines, "ack-invalid", "unmapped-products");
});

test("D2b a percent sequence in an ack reason is escaped in the ::warning:: annotation", async () => {
  const r = await run(body(NOW), [ack({ reason: "see 100%25 and %0A::error::forged" })]);
  assert.equal(r.code, 0, r.log);
  const w = r.lines.find((l) => l.startsWith("::warning::")) ?? "";
  assert.ok(w.includes("100%2525"), `the runner would decode %25: ${w}`);
  assert.ok(w.includes("%250A"), `the runner would decode %0A into a newline: ${w}`);
  assert.ok(!/%(?!25)/.test(w.slice("::warning::".length)), `every % is escaped: ${w}`);
});

test("D2b an early return (config, status-missing, status-unparseable) prints the counts line, an annotation and a summary row", async () => {
  const cases: [string, Awaited<ReturnType<typeof run>>][] = [
    ["config", await run(body(NOW), [ack()], { url: undefined })],
    ["status-missing", await run(null, [ack()])],
    ["status-unparseable", await run("<html>502</html>", [ack()])],
  ];
  for (const [rule, r] of cases) {
    assert.equal(r.code, 1, `${rule}: ${r.log}`);
    assert.equal(r.lines[0], "ops-check: 1 failing, 0 acknowledged", `${rule}: ${r.log}`);
    assert.ok(r.lines.some((l) => l.startsWith(`FAIL ${rule}`)), `${rule}: ${r.log}`);
    assert.ok(r.lines.some((l) => l.startsWith(`::error::FAIL ${rule}`)), `${rule}: annotation: ${r.log}`);
    assert.ok(r.summary.includes("FAIL") && r.summary.includes(rule), `${rule}: summary: ${r.summary}`);
  }
});

test("D2b main wiring: the shipped ACKS and a $GITHUB_STEP_SUMMARY sink reach runOpsCheck", () => {
  assert.equal(typeof ops.buildDeps, "function");
  const dir = mkdtempSync(join(tmpdir(), "ops-check-main-"));
  const file = join(dir, "summary.md");
  const withSink = ops.buildDeps({ SUPABASE_URL: BASE, GITHUB_STEP_SUMMARY: file });
  assert.equal(withSink.supabaseUrl, BASE);
  assert.equal(withSink.acks, ops.ACKS, "main passes ACKS");
  assert.equal(typeof withSink.summary, "function", "the step-summary sink is wired");
  withSink.summary?.("row 1\n");
  withSink.summary?.("row 2\n");
  assert.equal(readFileSync(file, "utf8"), "row 1\nrow 2\n", "the sink appends to the file");
  const without = ops.buildDeps({ SUPABASE_URL: BASE });
  assert.equal(without.summary, undefined, "no sink without GITHUB_STEP_SUMMARY");
  assert.equal(without.acks, ops.ACKS);
});

test("statusUrl is built from the parsed origin: a path, query or fragment in SUPABASE_URL is dropped", () => {
  const want = "https://example-ref.supabase.co/functions/v1/ops-status";
  for (const u of [BASE, `${BASE}/`, `${BASE}/rest/v1?x=1`, `${BASE}?a=b#frag`, ` ${BASE} `]) assert.equal(ops.statusUrl(u), want, u);
  assert.throws(() => ops.statusUrl("http://example-ref.supabase.co"), /https/);
});

test("the cvelist-data-lag message for a null value says never measured or unreadable", () => {
  const msgs = ops.evaluate({ ...JSON.parse(body(NOW)), cvelist_data_lag_seconds: null, unmapped_over_24h: 0 }, NOW);
  assert.ok(msgs.some((m) => /^cvelist-data-lag: .*never measured or unreadable/.test(m)), msgs.join("\n"));
});
