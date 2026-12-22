// U7.3g PR 3a: the ops check's series of published states and its acks, expected behaviour (U7.3 spec, U7.3g "Verify").
// The limits are the panel's of 2026-12-21: more than 10 moves between runs fails, more than 50 over 6 days fails.
// Offline builders only (D-72). The module is loaded with a guard, so on the old source each test fails on an assertion.
import assert from "node:assert/strict";
import { test } from "node:test";
import { type ClearingMove, type DiffResult, diffStates, hashMoves } from "../clearing-moves.ts";
import type { ClearingAck, Series } from "../clearing-series.ts";
import { validateAcks } from "../ops-check.ts";

const mod = await import("../clearing-series.ts").catch(() => null);
function m(): NonNullable<typeof mod> {
  assert.ok(mod, "scripts/clearing-series.ts exists");
  return mod;
}

const HOUR = 3600_000;
const DAY = 24 * HOUR;
const NOW = new Date("2026-12-20T12:00:00.000Z");
const ago = (ms: number) => new Date(NOW.getTime() - ms).toISOString();
const sha = (c: string) => c.repeat(64);
const LIVE = sha("f");
const LAST = sha("1");
const OLD = sha("0");

const move = (i: number, over: Partial<ClearingMove> = {}): ClearingMove => ({
  kind: "verdict-clear",
  vendor: "acme",
  cve: `CVE-2026-${10000 + i}`,
  product: "acme-gw",
  version: "7.0.0",
  from: "affected",
  to: "not_listed",
  ...over,
});
const moves = (n: number, start = 0) => Array.from({ length: n }, (_, i) => move(start + i));
const metrics = { elapsedMs: 1, rssBytes: 1 };
const ok = (list: ClearingMove[]): DiffResult => ({ ok: true, moves: list, hash: hashMoves(list), metrics });

// A series over 6 days old with an entry 5 days old (the slow baseline) and one 4 hours old (the sudden baseline).
const series = (over: Partial<Series> = {}): Series => ({
  version: 1,
  started_at: ago(10 * DAY),
  entries: [
    { at: ago(5 * DAY), index_sha256: OLD },
    { at: ago(4 * HOUR), index_sha256: LAST },
  ],
  reports: [],
  ...over,
});
const report = (list: ClearingMove[], baseline = LAST, at = ago(HOUR)) => ({ at, baseline, hash: hashMoves(list), moves: list });
const ack = (list: ClearingMove[], over: Partial<ClearingAck> = {}): ClearingAck => ({
  rule: "clearing-moves",
  baseline: LAST,
  moves_hash: hashMoves(list),
  since: "2026-12-20",
  until: "2026-12-27",
  reason: "planned vendor republish",
  ...over,
});
const run = (s: Series, sudden: ClearingMove[], slow: ClearingMove[] = sudden, acks: ClearingAck[] = []) =>
  m().applyRun(s, LIVE, { sudden: ok(sudden), slow: ok(slow) }, acks, NOW);
const newest = (s: Series) => s.entries[s.entries.length - 1].index_sha256;

test("no move (an NV re-normalisation that clears nothing): passes, and the live state joins the series", () => {
  const r = run(series(), []);
  assert.deepEqual([r.fails, r.warns, r.notes], [[], [], []]);
  assert.deepEqual(r.series.entries.map((e) => e.index_sha256), [OLD, LAST, LIVE]);
});

test("a sudden drop of 10 moves passes with a note", () => {
  const r = run(series(), moves(10));
  assert.deepEqual(r.fails, []);
  assert.equal(r.notes.length, 2);
  assert.equal(newest(r.series), LIVE);
});

test("a sudden drop of 11 moves fails, names baseline and list, records the list and keeps the baseline", () => {
  const list = moves(11);
  const r = run(series(), list);
  assert.equal(r.fails.length, 1);
  assert.match(r.fails[0], /^clearing-moves: sudden drop: 11 clearing moves over the limit of 10 /);
  assert.ok(r.fails[0].includes(LAST) && r.fails[0].includes(hashMoves(list)));
  assert.equal(newest(r.series), LAST);
  assert.deepEqual(r.series.reports, [report(list, LAST, NOW.toISOString())]);
  // The next run still compares with the same baseline, so the failure repeats, and its list is recorded once.
  const again = run(r.series, list);
  assert.equal(again.fails.length, 1);
  assert.equal(again.series.reports.length, 1);
});

test("a slow drop of 50 moves passes; 51 fails while the live state is still accepted", () => {
  assert.deepEqual(run(series(), [], moves(50)).fails, []);
  const r = run(series(), [], moves(51));
  assert.equal(r.fails.length, 1);
  assert.match(r.fails[0], /^clearing-moves: slow drop: 51 clearing moves over the limit of 50 /);
  assert.ok(r.fails[0].includes(OLD));
  assert.equal(newest(r.series), LIVE);
});

test("an acked list passes with a warning in both diffs, and the live state is accepted", () => {
  const list = moves(800);
  const r = run(series({ reports: [report(list)] }), list, list, [ack(list)]);
  assert.deepEqual(r.fails, []);
  assert.equal(r.warns.length, 2);
  assert.match(r.warns[0], /^clearing-moves: sudden drop: 800 clearing moves acknowledged /);
  assert.deepEqual(r.notes, []); // no advice to remove an ack that is in use
  assert.equal(newest(r.series), LIVE);
});

test("extra moves during an acked drain are counted: 10 pass, 11 fail", () => {
  const list = moves(800);
  const s = series({ reports: [report(list)] });
  assert.deepEqual(run(s, moves(810), moves(810), [ack(list)]).fails, []);
  const r = run(s, moves(811), moves(811), [ack(list)]);
  assert.equal(r.fails.length, 1);
  assert.match(r.fails[0], /sudden drop: 11 clearing moves over/);
  assert.equal(newest(r.series), LAST);
});

test("two acks on one baseline cover the union of their lists", () => {
  const [a, b] = [moves(300), moves(300, 300)];
  const s = series({ reports: [report(a), report(b)] });
  assert.deepEqual(run(s, moves(600), moves(600), [ack(a), ack(b)]).fails, []);
});

test("an ack for another baseline does not cover a sudden drop", () => {
  const list = moves(20);
  const r = run(series({ reports: [report(list, OLD)] }), list, [], [ack(list, { baseline: OLD })]);
  assert.match(r.fails[0], /sudden drop: 20 /);
});

test("an ack whose hash matches no recorded list covers nothing and is noted", () => {
  const r = run(series(), moves(20), [], [ack(moves(19))]);
  assert.match(r.fails[0], /sudden drop: 20 /);
  assert.ok(r.notes.some((n) => n.includes("matches no move")));
});

test("an ack outside its window covers nothing", () => {
  const list = moves(20);
  const s = series({ reports: [report(list)] });
  for (const w of [{ since: "2026-12-21" }, { since: "2026-12-10", until: "2026-12-19" }]) {
    assert.equal(run(s, list, [], [ack(list, w)]).fails.length, 1);
  }
});

test("a sudden ack matches the exact move: the same item cleared at another version is counted", () => {
  const list = moves(11);
  const other = list.map((x) => ({ ...x, version: "7.0.1" }));
  const r = run(series({ reports: [report(list)] }), other, [], [ack(list)]);
  assert.match(r.fails[0], /sudden drop: 11 /);
});

test("after an ack is accepted, the slow diff does not count its items, found from an older baseline", () => {
  const list = moves(100);
  // The baseline has moved on since the ack, and the older state shows the same items at another version and verdict.
  const slow = list.map((x) => ({ ...x, version: "6.9.0", from: "unverified", to: "not_affected" }));
  const s = series({ reports: [report(list, sha("a"), ago(DAY))] });
  const acks = [ack(list, { baseline: sha("a") })];
  assert.deepEqual(run(s, [], slow, acks).fails, []);
  // Items outside the acked list still count against the budget.
  assert.deepEqual(run(s, [], [...slow, ...moves(50, 500)], acks).fails, []);
  assert.match(run(s, [], [...slow, ...moves(51, 500)], acks).fails[0], /slow drop: 51 /);
});

test("the slow diff counts a pattern move at a version the ack did not list", () => {
  const p = (v: number) => move(1, { kind: "pattern-clear", version: `7.0.${v}` });
  const list = Array.from({ length: 60 }, (_, i) => p(i));
  const s = series({ reports: [report(list, sha("a"), ago(DAY))] });
  const later = Array.from({ length: 60 }, (_, i) => p(100 + i));
  assert.match(run(s, [], [...list, ...later], [ack(list, { baseline: sha("a") })]).fails[0], /slow drop: 60 /);
});

test("the slow diff counts an acked safe-version row that is later published at another safe version", () => {
  for (const kind of ["lowest-clear-lowered", "lowest-clear-added"] as const) {
    const rows = (from: string, to: string) => Array.from({ length: 60 }, (_, i) => move(i, { kind, train: "7.2", version: "", from, to }));
    const list = rows("7.2.9", "7.2.4");
    const s = series({ reports: [report(list, sha("a"), ago(DAY))] });
    const acks = [ack(list, { baseline: sha("a") })];
    // The approved safe version, found from an older baseline, stays covered.
    assert.deepEqual(run(s, [], rows("7.2.10", "7.2.4"), acks).fails, [], kind);
    assert.match(run(s, [], rows("7.2.9", "7.0.0"), acks).fails[0] ?? "", /slow drop: 60 /, kind);
  }
});

test("an ack of `later_than X` does not cover `first_fixed X`, which calls X itself safe (real diff)", () => {
  const state = (lowest_clear: string | null, lowest_clear_kind: string | null) => ({
    vendors: {},
    catalog: [{ vendor: "acme", slug: "acme-gw", profile: "generic", version_pattern: null }],
    safeVersions: Array.from({ length: 60 }, (_, i) => ({ product: "acme-gw", train: `7.${i}`, lowest_clear, lowest_clear_kind })),
  });
  const diff = (from: ReturnType<typeof state>, to: ReturnType<typeof state>) => {
    const r = diffStates(from, to, {}, { maxMs: 60_000, maxRssBytes: 8 * 1024 ** 3 });
    assert.ok(r.ok);
    return r.moves;
  };
  for (const before of [state(null, null), state("9.0", "first_fixed")]) {
    const acked = diff(before, state("8.0", "later_than"));
    const flipped = diff(before, state("8.0", "first_fixed"));
    assert.equal(acked.length, 60);
    const { fails } = run(series({ reports: [report(acked)] }), flipped, flipped, [ack(acked)]);
    assert.equal(fails.length, 2);
    assert.match(fails[0], /sudden drop: 60 /);
    assert.match(fails[1], /slow drop: 60 /);
  }
});

test("a sudden ack covers no other safe version; a list is found only with its own baseline", () => {
  const rows = (to: string) => Array.from({ length: 11 }, (_, i) => move(i, { kind: "lowest-clear-lowered", version: "", from: "first_fixed 7.2.9", to }));
  const list = rows("first_fixed 7.2.4");
  assert.match(run(series({ reports: [report(list)] }), rows("first_fixed 7.0.0"), [], [ack(list)]).fails[0] ?? "", /sudden drop: 11 /);
  const slow = moves(60);
  // The list was recorded against another baseline than the ack names, so it approves nothing.
  const s = series({ reports: [report(slow, sha("a"), ago(DAY))] });
  assert.match(run(s, [], slow, [ack(slow, { baseline: sha("b") })]).fails[0] ?? "", /slow drop: 60 /);
});

test("an ack covers no other vendor, CVE, product, kind or train, in either diff", () => {
  const list = Array.from({ length: 60 }, (_, i) => move(i, { train: "7.0" }));
  const s = series({ reports: [report(list)] });
  const others: Partial<ClearingMove>[] = [{ vendor: "other" }, { cve: "CVE-2025-1" }, { product: "acme-sw" }, { kind: "untestable-entry-cleared" }, { train: "7.1" }];
  for (const over of others) {
    const changed = list.map((x) => ({ ...x, ...over }));
    const { fails } = run(s, changed, changed, [ack(list)]);
    assert.equal(fails.length, 2, JSON.stringify(over));
    assert.match(fails[0], /sudden drop: 60 /);
    assert.match(fails[1], /slow drop: 60 /);
  }
});

test("a failing slow drop records its full list, acked moves included, and the stored series still parses", () => {
  const list = moves(100);
  const slow = moves(151);
  const r = run(series({ reports: [report(list)] }), [], slow, [ack(list)]);
  assert.match(r.fails[0], /slow drop: 51 /);
  assert.deepEqual(r.series.reports, [report(list), report(slow, OLD, NOW.toISOString())]);
  assert.deepEqual(m().parseSeries(JSON.stringify(r.series), NOW), r.series);
});

test("10 moves a run pass the sudden limit each time and fail the slow one on the sixth run", () => {
  let s = series({ entries: [{ at: ago(4 * HOUR), index_sha256: OLD }] });
  const fails: number[] = [];
  for (let i = 0; i < 6; i++) {
    const now = new Date(NOW.getTime() + i * 4 * HOUR);
    const stored = m().parseSeries(JSON.stringify(s), now);
    assert.ok(typeof stored !== "string", String(stored));
    assert.equal(m().baselines(stored, now).slow.index_sha256, OLD);
    const r = m().applyRun(stored, sha(String(i + 1)), { sudden: ok(moves(10, 10 * i)), slow: ok(moves(10 * (i + 1))) }, [], now);
    fails.push(r.fails.length);
    s = r.series;
  }
  assert.deepEqual(fails, [0, 0, 0, 0, 0, 1]);
});

test("a clock that steps back leaves a series that still parses", () => {
  const ahead = new Date(NOW.getTime() + 60_000).toISOString();
  const r = run(series({ entries: [{ at: ahead, index_sha256: LAST }] }), []);
  assert.deepEqual(r.series.entries.map((e) => e.index_sha256), [LAST, LIVE]);
  assert.deepEqual(m().parseSeries(JSON.stringify(r.series), NOW), r.series);
});

test("an unmeasured diff does not say to remove an ack", () => {
  const over: DiffResult = { ok: false, reason: "time cap exceeded", metrics };
  for (const results of [{ sudden: over, slow: over }, { sudden: over, slow: ok([]) }, { sudden: ok([]), slow: over }]) {
    assert.deepEqual(m().applyRun(series(), LIVE, results, [ack(moves(20))], NOW).notes, []);
  }
});

test("a diff over its cap fails and never accepts the live state unmeasured", () => {
  const over: DiffResult = { ok: false, reason: "time cap exceeded", metrics };
  const r = m().applyRun(series(), LIVE, { sudden: over, slow: ok([]) }, [], NOW);
  assert.deepEqual(r.fails, ["clearing-moves: sudden drop not measured: time cap exceeded"]);
  assert.equal(newest(r.series), LAST);
  const slow = m().applyRun(series(), LIVE, { sudden: ok([]), slow: over }, [], NOW);
  assert.deepEqual(slow.fails, ["clearing-moves: slow drop not measured: time cap exceeded"]);
  assert.equal(newest(slow.series), LIVE);
});

test("baselines: the slow one is the oldest at most 6 days old, or the newest when all are older", () => {
  const e = (d: number, c: string) => ({ at: ago(d), index_sha256: sha(c) });
  const s = series({ entries: [e(6 * DAY + 1, "a"), e(6 * DAY, "b"), e(DAY, "c")] });
  assert.deepEqual([m().baselines(s, NOW).sudden.index_sha256, m().baselines(s, NOW).slow.index_sha256], [sha("c"), sha("b")]);
  const held = series({ entries: [e(9 * DAY, "a"), e(7 * DAY, "b")] });
  assert.deepEqual([m().baselines(held, NOW).sudden.index_sha256, m().baselines(held, NOW).slow.index_sha256], [sha("b"), sha("b")]);
});

test("entries past 6 days are dropped, but the newest stays while a failure is open", () => {
  const s = series({ entries: [{ at: ago(8 * DAY), index_sha256: OLD }, { at: ago(7 * DAY), index_sha256: LAST }] });
  assert.deepEqual(run(s, moves(11)).series.entries.map((e) => e.index_sha256), [LAST]);
  assert.deepEqual(run(s, []).series.entries.map((e) => e.index_sha256), [LIVE]);
});

test("a recorded list is dropped after 14 days unless an unexpired ack names it", () => {
  const list = moves(20);
  const s = series({ reports: [report(list, OLD, ago(15 * DAY))] });
  assert.equal(run(s, []).series.reports.length, 0);
  assert.equal(run(s, [], [], [ack(list, { baseline: OLD })]).series.reports.length, 1);
  assert.equal(run(series({ reports: [report(list, OLD, ago(14 * DAY))] }), []).series.reports.length, 1);
});

test("a new series fails under its own rule until it has aged 6 days", () => {
  const s = m().startSeries(LIVE, NOW);
  assert.deepEqual(s.entries, [{ at: NOW.toISOString(), index_sha256: LIVE }]);
  const line = m().baselineProblem(s, NOW, "no cached series");
  assert.match(line ?? "", /^clearing-moves-baseline: no cached series, .*until 2026-12-26T12:00:00\.000Z$/);
  assert.match(m().baselineProblem(s, new Date(NOW.getTime() + 6 * DAY - 1)) ?? "", /^clearing-moves-baseline: /);
  assert.equal(m().baselineProblem(s, new Date(NOW.getTime() + 6 * DAY)), null);
});

test("a stored series round-trips; every damaged form is refused", () => {
  const s = series({ reports: [report(moves(11))] });
  assert.deepEqual(m().parseSeries(JSON.stringify(s), NOW), s);
  const bad: [string, unknown][] = [
    ["null", null],
    ["another version", { ...s, version: 2 }],
    ["no entries", { ...s, entries: [] }],
    ["a bad sha", { ...s, entries: [{ at: ago(DAY), index_sha256: "../x" }] }],
    ["a future time", { ...s, entries: [{ at: ago(-DAY), index_sha256: OLD }] }],
    ["a bad time", { ...s, started_at: "yesterday" }],
    ["out of order", { ...s, entries: [...s.entries].reverse() }],
    ["an entry before the start", { ...s, started_at: ago(DAY) }],
    ["no reports", { ...s, reports: undefined }],
    ["a changed move list", { ...s, reports: [{ ...s.reports[0], moves: moves(12) }] }],
    ["a move that is not strings", { ...s, reports: [{ ...s.reports[0], moves: [{ ...move(1), version: 7 }] }] }],
  ];
  for (const [name, x] of bad) assert.equal(typeof m().parseSeries(JSON.stringify(x), NOW), "string", name);
  assert.equal(m().parseSeries("{", NOW), "not JSON");
});

test("validateAcks accepts a clearing-moves ack, and two that name different lists", () => {
  assert.deepEqual(validateAcks([ack(moves(1)), ack(moves(2))]), []);
});

test("validateAcks refuses a clearing-moves ack that is malformed, doubled or has a ceiling", () => {
  const a = ack(moves(1));
  const cases: [unknown[], RegExp][] = [
    [[{ ...a, baseline: "abc" }], /bad baseline/],
    [[{ ...a, moves_hash: undefined }], /bad moves_hash/],
    [[{ ...a, ceiling: 900 }], /has no ceiling/],
    [[{ ...a, cve: "CVE-2026-10001" }], /cve is only for/],
    [[a, a], /duplicate move list/],
    [[{ ...a, until: "2027-01-20" }], /over 14 days/],
    [[{ ...a, reason: " " }], /bad reason/],
  ];
  for (const [acks, want] of cases) assert.match(validateAcks(acks).join("; "), want);
});

test("the baseline rule is never ackable", () => {
  assert.match(validateAcks([{ ...ack(moves(1)), rule: m().BASELINE_RULE, ceiling: 1 }]).join("; "), /not ackable/);
});
