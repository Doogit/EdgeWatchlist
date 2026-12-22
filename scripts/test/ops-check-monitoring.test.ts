// U7.4 monitoring rules (D-44, D-11 dated lines 2026-12-16): expected behaviour.
// ops-status 1.4 (0027) serves eight new fields: oldest_unpublished_at, index_last_at, and the counts of open
// ingest issues first seen over 24 hours ago for unparsed_version, vendor_near_miss, invalid_record (without the KEV
// not-pulled-in text), invalid_signal, record_fetch_failed, and any other kind. The check adds ten rules:
//   kev-lag (2 h), epss-lag (28 h), publish-lag (2 h), index-stale (2 h): liveness, never ackable;
//   unparsed-versions, invalid-signals: any count prints a WARN line and never fails, not ackable (an unparsed entry
//   is already unverified; an invalid signal leaves the CVE shown without that signal);
//   vendor-near-misses, invalid-records, record-fetch-failures: any count fails, ackable with a ceiling (review r2:
//   each is a record the user does not see, so growth is a new failure);
//   other-issues: any count fails, never ackable (refresh_status is behind, or override_no_effect, 0032). A 1.4 body that
//   omits a count fails its rule as "not reported", warn-only or not.
// Ages are measured at the snapshot's generated_at, as cvelist-lag and queue-stale are. A server older than 1.4
// prints a NOTE skip line for each new rule; a 1.4 server that omits a new field fails its rule as "not reported".
// Offline: fetch and the clock are injected. Written before the build: red until ops-check.ts has the rules.
import assert from "node:assert/strict";
import { test } from "node:test";
import * as ops from "../ops-check.ts";

const BASE = "https://example-ref.supabase.co";
const NOW = new Date("2026-12-16T06:00:00.000Z");
const GEN = NOW.getTime() - 3 * 60_000;
const HOUR = 3600_000;
const SINCE = "2026-12-16";
const UNTIL = "2026-12-30"; // since + 14 days, the cap

const iso = (ms: number) => new Date(ms).toISOString();

const NEW_RULES = [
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
] as const;
const ISSUE_FIELDS: [string, string][] = [
  ["unparsed_version_over_24h", "unparsed-versions"],
  ["vendor_near_miss_over_24h", "vendor-near-misses"],
  ["invalid_record_over_24h", "invalid-records"],
  ["invalid_signal_over_24h", "invalid-signals"],
  ["record_fetch_failed_over_24h", "record-fetch-failures"],
  ["other_issues_over_24h", "other-issues"],
];
const NEW_FIELDS = ["oldest_unpublished_at", "index_last_at", ...ISSUE_FIELDS.map(([f]) => f)];
// The ackable new rules, each with the one field its ceiling reads.
const ACKABLE_NEW: [string, string][] = [
  ["vendor-near-misses", "vendor_near_miss_over_24h"],
  ["invalid-records", "invalid_record_over_24h"],
  ["record-fetch-failures", "record_fetch_failed_over_24h"],
];
// Warn-only: a count prints WARN, never FAIL, and no ack applies.
const WARN_ONLY: [string, string, string][] = [
  ["unparsed-versions", "unparsed_version_over_24h", "unparsed_version"],
  ["invalid-signals", "invalid_signal_over_24h", "invalid_signal"],
];
const NEVER_ACKABLE = ["other-issues", "publish-lag", "index-stale", "kev-lag", "epss-lag", ...WARN_ONLY.map(([id]) => id)];

// A healthy status generated at GEN, with `over` applied (a key set to undefined is left out): 1.5 with the disk
// fields by default, the 1.4 body below when `over.schema_version` is set.
function body(over: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema_version: "1.4",
    generated_at: iso(GEN),
    cvelist_last_ok_at: iso(GEN - 15 * 60_000),
    kev_last_ok_at: iso(GEN - HOUR),
    epss_last_ok_at: iso(GEN - 13 * HOUR),
    alias_reconcile_last_ok_at: iso(GEN - 10 * 60_000),
    failed_jobs: 0,
    function_failures: 0,
    unmapped_over_24h: 0,
    cvelist_data_lag_seconds: 0,
    held_jobs: 0,
    oldest_held_at: null,
    queue_depth: 0,
    oldest_pending_at: null,
    stuck_running_jobs: 0,
    kev_not_pulled_in_over_24h: [],
    kev_not_pulled_in_bad_ids: 0,
    oldest_unpublished_at: null,
    index_last_at: iso(GEN - 10 * 60_000),
    unparsed_version_over_24h: 0,
    vendor_near_miss_over_24h: 0,
    invalid_record_over_24h: 0,
    invalid_signal_over_24h: 0,
    record_fetch_failed_over_24h: 0,
    other_issues_over_24h: 0,
    custom_login_roles: 0, // never skipped: every body carries it
    // U7.10: add 1.6 fields so skip lines do not hide the "every rule passed" line.
    ...(over.schema_version === undefined ? { schema_version: "1.6", database_bytes: 1_000_000_000, wal_bytes: 33_554_432 } : {}),
    ...over,
  });
}

function parsed(over: Record<string, unknown> = {}): ops.OpsStatus {
  const p = ops.parseStatus(body(over));
  assert.ok(p.ok, `parse failed: ${JSON.stringify(p)}`);
  return (p as { ok: true; status: ops.OpsStatus }).status;
}

async function run(text: string, acks: unknown[] = []) {
  const lines: string[] = [];
  let summary = "";
  const code = await ops.runOpsCheck({
    supabaseUrl: BASE,
    fetch: async () => new Response(text, { status: 200 }),
    now: () => NOW,
    log: (l: string) => lines.push(l),
    acks,
    summary: (md: string) => {
      summary += md;
    },
  });
  return { code, lines, log: lines.join("\n"), summary };
}

function ack(rule: string, ceiling: number, over: Record<string, unknown> = {}): Record<string, unknown> {
  return { rule, ceiling, since: SINCE, until: UNTIL, reason: "issue backlog at U7.4", ...over };
}

const lineFor = (lines: string[], prefix: string) => lines.filter((l) => l.startsWith(prefix));

test("M0 RULES has a row for each of the ten U7.4 rules", () => {
  const ids = ops.RULES.map((r) => r.id);
  for (const id of NEW_RULES) assert.ok(ids.includes(id), `missing ${id}; rule ids: ${ids.join(", ")}`);
});

test("M1 a healthy 1.4 body passes every rule: exit 0, no skip line", async () => {
  assert.ok(
    NEW_RULES.every((id) => ops.RULES.some((r) => r.id === id)),
    "guard: on a tree without the rules this case would pass for the wrong reason",
  );
  const r = await run(body());
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.includes("ok ops-check: every rule passed"), r.log);
});

// Each case breaks one rule; evaluate gives exactly one line, with that rule's id, and the run fails with it.
const FIRES: [string, Record<string, unknown>, RegExp][] = [
  ["kev-lag", { kev_last_ok_at: null }, /KEV never ingested/],
  ["kev-lag", { kev_last_ok_at: iso(GEN - 2 * HOUR - 1000) }, /behind|min/],
  ["kev-lag", { kev_last_ok_at: iso(GEN + ops.FUTURE_SKEW_MS + 1000) }, /future/],
  ["epss-lag", { epss_last_ok_at: null }, /EPSS never ingested/],
  ["epss-lag", { epss_last_ok_at: iso(GEN - 28 * HOUR - 1000) }, /behind|hours|min/],
  ["epss-lag", { epss_last_ok_at: iso(GEN + ops.FUTURE_SKEW_MS + 1000) }, /future/],
  ["publish-lag", { oldest_unpublished_at: iso(GEN - 2 * HOUR - 1000) }, /unpublished|publish/],
  ["publish-lag", { oldest_unpublished_at: iso(GEN + ops.FUTURE_SKEW_MS + 1000) }, /future/],
  ["index-stale", { index_last_at: null }, /no index published/],
  ["index-stale", { index_last_at: iso(GEN - 2 * HOUR - 1000) }, /index/],
  ["index-stale", { index_last_at: iso(GEN + ops.FUTURE_SKEW_MS + 1000) }, /future/],
  ["vendor-near-misses", { vendor_near_miss_over_24h: 2 }, /2 open vendor_near_miss issues/],
  ["invalid-records", { invalid_record_over_24h: 1 }, /1 open invalid_record issue older/],
  ["record-fetch-failures", { record_fetch_failed_over_24h: 4 }, /4 open record_fetch_failed issues/],
  ["other-issues", { other_issues_over_24h: 1 }, /1 open issue of another kind/],
];

for (const [id, over, msg] of FIRES) {
  test(`M2 ${id} fires once on ${JSON.stringify(over)}`, async () => {
    const out = ops.evaluate(parsed(over), NOW);
    assert.equal(out.length, 1, JSON.stringify(out));
    assert.ok(out[0].startsWith(`${id}: `), out[0]);
    assert.match(out[0], msg);
    const r = await run(body(over));
    assert.equal(r.code, 1, r.log);
    assert.deepEqual(
      lineFor(r.lines, "FAIL ").map((l) => l.split(":")[0]),
      [`FAIL ${id}`],
      r.log,
    );
  });
}

test("M2 the other-issues failure names override_no_effect and its runbook", () => {
  const [out] = ops.evaluate(parsed({ other_issues_over_24h: 1 }), NOW);
  assert.match(out, /override_no_effect see "Override rows with no effect" in docs\/ops\/unmapped-report\.md/);
});

test("M3 at the threshold each rule passes: kev 2 h, epss 28 h, publish 2 h, index 2 h, counts 0, no unpublished change", () => {
  assert.ok(NEW_RULES.every((id) => ops.RULES.some((r) => r.id === id)), "guard: the rules exist");
  const s = parsed({
    kev_last_ok_at: iso(GEN - 2 * HOUR),
    epss_last_ok_at: iso(GEN - 28 * HOUR),
    oldest_unpublished_at: iso(GEN - 2 * HOUR),
    index_last_at: iso(GEN - 2 * HOUR),
  });
  assert.deepEqual(ops.evaluate(s, NOW), []);
  assert.deepEqual(ops.evaluate(parsed({ oldest_unpublished_at: null }), NOW), []);
  // A timestamp up to FUTURE_SKEW_MS ahead of generated_at is clock skew, not a failure.
  assert.deepEqual(
    ops.evaluate(
      parsed({
        kev_last_ok_at: iso(GEN + ops.FUTURE_SKEW_MS),
        epss_last_ok_at: iso(GEN + ops.FUTURE_SKEW_MS),
        oldest_unpublished_at: iso(GEN + ops.FUTURE_SKEW_MS),
        index_last_at: iso(GEN + ops.FUTURE_SKEW_MS),
      }),
      NOW,
    ),
    [],
  );
});

test("M3 the lag rules measure at generated_at, not at the check's clock", () => {
  assert.ok(NEW_RULES.every((id) => ops.RULES.some((r) => r.id === id)), "guard: the rules exist");
  // 2 h before generated_at is at the threshold even though the clock is 3 minutes later.
  const s = parsed({ kev_last_ok_at: iso(GEN - 2 * HOUR), index_last_at: iso(GEN - 2 * HOUR), oldest_unpublished_at: iso(GEN - 2 * HOUR) });
  assert.deepEqual(ops.evaluate(s, NOW), []);
});

test("M4 a 1.3 body (no new fields) parses, prints a skip line for each new rule and fails none of them", async () => {
  const drop = Object.fromEntries(NEW_FIELDS.map((f) => [f, undefined]));
  // A 1.3 server serves kev_last_ok_at and epss_last_ok_at; kev-lag and epss-lag still wait for 1.4 (the spec's
  // "a 1.3 body fails none of them"), so a stale value here does not fail them.
  const text = body({ schema_version: "1.3", ...drop, epss_last_ok_at: null, kev_last_ok_at: iso(GEN - 5 * HOUR) });
  const p = ops.parseStatus(text);
  assert.ok(p.ok, JSON.stringify(p));
  const r = await run(text);
  assert.equal(r.code, 0, r.log);
  for (const id of NEW_RULES) {
    assert.ok(
      r.lines.some((l) => l.startsWith(`NOTE ${id}: skipped`) && l.includes("1.3")),
      `${id}: ${r.log}`,
    );
    assert.ok(!r.lines.some((l) => l.startsWith(`FAIL ${id}`)), `${id}: ${r.log}`);
  }
});

test("M5 a 1.4 body that omits a new field fails its rule as not reported", async () => {
  for (const [field, id] of [
    ["oldest_unpublished_at", "publish-lag"],
    ["index_last_at", "index-stale"],
    ...ISSUE_FIELDS,
  ]) {
    const r = await run(body({ [field]: undefined }));
    assert.equal(r.code, 1, `${field}: ${r.log}`);
    const f = lineFor(r.lines, `FAIL ${id}: `);
    assert.equal(f.length, 1, `${field}: ${r.log}`);
    assert.match(f[0], /not reported/);
  }
});

test("M6 a malformed new field makes the status unparseable, naming the field (fail closed)", async () => {
  const cases: [string, unknown][] = [];
  for (const [f] of ISSUE_FIELDS) for (const bad of ["1", -1, 1.5, null, true]) cases.push([f, bad]);
  for (const f of ["oldest_unpublished_at", "index_last_at"]) {
    for (const bad of ["soon", 5, "2026-12-16", "2026-13-40T00:00:00Z", {}]) cases.push([f, bad]);
  }
  for (const [field, bad] of cases) {
    const r = await run(body({ [field]: bad }));
    assert.equal(r.code, 1, `${field}=${JSON.stringify(bad)}: ${r.log}`);
    const f = lineFor(r.lines, "FAIL status-unparseable: ");
    assert.equal(f.length, 1, `${field}=${JSON.stringify(bad)}: ${r.log}`);
    assert.ok(f[0].includes(field), f[0]);
  }
});

test("M6 parseStatus keeps the well-formed new fields on the status", () => {
  const s = parsed({ oldest_unpublished_at: iso(GEN - HOUR), unparsed_version_over_24h: 7 }) as unknown as Record<string, unknown>;
  assert.equal(s.oldest_unpublished_at, iso(GEN - HOUR));
  assert.equal(s.unparsed_version_over_24h, 7);
  assert.equal(s.index_last_at, iso(GEN - 10 * 60_000));
  assert.equal(s.other_issues_over_24h, 0);
});

// Each ackable new rule, moving only its own field: no ack FAIL, at the ceiling WARN (exit 0), ceiling + 1 FAIL.
for (const [id, field] of ACKABLE_NEW) {
  test(`M7 ${id}: fires as FAIL; an ack at the ceiling turns it into a WARN (exit 0); one over the ceiling fails`, async () => {
    const fire = await run(body({ [field]: 12 }));
    assert.equal(fire.code, 1, fire.log);
    assert.deepEqual(
      lineFor(fire.lines, "FAIL ").map((l) => l.split(":")[0]),
      [`FAIL ${id}`],
      fire.log,
    );
    const at = await run(body({ [field]: 12 }), [ack(id, 12)]);
    assert.equal(at.code, 0, at.log);
    assert.equal(lineFor(at.lines, "FAIL ").length, 0, at.log);
    const w = lineFor(at.lines, `WARN ${id}: `);
    assert.equal(w.length, 1, at.log);
    assert.ok(w[0].includes(`ACK until ${UNTIL}`), w[0]);
    const over = await run(body({ [field]: 13 }), [ack(id, 12)]);
    assert.equal(over.code, 1, over.log);
    const f = lineFor(over.lines, `FAIL ${id}: `);
    assert.equal(f.length, 1, over.log);
    assert.match(f[0], /above acknowledged ceiling 12/);
  });
}

test("M7 the ackable new rules are exactly vendor-near-misses, invalid-records and record-fetch-failures", () => {
  const ackable = Object.keys(ops.ACKABLE);
  for (const [id] of ACKABLE_NEW) assert.ok(ackable.includes(id), id);
  for (const id of NEVER_ACKABLE) assert.ok(!ackable.includes(id), id);
});

test("M8 validateAcks accepts an ack for each ackable issue rule", () => {
  assert.deepEqual(ops.validateAcks(ACKABLE_NEW.map(([id]) => ack(id, 10))), []);
});

test("M8 validateAcks refuses an ack for other-issues, each lag rule and each warn-only issue rule", () => {
  for (const id of NEVER_ACKABLE) {
    const p = ops.validateAcks([ack(id, 10)]);
    assert.ok(
      p.some((m) => m.includes("rule is not ackable")),
      `${id}: ${JSON.stringify(p)}`,
    );
  }
});

test("M9 the shipped ACKS still validate", () => {
  assert.deepEqual(ops.validateAcks(ops.ACKS), []);
});

// Review r1, r2: an unparsed entry is already unverified and an invalid signal leaves the CVE shown, so a standing
// count is a to-do list, not a fault.
for (const [id, field, kind] of WARN_ONLY) {
  test(`M10 ${id} is warn-only: a count prints one WARN line naming it (log, annotation, summary) and the run exits 0`, async () => {
    assert.match(ops.evaluate(parsed({ [field]: 3 }), NOW).join("\n"), new RegExp(`^${id}: 3 open ${kind} issues`));
    const r = await run(body({ [field]: 3 }));
    assert.equal(r.code, 0, r.log);
    assert.equal(lineFor(r.lines, "FAIL ").length, 0, r.log);
    const w = lineFor(r.lines, `WARN ${id}: `);
    assert.equal(w.length, 1, r.log);
    assert.match(w[0], new RegExp(`3 open ${kind} issues older than 24 hours`));
    assert.equal(lineFor(r.lines, `::warning::WARN ${id}: `).length, 1, r.log);
    assert.ok(r.summary.includes(`| WARN | ${id}: 3 open ${kind} issues`), r.summary);
    // A large count is still only a warning.
    const big = await run(body({ [field]: 100000 }));
    assert.equal(big.code, 0, big.log);
  });

  test(`M10 ${id} with a count of 0 prints nothing`, async () => {
    const r = await run(body({ [field]: 0 }));
    assert.equal(r.code, 0, r.log);
    assert.ok(!r.lines.some((l) => l.includes(`${id}:`)), r.log);
  });
}

test("M10 a warn-only rule does not hide another rule's FAIL", async () => {
  const r = await run(body({ unparsed_version_over_24h: 5, record_fetch_failed_over_24h: 1 }));
  assert.equal(r.code, 1, r.log);
  assert.deepEqual(
    lineFor(r.lines, "FAIL ").map((l) => l.split(":")[0]),
    ["FAIL record-fetch-failures"],
    r.log,
  );
  assert.equal(lineFor(r.lines, "WARN unparsed-versions: ").length, 1, r.log);
});

// Review r1 (fix check nit): the counts line does not call a to-do warning "acknowledged".
test("M10 the counts line counts warn-only lines as to-do warnings, not as acknowledged", async () => {
  const r = await run(body({ unparsed_version_over_24h: 5, invalid_signal_over_24h: 2 }));
  assert.equal(r.code, 0, r.log);
  assert.equal(r.lines[0], "ops-check: 0 failing, 0 acknowledged, 2 to-do warnings", r.log);
  assert.ok(lineFor(r.lines, "WARN unparsed-versions: ")[0].endsWith(ops.TODO_SUFFIX), r.log);
});

// Review r2 (R2-N3): the count is exact, not read from the line text. An ack line ends with ": <reason>)", so a
// reason ending in the to-do suffix text must still count as acknowledged.
test("M10 an ack whose reason ends like a to-do line is still counted as acknowledged", async () => {
  const reason = "backlog (to-do; does not fail the run";
  const r = await run(body({ unparsed_version_over_24h: 5, unmapped_over_24h: 3 }), [ack("unmapped-products", 3, { reason })]);
  assert.equal(r.code, 0, r.log);
  assert.ok(lineFor(r.lines, "WARN unmapped-products: ")[0].endsWith(ops.TODO_SUFFIX), "guard: the ack line ends like a to-do line");
  assert.equal(r.lines[0], "ops-check: 0 failing, 1 acknowledged, 1 to-do warning", r.log);
});
