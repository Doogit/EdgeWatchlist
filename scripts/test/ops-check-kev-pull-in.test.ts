// Q2 round 2 (2026-12-14), build item 7: the kev-not-pulled-in ops-check rule.
// ops-status 1.3 serves `kev_not_pulled_in_over_24h`: the CVE ids of open invalid_record issues whose text starts
// "record names no catalog vendor in its CNA data; not pulled in", first seen over 24 hours ago (the server applies
// the text filter and the 24 h age; these tests cover the check's side). The rule fails while any listed CVE has no
// valid ack. An ack names one CVE: { rule: "kev-not-pulled-in", cve, since, until, reason } (no ceiling; the same
// 14-day window as other acks). A 1.2 server omits the field: the rule prints a NOTE skip line. A 1.3 server that
// omits it fails the rule as "not reported".
// Offline: fetch and the clock are injected. Written before the build: red until ops-check.ts has the rule.
import assert from "node:assert/strict";
import { test } from "node:test";
import * as ops from "../ops-check.ts";

const BASE = "https://example-ref.supabase.co";
const NOW = new Date("2026-12-15T06:00:00.000Z");
const SINCE = "2026-12-14";
const UNTIL = "2026-12-28"; // since + 14 days, the cap
const A = "CVE-2008-4128";
const B = "CVE-2010-5330";

const iso = (ms: number) => new Date(ms).toISOString();

// A healthy 1.3 status fresh at NOW, with `over` applied (a key set to undefined is left out).
function body(over: Record<string, unknown> = {}): string {
  const t = NOW.getTime();
  return JSON.stringify({
    schema_version: "1.3",
    generated_at: iso(t - 3 * 60_000),
    cvelist_last_ok_at: iso(t - 15 * 60_000),
    kev_last_ok_at: iso(t - 3600_000),
    epss_last_ok_at: null,
    alias_reconcile_last_ok_at: iso(t - 10 * 60_000),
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
    custom_login_roles: 0, // never skipped: every body carries it
    ...over,
  });
}

function ack(cve: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return { rule: "kev-not-pulled-in", cve, since: SINCE, until: UNTIL, reason: "old n/a record, re-pull pending", ...over };
}

async function run(text: string, acks: unknown[] = [], now: Date = NOW) {
  const lines: string[] = [];
  const deps = {
    supabaseUrl: BASE,
    fetch: async () => new Response(text, { status: 200 }),
    now: () => now,
    log: (l: string) => lines.push(l),
    acks,
  };
  // biome-ignore lint/suspicious/noExplicitAny: the deps shape is the one under test
  const code = await ops.runOpsCheck(deps as any);
  return { code, lines, log: lines.join("\n") };
}

const lineFor = (lines: string[], prefix: string) => lines.filter((l) => l.startsWith(prefix));

test("Q2-O0 RULES has a kev-not-pulled-in row", () => {
  assert.ok(
    ops.RULES.some((r) => r.id === "kev-not-pulled-in"),
    `rule ids: ${ops.RULES.map((r) => r.id).join(", ")}`,
  );
});

test("Q2-O1 an empty list passes: no kev-not-pulled-in line, exit 0", async () => {
  // Guard: on a tree without the rule this case would pass for the wrong reason.
  assert.ok(ops.RULES.some((r) => r.id === "kev-not-pulled-in"), "no kev-not-pulled-in rule");
  const r = await run(body());
  assert.equal(r.code, 0, r.log);
  assert.ok(!r.lines.some((l) => l.includes("kev-not-pulled-in")), r.log);
  // The body is ops-status 1.3: the ten U7.4 (1.4) rules and U7.10's disk-usage (1.5) print skip lines.
  // U7.3e's custom-login-roles (1.6) is never skipped; the body carries its field.
  assert.ok(r.lines.includes("ok ops-check: every rule passed (11 skipped)"), r.log);
});

test("Q2-O2 a listed CVE with no ack fails the rule and the line names the CVE", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [A] }));
  assert.equal(r.code, 1, r.log);
  const f = lineFor(r.lines, "FAIL kev-not-pulled-in: ");
  assert.equal(f.length, 1, r.log);
  assert.ok(f[0].includes(A), f[0]);
  assert.ok(r.lines.some((l) => l.startsWith("::error::FAIL kev-not-pulled-in")), r.log);
});

test("Q2-O3 a listed CVE with a valid ack is a WARN naming the CVE, exit 0", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [A] }), [ack(A)]);
  assert.equal(r.code, 0, r.log);
  assert.equal(lineFor(r.lines, "FAIL ").length, 0, r.log);
  const w = lineFor(r.lines, "WARN kev-not-pulled-in: ");
  assert.equal(w.length, 1, r.log);
  assert.ok(w[0].includes(A) && w[0].includes(`ACK until ${UNTIL}`), w[0]);
});

test("Q2-O4 acks are per CVE: with one of two CVEs acked the rule fails and names only the unacked one", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [A, B] }), [ack(A)]);
  assert.equal(r.code, 1, r.log);
  const f = lineFor(r.lines, "FAIL kev-not-pulled-in: ");
  assert.equal(f.length, 1, r.log);
  assert.ok(f[0].includes(B), f[0]);
  assert.ok(!f[0].includes(A), `the acked CVE is not in the FAIL line: ${f[0]}`);
});

test("Q2-O4 an ack for another CVE does not cover a listed one", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [B] }), [ack(A)]);
  assert.equal(r.code, 1, r.log);
  assert.ok(lineFor(r.lines, "FAIL kev-not-pulled-in: ").some((l) => l.includes(B)), r.log);
});

test("Q2-O4 two acks for two CVEs are not a duplicate: both listed CVEs pass as WARN", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [A, B] }), [ack(A), ack(B)]);
  assert.equal(r.code, 0, r.log);
  assert.ok(!r.lines.some((l) => l.startsWith("FAIL ")), r.log);
  const w = lineFor(r.lines, "WARN kev-not-pulled-in: ").join("\n");
  assert.ok(w.includes(A) && w.includes(B), r.log);
});

test("Q2-O5 an expired ack does not cover the CVE", async () => {
  // The day after `until`; the snapshot times move with the clock so only this rule can fail.
  const later = new Date("2026-12-29T06:00:00.000Z").getTime();
  const fresh = iso(later - 60_000);
  const r = await run(
    body({ kev_not_pulled_in_over_24h: [A], generated_at: fresh, cvelist_last_ok_at: fresh, alias_reconcile_last_ok_at: fresh }),
    [ack(A)],
    new Date(later),
  );
  assert.equal(r.code, 1, r.log);
  assert.deepEqual(lineFor(r.lines, "FAIL ").map((l) => l.split(":")[0]), ["FAIL kev-not-pulled-in"], r.log);
  const f = lineFor(r.lines, "FAIL kev-not-pulled-in: ");
  assert.ok(f[0].includes(A) && f[0].includes("ack expired"), f[0]);
});

test("Q2-O6 a 1.2 server omits the field: the rule prints a NOTE skip line and does not fail", async () => {
  const r = await run(body({ schema_version: "1.2", kev_not_pulled_in_over_24h: undefined }));
  assert.equal(r.code, 0, r.log);
  assert.ok(
    r.lines.some((l) => l.startsWith("NOTE kev-not-pulled-in: skipped")),
    r.log,
  );
});

test("Q2-O7 a 1.3 server that omits the field fails the rule as not reported", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: undefined }));
  assert.equal(r.code, 1, r.log);
  const f = lineFor(r.lines, "FAIL kev-not-pulled-in: ");
  assert.equal(f.length, 1, r.log);
  assert.match(f[0], /not reported/);
});

test("Q2-O8 a malformed field makes the status unparseable (fail closed)", async () => {
  for (const bad of ["CVE-2008-4128", 1, null, [1], ["cve-2008-4128"], ["CVE-2008-4128\n::error::x"], [""]]) {
    const r = await run(body({ kev_not_pulled_in_over_24h: bad }));
    assert.equal(r.code, 1, `${JSON.stringify(bad)}: ${r.log}`);
    const f = lineFor(r.lines, "FAIL status-unparseable: ");
    assert.equal(f.length, 1, `${JSON.stringify(bad)}: ${r.log}`);
    assert.ok(f[0].includes("kev_not_pulled_in_over_24h"), f[0]);
  }
});

test("Q2-O8 parseStatus keeps a well-formed list on the status", () => {
  const p = ops.parseStatus(body({ kev_not_pulled_in_over_24h: [A, B] }));
  assert.ok(p.ok, JSON.stringify(p));
  assert.deepEqual((p as unknown as { status: Record<string, unknown> }).status.kev_not_pulled_in_over_24h, [A, B]);
});

test("Q2-O9 a per-CVE ack is a valid ack; one without a well-formed cve, over 14 days, or listed twice is invalid", () => {
  assert.deepEqual(ops.validateAcks([ack(A), ack(B)]), []);
  for (const bad of [
    ack(A, { cve: undefined }),
    ack(A, { cve: "cve-2008-4128" }),
    ack(A, { until: "2026-12-29" }),
    ack(A, { reason: "" }),
  ]) {
    assert.ok(ops.validateAcks([bad]).length > 0, `wanted invalid: ${JSON.stringify(bad)}`);
  }
  assert.ok(ops.validateAcks([ack(A), ack(A)]).length > 0, "the same CVE acked twice is invalid");
});

test("Q2-O9 an invalid per-CVE ack fails closed: ack-invalid and the listed CVE still fails", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [A] }), [ack(A, { until: "2026-12-29" })]);
  assert.equal(r.code, 1, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("FAIL ack-invalid: ")), r.log);
  assert.ok(lineFor(r.lines, "FAIL kev-not-pulled-in: ").some((l) => l.includes(A)), r.log);
});

test("Q2-O10 an ack whose CVE is no longer listed prints a NOTE to remove it; the run still passes", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [] }), [ack(A)]);
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("NOTE ack for kev-not-pulled-in ") && l.includes(A) && l.includes("remove")), r.log);
});

test("Q2-O11 a list at the ops-status cap fails even when every listed CVE is acked (more may be missing)", async () => {
  const ids = Array.from({ length: ops.KEV_NOT_PULLED_IN_MAX }, (_, i) => `CVE-2099-${String(i).padStart(5, "0")}`);
  const r = await run(body({ kev_not_pulled_in_over_24h: ids }), ids.map((id) => ack(id)));
  assert.equal(r.code, 1, r.log);
  const f = lineFor(r.lines, "FAIL kev-not-pulled-in: ");
  assert.equal(f.length, 1, r.log);
  assert.match(f[0], /cap/);
  const under = await run(body({ kev_not_pulled_in_over_24h: ids.slice(1) }), ids.slice(1).map((id) => ack(id)));
  assert.equal(under.code, 0, "one under the cap, all acked, passes");
});

test("Q2-O12 a long unacked list names 20 ids and a count of the rest, so the line is not cut", async () => {
  const ids = Array.from({ length: 48 }, (_, i) => `CVE-2020-${String(1000 + i)}`);
  const r = await run(body({ kev_not_pulled_in_over_24h: ids }));
  const f = lineFor(r.lines, "FAIL kev-not-pulled-in: ");
  assert.equal(f.length, 1, r.log);
  assert.ok(f[0].includes("CVE-2020-1019") && !f[0].includes("CVE-2020-1020") && f[0].includes("and 28 more"), f[0]);
});

test("Q2-O13 per-CVE and ceiling ack shapes do not mix", () => {
  assert.ok(ops.validateAcks([ack(A, { ceiling: 1 })]).length > 0, "a per-CVE ack with a ceiling is invalid");
  const unmapped = { rule: "unmapped-products", ceiling: 10, since: SINCE, until: UNTIL, reason: "alias backlog", cve: A };
  assert.ok(ops.validateAcks([unmapped]).length > 0, "a ceiling ack with a cve is invalid");
});

test("Q2-O9 the shipped unmapped-products ack still validates next to per-CVE acks", () => {
  const unmapped = { rule: "unmapped-products", ceiling: 10, since: SINCE, until: UNTIL, reason: "alias backlog" };
  assert.deepEqual(ops.validateAcks([unmapped, ack(A)]), []);
});

// ops-status 1.3 also serves kev_not_pulled_in_bad_ids: how many such issues over 24 hours carry a cve_id that is
// not a CVE id, so the list leaves them out (rule 2: never fail silently). Any is a failure no ack covers.
test("Q2-O14 not-pulled-in issues with no well-formed CVE id fail the rule, even with every listed CVE acked", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [A], kev_not_pulled_in_bad_ids: 2 }), [ack(A)]);
  assert.equal(r.code, 1, r.log);
  const f = lineFor(r.lines, "FAIL kev-not-pulled-in: ");
  assert.equal(f.length, 1, r.log);
  assert.match(f[0], /2 not-pulled-in issues over 24 hours name no well-formed CVE id/);
  const alone = await run(body({ kev_not_pulled_in_bad_ids: 1 }));
  assert.equal(alone.code, 1, alone.log);
  assert.ok(lineFor(alone.lines, "FAIL kev-not-pulled-in: ").some((l) => /1 not-pulled-in issue over 24 hours names no well-formed CVE id/.test(l)), alone.log);
});

test("Q2-O15 a 1.3 server that omits the bad-id count fails the rule as not reported; a malformed one is unparseable", async () => {
  const r = await run(body({ kev_not_pulled_in_bad_ids: undefined }));
  assert.equal(r.code, 1, r.log);
  assert.ok(lineFor(r.lines, "FAIL kev-not-pulled-in: ").some((l) => /not reported/.test(l)), r.log);
  for (const bad of [-1, "1", 1.5, null]) {
    const b = await run(body({ kev_not_pulled_in_bad_ids: bad }));
    assert.equal(b.code, 1, `${JSON.stringify(bad)}: ${b.log}`);
    assert.ok(lineFor(b.lines, "FAIL status-unparseable: ").some((l) => l.includes("kev_not_pulled_in_bad_ids")), b.log);
  }
  const skip = await run(body({ schema_version: "1.2", kev_not_pulled_in_over_24h: undefined, kev_not_pulled_in_bad_ids: undefined }));
  assert.equal(skip.code, 0, `a 1.2 server still skips the rule: ${skip.log}`);
});

test("Q2-O16 an ack whose since is after today does not cover the CVE yet", async () => {
  const r = await run(body({ kev_not_pulled_in_over_24h: [A] }), [ack(A, { since: "2026-12-16", until: "2026-12-28" })]);
  assert.equal(r.code, 1, r.log);
  assert.ok(lineFor(r.lines, "FAIL kev-not-pulled-in: ").some((l) => l.includes(A) && l.includes("no ack")), r.log);
});
