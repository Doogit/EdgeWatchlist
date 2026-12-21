// U7.10 disk-usage rule (P6 panel 2026-12-16): expected behaviour.
// ops-status 1.5 (0028) serves database_bytes (the sum of pg_database_size over every database) and wal_bytes (the sum
// of pg_ls_waldir() sizes). The check adds one rule, disk-usage: used = database_bytes + wal_bytes against the 8 GB
// provisioned disk (DISK_BYTES). From 70% it warns (to-do, exit 0); from 85% it fails. Never ackable. A 1.5 body that
// omits a field fails as "not reported", a null fails as "not measured". A 1.4 server omits both: a NOTE skip line.
// Offline: fetch and the clock are injected. Written before the build: red until ops-check.ts has the rule.
import assert from "node:assert/strict";
import { test } from "node:test";
import * as ops from "../ops-check.ts";

const BASE = "https://example-ref.supabase.co";
const NOW = new Date("2026-12-16T06:00:00.000Z");
const GEN = NOW.getTime() - 3 * 60_000;
const HOUR = 3600_000;
const iso = (ms: number) => new Date(ms).toISOString();

const DISK = 8_000_000_000;
const WARN_AT = DISK * 0.7; // 5_600_000_000
const FAIL_AT = DISK * 0.85; // 6_800_000_000
const WAL = 33_554_432;

// A healthy 1.5 status generated at GEN, with `over` applied (a key set to undefined is left out).
function body(over: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema_version: "1.5",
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
    database_bytes: 1_000_000_000,
    wal_bytes: WAL,
    custom_login_roles: 0, // never skipped: every body carries it
    ...over,
  });
}

async function run(text: string, acks: unknown[] = []) {
  const lines: string[] = [];
  const code = await ops.runOpsCheck({
    supabaseUrl: BASE,
    fetch: async () => new Response(text, { status: 200 }),
    now: () => NOW,
    log: (l: string) => lines.push(l),
    acks,
  });
  return { code, lines, log: lines.join("\n") };
}

const lineFor = (lines: string[], prefix: string) => lines.filter((l) => l.startsWith(prefix));
// A body whose used bytes (database + WAL) are exactly `used`.
const usedBody = (used: number, over: Record<string, unknown> = {}) => body({ database_bytes: used - WAL, wal_bytes: WAL, ...over });

test("DK0 the constants are the 8 GB disk and the 70% and 85% thresholds", () => {
  assert.equal(ops.DISK_BYTES, DISK);
  assert.equal(ops.DISK_WARN_RATIO, 0.7);
  assert.equal(ops.DISK_FAIL_RATIO, 0.85);
  assert.equal(ops.RULES.at(-2)?.id, "disk-usage", "disk-usage precedes custom-login-roles");
});

test("DK1 a healthy 1.5 body passes: exit 0, no disk line, no skip", async () => {
  assert.ok(ops.RULES.some((rule) => rule.id === "disk-usage"), "the disk-usage rule exists");
  const r = await run(body());
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.some((l) => l.startsWith("ok ops-check: every rule passed")), r.log);
  assert.equal(lineFor(r.lines, "WARN disk-usage").length + lineFor(r.lines, "FAIL disk-usage").length, 0, r.log);
});

test("DK2 a 1.4 body (no disk fields) prints a skip note for disk-usage and the exit is unaffected", async () => {
  const r = await run(body({ schema_version: "1.4", database_bytes: undefined, wal_bytes: undefined }));
  assert.equal(r.code, 0, r.log);
  assert.ok(
    r.lines.includes("NOTE disk-usage: skipped: ops-status 1.4 does not serve database_bytes (1.5 does)"),
    r.log,
  );
  assert.equal(lineFor(r.lines, "FAIL ").length, 0, r.log);
});

test("DK3 a 1.5 body missing a field fails as not reported", async () => {
  for (const field of ["database_bytes", "wal_bytes"]) {
    const r = await run(body({ [field]: undefined }));
    assert.equal(r.code, 1, `${field}: ${r.log}`);
    const f = lineFor(r.lines, "FAIL disk-usage: ");
    assert.equal(f.length, 1, `${field}: ${r.log}`);
    assert.match(f[0], /disk use not reported/);
  }
});

test("DK4 a null field fails as not measured", async () => {
  for (const field of ["database_bytes", "wal_bytes"]) {
    const r = await run(body({ [field]: null }));
    assert.equal(r.code, 1, `${field}: ${r.log}`);
    const f = lineFor(r.lines, "FAIL disk-usage: ");
    assert.equal(f.length, 1, `${field}: ${r.log}`);
    assert.match(f[0], /disk use not measured/);
  }
});

test("DK5 just under 70% prints no disk line", async () => {
  assert.ok(ops.RULES.some((rule) => rule.id === "disk-usage"), "the disk-usage rule exists");
  const r = await run(usedBody(WARN_AT - 1));
  assert.equal(r.code, 0, r.log);
  assert.ok(!r.lines.some((l) => l.includes("disk-usage")), r.log);
});

test("DK6 exactly 70% is a WARN with the to-do suffix; exit 0", async () => {
  const r = await run(usedBody(WARN_AT));
  assert.equal(r.code, 0, r.log);
  assert.equal(lineFor(r.lines, "FAIL ").length, 0, r.log);
  const w = lineFor(r.lines, "WARN disk-usage: ");
  assert.equal(w.length, 1, r.log);
  assert.ok(w[0].endsWith(ops.TODO_SUFFIX), w[0]);
  assert.match(w[0], /disk use 70\.0% of the 8 GB provisioned disk \(database 5\.57 GB, WAL 0\.03 GB; other system files not counted\)/);
});

test("DK7 just under 85% is still a WARN; exit 0", async () => {
  const r = await run(usedBody(FAIL_AT - 1));
  assert.equal(r.code, 0, r.log);
  const w = lineFor(r.lines, "WARN disk-usage: ");
  assert.equal(w.length, 1, r.log);
  assert.match(w[0], /disk use 84\.9% /, "a WARN never prints the failing 85.0%");
  assert.equal(lineFor(r.lines, "FAIL ").length, 0, r.log);
});

test("DK8 exactly 85% is a FAIL; exit 1", async () => {
  const r = await run(usedBody(FAIL_AT));
  assert.equal(r.code, 1, r.log);
  const f = lineFor(r.lines, "FAIL disk-usage: ");
  assert.equal(f.length, 1, r.log);
  assert.match(f[0], /disk use 85\.0% of the 8 GB provisioned disk/);
  assert.equal(lineFor(r.lines, "WARN disk-usage").length, 0, r.log);
});

test("DK9 WAL alone can push use over 85% (the database is small)", async () => {
  const r = await run(body({ database_bytes: 100_000_000, wal_bytes: 6_800_000_000 }));
  assert.equal(r.code, 1, r.log);
  assert.equal(lineFor(r.lines, "FAIL disk-usage: ").length, 1, r.log);
});

test("DK10 a malformed disk field makes the status unparseable, naming the field", async () => {
  for (const field of ["database_bytes", "wal_bytes"]) {
    for (const bad of [-1, 1.5, "100", true, {}, [], Number.MAX_SAFE_INTEGER + 2]) {
      const r = await run(body({ [field]: bad }));
      assert.equal(r.code, 1, `${field}=${JSON.stringify(bad)}: ${r.log}`);
      const f = lineFor(r.lines, "FAIL status-unparseable: ");
      assert.equal(f.length, 1, `${field}=${JSON.stringify(bad)}: ${r.log}`);
      assert.ok(f[0].includes(field), f[0]);
    }
  }
});

test("DK11 parseStatus keeps well-formed disk fields (and a null) on the status", () => {
  const p = ops.parseStatus(body({ database_bytes: 5, wal_bytes: null }));
  assert.ok(p.ok, JSON.stringify(p));
  const s = (p as { ok: true; status: ops.OpsStatus }).status;
  assert.equal(s.database_bytes, 5);
  assert.equal(s.wal_bytes, null);
});

test("DK12 disk-usage is never ackable: an ack naming it is invalid and the FAIL stands", async () => {
  assert.ok(!Object.keys(ops.ACKABLE).includes("disk-usage"));
  const a = { rule: "disk-usage", ceiling: 9_000_000_000, since: "2026-12-16", until: "2026-12-30", reason: "try" };
  const p = ops.validateAcks([a]);
  assert.ok(p.some((m) => m.includes("rule is not ackable")), JSON.stringify(p));
  const r = await run(usedBody(FAIL_AT), [a]);
  assert.equal(r.code, 1, r.log);
  assert.equal(lineFor(r.lines, "FAIL disk-usage: ").length, 1, r.log);
  assert.equal(lineFor(r.lines, "WARN disk-usage").length, 0, r.log);
  assert.equal(lineFor(r.lines, "FAIL ack-invalid").length, 1, r.log);
});
