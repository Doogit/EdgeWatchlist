// U7.3e custom_login_roles rule and scheduled anon-only check (D-58 panel 2026-12-20): expected behaviour.
// ops-status 1.6 (0030) serves custom_login_roles (non-null integer >= 0; no role names).
// ops-check adds custom-login-roles (never ackable): >0 fails, missing on >=1.6 fails, invalid/null fails on any 1.x,
// omitted on <1.6 skips during rollout. ops-check.yml runs `anon-check.sh anon-api` (read-only, no secret) and feeds
// failures into the U7.12 rolling alert issue.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { checkRepo } from "../check-workflows.ts";
import * as ops from "../ops-check.ts";
import { WATCHED } from "../schedule-watch.ts";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const OPS_WF_PATH = fileURLToPath(new URL("../../.github/workflows/ops-check.yml", import.meta.url));
const BASE = "https://example-ref.supabase.co";
const NOW = new Date("2026-12-20T06:00:00.000Z");
const GEN = NOW.getTime() - 3 * 60_000;
const HOUR = 3600_000;
const iso = (ms: number) => new Date(ms).toISOString();

function body(over: Record<string, unknown> = {}): string {
  return JSON.stringify({
    schema_version: "1.6",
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
    wal_bytes: 33_554_432,
    custom_login_roles: 0,
    ...over,
  });
}

async function run(text: string, acks: unknown[] = []) {
  const lines: string[] = [];
  const failIds: string[] = [];
  const code = await ops.runOpsCheck({
    supabaseUrl: BASE,
    fetch: async () => new Response(text, { status: 200 }),
    now: () => NOW,
    log: (l: string) => lines.push(l),
    acks,
    failRules: (ids) => failIds.push(...ids),
  });
  return { code, lines, failIds, log: lines.join("\n") };
}

const lineFor = (lines: string[], prefix: string) => lines.filter((l) => l.startsWith(prefix));
const normIf = (v: unknown): string => String(v ?? "").replace(/^\$\{\{|\}\}$/g, "").replace(/\s+/g, "");

test("LR0 custom-login-roles is the last rule and healthy 1.6 passes", async () => {
  assert.equal(ops.RULES.at(-1)?.id, "custom-login-roles");
  const r = await run(body());
  assert.equal(r.code, 0, r.log);
  assert.ok(r.lines.includes("ok ops-check: every rule passed"), r.log);
  assert.equal(r.failIds.length, 0);
});

test("LR1 custom_login_roles >= 1 fails and writes custom-login-roles to failRules", async () => {
  for (const n of [1, 3]) {
    const r = await run(body({ custom_login_roles: n }));
    assert.equal(r.code, 1, `n=${n}: ${r.log}`);
    const f = lineFor(r.lines, "FAIL custom-login-roles: ");
    assert.equal(f.length, 1, `n=${n}: ${r.log}`);
    assert.match(f[0], new RegExp(`${n} login role`));
    assert.deepEqual(r.failIds, ["custom-login-roles"]);
  }
});

test("LR2 an older body omitting custom_login_roles fails too, with no skip (1.6 is live; a downgrade fails)", async () => {
  assert.ok(ops.RULES.some((rule) => rule.id === "custom-login-roles"), "rule exists");
  for (const v of ["1.1", "1.5"]) {
    const r = await run(body({ schema_version: v, custom_login_roles: undefined }));
    assert.equal(r.code, 1, `v=${v}: ${r.log}`);
    assert.equal(lineFor(r.lines, "FAIL custom-login-roles: ").length, 1, `v=${v}: ${r.log}`);
    assert.ok(!r.lines.some((l) => l.startsWith("NOTE custom-login-roles: skipped")), `v=${v}: ${r.log}`);
  }
});

test("LR3 a 1.6 or later body omitting custom_login_roles fails as not reported", async () => {
  for (const v of ["1.6", "1.7"]) {
    const r = await run(body({ schema_version: v, custom_login_roles: undefined }));
    assert.equal(r.code, 1, `v=${v}: ${r.log}`);
    const f = lineFor(r.lines, "FAIL custom-login-roles: ");
    assert.equal(f.length, 1, `v=${v}: ${r.log}`);
    assert.match(f[0], /custom login role count not reported/);
  }
});

test("LR4 null or malformed custom_login_roles fails as status-unparseable on any 1.x response", async () => {
  for (const v of ["1.5", "1.6"]) {
    for (const bad of [null, -1, 1.5, "0", true, {}, [], Number.MAX_SAFE_INTEGER + 2]) {
      const r = await run(body({ schema_version: v, custom_login_roles: bad }));
      assert.equal(r.code, 1, `v=${v} bad=${JSON.stringify(bad)}: ${r.log}`);
      const f = lineFor(r.lines, "FAIL status-unparseable: ");
      assert.equal(f.length, 1, `v=${v} bad=${JSON.stringify(bad)}: ${r.log}`);
      assert.ok(f[0].includes("custom_login_roles"), f[0]);
    }
  }
});

test("LR5 custom-login-roles is never ackable", async () => {
  assert.ok(!Object.keys(ops.ACKABLE).includes("custom-login-roles"));
  assert.ok(!ops.PER_CVE_ACKABLE.has("custom-login-roles"));
  const a = { rule: "custom-login-roles", ceiling: 5, since: "2026-12-20", until: "2026-12-30", reason: "try" };
  const p = ops.validateAcks([a]);
  assert.ok(p.some((m) => m.includes("rule is not ackable")), JSON.stringify(p));
  const r = await run(body({ custom_login_roles: 1 }), [a]);
  assert.equal(r.code, 1, r.log);
  assert.equal(lineFor(r.lines, "FAIL custom-login-roles: ").length, 1, r.log);
  assert.equal(lineFor(r.lines, "WARN custom-login-roles").length, 0, r.log);
  assert.equal(lineFor(r.lines, "FAIL ack-invalid").length, 1, r.log);
});

test("LR6 ops-check.yml runs anon-check.sh anon-api (no secret, no Storage writes) and records anon-check failures into notify", () => {
  const wfRaw = readFileSync(OPS_WF_PATH, "utf8");
  const w = parse(wfRaw) as {
    jobs: {
      check: {
        steps: {
          id?: string;
          if?: string;
          env?: Record<string, string>;
          run?: string;
        }[];
        environment?: unknown;
      };
    };
  };
  assert.equal(w.jobs.check.environment, undefined, "check job uses no GitHub environment");
  const checkout = w.jobs.check.steps.find((s) => s.id === "checkout");
  assert.ok(checkout, "checkout step has id checkout");
  const anon = w.jobs.check.steps.find((s) => s.id === "anon");
  assert.ok(anon, "anon step exists in ops-check.yml check job");
  assert.equal(
    anon.run?.trim(),
    "bash supabase/tests/anon-check.sh anon-api",
    "anon-api mode omits Storage write probes and signup POST",
  );
  assert.equal(anon.env?.SUPABASE_URL, `\${{ vars.SUPABASE_URL }}`);
  assert.equal(anon.env?.SUPABASE_ANON_KEY, `\${{ vars.SUPABASE_ANON_KEY }}`);
  assert.ok(!JSON.stringify(anon).includes("secrets."), "anon step references no secret");
  assert.match(normIf(anon.if), /!cancelled\(\)&&steps\.checkout\.outcome=='success'/, "anon step runs after checkout even when ops-check fails");

  const record = w.jobs.check.steps.find((s) => (s.env?.OUT_FILE ?? "").endsWith("ops-check-failures.txt"));
  assert.ok(record, "record failing checks step exists");
  assert.equal(record.env?.ANON_OUTCOME, `\${{ steps.anon.outcome }}`);
  assert.match(record.run ?? "", /ANON_OUTCOME.*failure[\s\S]*echo "anon-check" >> "\$OUT_FILE"/);
  assert.deepEqual(checkRepo(ROOT, WATCHED).violations, [], "check-workflows passes on every workflow");

  const shPath = fileURLToPath(new URL("../../supabase/tests/anon-check.sh", import.meta.url));
  const sh = readFileSync(shPath, "utf8");
  assert.match(sh, /anon-api\)\s+run_anon no\s+;;/, "anon-api invokes run_anon no");
  assert.match(sh, /api GET \/auth\/v1\/settings/, "anon-api checks disable_signup read-only");
  const missingKey = spawnSync("bash", [shPath, "anon-api"], {
    env: { ...process.env, SUPABASE_URL: "https://example.invalid", SUPABASE_ANON_KEY: "" },
    encoding: "utf8",
  });
  if (!missingKey.error) {
    assert.notEqual(missingKey.status, 0, "missing SUPABASE_ANON_KEY fails non-zero");
  }
});
