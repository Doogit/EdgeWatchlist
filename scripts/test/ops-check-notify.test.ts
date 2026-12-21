// U7.12: ops-check rolling alert issue (`notify` job in ops-check.yml and failing-rule capture).
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { checkRepo } from "../check-workflows.ts";
import { buildDeps, runOpsCheck } from "../ops-check.ts";
import { WATCHED } from "../schedule-watch.ts";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const OPS_WF_PATH = fileURLToPath(new URL("../../.github/workflows/ops-check.yml", import.meta.url));
const UNMAPPED_DOC_PATH = fileURLToPath(new URL("../../docs/ops/unmapped-report.md", import.meta.url));

const readOpsWfRaw = () => readFileSync(OPS_WF_PATH, "utf8");
const readOpsWf = () => parse(readOpsWfRaw());

const normIf = (v: unknown): string => String(v ?? "").replace(/^\$\{\{|\}\}$/g, "").replace(/\s+/g, "");

const hasWrite = (perms: unknown, except: string[] = []): string[] =>
  perms && typeof perms === "object"
    ? Object.entries(perms as Record<string, unknown>)
        .filter(([k, v]) => v === "write" && !except.includes(k))
        .map(([k]) => k)
    : perms === "write-all"
      ? ["write-all"]
      : [];

test("ops-check.yml: notify job runs on check failure with issues: write only and no extra secret", () => {
  const w = readOpsWf();
  assert.ok(w.jobs.notify, "notify job exists");
  const notify = w.jobs.notify;
  assert.deepEqual(notify.needs, ["check"]);
  assert.equal(normIf(notify.if), "failure()");
  assert.deepEqual(notify.permissions, { issues: "write" });
  assert.deepEqual(hasWrite(notify.permissions, ["issues"]), []);
  assert.equal(notify.environment, undefined, "notify uses no GitHub environment");
  assert.ok(typeof notify["timeout-minutes"] === "number" && notify["timeout-minutes"] > 0);
  assert.ok(!JSON.stringify(notify).includes("secrets."), "notify references no secret");
  assert.deepEqual(checkRepo(ROOT, WATCHED).violations, [], "check-workflows passes on every workflow");
});

test("ops-check.yml: notify uses one rolling bot-authored issue by fixed title, names failing rules and run URL", () => {
  const w = readOpsWf();
  assert.ok(w.jobs.notify, "notify job exists");
  const steps = (w.jobs.notify.steps ?? []) as {
    uses?: string;
    run?: string;
    env?: Record<string, string>;
    "continue-on-error"?: boolean;
  }[];
  const dl = steps.find((s) => (s.uses ?? "").startsWith("actions/download-artifact@"));
  assert.ok(dl, "notify downloads the failing-rules artifact");
  assert.equal(dl["continue-on-error"], true, "a missing artifact must not stop the alert issue");
  const issueStep = steps.find((s) => /gh issue create/.test(s.run ?? ""));
  assert.ok(issueStep, "notify has a gh issue step");
  assert.equal(issueStep.env?.GH_TOKEN, `\${{ github.token }}`);
  assert.match(issueStep.env?.RUN_URL ?? "", /actions\/runs\/\$\{\{\s*github\.run_id\s*\}\}/);
  const run = issueStep.run ?? "";
  assert.match(run, /gh api\b.*issues\?state=open&creator=github-actions%5Bbot%5D/, "lists open bot-authored issues via REST API");
  const foldedRun = run.replace(/\\\r?\n/g, " ");
  assert.doesNotMatch(
    foldedRun,
    /gh api\b[^\n]*(--slurp\b[^\n]*--jq\b|--jq\b[^\n]*--slurp\b)/,
    "never combines gh api --slurp with --jq",
  );
  assert.match(run, /select\(\.pull_request\s*==\s*null\s*and\s*\.title\s*==\s*env\.TITLE\)/, "matches non-PR issues by fixed TITLE env var");
  assert.match(run, /paste\s+-sd\s+','\s+-\s*\|\s*sed\s+'s\/,\/, \/g'/, "joins failing rules with ', '");
  assert.match(run, /gh issue comment\b/, "comments on existing open rolling issue");
  assert.match(run, /gh issue create\b/, "creates rolling issue when none is open");
  assert.match(run, /grep\s+-E\s+'\^\[a-z0-9-\]\+\$'/, "validates rule ids before putting them in the issue body");
  assert.ok(!run.includes(`\${{`), "run script interpolates no workflow expressions directly");
});

test("ops-check.yml: check job captures failing rules and uploads them on failure", () => {
  const w = readOpsWf();
  const steps = (w.jobs.check.steps ?? []) as {
    id?: string;
    if?: string;
    uses?: string;
    run?: string;
    env?: Record<string, string>;
    with?: Record<string, unknown>;
  }[];
  const ops = steps.find((s) => (s.run ?? "").includes("scripts/ops-check.ts"));
  assert.ok(ops, "ops-check step exists");
  assert.equal(ops.id, "ops");
  assert.match(ops.env?.OPS_CHECK_FAIL_RULES_FILE ?? "", /ops-check-failing-rules\.txt$/);
  const watch = steps.find((s) => /schedule-watch\.ts/.test(s.run ?? ""));
  assert.ok(watch, "schedule-watch step exists");
  assert.equal(watch.id, "watch");
  const record = steps.find((s) => (s.env?.OUT_FILE ?? "").endsWith("ops-check-failures.txt"));
  assert.ok(record, "check job records failing rules on failure");
  assert.equal(normIf(record.if), "failure()");
  assert.ok(!(record.run ?? "").includes(`\${{`), "record step interpolates no workflow expressions directly");
  const upload = steps.find((s) => (s.uses ?? "").startsWith("actions/upload-artifact@"));
  assert.ok(upload, "check job uploads the failing-rules artifact");
  assert.equal(normIf(upload.if), "failure()");
  assert.equal(upload.with?.name, "ops-check-failures");
  assert.equal(upload.with?.["retention-days"], 1);
});

test("ops-check.ts: writes only validated failing rule IDs to OPS_CHECK_FAIL_RULES_FILE on failure", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ops-check-notify-"));
  try {
    const outFile = join(dir, "failing-rules.txt");
    const status = {
      schema_version: "1.5",
      generated_at: "2026-12-18T12:00:00Z",
      cvelist_last_ok_at: "2026-12-18T08:00:00Z", // stale -> cvelist-lag
      kev_last_ok_at: "2026-12-18T11:30:00Z",
      epss_last_ok_at: "2026-12-18T11:30:00Z",
      alias_reconcile_last_ok_at: "2026-12-18T11:50:00Z",
      failed_jobs: 2, // -> failed-jobs
      function_failures: 0,
      unmapped_over_24h: 0,
      cvelist_data_lag_seconds: 60,
      held_jobs: 0,
      oldest_held_at: null,
      queue_depth: 0,
      oldest_pending_at: null,
      stuck_running_jobs: 0,
      kev_not_pulled_in_over_24h: [],
      kev_not_pulled_in_bad_ids: 0,
      oldest_unpublished_at: null,
      index_last_at: "2026-12-18T11:30:00Z",
      unparsed_version_over_24h: 0,
      vendor_near_miss_over_24h: 0,
      invalid_record_over_24h: 0,
      invalid_signal_over_24h: 0,
      record_fetch_failed_over_24h: 0,
      other_issues_over_24h: 0,
      database_bytes: 100_000_000,
      wal_bytes: 100_000_000,
      custom_login_roles: 0,
    };
    const deps = buildDeps({ SUPABASE_URL: "https://example.supabase.co", OPS_CHECK_FAIL_RULES_FILE: outFile });
    const logs: string[] = [];
    const code = await runOpsCheck({
      ...deps,
      acks: [],
      vendors: [],
      vendorsError: undefined,
      now: () => new Date("2026-12-18T12:00:00Z"),
      log: (l) => logs.push(l),
      fetch: async (url) =>
        url.endsWith("/v1/index.json")
          ? new Response(JSON.stringify({ schema_version: "1.1", generated_at: "2026-12-18T11:59:00Z", seq: 10, files: [] }), { status: 200 })
          : new Response(JSON.stringify(status), { status: 200 }),
    });
    assert.equal(code, 1);
    assert.ok(existsSync(outFile), "OPS_CHECK_FAIL_RULES_FILE was written on failure");
    const written = readFileSync(outFile, "utf8").trim().split(/\r?\n/).filter(Boolean);
    assert.deepEqual(written, ["cvelist-lag", "failed-jobs"]);
    assert.ok(written.every((id) => /^[a-z0-9-]+$/.test(id)), "only rule ids written, no fetched detail text");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ops-check.ts: does not write OPS_CHECK_FAIL_RULES_FILE when every rule passes, and handles unwritable path", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ops-check-notify-ok-"));
  try {
    const okFile = join(dir, "ok-rules.txt");
    const okStatus = {
      schema_version: "1.5",
      generated_at: "2026-12-18T12:00:00Z",
      cvelist_last_ok_at: "2026-12-18T11:50:00Z",
      kev_last_ok_at: "2026-12-18T11:30:00Z",
      epss_last_ok_at: "2026-12-18T11:30:00Z",
      alias_reconcile_last_ok_at: "2026-12-18T11:50:00Z",
      failed_jobs: 0,
      function_failures: 0,
      unmapped_over_24h: 0,
      cvelist_data_lag_seconds: 60,
      held_jobs: 0,
      oldest_held_at: null,
      queue_depth: 0,
      oldest_pending_at: null,
      stuck_running_jobs: 0,
      kev_not_pulled_in_over_24h: [],
      kev_not_pulled_in_bad_ids: 0,
      oldest_unpublished_at: null,
      index_last_at: "2026-12-18T11:30:00Z",
      unparsed_version_over_24h: 0,
      vendor_near_miss_over_24h: 0,
      invalid_record_over_24h: 0,
      invalid_signal_over_24h: 0,
      record_fetch_failed_over_24h: 0,
      other_issues_over_24h: 0,
      database_bytes: 100_000_000,
      wal_bytes: 100_000_000,
      custom_login_roles: 0,
    };
    const depsOk = buildDeps({ SUPABASE_URL: "https://example.supabase.co", OPS_CHECK_FAIL_RULES_FILE: okFile });
    const logsOk: string[] = [];
    const codeOk = await runOpsCheck({
      ...depsOk,
      acks: [],
      vendors: [],
      vendorsError: undefined,
      now: () => new Date("2026-12-18T12:00:00Z"),
      log: (l) => logsOk.push(l),
      fetch: async (url) =>
        url.endsWith("/v1/index.json")
          ? new Response(JSON.stringify({ schema_version: "1.1", generated_at: "2026-12-18T11:59:00Z", seq: 10, files: [] }), { status: 200 })
          : new Response(JSON.stringify(okStatus), { status: 200 }),
    });
    assert.equal(codeOk, 0);
    assert.throws(() => readFileSync(okFile, "utf8"), "no file written on pass");

    // Passing a directory path as OPS_CHECK_FAIL_RULES_FILE triggers a write error on failure without crashing.
    const depsBad = buildDeps({ SUPABASE_URL: "https://example.supabase.co", OPS_CHECK_FAIL_RULES_FILE: dir });
    const logsBad: string[] = [];
    const codeBad = await runOpsCheck({
      ...depsBad,
      acks: [],
      vendors: [],
      vendorsError: undefined,
      now: () => new Date("2026-12-18T12:00:00Z"),
      log: (l) => logsBad.push(l),
      fetch: async () => new Response(JSON.stringify({ ...okStatus, failed_jobs: 1 }), { status: 200 }),
    });
    assert.equal(codeBad, 1);
    assert.ok(logsBad.some((l) => l.startsWith("FAIL fail-rules-write:")), "unwritable fail-rules path is reported");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("docs: ops-check.yml header and docs/ops/unmapped-report.md describe the rolling alert issue", () => {
  const wfRaw = readOpsWfRaw();
  assert.match(wfRaw, /rolling.*issue/i, "ops-check.yml header describes the rolling alert issue");
  assert.doesNotMatch(wfRaw, /A failed run makes GitHub email the owner\./);
  const doc = readFileSync(UNMAPPED_DOC_PATH, "utf8");
  assert.match(doc, /rolling.*issue/i, "unmapped-report.md describes the rolling alert issue");
});
