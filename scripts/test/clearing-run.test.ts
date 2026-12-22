// U7.3g: how clearing-run.ts and ops-check.yml run the clearing-move check, expected behaviour. It is its own
// process, so a crash in it (a heap abort cannot be caught) hides no other rule. The module is loaded with a guard, so
// on the old source each test fails on an assertion.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { ACKS, buildDeps, DATA_PROXY_BASE_URL } from "../ops-check.ts";

const mod = await import("../clearing-run.ts").catch(() => null);
function m(): NonNullable<typeof mod> {
  assert.ok(mod, "scripts/clearing-run.ts exists");
  return mod;
}

type Lines = { fails: string[]; warns: string[]; notes: string[] };
const lines = (over: Partial<Lines> = {}): Lines => ({ fails: [], warns: [], notes: [], ...over });
async function run(check: (acks: readonly unknown[]) => Promise<Lines>, acks: unknown[] = []) {
  const log: string[] = [];
  const rules: string[] = [];
  const summary: string[] = [];
  const code = await m().runClearingStep({ log: (l) => log.push(l), summary: (s) => summary.push(s), failRules: (ids) => rules.push(...ids), acks, check });
  return { code, log, rules, summary: summary.join("") };
}
const clearingAck = { rule: "clearing-moves", baseline: "a".repeat(64), moves_hash: "b".repeat(64), since: "2026-12-20", until: "2026-12-27", reason: "planned" };
const other = { rule: "unmapped-products", ceiling: 1, since: "2026-12-20", until: "2026-12-27", reason: "backlog" };

test("U7.3g the step reports its lines, its rule ids and an exit code", async () => {
  const r = await run(async () => lines({ fails: ["clearing-moves: f", "clearing-moves-baseline: b"], warns: ["clearing-moves: w"], notes: ["clearing-moves: n"] }));
  assert.equal(r.code, 1);
  assert.deepEqual(r.rules, ["clearing-moves", "clearing-moves-baseline"]);
  for (const l of ["FAIL clearing-moves: f", "::error::FAIL clearing-moves: f", "WARN clearing-moves: w", "NOTE clearing-moves: n"]) assert.ok(r.log.includes(l), l);
  assert.match(r.summary, /\| FAIL \| clearing-moves: f \|/);
  const ok = await run(async () => lines());
  assert.deepEqual([ok.code, ok.rules], [0, []]);
  // It speaks for itself only: the ops check, an earlier step, may have failed.
  assert.deepEqual(ok.log, ["clearing-moves: 0 failing, 0 acknowledged", "ok clearing-moves: every rule passed"]);
  assert.match(r.summary, /^### clearing-moves\n/);
  assert.ok(![...r.log, r.summary].some((l) => l.includes("ops-check")));
});

test("U7.3g a clearing check that throws is a FAIL", async () => {
  const r = await run(async () => {
    throw new Error("disk full");
  });
  assert.equal(r.code, 1);
  assert.deepEqual(r.rules, ["clearing-moves"]);
  assert.ok(r.log.some((l) => /^FAIL clearing-moves: .*disk full/.test(l)));
});

test("U7.3g a clearing line is sanitised and keeps its first 600 characters", async () => {
  const r = await run(async () => lines({ fails: [`clearing-moves: a\nb${"x".repeat(700)}`] }));
  const l = r.log.find((x) => x.startsWith("FAIL clearing-moves")) ?? "";
  assert.equal(l, `FAIL ${`clearing-moves: a b${"x".repeat(700)}`.slice(0, 600)}`);
});

test("U7.3g a log line, such as a move, is sanitised, is whole up to 4000 characters, and says so when it is cut", () => {
  const long = `move ${"x".repeat(3995)}`;
  assert.equal(m().logLine(long), long);
  assert.equal(m().logLine(`${long}y`), `${long} (cut)`);
  assert.equal(m().logLine("a\n##[error]b"), "a # #[error]b");
});

test("U7.3g the check gets only the clearing acks; an invalid list gives it none, and a NOTE says so", async () => {
  const given: unknown[] = [];
  const check = async (acks: readonly unknown[]) => {
    given.push(acks);
    return lines({ fails: ["clearing-moves: f"] });
  };
  const good = await run(check, [other, clearingAck]);
  const bad = await run(check, [clearingAck, { ...other, ceiling: -1 }]);
  assert.deepEqual(given, [[clearingAck], []]);
  assert.ok(!good.log.some((l) => l.startsWith("NOTE")));
  assert.ok(bad.log.some((l) => /^NOTE clearing-moves: ACKS is not valid, so no ack was applied: ack 1 \(unmapped-products\): bad ceiling/.test(l)), bad.log.join("\n"));
});

test("U7.3g with no series directory the check fails, also as a process", async () => {
  assert.match((await m().buildClearingDeps({}).check([])).fails[0], /^clearing-moves: OPS_CLEARING_DIR is not set, so no move was counted$/);
  const dir = mkdtempSync(join(tmpdir(), "clearing-run-"));
  try {
    const out = join(dir, "rules.txt");
    const env = { ...process.env, OPS_CLEARING_DIR: "", OPS_CHECK_FAIL_RULES_FILE: out, GITHUB_STEP_SUMMARY: "" };
    const p = spawnSync(process.execPath, ["--import", "tsx", fileURLToPath(new URL("../clearing-run.ts", import.meta.url))], { env, encoding: "utf8" });
    assert.equal(p.status, 1, p.stderr);
    assert.match(p.stdout, /^FAIL clearing-moves: OPS_CLEARING_DIR is not set/m);
    assert.equal(readFileSync(out, "utf8"), "clearing-moves\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("U7.3g with a series directory the check reads the data URL, and an unreadable catalog fails it before any fetch", async (t) => {
  const env = { OPS_CLEARING_DIR: join(tmpdir(), "no-such-series-dir") };
  const urls: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: unknown) => {
    urls.push(String(url));
    return new Response("", { status: 500 });
  });
  const bad = await m().buildClearingDeps(env, join(tmpdir(), "no-such-vendors-dir")).check([]);
  assert.match(bad.fails[0] ?? "", /^clearing-moves: the catalog could not be read, so no move was counted: /);
  assert.deepEqual(urls, []);
  const deps = m().buildClearingDeps(env);
  assert.equal(deps.acks, ACKS);
  const r = await deps.check([]);
  assert.match(r.fails[0] ?? "", /^clearing-moves: the live data was not read/);
  assert.ok(urls.length > 0 && urls.every((u) => u === `${DATA_PROXY_BASE_URL}v1/index.json`));
});

test("U7.3g the wiring hands on the vendors and acks, sanitises the check's own log, and writes the summary and rules files", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "clearing-wiring-"));
  try {
    const summary = join(dir, "summary.md");
    const printed: string[] = [];
    t.mock.method(console, "log", (l: string) => printed.push(l));
    const rules = join(dir, "rules.txt");
    let got: { vendors: readonly unknown[]; acks: readonly unknown[] } | undefined;
    const deps = m().buildClearingDeps({ OPS_CLEARING_DIR: dir, GITHUB_STEP_SUMMARY: summary, OPS_CHECK_FAIL_RULES_FILE: rules }, undefined, async (d, acks) => {
      got = { vendors: d.vendors, acks };
      d.log("move ##[error]x");
      return lines({ fails: ["clearing-moves: f", "clearing-moves-baseline: b"] });
    });
    assert.equal(await m().runClearingStep({ ...deps, acks: [clearingAck] }), 1);
    // Without the catalog's vendors the diff tests fewer versions and could miss a move.
    assert.ok(got && got.vendors.length > 0, "the catalog's vendors reach the check");
    assert.deepEqual(got.acks, [clearingAck]);
    assert.equal(readFileSync(rules, "utf8"), "clearing-moves\nclearing-moves-baseline\n");
    assert.equal(printed[0], "move # #[error]x");
    assert.match(readFileSync(summary, "utf8"), /^### clearing-moves\n[\s\S]*\| FAIL \| clearing-moves: f \|/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("U7.3g the process exits 1 when the step itself rejects", () => {
  const breakLog = "data:text/javascript,console.log=()=>{throw new Error('no log')}";
  const env = { ...process.env, OPS_CLEARING_DIR: "", OPS_CHECK_FAIL_RULES_FILE: "", GITHUB_STEP_SUMMARY: "" };
  const p = spawnSync(process.execPath, ["--import", "tsx", "--import", breakLog, fileURLToPath(new URL("../clearing-run.ts", import.meta.url))], { env, encoding: "utf8" });
  assert.deepEqual([p.status, p.stdout, p.stderr], [1, "", ""]);
});

test("U7.3g the ops check does not run the clearing check", () => {
  const src = readFileSync(fileURLToPath(new URL("../ops-check.ts", import.meta.url)), "utf8");
  assert.ok(!/from "\.\/clearing-(check|run)\.ts"/.test(src), "ops-check.ts imports neither module");
  assert.ok(!("clearing" in buildDeps({ SUPABASE_URL: "https://example-ref.supabase.co" })));
});

type Step = { id?: string; if?: string; uses?: string; run?: string; env?: Record<string, string>; with?: Record<string, string>; "continue-on-error"?: boolean; "timeout-minutes"?: number };
const workflow = () => parse(readFileSync(fileURLToPath(new URL("../../.github/workflows/ops-check.yml", import.meta.url)), "utf8"));

test("U7.3g ops-check.yml runs the clearing check last, in its own step, with the series restored before and saved after", () => {
  const w = workflow();
  assert.deepEqual(w.concurrency, { group: `ops-check-\${{ github.ref }}`, "cancel-in-progress": false }, "two runs of a branch never write the series at once");
  const { check } = w.jobs;
  assert.equal(check["timeout-minutes"], 30);
  const steps = check.steps as Step[];
  const at = (f: (s: Step) => boolean) => steps.findIndex(f);
  const SHA = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9";
  const restore = at((s) => s.uses === `actions/cache/restore@${SHA}`);
  const clearing = at((s) => s.id === "clearing");
  const save = at((s) => s.uses === `actions/cache/save@${SHA}`);
  assert.ok(clearing >= 0, "a step with id clearing");
  for (const id of ["ops", "watch", "anon"]) assert.ok(at((s) => s.id === id) < restore, `${id} runs first`);
  assert.deepEqual([restore, save], [clearing - 1, clearing + 1], "restore right before, save right after");
  assert.equal(steps[clearing].run, "npx tsx scripts/clearing-run.ts");
  // The check's own caps add up to 24.5 minutes. A step timeout fails the step; a job timeout cancels the run, with no alert.
  const limit = steps[clearing]["timeout-minutes"] ?? 0;
  assert.ok(limit > 24.5, `step timeout ${limit}`);
  const all = [restore, clearing, save].reduce((n, i) => n + (steps[i]["timeout-minutes"] ?? Number.POSITIVE_INFINITY), 0);
  assert.ok(all <= check["timeout-minutes"] - 2, `the three steps take at most ${all} minutes, the other steps the rest`);
  // The alarm pages: the step can fail the job, and a failed job is recorded and notified.
  for (const i of [clearing, save]) assert.equal(steps[i]["continue-on-error"], undefined);
  assert.equal(steps.find((s) => s.env?.CLEARING_OUTCOME)?.if, `\${{ failure() }}`);
  assert.equal(w.jobs.notify.if, "failure()");
  const dir = steps[clearing].env?.OPS_CLEARING_DIR;
  assert.match(dir ?? "", /^\$\{\{ runner\.temp \}\}\/[a-z-]+$/);
  assert.equal(steps[clearing].env?.NODE_OPTIONS, "--max-old-space-size=3072");
  assert.deepEqual(steps.filter((s) => s.env?.NODE_OPTIONS || s.env?.OPS_CLEARING_DIR).map((s) => s.id), ["clearing"], "on this step only");
  const key = `ops-diff-\${{ github.run_id }}-\${{ github.run_attempt }}`;
  assert.deepEqual(steps[restore].with, { path: dir, key, "restore-keys": "ops-diff-" });
  assert.deepEqual(steps[save].with, { path: dir, key });
  assert.equal(steps[restore]["continue-on-error"], true, "a failed restore starts a new series, it does not skip the check");
  // Also after another step failed: without the restore a standing failure would start a new series on every run.
  for (const i of [restore, clearing, save]) assert.equal(steps[i].if, `\${{ !cancelled() && steps.deps.outcome == 'success' }}`);
});

test("U7.3g the recorded list names clearing-moves when its process died, next to the other failing rules", (t) => {
  const steps = workflow().jobs.check.steps as Step[];
  const record = steps.find((s) => (s.env?.OUT_FILE ?? "").endsWith("ops-check-failures.txt"));
  const rulesFile = (id: string) => steps.find((s) => s.id === id)?.env?.OPS_CHECK_FAIL_RULES_FILE;
  assert.equal(record?.env?.CLEARING_OUTCOME, `\${{ steps.clearing.outcome }}`);
  assert.ok(rulesFile("clearing") && rulesFile("clearing") !== rulesFile("ops"), "its own failing-rules file");
  assert.equal(record?.env?.CLEARING_RULES_FILE, rulesFile("clearing"));
  const dir = mkdtempSync(join(tmpdir(), "clearing-record-"));
  try {
    const [ops, clearing, none, out] = ["ops.txt", "clearing.txt", "none.txt", "out.txt"].map((f) => join(dir, f));
    writeFileSync(ops, "failed-jobs\n");
    writeFileSync(clearing, "clearing-moves\nclearing-moves-baseline\n");
    const recorded = (file: string, outcome: string) => {
      const env = { ...process.env, DEPS_OUTCOME: "success", OPS_OUTCOME: "failure", WATCH_OUTCOME: "success", ANON_OUTCOME: "success", OPS_RULES_FILE: ops, CLEARING_OUTCOME: outcome, CLEARING_RULES_FILE: file, OUT_FILE: out };
      const p = spawnSync("bash", ["-c", record?.run ?? ""], { env, encoding: "utf8" });
      if (p.error) return null;
      assert.equal(p.status, 0, p.stderr);
      return readFileSync(out, "utf8").trim().split(/\r?\n/);
    };
    if (recorded(none, "success") === null) return t.skip("no bash");
    assert.deepEqual(recorded(none, "success"), ["failed-jobs"]);
    assert.deepEqual(recorded(none, "failure"), ["failed-jobs", "clearing-moves"]);
    assert.deepEqual(recorded(clearing, "failure"), ["failed-jobs", "clearing-moves", "clearing-moves-baseline"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
