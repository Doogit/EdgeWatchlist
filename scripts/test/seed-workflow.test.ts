// U2.3 E10/E11: .github/workflows/seed.yml runs on a push to main that changes
// catalog/**, and on manual dispatch (retirements), in the supabase-prod
// environment, with read-only contents. Never on a pull request. Written before
// the code (CI plan 4a).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const text = readFileSync(`${repoRoot}.github/workflows/seed.yml`, "utf8");
// biome-ignore lint/suspicious/noExplicitAny: parsed workflow, shape asserted below
const wf = parse(text) as any;

test("E10 triggers: push to main for catalog/** only, and manual dispatch", () => {
  const on = wf.on;
  assert.deepEqual(Object.keys(on).sort(), ["push", "workflow_dispatch"]);
  assert.deepEqual(on.push.branches, ["main"]);
  assert.deepEqual(on.push.paths, ["catalog/**"]);
  assert.deepEqual(Object.keys(on.push).sort(), ["branches", "paths"], "no tags, paths-ignore or other filter on push");
});

test("E10 manual dispatch keeps the retire_vendors input", () => {
  const input = wf.on.workflow_dispatch.inputs.retire_vendors;
  assert.ok(input, "retire_vendors input present");
  assert.equal(input.required, false);
});

test("E10 no pull_request or pull_request_target trigger anywhere in the file", () => {
  assert.ok(!/pull_request/.test(text.replace(/^\s*#.*$/gm, "")), "seed.yml mentions pull_request outside comments");
});

test("E10 the job runs in supabase-prod with read-only contents and a serial concurrency group", () => {
  assert.deepEqual(wf.permissions, { contents: "read" });
  const jobs = Object.values(wf.jobs) as { environment?: unknown; permissions?: unknown }[];
  assert.equal(jobs.length, 1);
  assert.equal(jobs[0].environment, "supabase-prod");
  // Review r3 SF1: the merged-PR guard reads commits/{sha}/pulls, which needs pull-requests: read.
  assert.deepEqual(
    jobs[0].permissions,
    { contents: "read", "pull-requests": "read" },
    "job adds only pull-requests: read, nothing writable",
  );
  assert.equal(wf.concurrency.group, "seed-catalog");
  assert.equal(wf.concurrency["cancel-in-progress"], false);
});

test("E10 checkout does not persist credentials, and no step echoes a secret", () => {
  // biome-ignore lint/suspicious/noExplicitAny: parsed steps
  const steps = (Object.values(wf.jobs)[0] as any).steps as any[];
  const checkout = steps.find((s) => typeof s.uses === "string" && s.uses.startsWith("actions/checkout@"));
  assert.equal(checkout.with["persist-credentials"], false);
  for (const s of steps) {
    if (typeof s.run === "string") assert.ok(!/secrets\./.test(s.run), "no secret expression inside a run script");
    if (typeof s.run === "string") assert.ok(!/\becho\b[^\n]*\$\{\{/.test(s.run), "no echo of an expression");
  }
});

test("E10 the seed step takes the retire list only from the dispatch input", () => {
  // biome-ignore lint/suspicious/noExplicitAny: parsed steps
  const steps = (Object.values(wf.jobs)[0] as any).steps as any[];
  const seed = steps.find((s) => typeof s.run === "string" && s.run.includes("seed-catalog.ts"));
  assert.equal(seed.env.SEED_RETIRE_VENDORS, "$" + "{{ inputs.retire_vendors }}");
});

test("E10/E11 the file says to retire vendors through manual dispatch", () => {
  assert.match(text, /^\s*#.*(dispatch)/im);
  assert.match(text, /^\s*#.*push/im, "a comment explains the push trigger");
});

// Review r3 SF1 and SF2: two guards run before npm ci and before any step that gets the
// service role key. SF2 (r4 #1, #2): the catalog/ tree at the commit must equal the catalog/
// tree at the head of main, on push and on dispatch, so a rerun of an old run whose catalog is
// stale fails without seeding, while an unrelated later commit on main does not block it.
// SF1: on push, the commit must belong to a PR merged into main, so a direct push does not seed.
// biome-ignore lint/suspicious/noExplicitAny: parsed steps
const guardSteps = (Object.values(wf.jobs)[0] as any).steps as any[];
const runText = (s: { run?: unknown }) => (typeof s.run === "string" ? s.run : "");
const headGuard = guardSteps.findIndex((s) => /git\/trees\//.test(runText(s)));
const prGuard = guardSteps.findIndex((s) => /commits\/\$\{?SHA\}?\/pulls/.test(runText(s)));

test("SF1/SF2 both guards exist", () => {
  assert.ok(headGuard >= 0, "a step compares catalog trees (repos/$REPO/git/trees/...)");
  assert.ok(prGuard >= 0, "a step looks up the merged PR for the commit (repos/$REPO/commits/$SHA/pulls)");
  assert.match(runText(guardSteps[prGuard]), /merged_at/, "the PR guard requires merged_at");
  assert.match(runText(guardSteps[prGuard]), /base\.ref/, "the PR guard requires base.ref main");
  assert.match(runText(guardSteps[prGuard]), /"main"/, "the PR guard compares base.ref with main");
});

test("SF2 r4 #2 the stale guard compares the catalog/ tree at the commit with the one at the head of main", () => {
  const run = runText(guardSteps[headGuard]);
  assert.match(run, /commits\/\$\{?SHA\}?\b/, "reads the commit's tree");
  assert.match(run, /commits\/heads\/main\b/, "reads the head of the main branch (not a tag named main)");
  assert.match(run, /\.path == "catalog"/, "picks the catalog entry");
  assert.match(run, /\.type == "tree"/, "the catalog entry must be a tree");
  assert.match(run, /!=/, "fails when the trees differ");
});

test("SF2 r5 the lookup of main's head cannot resolve to a tag named main", () => {
  const run = runText(guardSteps[headGuard]);
  assert.ok(!/commits\/main\b/.test(run), "commits/main is ambiguous");
  assert.match(run, /commits\/heads\/main\b/);
});

test("SF2 r4 #2 the stale guard fails closed: strict shell and an explicit empty check", () => {
  const run = runText(guardSteps[headGuard]);
  assert.match(run, /^set -euo pipefail$/m, "set -euo pipefail");
  assert.match(run, /\[ -z "\$\w+" \]/, "an empty tree hash fails the step");
});

test("SF2 r5 the stale-catalog mismatch branch itself ends in exit 1", () => {
  const run = runText(guardSteps[headGuard]);
  // The exit 1 must sit inside the mismatch block: no `fi` line between `then` and it.
  const branch = /if \[ "\$mine" != "\$head" \]; then\n(?:(?!\n\s*fi\b)[\s\S])*\n\s*exit 1\n\s*fi\b/;
  assert.match(run, branch, "deleting this exit 1 would let a stale catalog seed");
  const without = run.replace(/(if \[ "\$mine" != "\$head" \]; then[\s\S]*?)\n\s*exit 1/, "$1");
  assert.ok(!branch.test(without), "the pin fails once the exit 1 is removed");
});

test("SF2 r4 #1 the stale guard runs on push and dispatch; the merged-PR guard only on push", () => {
  assert.ok(headGuard >= 0 && prGuard >= 0);
  assert.equal(guardSteps[headGuard].if, undefined, "the stale guard has no if: it runs for dispatch too");
  assert.equal(guardSteps[prGuard].if, "github.event_name == 'push'");
});

test("r4 #3 the guards actually block: failing exit, no continue-on-error, no always()-style step after", () => {
  // biome-ignore lint/suspicious/noExplicitAny: parsed job
  const job = Object.values(wf.jobs)[0] as any;
  assert.equal(job["continue-on-error"], undefined, "the job does not continue on error");
  for (const i of [headGuard, prGuard]) {
    assert.ok(i >= 0);
    assert.equal(guardSteps[i]["continue-on-error"], undefined, "a guard never continues on error");
    assert.match(runText(guardSteps[i]), /^\s*exit 1$/m, "a guard ends with a failing exit");
  }
  for (const s of guardSteps) {
    const cond = typeof s.if === "string" ? s.if : "";
    assert.ok(!/always\(\)|failure\(\)|cancelled\(\)/.test(cond), `step "${s.name ?? s.uses ?? s.run}" runs after a failure`);
  }
});

test("r4 #4 the merged-PR guard tolerates a transient API error and retries", () => {
  const run = runText(guardSteps[prGuard]);
  assert.match(run, /n=\$\(gh api[^\n]*\)\s*\|\|\s*n=0/, "a failed gh api call counts as not found yet, then retries");
});

test("r4 #1 #5 the comments match the guards", () => {
  assert.ok(!/Dispatch skips both guards/.test(text), "dispatch no longer skips the stale guard");
  assert.match(text, /^\s*#.*ruleset/im, "the comment names the main ruleset as an extra layer");
});

test("SF1/SF2 the guards run before npm ci and before any step that has the service role key", () => {
  const npmCi = guardSteps.findIndex((s) => /\bnpm ci\b/.test(runText(s)));
  const keyed = guardSteps
    .map((s, i) => (JSON.stringify(s).includes("SUPABASE_SERVICE_ROLE_KEY") ? i : -1))
    .filter((i) => i >= 0);
  assert.ok(npmCi >= 0 && keyed.length > 0);
  for (const i of [headGuard, prGuard]) {
    assert.ok(i >= 0);
    assert.ok(i < npmCi, "guard runs before npm ci");
    for (const k of keyed) assert.ok(i < k, "guard runs before every step with the key");
    assert.ok(!JSON.stringify(guardSteps[i]).includes("SUPABASE_SERVICE_ROLE_KEY"), "guard never sees the key");
  }
});

test("SF1/SF2 the guards take github values through env, not $" + "{{ }} in the script", () => {
  for (const i of [headGuard, prGuard]) {
    assert.ok(i >= 0);
    const s = guardSteps[i];
    assert.ok(!/\$\{\{/.test(s.run), "no expression inside the run script");
    assert.equal(s.env.GH_TOKEN, "$" + "{{ github.token }}");
    assert.equal(s.env.REPO, "$" + "{{ github.repository }}");
    assert.equal(s.env.SHA, "$" + "{{ github.sha }}");
  }
});

test("SF1 the comment no longer claims the push trigger assumes U0.13", () => {
  assert.ok(!/assumes U0\.13/.test(text));
});

test("every npm ci in a supabase-prod job runs with --ignore-scripts, so no install script runs next to the key", () => {
  const dir = `${repoRoot}.github/workflows/`;
  let seen = 0;
  for (const name of readdirSync(dir).filter((n) => /\.ya?ml$/.test(n))) {
    // biome-ignore lint/suspicious/noExplicitAny: parsed workflow
    const w = parse(readFileSync(dir + name, "utf8")) as any;
    for (const [id, job] of Object.entries(w.jobs ?? {}) as [string, { environment?: unknown; steps?: { run?: string }[] }][]) {
      const env = typeof job.environment === "string" ? job.environment : (job.environment as { name?: string } | undefined)?.name;
      if (env !== "supabase-prod") continue;
      for (const s of job.steps ?? []) {
        for (const m of (s.run ?? "").matchAll(/\bnpm (?:ci|install|i)\b[^\n]*/g)) {
          seen++;
          assert.match(m[0], /--ignore-scripts\b/, `${name} job ${id}: ${m[0]}`);
        }
      }
    }
  }
  assert.ok(seen >= 4, `expected the npm ci steps of seed, backfill, unmapped-report and storage-probe, saw ${seen}`);
});

test("E10 npm run check-workflows passes on the repo with the push trigger", () => {
  const script = fileURLToPath(new URL("../check-workflows.ts", import.meta.url));
  const r = spawnSync(process.execPath, ["--import", "tsx", script, repoRoot], { encoding: "utf8" });
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
});
