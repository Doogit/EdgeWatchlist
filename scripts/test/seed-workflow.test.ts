// U2.3 E10/E11: .github/workflows/seed.yml runs on a push to main that changes
// catalog/**, and on manual dispatch (retirements), in the supabase-prod
// environment, with read-only contents. Never on a pull request. Written before
// the code (CI plan 4a).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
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
  assert.equal(jobs[0].permissions, undefined, "no job-level permission widening");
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
  assert.equal(seed.env.SEED_RETIRE_VENDORS, "${{ inputs.retire_vendors }}");
});

test("E10/E11 the file says to retire vendors through manual dispatch", () => {
  assert.match(text, /^\s*#.*(dispatch)/im);
  assert.match(text, /^\s*#.*push/im, "a comment explains the push trigger");
});

test("E10 npm run check-workflows passes on the repo with the push trigger", () => {
  const script = fileURLToPath(new URL("../check-workflows.ts", import.meta.url));
  const r = spawnSync(process.execPath, ["--import", "tsx", script, repoRoot], { encoding: "utf8" });
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
});
