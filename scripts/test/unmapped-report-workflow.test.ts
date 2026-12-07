// U2.2 E9: the unmapped-report workflow's shape. Offline; reads the YAML only.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { checkFile } from "../check-workflows.ts";

// biome-ignore lint/suspicious/noExplicitAny: test reads arbitrary YAML shapes
type Json = any;

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const WF = join(REPO, ".github/workflows/unmapped-report.yml");

function load(): { text: string; wf: Json; steps: Json[] } {
  assert.ok(existsSync(WF), ".github/workflows/unmapped-report.yml exists");
  const text = readFileSync(WF, "utf8");
  const wf = parseYaml(text);
  const jobs = Object.values(wf.jobs) as Json[];
  assert.equal(jobs.length, 1, "one job");
  return { text, wf, steps: jobs[0].steps as Json[] };
}

test("unmapped-report.yml: dispatch only, supabase-prod, contents: read, timeout and concurrency", () => {
  const { wf } = load();
  assert.deepEqual(Object.keys(wf.on), ["workflow_dispatch"]);
  assert.deepEqual(wf.permissions, { contents: "read" });
  const job = Object.values(wf.jobs)[0] as Json;
  assert.equal(job.environment, "supabase-prod");
  assert.equal(job["timeout-minutes"], 10);
  assert.ok(wf.concurrency, "a concurrency group");
});

test("unmapped-report.yml: the key is referenced once, only in the step that runs the script", () => {
  const { text, steps } = load();
  assert.equal((text.match(/secrets\.SUPABASE_SERVICE_ROLE_KEY/g) ?? []).length, 1, "the key is referenced once");
  const withKey = steps.filter((s) => JSON.stringify(s.env ?? {}).includes("SUPABASE_SERVICE_ROLE_KEY"));
  assert.equal(withKey.length, 1, "exactly one step has the key");
  assert.match(withKey[0].run ?? "", /unmapped-report\.ts/);
  assert.match(withKey[0].env.SUPABASE_SERVICE_ROLE_KEY, /^\$\{\{\s*secrets\.SUPABASE_SERVICE_ROLE_KEY\s*\}\}$/);
});

test("unmapped-report.yml: no expression inside any run: body", () => {
  const { steps } = load();
  for (const s of steps) assert.ok(!/\$\{\{/.test(s.run ?? ""), `run: has no expression: ${s.name ?? s.uses}`);
});

test("unmapped-report.yml: summary gets the Markdown, the CSV is uploaded as a pinned artifact kept at most 14 days", () => {
  const { steps, text } = load();
  assert.match(text, /GITHUB_STEP_SUMMARY/);
  for (const s of steps.filter((x) => x.uses)) {
    assert.match(s.uses, /@[0-9a-f]{40}$/, `pinned by sha: ${s.uses}`);
  }
  for (const s of steps.filter((x) => x.uses?.startsWith("actions/checkout"))) {
    assert.equal(s.with?.["persist-credentials"], false);
  }
  const up = steps.filter((s) => s.uses?.startsWith("actions/upload-artifact"));
  assert.equal(up.length, 1, "one upload-artifact step");
  const days = Number(up[0].with?.["retention-days"]);
  assert.ok(days >= 1 && days <= 14, `short retention, got ${days}`);
});

test("unmapped-report.yml: passes check-workflows", () => {
  load();
  assert.deepEqual(checkFile(WF, "workflow", ".github/workflows/unmapped-report.yml", REPO), []);
});
