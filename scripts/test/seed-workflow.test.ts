// U2.3 E10/E11: .github/workflows/seed.yml runs on a push to main that changes
// catalog/**, and on manual dispatch (retirements), in the supabase-prod
// environment, with read-only contents. Never on a pull request. Written before
// the code (CI plan 4a).
import assert from "node:assert/strict";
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

test("E10/E11 the file says to retire vendors through manual dispatch", () => {
  assert.match(text, /^\s*#.*(dispatch)/im);
  assert.match(text, /^\s*#.*push/im, "a comment explains the push trigger");
});
