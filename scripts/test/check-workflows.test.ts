import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkFile, checkRepo, type Kind } from "../check-workflows.ts";
import { WATCHED } from "../schedule-watch.ts";

const fx = fileURLToPath(new URL("./fixtures/", import.meta.url));
const repos = `${fx}repos/`;
const script = fileURLToPath(new URL("../check-workflows.ts", import.meta.url));

const expectFail: Record<string, number> = {
  "fail-tag-pin.yml": 1,
  "fail-short-sha.yml": 1,
  "fail-docker-tag.yml": 1,
  "fail-reusable-unpinned.yml": 1,
  "fail-uses-not-string.yml": 1,
  "fail-local-parent-ref.yml": 1,
  "fail-local-outside-actions.yml": 1,
  "fail-local-repo-root.yml": 1,
  "fail-local-job-not-workflow.yml": 1,
  "fail-container-tag.yml": 1,
  "fail-service-image-tag.yml": 1,
  "fail-service-role-no-env.yml": 2,
  "fail-service-role-bracket.yml": 2,
  "fail-service-role-workflow-level.yml": 2,
  "fail-tojson-secrets.yml": 2,
  "fail-secrets-star.yml": 2,
  "fail-secrets-inherit.yml": 2,
  "fail-whitespace-before-dot.yml": 2,
  "fail-dynamic-secrets-index.yml": 2,
  "fail-literal-hides-close.yml": 2,
  "fail-secrets-in-if.yml": 2,
  "fail-wrong-db-url.yml": 3,
  "fail-ops-db-url.yml": 3,
  "fail-model-key-outside-env.yml": 4,
  "fail-model-key-workflow-level.yml": 4,
  "fail-model-text-other-secret.yml": 4,
  "fail-model-key-prod-env.yml": 4,
  "fail-model-name-holds.yml": 4,
  "fail-model-text-workflow-secret.yml": 4,
  "fail-model-text-github-token.yml": 4,
  "fail-model-text-padded-env.yml": 4,
  "fail-id-token-on-pr.yml": 6,
  "fail-id-token-mixed-case.yml": 6,
  "fail-id-token-mixed-case-key.yml": 6,
  "fail-id-token-write-all-mixed-case.yml": 6,
  "fail-id-token-workflow-level.yml": 6,
  "fail-id-token-push-workflow-level.yml": 6,
  "fail-id-token-workflow-run.yml": 6,
  "fail-id-token-issue-comment.yml": 6,
  "fail-id-token-pr-review.yml": 6,
  "fail-id-token-pr-review-comment.yml": 6,
  "fail-id-token-merge-group.yml": 6,
  "fail-id-token-workflow-dispatch.yml": 6,
  "fail-alias-bomb.yml": 0,
  "fail-unparseable.yml": 0,
  "fail-merge-key.yml": 0,
  "fail-binary-tag.yml": 0,
  "fail-custom-tag.yml": 0,
  "fail-multi-doc.yml": 0,
  "fail-root-not-mapping.yml": 0,
  "fail-empty.yml": 0,
  "fail-jobs-not-mapping.yml": 0,
  "fail-job-not-mapping.yml": 0,
  "fail-steps-not-list.yml": 0,
};

const expectActionFail: Record<string, number> = {
  "action-fail-unpinned.yml": 1,
  "action-fail-runs-not-mapping.yml": 0,
  "action-fail-docker-image.yml": 1,
};

function failCase(name: string, rule: number, kind: Kind): void {
  test(`${name} fails with rule ${rule}`, () => {
    const v = checkFile(fx + name, kind);
    assert.ok(v.length > 0, "expected a violation");
    assert.ok(
      v.every((x) => x.rule === rule),
      JSON.stringify(v),
    );
    assert.equal(v[0].file, name);
  });
}

for (const [name, rule] of Object.entries(expectFail)) failCase(name, rule, "workflow");
for (const [name, rule] of Object.entries(expectActionFail)) failCase(name, rule, "action");

for (const name of readdirSync(fx).filter((n) => n.startsWith("pass-"))) {
  test(`${name} passes`, () => {
    assert.deepEqual(checkFile(fx + name), []);
  });
}

for (const name of readdirSync(fx).filter((n) => n.startsWith("action-pass-"))) {
  test(`${name} passes`, () => {
    assert.deepEqual(checkFile(fx + name, "action"), []);
  });
}

test("container fixture reports the string, the mapping and the missing image", () => {
  assert.deepEqual(
    checkFile(`${fx}fail-container-tag.yml`).map((x) => x.job),
    ["string", "mapping", "no-image"],
  );
});

test("every DB_URL secret is reported, OPS_DB_URL in any case included", () => {
  const v = checkFile(`${fx}fail-ops-db-url.yml`);
  assert.deepEqual(
    v.map((x) => x.message),
    ["OPS_DB_URL", "ops_db_url", "Ops_Db_Url"].map((n) => `secrets.${n} is not allowed; no DB_URL secrets`),
  );
});

test("alias bomb gives one rule 0 line naming the conversion", () => {
  const v = checkFile(`${fx}fail-alias-bomb.yml`);
  assert.equal(v.length, 1);
  assert.match(v[0].message, /^cannot convert: /);
});

test("local refs to missing files fail in a repo scan", () => {
  const r = checkRepo(`${repos}missing-local`);
  assert.equal(r.files, 1);
  assert.deepEqual(
    r.violations.map((v) => `${v.job}:${v.rule}:${v.message}`),
    [
      "steps:1:`uses: ./.github/actions/empty` has no action.yml or action.yaml",
      "steps:1:`uses: ./.github/actions/gone` has no action.yml or action.yaml",
      "call:1:`uses: ./.github/workflows/gone.yml` points to a missing workflow",
    ],
  );
});

test("whitespace fixture reports the name behind both the tab and the newline", () => {
  const v = checkFile(`${fx}fail-whitespace-before-dot.yml`);
  assert.deepEqual(
    v.map((x) => x.job),
    ["tab", "newline"],
  );
  for (const x of v) assert.match(x.message, /secrets\.SUPABASE_SERVICE_ROLE_KEY used without environment/);
});

test("rule 6: in a workflow a pull request can trigger, only a tag-only job may hold id-token: write", () => {
  assert.deepEqual(
    checkFile(`${fx}fail-id-token-on-pr.yml`).map((x) => x.job),
    ["no-if", "loose-if", "or-if", "write-all"],
  );
  assert.deepEqual(
    checkFile(`${fx}fail-id-token-workflow-level.yml`).map((x) => x.job),
    ["(workflow)"],
  );
  assert.deepEqual(checkFile(`${fx}ok-id-token-tag-only.yml`), []);
});

test("rule 6 fails closed: id-token: write is allowed only with push and pull_request triggers, never at the workflow level", () => {
  assert.deepEqual(
    checkFile(`${fx}fail-id-token-push-workflow-level.yml`).map((x) => x.job),
    ["(workflow)"],
  );
  for (const [name, trigger] of [
    ["workflow-run", "workflow_run"],
    ["issue-comment", "issue_comment"],
    ["pr-review", "pull_request_review"],
    ["pr-review-comment", "pull_request_review_comment"],
    ["merge-group", "merge_group"],
    ["workflow-dispatch", "workflow_dispatch"],
  ]) {
    const v = checkFile(`${fx}fail-id-token-${name}.yml`);
    assert.deepEqual(
      v.map((x) => `${x.job}:${x.rule}`),
      ["sign:6"],
      name,
    );
    assert.match(v[0].message, new RegExp(`\\b${trigger}\\b`), name);
  }
});

test("every fail fixture is covered by a table", () => {
  const onDisk = readdirSync(fx)
    .filter((n) => n.startsWith("fail-") || n.startsWith("action-fail-"))
    .sort();
  assert.deepEqual(onDisk, [...Object.keys(expectFail), ...Object.keys(expectActionFail)].sort());
});

test("checkRepo scans workflows and nested composite actions", () => {
  assert.deepEqual(checkRepo(`${repos}clean`), { files: 2, violations: [] });
  const bad = checkRepo(`${repos}bad`);
  assert.equal(bad.files, 2);
  assert.deepEqual(
    bad.violations.map((v) => `${v.file}:${v.rule}`),
    [".github/workflows/ci.yml:1", ".github/actions/nested/deep/action.yaml:1"],
  );
});

test("missing workflows dir fails", () => {
  const r = checkRepo(`${repos}does-not-exist`);
  assert.equal(r.files, 0);
  assert.equal(r.violations.length, 1);
  assert.match(r.violations[0].message, /workflows dir not found/);
});

test("zero workflow files fails", () => {
  const r = checkRepo(`${repos}empty`);
  assert.equal(r.files, 0);
  assert.equal(r.violations.length, 1);
  assert.match(r.violations[0].message, /no workflow files found/);
});

// Rule 4 (model key): one entry per offending job, in file order; "(workflow)" is workflow-level env.
const jobsOf = (name: string) => [...new Set(checkFile(fx + name).map((x) => x.job))];

test("rule 4: the model key outside environment model-text is reported in every form", () => {
  assert.deepEqual(jobsOf("fail-model-key-outside-env.yml"), [
    "none",
    "lower",
    "bracket",
    "other-env",
    "in-if",
    "reusable",
  ]);
});

test("rule 4: the model key in workflow-level env is reported", () => {
  assert.deepEqual(jobsOf("fail-model-key-workflow-level.yml"), ["(workflow)"]);
});

test("rule 4: a model-text job referencing any other secret is reported", () => {
  assert.deepEqual(jobsOf("fail-model-text-other-secret.yml"), ["deploy-token", "github-token", "mapping", "key-variant"]);
});

test("rule 4: the model key in a supabase-prod job is reported", () => {
  assert.deepEqual(jobsOf("fail-model-key-prod-env.yml"), ["string", "mapping"]);
});

test("rule 4: secrets holding ANTHROPIC, CLAUDE or MODEL_API are reported anywhere", () => {
  assert.deepEqual(jobsOf("fail-model-name-holds.yml"), [
    "(workflow)",
    "oauth",
    "oauth-in-model-text",
    "anthropic",
    "lower-claude",
    "model-api",
    "reusable",
  ]);
});

test("rule 4: a workflow-level secret is reported when any job has environment model-text", () => {
  assert.deepEqual(jobsOf("fail-model-text-workflow-secret.yml"), ["(workflow)"]);
});

test("rule 4: github.token (the GITHUB_TOKEN alias) and the whole github context are reported for model-text", () => {
  assert.deepEqual(jobsOf("fail-model-text-github-token.yml"), [
    "(workflow)",
    "lower",
    "upper",
    "bracket",
    "in-if",
    "dump",
  ]);
});

test("rule 4: a padded model-text environment name gets the model-text secret rules", () => {
  const v = checkFile(`${fx}fail-model-text-padded-env.yml`);
  assert.deepEqual(
    v.map((x) => `${x.job}:${x.message}`),
    [
      "(workflow):secrets.OTHER_TOKEN at workflow level reaches a job with environment model-text (only MODEL_API_KEY)",
      "padded:secrets.DEPLOY_TOKEN used in environment model-text (only MODEL_API_KEY)",
    ],
  );
});

// Rule 5 (environment allowlists, model-text.yml triggers): repo scans only.
const repoLines = (name: string) =>
  [...new Set(checkRepo(repos + name).violations.map((v) => `${v.file}:${v.job}:${v.rule}`))].sort();

test("rule 5: environment model-text outside model-text.yml job generate fails", () => {
  assert.deepEqual(
    repoLines("fail-model-text-env-elsewhere"),
    [
      ".github/workflows/model-text.yaml:generate:5",
      ".github/workflows/model-text.yml:check:5",
      ".github/workflows/other.yml:generate:5",
      ".github/workflows/other.yml:mapped:5",
    ].sort(),
  );
});

test("rule 5: environment supabase-prod outside its allowlist fails, string and mapping forms", () => {
  assert.deepEqual(
    repoLines("fail-prod-env-elsewhere"),
    [
      ".github/workflows/deploy.yml:mapping:5",
      ".github/workflows/deploy.yml:string:5",
      ".github/workflows/model-text.yml:extra:5",
    ].sort(),
  );
});

test("rule 5: an environment name from an expression outside the allowlists fails", () => {
  assert.deepEqual(
    repoLines("fail-prod-env-expression"),
    [".github/workflows/deploy.yml:dynamic:5", ".github/workflows/deploy.yml:mapped:5"].sort(),
  );
});

for (const [name, bad] of [
  ["fail-model-text-trigger-map", ["push", "workflow_call"]],
  ["fail-model-text-trigger-list", ["pull_request"]],
  ["fail-model-text-trigger-string", ["pull_request_target"]],
] as const) {
  test(`rule 5: ${name}: a model-text.yml trigger other than schedule or workflow_dispatch fails`, () => {
    const v = checkRepo(repos + name).violations;
    assert.ok(v.length > 0, "expected a violation");
    assert.ok(
      v.every((x) => x.rule === 5 && x.file === ".github/workflows/model-text.yml"),
      JSON.stringify(v),
    );
    for (const t of bad) assert.ok(v.some((x) => x.message.includes(t)), `${t} not named: ${JSON.stringify(v)}`);
  });
}

test("rule 5: a supabase-prod workflow runs only on push to main, schedule and workflow_dispatch", () => {
  const v = checkRepo(`${repos}fail-prod-triggers`).violations;
  assert.ok(
    v.every((x) => x.rule === 5),
    JSON.stringify(v),
  );
  const lines = v.map((x) => `${x.file}: ${x.message}`);
  for (const want of [
    /seed\.yml: .*push.*branches/,
    /seed\.yml: .*push.*tags/,
    /seed\.yml: trigger pull_request_target/,
    /backfill\.yml: .*push.*branches/,
    /backfill\.yml: trigger workflow_call/,
    /anon-check\.yml: trigger pull_request/,
  ]) {
    assert.ok(
      lines.some((l) => want.test(l)),
      `${want}: ${JSON.stringify(lines)}`,
    );
  }
});

test("rule 5: another trigger fails when only some of the file's supabase-prod jobs are gated on dispatch", () => {
  const v = checkRepo(`${repos}fail-prod-triggers-mixed`).violations;
  assert.deepEqual(
    v.map((x) => `${x.file}:${x.rule}:${x.message.split(";")[0]}`),
    [".github/workflows/anon-check.yml:5:trigger pull_request is not allowed"],
  );
});

test("rule 5: push to main with paths, schedule, and another trigger when every supabase-prod job is gated on dispatch, pass", () => {
  assert.deepEqual(checkRepo(`${repos}pass-prod-triggers`), { files: 2, violations: [] });
});

test("model-text.yml generate (model key) and publish (supabase-prod) pass, with backfill", () => {
  assert.deepEqual(checkRepo(`${repos}pass-model-text-allowlist`), { files: 2, violations: [] });
});

const cli = (root: string) => spawnSync(process.execPath, ["--import", "tsx", script, root], { encoding: "utf8" });

test("CLI exits 0 on a clean repo", () => {
  const r = cli(`${repos}clean`);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stderr, "");
  assert.equal(r.stdout.trim(), "check-workflows: checked 2 files, 0 violations");
});

test("CLI exits 1 with one line per violation and the summary", () => {
  const r = cli(`${repos}bad`);
  assert.equal(r.status, 1);
  assert.deepEqual(r.stderr.trim().split(/\r?\n/), [
    ".github/workflows/ci.yml: job node: rule 1: `uses: actions/checkout@v4` is not pinned to a full commit SHA or digest",
    ".github/actions/nested/deep/action.yaml: job (action): rule 1: `uses: actions/setup-node@v4` is not pinned to a full commit SHA or digest",
  ]);
  assert.equal(r.stdout.trim(), "check-workflows: checked 2 files, 2 violations");
});

test("CLI exits 1 on a missing dir and on zero files", () => {
  for (const [root, msg] of [
    [`${repos}does-not-exist`, /workflows dir not found/],
    [`${repos}empty`, /no workflow files found/],
  ] as const) {
    const r = cli(root);
    assert.equal(r.status, 1);
    assert.match(r.stderr, msg);
    assert.equal(r.stdout.trim(), "check-workflows: checked 0 files, 1 violations");
  }
});

// Rule 7 (D3, C29 panel 2026-12-09): every workflow with an `on.schedule` trigger is on the watch
// list (WATCHED in schedule-watch.ts), and every WATCHED file that is scanned has one. It runs only
// when a watch list is passed, so the older fixture repos (which hold a scheduled model-text.yml) keep
// their results; the CLI always passes WATCHED. A watched file that does not exist in the scanned repo
// is a rule 7 violation too. The fixture repos hold only some of the real watched files, so they
// are scanned with the part of WATCHED that each one holds.
const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const WATCHED_WANT = [".github/workflows/ops-check.yml", ".github/workflows/weekly.yml"];
const watchedIn = (name: string) => WATCHED.filter((p) => existsSync(join(repos, name, p)));
const sevenLines = (name: string) =>
  checkRepo(repos + name, watchedIn(name))
    .violations.map((v) => `${v.file}:${v.job}:${v.rule}`)
    .sort();

test("WATCHED is the daily ops check and the weekly scan", () => {
  assert.deepEqual([...WATCHED].sort(), WATCHED_WANT);
});

test("rule 7: scheduled workflows that are all on the watch list pass; a manual-only one needs no entry", () => {
  assert.deepEqual([...WATCHED].sort(), WATCHED_WANT);
  assert.deepEqual(checkRepo(`${repos}pass-schedule-watched`, watchedIn("pass-schedule-watched")), { files: 3, violations: [] });
});

test("rule 7: a watched path whose file is missing from the repo fails", () => {
  const r = checkRepo(`${repos}pass-schedule-watched`, [...watchedIn("pass-schedule-watched"), ".github/workflows/gone.yml"]);
  assert.deepEqual(
    r.violations.map((v) => `${v.file}:${v.rule}`),
    [".github/workflows/gone.yml:7"],
  );
  assert.match(r.violations[0].message, /missing|not found|does not exist/);
});

test("rule 7: a scheduled workflow that is not on the watch list fails, in the map form and the list form", () => {
  assert.deepEqual(sevenLines("fail-schedule-unwatched"), [
    ".github/workflows/listed.yml:(workflow):7",
    ".github/workflows/nightly.yml:(workflow):7",
  ]);
  for (const x of checkRepo(`${repos}fail-schedule-unwatched`, watchedIn("fail-schedule-unwatched")).violations) assert.match(x.message, /schedule/);
});

test("rule 7: a watched path whose workflow has no schedule trigger fails", () => {
  assert.deepEqual(sevenLines("fail-watched-no-schedule"), [".github/workflows/ops-check.yml:(workflow):7"]);
});

test("rule 7: a scheduled model-text.yml is on no watch list, so it fails until it is added", () => {
  assert.deepEqual(
    checkRepo(`${repos}pass-model-text-allowlist`, watchedIn("pass-model-text-allowlist")).violations.map((v) => `${v.file}:${v.rule}`),
    [".github/workflows/model-text.yml:7"],
  );
  assert.deepEqual(checkRepo(`${repos}pass-model-text-allowlist`), { files: 2, violations: [] });
});

test("rule 7: without a watch list no rule 7 violation is reported", () => {
  assert.equal(WATCHED.length, 2, "a watch list exists");
  assert.deepEqual(
    checkRepo(`${repos}fail-schedule-unwatched`).violations.filter((v) => v.rule === 7),
    [],
  );
});

test("rule 7: this repository passes with its own watch list", () => {
  assert.equal(WATCHED.length, 2, "a watch list exists");
  assert.deepEqual(checkRepo(repoRoot, WATCHED).violations, []);
  for (const p of WATCHED) assert.ok(readFileSync(join(repoRoot, p), "utf8").includes("schedule:"), p);
});

test("CLI applies rule 7 with the real watch list", () => {
  const bad = cli(`${repos}fail-schedule-unwatched`);
  assert.equal(bad.status, 1, bad.stderr);
  const lines = bad.stderr.trim().split(/\r?\n/);
  assert.equal(lines.length, 2);
  for (const [i, f] of ["listed", "nightly"].entries()) {
    assert.ok(lines[i].startsWith(`.github/workflows/${f}.yml: job (workflow): rule 7: `), lines[i]);
  }
  assert.equal(bad.stdout.trim(), "check-workflows: checked 4 files, 2 violations");
  const ok = cli(`${repos}pass-schedule-watched`);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout.trim(), "check-workflows: checked 3 files, 0 violations");
});
