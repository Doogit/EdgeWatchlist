// Static check of how the CLI tests are run (U4.11a). An allowlist (review r3): every workflow and
// action file is read with a strict YAML subset (yaml-subset.ts); in every job that names deno or
// packages/cli, each run must equal one entry of ALLOWED_RUNS, each uses one entry of ALLOWED_USES,
// every run step runs in bash, and only the job and step keys below may appear. Anything else fails,
// naming the step. Adding a command means editing this file in a reviewed PR. The deno commands in
// packages/cli/deno.json tasks, and inside each allowlisted run, must also pass the flag rules.
import { createHash } from "node:crypto";
import { parseYamlSubset, type Yaml } from "./yaml-subset.ts";

export const ALLOWED_NET = "--allow-net=127.0.0.1";
export const NET_TEST = /\.net\.test\.ts$/;
export const NAMESPACE_SCRIPT = "packages/cli/test/privacy/no-network-run.sh";

const ENV = "--allow-env=HOME,USERPROFILE,LOCALAPPDATA,XDG_DATA_HOME,XDG_STATE_HOME,XDG_CONFIG_HOME";
const grepRan = (what: string) =>
  `if ! grep -Eq '^ok \\| [1-9][0-9]* passed \\| 0 failed' <<<"$out"; then\n  echo "${what}: no test ran" >&2\n  exit 1\nfi`;

// The CLI steps of ci.yml, exactly (trimmed). --cached-only and --no-remote --no-npm stop Deno's module
// loader fetching npm:, jsr: or https specifiers (review r3 M1).
export const CLI_RUN = [
  "set -euo pipefail",
  "deno check --config packages/cli/deno.json --no-remote --no-npm packages/cli/src/main.ts",
  "status=0",
  `out=$(deno test --config packages/cli/deno.json --cached-only --allow-read --allow-write ${ENV} --ignore='**/*.net.test.ts' packages/cli/ 2>&1) || status=$?`,
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("cli under Deno"),
].join("\n");
// Review r4 M1: Deno's permission audit log records every network attempt for the recorder to check
// (recorder.ts); the step may read only that file. Review r5 M1: the log starts empty, and after the
// net tests audit-scan.ts checks the whole log for attempts no recorder assert read.
const AUDIT = "packages/cli/test/privacy/.audit.jsonl";
export const NET_RUN = [
  "set -euo pipefail",
  `rm -f ${AUDIT}`,
  "status=0",
  `out=$(DENO_AUDIT_PERMISSIONS=${AUDIT} deno test --config packages/cli/deno.json --cached-only ${ALLOWED_NET} --allow-read=${AUDIT} 'packages/cli/**/*.net.test.ts' 2>&1) || status=$?`,
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("cli net tests"),
  `out=$(deno test --config packages/cli/deno.json --cached-only --allow-read=${AUDIT} packages/cli/test/privacy/audit-scan.ts 2>&1) || status=$?`,
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("whole audit log scan"),
].join("\n");
export const NAMESPACE_RUN = [
  "set -euo pipefail",
  "command -v strace >/dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq strace; }",
  `bash ${NAMESPACE_SCRIPT}`,
].join("\n");
const MATCHER_RUN = [
  "set -euo pipefail",
  "status=0",
  "out=$(deno test --no-config --allow-read=packages/matcher packages/matcher/test/fixtures.test.ts 2>&1) || status=$?",
  "printf '%s\\n' \"$out\"",
  '[ "$status" = 0 ]',
  grepRan("matcher fixtures under Deno"),
].join("\n");

export const ALLOWED_RUNS: readonly string[] = [
  "deno check supabase/functions/*/index.ts",
  "deno test --allow-env=EDGE_FUNCTION_SECRET supabase/functions/",
  MATCHER_RUN,
  CLI_RUN,
  NET_RUN,
  NAMESPACE_RUN,
];
// Each allowed action, pinned by commit, with its exact `with:` block.
export const ALLOWED_USES: Readonly<Record<string, Record<string, string>>> = {
  "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1": { "persist-credentials": "false" },
  "denoland/setup-deno@22d081ff2d3a40755e97629de92e3bcbfa7cf2ed": { "deno-version": "2.8.1" },
};
// ci.yml's ci-ok gate names the deno job but runs no deno. It is pinned whole: any change to it fails
// here until this copy is updated in a reviewed PR (a looser rule would let a gate step run deno).
const expr = (e: string) => `\${{ ${e} }}`;
const need = (j: string) => expr(`needs.${j}.result`);
const CI_OK_NEEDS = ["changes", "static", "node", "deno", "db", "tests-first"];
export const CI_OK_JOB: Yaml = {
  name: "CI OK",
  needs: CI_OK_NEEDS,
  if: "always()",
  "runs-on": "ubuntu-latest",
  "timeout-minutes": "5",
  steps: [
    {
      name: "Evaluate results",
      env: {
        R_CHANGES: need("changes"),
        R_STATIC: need("static"),
        R_NODE: need("node"),
        R_DENO: need("deno"),
        R_DB: need("db"),
        R_TESTS_FIRST: need("tests-first"),
        CODE: expr("needs.changes.outputs.code"),
        EVENT: expr("github.event_name"),
      },
      run: [
        "set -u",
        "fail=0",
        "check() { # name result skip_ok(yes|no)",
        "  local verdict=ok",
        '  if [ "$2" = success ]; then verdict=ok',
        '  elif [ "$2" = skipped ] && [ "$3" = yes ]; then verdict=ok',
        "  else verdict=FAIL; fail=1",
        "  fi",
        '  echo "$1: $2 -> $verdict"',
        "}",
        "skip_code=no",
        '[ "$CODE" = false ] && skip_code=yes',
        "skip_tf=no",
        'if [ "$CODE" = false ] || [ "$EVENT" != pull_request ]; then skip_tf=yes; fi',
        'check changes "$R_CHANGES" no',
        'check static "$R_STATIC" no',
        'check node "$R_NODE" "$skip_code"',
        'check deno "$R_DENO" "$skip_code"',
        'check db "$R_DB" "$skip_code"',
        'check tests-first "$R_TESTS_FIRST" "$skip_tf"',
        'exit "$fail"',
        "",
      ].join("\n"),
    },
  ],
};
// release.yml's build job (U4.9a) runs deno compile, which no allowlisted run may. Like ci-ok it is
// pinned whole, here by the sha256 of its parsed JSON: any change fails until this pin is updated in
// a reviewed PR. net-flags.test.ts also checks the job's deno commands behind the pin.
export const RELEASE_BUILD = { path: ".github/workflows/release.yml", job: "build" };
export const RELEASE_BUILD_SHA256 = "5a9c31c9997199f6ba73f187bf8a1fb81dc407f0c55828a953d9147a6b5cbc5a";
const sha256 = (v: Yaml) => createHash("sha256").update(JSON.stringify(v)).digest("hex");
// Stubs for the red tests (review r1 of PR #108, S1); the fix commit fills them in.
export const RELEASE_BUILD_JOB: Yaml = {};
export function releaseBuildProblems(_job: Yaml): string[] {
  return [];
}
const JOB_KEYS = new Set(["name", "needs", "if", "runs-on", "timeout-minutes", "steps", "defaults", "permissions"]);
const JOB_IFS = new Set(["needs.changes.outputs.code == 'true'"]);
const STEP_KEYS = new Set(["name", "uses", "with", "run", "env", "shell"]);
const STEP_ENV: Readonly<Record<string, string>> = { NO_COLOR: "1" };

// ---- deno flag rules (deno.json tasks and each allowlisted run) ----

const ALLOWED_FLAGS = new Set(["--config", "--no-config", "--allow-read", "--allow-write", "--allow-env", "--cached-only", "--no-remote", "--no-npm"]);
const ALLOWED_IGNORE = "--ignore=**/*.net.test.ts";
const OPERATOR = /^[;&|()`]$/;

// Shell words with quotes removed; each of ; & | ( ) ` outside quotes is a word of its own.
export function words(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: string | null = null;
  let quoted = false;
  const end = () => {
    if (cur || quoted) out.push(cur);
    cur = "";
    quoted = false;
  };
  for (const c of line) {
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      quoted = true;
    } else if (/\s/.test(c)) end();
    else if (OPERATOR.test(c)) {
      end();
      out.push(c);
    } else cur += c;
  }
  end();
  return out;
}

const isDeno = (w: string) => /(^|[/\\])deno(\.exe)?$/.test(w);

// The arguments of every deno command in a line (the words after deno, up to a shell operator).
export function denoCalls(line: string): string[][] {
  const calls: string[][] = [];
  let cmd: string[] = [];
  const end = () => {
    const i = cmd.findIndex(isDeno);
    if (i >= 0) calls.push(cmd.slice(i + 1));
    cmd = [];
  };
  for (const w of words(line)) {
    if (OPERATOR.test(w)) end();
    else {
      if (/[\s;&|()`]/.test(w)) calls.push(...denoCalls(w));
      cmd.push(w);
    }
  }
  end();
  return calls;
}

// Every shell line that runs deno, with backslash continuations joined. Comment lines are skipped.
export function denoCommands(text: string): string[] {
  return text
    .replace(/\s*\\\r?\n\s*/g, " ")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => !l.startsWith("#") && denoCalls(l).length > 0);
}

// Problems in every deno command in the line. cli: the command runs CLI code, so the module loader
// must not fetch (test needs --cached-only; check needs --no-remote and --no-npm).
export function netProblems(line: string, cli: boolean): string[] {
  return denoCalls(line).flatMap((args) => callProblems(args, cli));
}

function callProblems(args: string[], cli: boolean): string[] {
  const problems: string[] = [];
  if (args[0] !== "test" && args[0] !== "check") {
    problems.push(`deno ${args[0] ?? ""}: only \`deno test\` and \`deno check\` are allowed`);
  }
  let net = false;
  const targets: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const t = args[i];
    if (/^[0-9]*[<>]/.test(t)) {
      if (/^[0-9]*[<>]+$/.test(t)) i++;
    } else if (t.includes("$")) problems.push(`${t}: a variable can hide a flag`);
    else if (t.startsWith("--")) {
      const name = t.split("=")[0];
      if (t === ALLOWED_NET) net = true;
      else if (t === "--config") i++;
      else if (ALLOWED_FLAGS.has(name) || t === ALLOWED_IGNORE) continue;
      else if (name === "--allow-all") problems.push(`${t} grants every permission`);
      else if (name === "--allow-net") problems.push(`${t} (only ${ALLOWED_NET} is allowed)`);
      else if (name === "--allow-import") problems.push(`${t} allows remote imports`);
      else if (name === "--permission-set") problems.push(`${t} loads permissions from the config file`);
      else problems.push(`${t} is not an allowed flag`);
    } else if (t.startsWith("-")) {
      const letters = t.slice(1).split("=")[0];
      if (letters.includes("A")) problems.push(`${t} grants every permission`);
      if (letters.includes("N")) problems.push(`${t} is --allow-net (write ${ALLOWED_NET} in full)`);
      if (letters.includes("I")) problems.push(`${t} allows remote imports`);
      if (letters.includes("P")) problems.push(`${t} loads permissions from the config file`);
      if (!/[ANIP]/.test(letters)) problems.push(`${t} is not an allowed flag`);
    } else targets.push(t);
  }
  if (net && (args[0] !== "test" || targets.length === 0 || !targets.every((t) => NET_TEST.test(t)))) {
    problems.push(`${ALLOWED_NET} only on \`deno test\` of *.net.test.ts files`);
  }
  if (cli && args[0] === "test" && !args.includes("--cached-only")) {
    problems.push("deno test of CLI code needs --cached-only (the module loader can fetch otherwise)");
  }
  if (cli && args[0] === "check") {
    for (const f of ["--no-remote", "--no-npm"]) {
      if (!args.includes(f)) problems.push(`deno check of CLI code needs ${f} (the module loader can fetch otherwise)`);
    }
  }
  return problems;
}

// ---- test-file imports ----

// A module that imports a *.test.ts file registers that file's tests in its own run, so a
// *.net.test.ts could run plain tests with network. No module may import a test file, and no module
// but a plain test file (which runs with no network) may import a specifier built at run time.
export function testImportProblems(files: Record<string, string>): string[] {
  const out: string[] = [];
  // Deno's own test-file pattern (review r4 N2): *.test.ts, *_test.ts, test.ts, and the js/mjs/jsx/tsx/mts forms.
  const importOf = /\b(?:from|import)\s*\(?\s*["'`]([^"'`]*[/._]test\.(?:ts|tsx|mts|js|mjs|jsx))["'`]/g;
  for (const [path, src] of Object.entries(files)) {
    for (const m of src.matchAll(importOf)) out.push(`${path} imports ${m[1]} (a test file)`);
    // Review r6 S1: a tripwire, not a guard (README.md "Limits"); built so this file does not match.
    if (path.startsWith("src/") && src.includes(`__privacy_${"recorder__"}`)) out.push(`${path}: names the recorder marker path`);
    if (/\.test\.ts$/.test(path) && !NET_TEST.test(path)) continue;
    // The messages are built so this file's own source does not match the patterns.
    if (/\bimport\s*\(\s*(?!["'][^"'`$]*["']\s*\))/.test(src)) out.push(`${path}: import${"()"} of a specifier built at run time`);
    if (/\bcreate[R]equire\b/.test(src)) out.push(`${path}: create${"Require"} can load any file`);
  }
  return out;
}

// ---- workflow allowlist ----

type Obj = { [key: string]: Yaml };
const isObj = (v: Yaml | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const same = (a: Yaml | undefined, b: Yaml) => JSON.stringify(a ?? {}) === JSON.stringify(b);
const MENTION = /(?<![\w.-])deno(?:\.exe)?(?![\w.-])|denoland|packages\/cli/i;

// Problems in one list of steps; runs collects the run texts seen.
function stepProblems(steps: Yaml | undefined, where: string, jobBash: boolean, runs: string[]): string[] {
  if (!Array.isArray(steps)) return [`${where}: steps is not a list`];
  const out: string[] = [];
  steps.forEach((step, n) => {
    const at = `${where}, step ${n + 1}`;
    if (!isObj(step)) {
      out.push(`${at}: not a mapping`);
      return;
    }
    for (const k of Object.keys(step)) if (!STEP_KEYS.has(k)) out.push(`${at}: key ${k} is not allowed`);
    if (step.uses !== undefined) {
      const allowed = typeof step.uses === "string" && Object.hasOwn(ALLOWED_USES, step.uses) ? ALLOWED_USES[step.uses] : undefined;
      if (!allowed) out.push(`${at}: uses ${JSON.stringify(step.uses)} is not on the allowlist`.replace(/"/g, ""));
      else if (!same(step.with, allowed)) out.push(`${at}: with for ${step.uses} is not the allowlisted one`);
    } else if (step.with !== undefined) out.push(`${at}: with without uses`);
    if (step.run !== undefined) {
      if (typeof step.run !== "string") out.push(`${at}: run is not text`);
      else {
        runs.push(step.run.trim());
        if (!ALLOWED_RUNS.includes(step.run.trim())) out.push(`${at}: run is not on the allowlist`);
      }
      if (step.shell === undefined && !jobBash) out.push(`${at}: run needs shell: bash (on the step or as the job's defaults.run.shell)`);
    } else if (step.uses === undefined) out.push(`${at}: has neither run nor uses`);
    if (step.shell !== undefined && step.shell !== "bash") out.push(`${at}: shell ${String(step.shell)} (only bash)`);
    if (step.env !== undefined) {
      if (!isObj(step.env)) out.push(`${at}: env is not a mapping`);
      else for (const [k, v] of Object.entries(step.env)) if (STEP_ENV[k] !== v) out.push(`${at}: env ${k} is not allowed`);
    }
  });
  return out;
}

// Problems in one workflow or action file; runs collects the run texts of its checked jobs.
function fileProblems(yml: string, runs: string[], ci = false, path = ""): string[] {
  let doc: Yaml;
  try {
    doc = parseYamlSubset(yml);
  } catch (e) {
    return [(e as Error).message];
  }
  if (!isObj(doc)) return ["not a mapping"];
  const out: string[] = [];
  if (isObj(doc.runs) && MENTION.test(JSON.stringify(doc.runs))) out.push(...stepProblems(doc.runs.steps, "runs", false, runs));
  if (!isObj(doc.jobs)) return out;
  // Review r4 S1: a run counts as kept only in a job ci-ok needs, so a red step fails the gate.
  const gated = new Set(CI_OK_NEEDS);
  let checked = ci;
  for (const [name, job] of Object.entries(doc.jobs)) {
    if (ci && name === "ci-ok" && same(job, CI_OK_JOB)) continue;
    if (path === RELEASE_BUILD.path && name === RELEASE_BUILD.job) {
      checked = true; // its steps see workflow-level env too
      const got = sha256(job);
      if (got !== RELEASE_BUILD_SHA256) {
        out.push(`job ${name}: not the pinned release build job (sha256 ${got}); review it against README.md "Workflow allowlist" and update RELEASE_BUILD_SHA256`);
      }
      continue;
    }
    // needs names other jobs, not what this job runs.
    const text = JSON.stringify(isObj(job) ? { ...job, needs: undefined } : job);
    const steps = isObj(job) && Array.isArray(job.steps) ? job.steps : [];
    const usesOther = isObj(job) && (job.uses !== undefined || steps.some((s) => isObj(s) && typeof s.uses === "string" && /^(\.\/|docker:)/.test(s.uses)));
    if (!MENTION.test(text) && !usesOther) continue;
    checked = true;
    const where = `job ${name}`;
    if (!isObj(job)) {
      out.push(`${where}: not a mapping`);
      continue;
    }
    for (const k of Object.keys(job)) if (!JOB_KEYS.has(k)) out.push(`${where}: key ${k} is not allowed`);
    if (job.if !== undefined && !JOB_IFS.has(String(job.if))) out.push(`${where}: if ${JSON.stringify(job.if)} is not on the allowlist`);
    const bash = job.defaults !== undefined;
    if (bash && !same(job.defaults, { run: { shell: "bash" } })) out.push(`${where}: defaults must be exactly run.shell: bash`);
    if (job.steps !== undefined) out.push(...stepProblems(job.steps, where, bash, ci && gated.has(name) ? runs : []));
  }
  // Review r4 S2: workflow-level env (BASH_ENV, DENO_DIR, a proxy) and defaults reach every step.
  if (checked) for (const k of ["env", "defaults"]) if (doc[k] !== undefined) out.unshift(`workflow-level ${k} is not allowed`);
  return out;
}

// Every problem in the CLI's deno.json, ci.yml and the other workflow and action files (keyed by
// path from the repo root). ci.yml must also keep both CLI test steps and the namespace run.
export function checkSources(denoJson: string, ciYml: string, others: Record<string, string> = {}): string[] {
  const out: string[] = [];
  const config = JSON.parse(denoJson) as { tasks?: Record<string, string | { command?: string }> };
  if (JSON.stringify(config).includes('"permissions"')) out.push("deno.json: a `permissions` key is not allowed (pass flags on the command)");
  for (const [name, task] of Object.entries(config.tasks ?? {})) {
    const cmd = typeof task === "string" ? task : (task.command ?? "");
    for (const line of denoCommands(cmd)) for (const p of netProblems(line, true)) out.push(`deno.json task ${name}: ${p}`);
  }
  for (const [path, yml] of Object.entries(others)) for (const p of fileProblems(yml, [], false, path)) out.push(`${path}: ${p}`);
  const runs: string[] = [];
  for (const p of fileProblems(ciYml, runs, true)) out.push(`ci.yml: ${p}`);
  for (const [label, run] of [["CLI (no network)", CLI_RUN], ["CLI net (127.0.0.1)", NET_RUN], ["namespace run", NAMESPACE_RUN]]) {
    if (!runs.includes(run)) out.push(`ci.yml: no job runs the allowlisted step ${label} in a job ci-ok needs`);
  }
  return out;
}
