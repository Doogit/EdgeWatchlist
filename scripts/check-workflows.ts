// Policy check for GitHub Actions files (U0.8). Exit 1 on any violation.
// Usage: tsx check-workflows.ts [repo-root]   (default: the repo this script lives in)
// Scans <root>/.github/workflows/*.y?ml and every <root>/.github/actions/**/action.y?ml.
// A missing workflows dir or zero workflow files is a violation, never a silent pass.
// Rules: (0) the file is one plain YAML mapping: no merge keys (<<), no explicit tags,
//   one document, known shapes for jobs and steps;
// (1) every `uses:` pinned to a full lowercase commit SHA (docker:// by sha256 digest);
//   every docker image pinned by sha256 digest: an action's `runs.image: docker://...`,
//   a job's `container` (string or {image}) and every `services.*.image`;
//   a local step `uses: ./.github/actions/X` is allowed (X is scanned there), and a local job
//   `uses: ./.github/workflows/X.yml`; any other local ref, or one containing `..`, is a
//   violation; in a repo scan, a local ref whose action.y?ml or workflow file is missing is too;
//   an action's `runs.image` that is a Dockerfile path is not checked;
// (2) any secrets.*SERVICE_ROLE* reference only in a job with environment supabase-prod;
//   any `secrets` use without a literal name (toJSON(secrets), secrets.*, secrets[expr])
//   and `secrets: inherit` are violations anywhere;
//   `secrets` after a dot (inputs.secrets, matrix.secrets) is a property, not the context;
// (3) any secrets.*DB_URL* reference is a violation (no exceptions; panel option B, 2026-11-26).
// (4) secrets.MODEL_API_KEY only in a job with environment model-text; any other secret whose
//   name holds ANTHROPIC, CLAUDE or MODEL_API is a violation anywhere; a model-text job may
//   reference no other secret, nor github.token or the whole github context, and neither may the
//   workflow level of a file with a model-text job (U7.7 key separation, D-58 2026-12-02).
// (5) repo scan only, keyed on the repo-relative path: environment model-text only on
//   model-text.yml job generate; supabase-prod only on seed.yml, anon-check.yml, backfill.yml,
//   unmapped-report.yml, storage-probe.yml and model-text.yml job publish; an environment name from an expression is a violation;
//   model-text.yml has no trigger but schedule and workflow_dispatch; each of those supabase-prod
//   files has no trigger but push (branches exactly [main], no tag or ignore filter), schedule and
//   workflow_dispatch, unless every supabase-prod job in it is gated on dispatch or schedule.
// (6) fail closed on `id-token: write` (or `write-all`): always a violation at the workflow level;
//   in a job, allowed only if the job's `if:` is exactly
//   `github.event_name == 'push' && github.ref_type == 'tag'` (whitespace and ${{ }} aside) and the
//   workflow has no trigger but push and pull_request. So only a tag push gets an OIDC token to sign
//   with; any other event, including the ones that run PR code or PR artifacts, does not (PR #70
//   review r1 S2 and r2 R2-S1, U4.9b).
// (7) repo scan with a watch list (the CLI passes WATCHED from schedule-watch.ts): every workflow with
//   an `on.schedule` trigger is in WATCHED, and every WATCHED file that is scanned has one (D-44, C29).
// Secret and environment names are compared case-insensitively, as GitHub does.
// Expressions are the `${{ ... }}` spans of each string, plus the whole value of every `if:`.
import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { basename, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { isMap, isPair, isScalar, parseAllDocuments, visit } from "yaml";
import { WATCHED } from "./schedule-watch.ts";

export type Violation = { file: string; job: string; rule: number; message: string };
export type Kind = "workflow" | "action";

const PROD_ENV = "supabase-prod";
const MODEL_ENV = "model-text";
const MODEL_KEY = "MODEL_API_KEY";
const MODEL_WF = ".github/workflows/model-text.yml";
const PROD_WFS = ["seed.yml", "anon-check.yml", "backfill.yml", "unmapped-report.yml", "storage-probe.yml"].map((n) => `.github/workflows/${n}`);
const MODEL_TRIGGERS = ["schedule", "workflow_dispatch"];
const SHA_PIN = /@[0-9a-f]{40}$/;
const DIGEST_PIN = /@sha256:[0-9a-f]{64}$/;
const IDENT = /[A-Za-z_][A-Za-z0-9_-]*/y;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

// Returns the `${{ ... }}` bodies in a string. Single-quoted literals may hold `}}`.
export function expressionSpans(s: string): string[] {
  const spans: string[] = [];
  let i = s.indexOf("${{");
  while (i !== -1) {
    let j = i + 3;
    let inStr = false;
    for (; j < s.length; j++) {
      if (inStr) {
        if (s[j] === "'") {
          if (s[j + 1] === "'") j++;
          else inStr = false;
        }
      } else if (s[j] === "'") inStr = true;
      else if (s[j] === "}" && s[j + 1] === "}") break;
    }
    spans.push(s.slice(i + 3, j));
    i = s.indexOf("${{", j + 2);
  }
  return spans;
}

const skipWs = (s: string, i: number): number => {
  while (i < s.length && /\s/.test(s[i])) i++;
  return i;
};

// Every use of context ctx (default `secrets`) in one expression: a literal name, or null when it has none.
export function secretRefs(expr: string, ctx = "secrets"): (string | null)[] {
  const refs: (string | null)[] = [];
  let i = 0;
  while (i < expr.length) {
    const c = expr[i];
    if (c === "'") {
      i++;
      while (i < expr.length && !(expr[i] === "'" && expr[i + 1] !== "'")) i += expr[i] === "'" ? 2 : 1;
      i++;
      continue;
    }
    IDENT.lastIndex = i;
    const id = IDENT.exec(expr);
    if (!id) {
      i++;
      continue;
    }
    const start = i;
    i += id[0].length;
    if (id[0].toLowerCase() !== ctx) continue;
    let p = start - 1;
    while (p >= 0 && /\s/.test(expr[p])) p--;
    if (expr[p] === ".") continue;
    let j = skipWs(expr, i);
    let name: string | null = null;
    if (expr[j] === ".") {
      IDENT.lastIndex = skipWs(expr, j + 1);
      const m = IDENT.exec(expr);
      if (m) {
        name = m[0];
        j = IDENT.lastIndex;
      }
    } else if (expr[j] === "[") {
      const m = /\s*(['"])([A-Za-z0-9_-]+)\1\s*\]/y;
      m.lastIndex = j + 1;
      const b = m.exec(expr);
      if (b) {
        name = b[2];
        j = m.lastIndex;
      }
    }
    refs.push(name);
    if (name !== null) i = j;
  }
  return refs;
}

// Calls fn on every expression found in the subtree.
function eachExpression(node: unknown, fn: (expr: string) => void, key?: string): void {
  if (typeof node === "string") {
    if (key?.toLowerCase() === "if") fn(node);
    else for (const e of expressionSpans(node)) fn(e);
  } else if (Array.isArray(node)) {
    for (const v of node) eachExpression(v, fn);
  } else if (isObj(node)) {
    for (const [k, v] of Object.entries(node)) {
      for (const e of expressionSpans(k)) fn(e);
      eachExpression(v, fn, k);
    }
  }
}

// A local ref: steps may use ./.github/actions/X, jobs ./.github/workflows/X.y?ml.
// With a repo root, the target file must exist.
function checkLocal(v: string, root: string | undefined, jobLevel: boolean): string | undefined {
  const parts = v.split(/[\\/]/);
  if (parts.includes("..")) return `\`uses: ${v}\` contains \`..\` (not allowed)`;
  if (jobLevel) {
    if (!/^\.\/\.github\/workflows\/[^\\/]+\.ya?ml$/.test(v)) {
      return `\`uses: ${v}\` is not a workflow in ./.github/workflows/`;
    }
    if (root !== undefined && !existsSync(join(root, v))) return `\`uses: ${v}\` points to a missing workflow`;
    return undefined;
  }
  if (!/^\.\/\.github\/actions\/[^\\/]/.test(v)) return `\`uses: ${v}\` is a local action outside ./.github/actions/`;
  if (root !== undefined && !["action.yml", "action.yaml"].some((n) => existsSync(join(root, v, n)))) {
    return `\`uses: ${v}\` has no action.yml or action.yaml`;
  }
  return undefined;
}

function checkUses(
  value: unknown,
  file: string,
  job: string,
  out: Violation[],
  root: string | undefined,
  jobLevel: boolean,
): void {
  if (typeof value !== "string") {
    out.push({ file, job, rule: 1, message: "`uses` is not a string" });
    return;
  }
  const v = value.trim();
  if (v.startsWith("./")) {
    const message = checkLocal(v, root, jobLevel);
    if (message) out.push({ file, job, rule: 1, message });
    return;
  }
  const ok = v.startsWith("docker://") ? DIGEST_PIN.test(v) : SHA_PIN.test(v);
  if (!ok) out.push({ file, job, rule: 1, message: `\`uses: ${v}\` is not pinned to a full commit SHA or digest` });
}

function checkImage(image: unknown, where: string, file: string, job: string, out: Violation[]): void {
  if (typeof image === "string" && DIGEST_PIN.test(image.trim())) return;
  const shown = typeof image === "string" ? image.trim() : "(not a string)";
  out.push({ file, job, rule: 1, message: `${where} image ${shown} is not pinned to a sha256 digest` });
}

function checkSteps(steps: unknown, file: string, job: string, out: Violation[], root: string | undefined): void {
  if (steps === undefined) return;
  if (!Array.isArray(steps)) {
    out.push({ file, job, rule: 0, message: "`steps` is not a list" });
    return;
  }
  for (const step of steps) {
    if (!isObj(step)) out.push({ file, job, rule: 0, message: "step is not a mapping" });
    else if ("uses" in step) checkUses(step.uses, file, job, out, root, false);
  }
}

// env is the job's environment name, trimmed and lowercased (undefined outside a job or without one).
// model is true when the subtree reaches a model-text job: that job, or the workflow level of a
// file with one (GitHub gives workflow-level env to every job).
function checkSecrets(
  subtree: unknown,
  file: string,
  job: string,
  env: string | undefined,
  out: Violation[],
  model = env === MODEL_ENV,
): void {
  const names = new Set<string>();
  let dynamic = false;
  let githubToken = false;
  eachExpression(subtree, (expr) => {
    for (const ref of secretRefs(expr)) {
      if (ref === null) dynamic = true;
      else names.add(ref);
    }
    if (model && secretRefs(expr, "github").some((ref) => ref === null || ref.toLowerCase() === "token")) {
      githubToken = true;
    }
  });
  if (dynamic) {
    out.push({ file, job, rule: 2, message: "`secrets` used without a literal name (e.g. toJSON(secrets), secrets.*)" });
  }
  const where = env === MODEL_ENV ? "used in" : "at workflow level reaches a job with";
  if (githubToken) {
    out.push({ file, job, rule: 4, message: `github.token (or the whole github context) ${where} environment ${MODEL_ENV}` });
  }
  for (const name of names) {
    const upper = name.toUpperCase();
    if (upper.includes("SERVICE_ROLE") && env !== PROD_ENV) {
      out.push({ file, job, rule: 2, message: `secrets.${name} used without environment ${PROD_ENV}` });
    }
    if (upper.includes("DB_URL")) {
      out.push({ file, job, rule: 3, message: `secrets.${name} is not allowed; no DB_URL secrets` });
    }
    if (upper === MODEL_KEY) {
      if (env !== MODEL_ENV) {
        out.push({ file, job, rule: 4, message: `secrets.${name} used without environment ${MODEL_ENV}` });
      }
    } else if (/ANTHROPIC|CLAUDE|MODEL_API/.test(upper)) {
      out.push({ file, job, rule: 4, message: `secrets.${name} is not allowed; the only model key is ${MODEL_KEY}` });
    } else if (model) {
      out.push({ file, job, rule: 4, message: `secrets.${name} ${where} environment ${MODEL_ENV} (only ${MODEL_KEY})` });
    }
  }
}

function envName(env: unknown): string | undefined {
  if (typeof env === "string") return env;
  if (isObj(env) && typeof env.name === "string") return env.name;
  return undefined;
}

const envKey = (env: unknown): string | undefined => envName(env)?.trim().toLowerCase();

// Rule 5: file is the repo-relative path. Names are trimmed here so a padded name cannot slip past.
function checkEnvironment(env: unknown, file: string, job: string, out: Violation[]): void {
  const raw = envName(env);
  if (raw === undefined) {
    out.push({ file, job, rule: 5, message: "`environment` has no string name" });
    return;
  }
  if (raw.includes("${{")) {
    out.push({ file, job, rule: 5, message: `environment ${raw} is an expression; it cannot be checked` });
    return;
  }
  const name = raw.trim().toLowerCase();
  if (name === MODEL_ENV && !(file === MODEL_WF && job === "generate")) {
    out.push({ file, job, rule: 5, message: `environment ${MODEL_ENV} is allowed only on ${MODEL_WF} job generate` });
  }
  if (name === PROD_ENV && !(PROD_WFS.includes(file) || (file === MODEL_WF && job === "publish"))) {
    out.push({ file, job, rule: 5, message: `environment ${PROD_ENV} is not allowed on this workflow or job` });
  }
}

const triggers = (on: unknown): unknown[] =>
  typeof on === "string" ? [on] : Array.isArray(on) ? on : isObj(on) ? Object.keys(on) : [on];

// Rule 6 helpers.
const ID_TOKEN_TRIGGERS = ["push", "pull_request"];
const TAG_ONLY_IF = "github.event_name == 'push' && github.ref_type == 'tag'";
const grantsIdToken = (p: unknown): boolean =>
  (typeof p === "string" && p.trim().toLowerCase() === "write-all") ||
  (isObj(p) &&
    Object.entries(p).some(([k, v]) => k.trim().toLowerCase() === "id-token" && String(v).trim().toLowerCase() === "write"));
function normIf(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim();
  const m = /^\$\{\{([\s\S]*)\}\}$/.exec(s);
  return (m ? m[1] : s).trim().replace(/\s+/g, " ");
}

// Rule 5: model-text.yml runs only on schedule and workflow_dispatch.
function checkModelTriggers(on: unknown, file: string, out: Violation[]): void {
  for (const e of triggers(on)) {
    if (!MODEL_TRIGGERS.includes(e as string)) {
      out.push({ file, job: "(workflow)", rule: 5, message: `trigger ${String(e)} is not allowed; only schedule and workflow_dispatch` });
    }
  }
}

// Rule 5: a PROD_WFS file runs only on push (branches exactly [main], no tags or ignore filters),
// schedule and workflow_dispatch. Another trigger is allowed only when every supabase-prod job in
// the file has `if:` exactly `github.event_name == 'workflow_dispatch'` (or 'schedule').
const PROD_TRIGGERS = ["push", "schedule", "workflow_dispatch"];
const PROD_GATES = ["github.event_name == 'workflow_dispatch'", "github.event_name == 'schedule'"];
function checkProdTriggers(on: unknown, jobs: unknown, file: string, out: Violation[]): void {
  const fail = (message: string) => out.push({ file, job: "(workflow)", rule: 5, message });
  const prodJobs = isObj(jobs) ? Object.values(jobs).filter((j) => isObj(j) && envKey(j.environment) === PROD_ENV) : [];
  const gated = prodJobs.length > 0 && prodJobs.every((j) => PROD_GATES.includes(normIf((j as Obj).if) ?? ""));
  for (const e of triggers(on)) {
    if (e === "push") {
      const push = isObj(on) ? on.push : undefined;
      const branches = isObj(push) ? push.branches : undefined;
      if (!(Array.isArray(branches) && branches.length === 1 && branches[0] === "main")) {
        fail("trigger push must be limited to branches: [main]");
      }
      for (const k of ["tags", "tags-ignore", "branches-ignore"]) {
        if (isObj(push) && k in push) fail(`trigger push must not use ${k}`);
      }
    } else if (!PROD_TRIGGERS.includes(e as string) && !gated) {
      fail(`trigger ${String(e)} is not allowed; only push to main, schedule and workflow_dispatch, unless every ${PROD_ENV} job is gated on one of them`);
    }
  }
}

// Parses one file into a plain mapping, or returns rule 0 violations.
function load(path: string, file: string): Obj | Violation[] {
  const fail = (message: string): Violation[] => [{ file, job: "-", rule: 0, message }];
  let docs: ReturnType<typeof parseAllDocuments>;
  try {
    docs = parseAllDocuments(readFileSync(path, "utf8"));
  } catch (e) {
    return fail(`cannot read: ${(e as Error).message}`);
  }
  if (!Array.isArray(docs) || docs.length !== 1) return fail(`expected one YAML document, found ${docs.length}`);
  const doc = docs[0];
  if (doc.errors.length > 0) return fail(`YAML parse error: ${doc.errors[0].message.split("\n")[0]}`);
  if (!isMap(doc.contents)) return fail("file is not a mapping");
  const bad: string[] = [];
  visit(doc, {
    Pair(_, pair) {
      if (isPair(pair) && isScalar(pair.key) && pair.key.value === "<<") bad.push("YAML merge key `<<` is not allowed");
    },
    Node(_, node) {
      if ("tag" in node && node.tag) bad.push(`explicit YAML tag ${node.tag} is not allowed`);
    },
  });
  if (bad.length > 0) return [...new Set(bad)].flatMap(fail);
  try {
    return doc.toJS() as Obj;
  } catch (e) {
    return fail(`cannot convert: ${(e as Error).message}`);
  }
}

// With repoRoot, local `uses:` targets must exist (see the header).
export function checkFile(path: string, kind: Kind = "workflow", file = basename(path), repoRoot?: string): Violation[] {
  const root = load(path, file);
  if (Array.isArray(root)) return root;
  const out: Violation[] = [];

  if (kind === "action") {
    const runs = root.runs;
    if (!isObj(runs)) return [{ file, job: "-", rule: 0, message: "`runs` is not a mapping" }];
    checkSteps(runs.steps, file, "(action)", out, repoRoot);
    if (typeof runs.image === "string" && runs.image.trim().startsWith("docker://")) {
      checkImage(runs.image, "runs", file, "(action)", out);
    }
    checkSecrets(root, file, "(action)", undefined, out);
    return out;
  }

  const { jobs, ...top } = root;
  const modelJob = isObj(jobs) && Object.values(jobs).some((j) => isObj(j) && envKey(j.environment) === MODEL_ENV);
  checkSecrets(top, file, "(workflow)", undefined, out, modelJob);
  if (repoRoot !== undefined && file === MODEL_WF) checkModelTriggers(top.on, file, out);
  if (repoRoot !== undefined && PROD_WFS.includes(file)) checkProdTriggers(top.on, jobs, file, out);
  const badTriggers = triggers(top.on)
    .filter((e) => !ID_TOKEN_TRIGGERS.includes(e as string))
    .map(String);
  if (grantsIdToken(top.permissions)) {
    out.push({ file, job: "(workflow)", rule: 6, message: "id-token: write is not allowed at the workflow level" });
  }
  if (!isObj(jobs)) {
    out.push({ file, job: "-", rule: 0, message: "`jobs` is missing or not a mapping" });
    return out;
  }
  for (const [id, job] of Object.entries(jobs)) {
    if (!isObj(job)) {
      out.push({ file, job: id, rule: 0, message: "job is not a mapping" });
      continue;
    }
    if (grantsIdToken(job.permissions)) {
      if (normIf(job.if) !== TAG_ONLY_IF) {
        out.push({ file, job: id, rule: 6, message: `id-token: write needs \`if: ${TAG_ONLY_IF}\`` });
      } else if (badTriggers.length > 0) {
        out.push({
          file,
          job: id,
          rule: 6,
          message: `id-token: write is not allowed in a workflow with trigger ${badTriggers.join(", ")} (only push and pull_request)`,
        });
      }
    }
    if ("uses" in job) checkUses(job.uses, file, id, out, repoRoot, true);
    if (typeof job.secrets === "string" && job.secrets.trim().toLowerCase() === "inherit") {
      out.push({ file, job: id, rule: 2, message: "`secrets: inherit` is not allowed; pass secrets by name" });
    }
    if ("container" in job) {
      checkImage(isObj(job.container) ? job.container.image : job.container, "container", file, id, out);
    }
    if ("services" in job) {
      if (!isObj(job.services)) out.push({ file, job: id, rule: 0, message: "`services` is not a mapping" });
      else {
        for (const [name, svc] of Object.entries(job.services)) {
          checkImage(isObj(svc) ? svc.image : svc, `services.${name}`, file, id, out);
        }
      }
    }
    checkSteps(job.steps, file, id, out, repoRoot);
    if (repoRoot !== undefined && "environment" in job) checkEnvironment(job.environment, file, id, out);
    checkSecrets(job, file, id, envKey(job.environment), out);
  }
  return out;
}

function actionFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { recursive: true, encoding: "utf8" })
    .filter((p) => /^action\.ya?ml$/i.test(basename(p)))
    .map((p) => join(dir, p))
    .sort();
}

// Rule 7 (repo scan with a watch list): a workflow with an `on.schedule` trigger must be in `watched`
// (the repo-relative paths schedule-watch.ts checks), and a watched file that is scanned must have one.
// A file that cannot be parsed already has its rule 0 violation, so it is skipped here.
function checkSchedule(path: string, file: string, watched: readonly string[]): Violation[] {
  const root = load(path, file);
  if (Array.isArray(root)) return [];
  const scheduled = triggers(root.on).includes("schedule");
  const isWatched = watched.includes(file);
  if (scheduled && !isWatched) {
    return [{ file, job: "(workflow)", rule: 7, message: "has a schedule trigger but is not in WATCHED (scripts/schedule-watch.ts); add it so its state is checked" }];
  }
  if (!scheduled && isWatched) {
    return [{ file, job: "(workflow)", rule: 7, message: "is in WATCHED (scripts/schedule-watch.ts) but has no schedule trigger" }];
  }
  return [];
}

export function checkRepo(root: string, watched?: readonly string[], requireWatchedFiles = true): { files: number; violations: Violation[] } {
  const wfDir = join(root, ".github", "workflows");
  const label = (p: string) => relative(root, p).replaceAll("\\", "/");
  if (!existsSync(wfDir)) {
    return { files: 0, violations: [{ file: label(wfDir), job: "-", rule: 0, message: "workflows dir not found" }] };
  }
  const workflows = readdirSync(wfDir)
    .filter((n) => /\.ya?ml$/i.test(n))
    .sort()
    .map((n) => join(wfDir, n));
  const actions = actionFiles(join(root, ".github", "actions"));
  const violations = [
    ...workflows.flatMap((p) => [
      ...checkFile(p, "workflow", label(p), root),
      ...(watched ? checkSchedule(p, label(p), watched) : []),
    ]),
    ...actions.flatMap((p) => checkFile(p, "action", label(p), root)),
  ];
  for (const w of requireWatchedFiles ? (watched ?? []) : []) {
    if (!existsSync(join(root, w))) {
      violations.push({ file: w, job: "(workflow)", rule: 7, message: "is in WATCHED (scripts/schedule-watch.ts) but the file is missing" });
    }
  }
  if (workflows.length === 0) {
    violations.push({ file: label(wfDir), job: "-", rule: 0, message: "no workflow files found" });
  }
  return { files: workflows.length + actions.length, violations };
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  const root = process.argv[2] ?? fileURLToPath(new URL("..", import.meta.url));
  // The watch list names this repository's files, so only the default root must hold them all.
  const { files, violations } = checkRepo(root, WATCHED, process.argv[2] === undefined);
  for (const v of violations) console.error(`${v.file}: job ${v.job}: rule ${v.rule}: ${v.message}`);
  console.log(`check-workflows: checked ${files} files, ${violations.length} violations`);
  process.exit(violations.length > 0 ? 1 : 0);
}
