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
// Secret and environment names are compared case-insensitively, as GitHub does.
// Expressions are the `${{ ... }}` spans of each string, plus the whole value of every `if:`.
import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { basename, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { isMap, isPair, isScalar, parseAllDocuments, visit } from "yaml";

export type Violation = { file: string; job: string; rule: number; message: string };
export type Kind = "workflow" | "action";

const PROD_ENV = "supabase-prod";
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

// Every `secrets` context use in one expression: a literal name, or null when it has none.
export function secretRefs(expr: string): (string | null)[] {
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
    if (id[0].toLowerCase() !== "secrets") continue;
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

function checkSecrets(subtree: unknown, file: string, job: string, inProdEnv: boolean, out: Violation[]): void {
  const names = new Set<string>();
  let dynamic = false;
  eachExpression(subtree, (expr) => {
    for (const ref of secretRefs(expr)) {
      if (ref === null) dynamic = true;
      else names.add(ref);
    }
  });
  if (dynamic) {
    out.push({ file, job, rule: 2, message: "`secrets` used without a literal name (e.g. toJSON(secrets), secrets.*)" });
  }
  for (const name of names) {
    const upper = name.toUpperCase();
    if (upper.includes("SERVICE_ROLE") && !inProdEnv) {
      out.push({ file, job, rule: 2, message: `secrets.${name} used without environment ${PROD_ENV}` });
    }
    if (upper.includes("DB_URL")) {
      out.push({ file, job, rule: 3, message: `secrets.${name} is not allowed; no DB_URL secrets` });
    }
  }
}

function envName(env: unknown): string | undefined {
  if (typeof env === "string") return env;
  if (isObj(env) && typeof env.name === "string") return env.name;
  return undefined;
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
    checkSecrets(root, file, "(action)", false, out);
    return out;
  }

  const { jobs, ...top } = root;
  checkSecrets(top, file, "(workflow)", false, out);
  if (!isObj(jobs)) {
    out.push({ file, job: "-", rule: 0, message: "`jobs` is missing or not a mapping" });
    return out;
  }
  for (const [id, job] of Object.entries(jobs)) {
    if (!isObj(job)) {
      out.push({ file, job: id, rule: 0, message: "job is not a mapping" });
      continue;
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
    checkSecrets(job, file, id, envName(job.environment)?.toLowerCase() === PROD_ENV, out);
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

export function checkRepo(root: string): { files: number; violations: Violation[] } {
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
    ...workflows.flatMap((p) => checkFile(p, "workflow", label(p), root)),
    ...actions.flatMap((p) => checkFile(p, "action", label(p), root)),
  ];
  if (workflows.length === 0) {
    violations.push({ file: label(wfDir), job: "-", rule: 0, message: "no workflow files found" });
  }
  return { files: workflows.length + actions.length, violations };
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  const root = process.argv[2] ?? fileURLToPath(new URL("..", import.meta.url));
  const { files, violations } = checkRepo(root);
  for (const v of violations) console.error(`${v.file}: job ${v.job}: rule ${v.rule}: ${v.message}`);
  console.log(`check-workflows: checked ${files} files, ${violations.length} violations`);
  process.exit(violations.length > 0 ? 1 : 0);
}
