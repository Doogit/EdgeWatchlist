// Policy check for .github/workflows (U0.8). Exit 1 on any violation.
// Rules: (1) every `uses:` pinned to a full commit SHA (docker:// by sha256 digest),
// (2) any secrets.*SERVICE_ROLE* reference only in a job with environment supabase-prod,
// (3) any secrets.*DB_URL* reference must be exactly OPS_DB_URL.
import { readdirSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseDocument } from "yaml";

export type Violation = { file: string; job: string; rule: number; message: string };

const PROD_ENV = "supabase-prod";
const SHA_PIN = /@[0-9a-f]{40}$/;
const DIGEST_PIN = /@sha256:[0-9a-f]{64}$/;
const DOT_REF = /secrets\s*\.\s*([A-Za-z0-9_-]+)/gi;
const BRACKET_REF = /secrets\s*\[\s*(['"])([^'"]+)\1\s*\]/gi;
const DYNAMIC_REF = /secrets\s*\[\s*(?!['"])/i;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

function secretNames(text: string): string[] {
  const names: string[] = [];
  for (const m of text.matchAll(DOT_REF)) names.push(m[1]);
  for (const m of text.matchAll(BRACKET_REF)) names.push(m[2]);
  return names;
}

function checkUses(value: unknown, file: string, job: string, out: Violation[]): void {
  if (typeof value !== "string") {
    out.push({ file, job, rule: 1, message: "`uses` is not a string" });
    return;
  }
  const v = value.trim();
  if (v.startsWith("./")) return;
  const ok = v.startsWith("docker://") ? DIGEST_PIN.test(v) : SHA_PIN.test(v);
  if (!ok) out.push({ file, job, rule: 1, message: `\`uses: ${v}\` is not pinned to a full commit SHA or digest` });
}

function checkSecrets(subtree: unknown, file: string, job: string, inProdEnv: boolean, out: Violation[]): void {
  const text = JSON.stringify(subtree) ?? "";
  if (DYNAMIC_REF.test(text)) {
    out.push({ file, job, rule: 2, message: "dynamic `secrets[...]` reference cannot be checked" });
  }
  for (const name of new Set(secretNames(text))) {
    const upper = name.toUpperCase();
    if (upper.includes("SERVICE_ROLE") && !inProdEnv) {
      out.push({ file, job, rule: 2, message: `secrets.${name} used without environment ${PROD_ENV}` });
    }
    if (upper.includes("DB_URL") && name !== "OPS_DB_URL") {
      out.push({ file, job, rule: 3, message: `secrets.${name} is not allowed; only OPS_DB_URL` });
    }
  }
}

function envName(env: unknown): string | undefined {
  if (typeof env === "string") return env;
  if (isObj(env) && typeof env.name === "string") return env.name;
  return undefined;
}

export function checkFile(path: string): Violation[] {
  const file = basename(path);
  const out: Violation[] = [];
  let doc: ReturnType<typeof parseDocument>;
  try {
    doc = parseDocument(readFileSync(path, "utf8"));
  } catch (e) {
    return [{ file, job: "-", rule: 0, message: `cannot read: ${(e as Error).message}` }];
  }
  if (doc.errors.length > 0) {
    return [{ file, job: "-", rule: 0, message: `YAML parse error: ${doc.errors[0].message.split("\n")[0]}` }];
  }
  const wf: unknown = doc.toJS();
  if (!isObj(wf)) return [{ file, job: "-", rule: 0, message: "workflow is not a mapping" }];

  const { jobs, ...top } = wf;
  checkSecrets(top, file, "(workflow)", false, out);
  if (jobs === undefined) return out;
  if (!isObj(jobs)) {
    out.push({ file, job: "-", rule: 0, message: "`jobs` is not a mapping" });
    return out;
  }
  for (const [id, job] of Object.entries(jobs)) {
    if (!isObj(job)) {
      out.push({ file, job: id, rule: 0, message: "job is not a mapping" });
      continue;
    }
    if ("uses" in job) checkUses(job.uses, file, id, out);
    if (Array.isArray(job.steps)) {
      for (const step of job.steps) {
        if (isObj(step) && "uses" in step) checkUses(step.uses, file, id, out);
      }
    }
    checkSecrets(job, file, id, envName(job.environment) === PROD_ENV, out);
  }
  return out;
}

export function checkDir(dir: string): { files: number; violations: Violation[] } {
  let names: string[] = [];
  try {
    names = readdirSync(dir).filter((n) => /\.ya?ml$/i.test(n)).sort();
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
  const violations = names.flatMap((n) => checkFile(join(dir, n)));
  return { files: names.length, violations };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const dir = process.argv[2] ?? fileURLToPath(new URL("../.github/workflows", import.meta.url));
  const { files, violations } = checkDir(dir);
  for (const v of violations) console.error(`${v.file}: job ${v.job}: rule ${v.rule}: ${v.message}`);
  console.log(`check-workflows: checked ${files} files, ${violations.length} violations`);
  process.exit(violations.length > 0 ? 1 : 0);
}
