// U3.4: checks the published-data and CLI-output JSON Schemas in schemas/v1 against their samples (D-47).
//
//   npm run check-schemas -w scripts [schemaDir]     exits 1 and prints one line per failure
//
// Layout (schemas/v1/README.md): <kind>.1.<minor>.schema.json, and samples in fixtures/<kind>.1.<minor>[.<label>].json.
// Every sample must validate against every 1.x schema of its kind. Against older schemas that is "new output still
// fits every frozen 1.x schema" (only fields are added within 1.x); against newer ones it is "frozen samples still
// fit the newest schema". Every schema needs a sample and every sample a schema.
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv, type ValidateFunction } from "ajv";

const DEFAULT_DIR = fileURLToPath(new URL("../schemas/v1", import.meta.url));
const SCHEMA_FILE = /^([a-z][a-z-]*)\.1\.(\d+)\.schema\.json$/;
const SAMPLE_FILE = /^([a-z][a-z-]*)\.1\.(\d+)(?:\.([a-z0-9-]+))?\.json$/;

// Keyed by path and content, so a changed or copied schema compiles afresh. One Ajv per schema: copies of a schema
// share its $id, which one Ajv instance would refuse to add twice.
const compiled = new Map<string, ValidateFunction>();

function compile(schemaPath: string): ValidateFunction {
  const text = readFileSync(schemaPath, "utf8");
  const key = `${schemaPath}\n${text}`;
  let fn = compiled.get(key);
  if (!fn) {
    const schema = JSON.parse(text) as Record<string, unknown>;
    if (typeof schema.$schema !== "string") throw new Error("declares no $schema dialect");
    fn = new Ajv({ allErrors: true, allowUnionTypes: true, strict: true }).compile(schema);
    compiled.set(key, fn);
  }
  return fn;
}

/** Validates data against the schema at schemaPath. Returns error messages; [] means valid. */
export function validate(schemaPath: string, data: unknown): string[] {
  let fn: ValidateFunction;
  try {
    fn = compile(schemaPath);
  } catch (e) {
    return [`${schemaPath}: cannot load schema: ${(e as Error).message}`];
  }
  if (fn(data)) return [];
  return (fn.errors ?? []).map((e) => `${e.instancePath || "/"} ${e.message ?? "is invalid"}`);
}

const list = (dir: string): string[] => {
  try {
    return readdirSync(dir).sort();
  } catch {
    return [];
  }
};

/** Runs every check over a schemas/v1 folder. Returns one message per failure; [] means ok. */
export function checkSchemas(schemaDir: string = DEFAULT_DIR): string[] {
  const failures: string[] = [];
  const fixturesDir = join(schemaDir, "fixtures");
  const schemas = new Map<string, string[]>();
  for (const f of list(schemaDir)) {
    const m = SCHEMA_FILE.exec(f);
    if (!m) {
      if (/\.json$/i.test(f)) failures.push(`${f}: not named <kind>.1.<minor>.schema.json; it would be skipped`);
      continue;
    }
    schemas.set(m[1], [...(schemas.get(m[1]) ?? []), f]);
    try {
      compile(join(schemaDir, f));
    } catch (e) {
      failures.push(`${f}: cannot load schema: ${(e as Error).message}`);
    }
  }
  if (schemas.size === 0) failures.push(`${schemaDir}: no schemas`);

  const sampled = new Set<string>();
  for (const f of list(fixturesDir)) {
    const m = SAMPLE_FILE.exec(f);
    if (!m) {
      if (/\.json$/i.test(f)) failures.push(`fixtures/${f}: not named <kind>.1.<minor>[.<label>].json; it would be skipped`);
      continue;
    }
    const kind = m[1];
    sampled.add(kind);
    const kindSchemas = schemas.get(kind);
    if (!kindSchemas) {
      failures.push(`fixtures/${f}: no ${kind} schema`);
      continue;
    }
    let data: unknown;
    try {
      data = JSON.parse(readFileSync(join(fixturesDir, f), "utf8"));
    } catch (e) {
      failures.push(`fixtures/${f}: not JSON: ${(e as Error).message}`);
      continue;
    }
    for (const s of kindSchemas) {
      for (const err of validate(join(schemaDir, s), data)) failures.push(`fixtures/${f} against ${s}: ${err}`);
    }
  }
  for (const kind of schemas.keys()) if (!sampled.has(kind)) failures.push(`${kind}: schema has no sample in fixtures/`);
  return failures;
}

const FROZEN_PATH = /^schemas\/v1\/(?:([a-z][a-z-]*)\.1\.\d+\.schema\.json|fixtures\/([a-z][a-z-]*)\.1\.\d+(?:\.[a-z0-9-]+)?\.json)$/;

/** Kinds listed in `released.txt` (one per line, `#` comments): the freeze applies to a kind from its first publish. */
export function parseReleased(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.replace(/#.*/, "").trim())
    .filter(Boolean);
}

export function readReleased(schemaDir: string = DEFAULT_DIR): string[] {
  return parseReleased(readFileSync(join(schemaDir, "released.txt"), "utf8"));
}

/** True when `git show <base>:<path>` failed only because the file is not at the base (nothing was released there). */
export function missingAtBase(stderr: string): boolean {
  return /does not exist in|exists on disk, but not in/.test(stderr);
}

/**
 * Released schemas and samples are frozen (README). Takes `git diff --name-status --no-renames <base> HEAD` output and
 * the released kinds, and returns one message per file of a released kind that was modified or deleted; added files
 * pass, and so does any file of a kind not yet released.
 */
export function frozenViolations(nameStatus: string, released: string[], releasedAtBase: string[] = []): string[] {
  const out: string[] = [];
  // A PR cannot unfreeze a kind: one released at the base stays released, and dropping it from the list is a violation.
  for (const kind of releasedAtBase) if (!released.includes(kind)) out.push(`schemas/v1/released.txt: released kind ${kind} was removed`);
  const frozen = [...new Set([...released, ...releasedAtBase])];
  for (const line of nameStatus.split("\n")) {
    const [status, path] = line.split("\t");
    if (!status || !path || status.startsWith("A")) continue;
    const m = FROZEN_PATH.exec(path);
    if (!m || !frozen.includes(m[1] ?? m[2] ?? "")) continue;
    out.push(`${path}: frozen file was ${status.startsWith("D") ? "deleted" : "modified"}; add a new minor version instead`);
  }
  return out;
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  const baseAt = process.argv.indexOf("--base");
  const base = baseAt > 0 ? process.argv[baseAt + 1] : undefined;
  const dirArg = process.argv.slice(2).find((a, i, all) => !a.startsWith("--") && all[i - 1] !== "--base");
  const failures = checkSchemas(dirArg ?? DEFAULT_DIR);
  if (base) {
    const names = execFileSync("git", ["diff", "--name-status", "--no-renames", base, "HEAD"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    let atBase: string[] = [];
    try {
      atBase = parseReleased(execFileSync("git", ["show", `${base}:schemas/v1/released.txt`], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
    } catch (e) {
      // No released.txt at the base means nothing was released; any other git failure must not turn the check off silently.
      const stderr = String((e as { stderr?: unknown }).stderr ?? "");
      if (!missingAtBase(stderr)) {
        console.error(`check-schemas: could not read released.txt at ${base}: ${stderr.trim() || String(e)}`);
        process.exit(1);
      }
    }
    failures.push(...frozenViolations(names, readReleased(dirArg ?? DEFAULT_DIR), atBase));
  }
  for (const f of failures) console.error(f);
  console.log(failures.length === 0 ? "check-schemas: ok" : `check-schemas: ${failures.length} failure(s)`);
  process.exit(failures.length > 0 ? 1 : 0);
}
