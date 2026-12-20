// Tests-first gate: a tests commit must fail for the right reason before the build.
//
// Rules (PRs touching packages/, scripts/, supabase/functions/ or apps/, other than Markdown):
//   - exactly one commit whose subject is `test: <x> expected behaviour`; its new tests must
//     all FAIL at that commit (an assertion failure, not a missing module or a load error)
//   - later commits that touch the tests commit's test files or fixtures must be `test: fix ...`
//   - with no tests commit, some commit needs a `Tests-First: n/a (<reason>)` or
//     `Tests-First: manual (G-DB|G-DENO)` trailer; an invalid trailer fails
// "New tests" = tests at the tests commit minus the same files' tests at its parent.
//
// Usage: tsx scripts/check-tests-first.ts <base> <head>   (run inside the repo)
//        node scripts/check-tests-first.ts --check-dependabot <base> <head>
// Exit 0 = ok, 1 = check failed or could not run. Child processes use argument arrays only.
//
// Dependabot exemption (panel decision, 2026-12-20): when PR_AUTHOR is exactly dependabot[bot]
// (from the GitHub event, not git config), there is no tests commit and no invalid Tests-First
// trailer, every commit author in merge-base..head is dependabot[bot] (defense-in-depth alongside
// PR_AUTHOR), every changed file is a regular modified (M, 100644->100644) root manifest/lockfile
// or workspace package.json, every manifest edits only existing dependency version strings with
// strict registry semver specifiers, and package-lock.json keeps identical top-level fields,
// valid root/workspace entries, registry.npmjs.org resolved URLs, base64 sha512 integrity, and no
// new links or install scripts, the check passes without a trailer.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, existsSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export type Trailer = { kind: "n/a" | "manual"; reason: string } | { kind: "invalid"; raw: string };
export type TapTest = { file?: string; name: string; ok: boolean; inconclusive: boolean; todo: boolean };
export type AddedTest = { name: string; ok: boolean; inconclusive: boolean };
export type DecideInput = {
  paths: string[];
  commits: { sha: string; subject: string; trailers: string[] }[];
  red: AddedTest[];
  laterEditSubjects: string[];
};

export function isTestsFirstScope(paths: string[]): boolean {
  return paths.some(
    (p) =>
      (p.startsWith("packages/") || p.startsWith("scripts/") || p.startsWith("supabase/functions/") || p.startsWith("apps/")) &&
      !p.endsWith(".md"),
  );
}

export function parseTrailer(value: string): Trailer {
  const v = value.trim();
  const na = /^n\/a \((.*)\)$/.exec(v);
  if (na && na[1].trim() !== "") return { kind: "n/a", reason: na[1].trim() };
  const manual = /^manual \((G-DB|G-DENO)\)$/.exec(v);
  if (manual) return { kind: "manual", reason: manual[1] };
  return { kind: "invalid", raw: value };
}

export function findTestsCommits(commits: { sha: string; subject: string }[]): string[] {
  return commits.filter((c) => /^test: \S.* expected behaviour$/.test(c.subject)).map((c) => c.sha);
}

export function isProtectedTestFile(path: string): boolean {
  if (/\.test\.(ts|mjs)$/.test(path)) return true;
  return path.split("/").some((seg) => seg === "test" || seg === "tests" || seg === "fixtures");
}

export function checkFixCommits(subjects: string[]): string[] {
  return subjects.filter((s) => !s.startsWith("test: fix "));
}

type Node = { indent: number; name: string; ok: boolean; directive: boolean; todo: boolean; block: string; children: Node[] };

export function parseTap(tap: string): TapTest[] {
  const lines = tap.split(/\r?\n/);
  const pending: Node[] = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(not ok|ok) \d+(?: - (.*))?$/.exec(lines[i]);
    if (!m) continue;
    const indent = m[1].length;
    let block = "";
    if (lines[i + 1]?.trim() === "---") {
      // The block ends at a bare `...` at the indent of its `---`; a deeper `...` is an elided diff line.
      const yamlIndent = lines[i + 1].length - lines[i + 1].trimStart().length;
      let j = i + 2;
      while (j < lines.length && lines[j] !== `${" ".repeat(yamlIndent)}...`) {
        block += `${lines[j]}\n`;
        j++;
      }
      // Skip the block: an assertion message can hold TAP text that would read as subtests.
      i = j;
    }
    const children: Node[] = [];
    while (pending.length > 0 && pending[pending.length - 1].indent > indent) children.unshift(pending.pop() as Node);
    const rawName = (m[3] ?? "").trim();
    const d = /^(.*?)\s+#\s*(TODO|SKIP)\b.*$/i.exec(rawName);
    pending.push({
      indent,
      name: d ? d[1].trim() : rawName,
      ok: m[2] === "ok",
      directive: d !== null,
      todo: d?.[2].toUpperCase() === "TODO",
      block,
      children,
    });
  }
  const out: TapTest[] = [];
  const walk = (n: Node, prefix: string): void => {
    const name = prefix ? `${prefix} > ${n.name}` : n.name;
    if (n.children.length > 0) {
      for (const c of n.children) walk(c, name);
      return;
    }
    const loc = /^\s*location: '(.*?)(?::\d+:\d+)?'$/m.exec(n.block);
    // Red means an assertion failure (or the stub's "not implemented"); load errors, TypeErrors,
    // timeouts and TODO/SKIP tests are inconclusive.
    const red =
      (/ERR_ASSERTION/.test(n.block) || /not implemented/i.test(n.block)) &&
      !/ERR_MODULE_NOT_FOUND|Cannot find module/.test(n.block);
    const inconclusive = n.directive || (!n.ok && !red);
    out.push({ ...(loc ? { file: loc[1] } : {}), name, ok: n.ok, inconclusive, todo: n.todo });
  };
  for (const n of pending) walk(n, "");
  return out;
}

// The file-level TAP entry is named by the path (TAP-escaped backslashes on Windows).
export function isTapFileEntry(name: string, file: string): boolean {
  const n = name.replace(/\\+/g, "/");
  return n === file || n.endsWith(`/${file}`);
}

export function evaluateRed(added: AddedTest[]): string[] {
  if (added.length === 0) return ["no tests added"];
  const out: string[] = [];
  for (const t of added) {
    if (t.inconclusive) out.push(`inconclusive: ${t.name}`);
    else if (t.ok) out.push(`passed before implementation: ${t.name}`);
  }
  return out;
}

export function decide(input: DecideInput): { ok: boolean; messages: string[] } {
  if (!isTestsFirstScope(input.paths)) return { ok: true, messages: ["not in scope"] };
  const tests = findTestsCommits(input.commits);
  if (tests.length > 1) {
    return { ok: false, messages: [`more than one tests commit: ${tests.join(", ")}`] };
  }
  if (tests.length === 1) {
    const messages = [
      ...evaluateRed(input.red),
      ...checkFixCommits(input.laterEditSubjects).map((s) => `later commit edits tests files but is not "test: fix ...": ${s}`),
    ];
    return { ok: messages.length === 0, messages: messages.length ? messages : ["tests commit is red"] };
  }
  const messages: string[] = [];
  let valid = false;
  for (const c of input.commits) {
    for (const raw of c.trailers) {
      const t = parseTrailer(raw);
      if (t.kind === "invalid") messages.push(`invalid Tests-First trailer in ${c.sha}: ${t.raw}`);
      else valid = true;
    }
  }
  if (messages.length > 0) return { ok: false, messages };
  if (!valid) return { ok: false, messages: ["no tests commit and no valid Tests-First trailer"] };
  return { ok: true, messages: ["valid Tests-First trailer"] };
}

// ---- CLI glue ----

// Git exports GIT_DIR and friends to hooks; inherited, they override `cwd` and point every
// child git (and the temp worktree's tests) at the hook's repo. Children get none of them.
const childEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));

function git(cwd: string | undefined, ...args: string[]): string {
  return execFileSync("git", ["-c", "core.quotePath=false", ...args], {
    cwd,
    env: childEnv,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
}

// NUL-separated path list (git -z); paths are never trimmed or quoted.
function nul(s: string): string[] {
  return s.split("\0").filter((p) => p !== "");
}

function lines(s: string): string[] {
  return s.split("\n").map((l) => l.trim()).filter(Boolean);
}

function npmCi(cwd: string): void {
  // Constant arguments only. On Windows npm is a .cmd file, which needs a shell.
  const r = spawnSync("npm", ["ci"], { cwd, env: childEnv, encoding: "utf8", shell: process.platform === "win32" });
  if (r.status !== 0) throw new Error(`npm ci failed in ${cwd}: ${r.stderr || r.error}`);
}

// A test runs with cwd at its nearest package.json directory, as `npm test -w <pkg>` does, so tsx
// finds that package's tsconfig (apps/web needs its `jsx` setting). `dir` is "" for the root.
export function testRunDir(root: string, file: string): { dir: string; file: string } {
  const parts = file.split("/");
  for (let n = parts.length - 1; n >= 1; n--) {
    const dir = parts.slice(0, n).join("/");
    if (existsSync(join(root, dir, "package.json"))) return { dir, file: parts.slice(n).join("/") };
  }
  return { dir: "", file };
}

function runTap(root: string, repoFile: string, showTap = false): TapTest[] {
  const { dir, file } = testRunDir(root, repoFile);
  const cwd = join(root, dir);
  const args = [...(file.endsWith(".ts") ? ["--import", import.meta.resolve("tsx")] : []), "--test", "--test-reporter=tap", file];
  // NODE_TEST_CONTEXT makes a nested `node --test` emit a non-TAP stream when we run under a test runner.
  const { NODE_TEST_CONTEXT: _ctx, ...env } = childEnv;
  const r = spawnSync(process.execPath, args, { cwd, env, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (r.error) throw new Error(`could not run ${repoFile}: ${r.error.message}`);
  if (showTap) {
    // The failure messages reviewers match against the spec, folded in the Actions log.
    console.log(`::group::TAP at the tests commit: ${repoFile}`);
    console.log(r.stdout);
    console.log("::endgroup::");
  }
  return parseTap(r.stdout);
}

// npm test's globs may not reach every file the tests commit added, so the green half is
// checked here too: every test in those files must pass in the checked-out tree.
// A file deleted since the tests commit is skipped (deleting a test is a gate-file change).
// Paths are repo-relative, so this runs from the repo root (main chdirs there).
// A file must also keep at least as many passing named tests as it had at the tests commit (an
// emptied file reports only a file-level "ok", and a test: fix must not delete a test);
// counting, not names, lets a test: fix rename a test. A TODO test the tests commit did not add
// is neither a failure nor counted.
function headFailures(testFiles: string[], added: (AddedTest & { file: string })[], named: Map<string, number>): string[] {
  const failures: string[] = [];
  for (const f of testFiles) {
    if (!existsSync(f)) continue;
    const tests = runTap(process.cwd(), f);
    const addedNames = new Set(added.filter((a) => a.file === f).map((a) => a.name));
    for (const t of tests) {
      if (t.todo && !addedNames.has(t.name)) continue;
      // inconclusive covers load failures and TODO/SKIP directives, which are not a pass
      if (!t.ok || t.inconclusive) failures.push(`fails at head: ${f} :: ${t.name}`);
    }
    // Node names the file-level entry by the path it was run with, which is package-relative.
    const runFile = testRunDir(process.cwd(), f).file;
    const passing = tests.filter((t) => t.ok && !t.inconclusive && !isTapFileEntry(t.name, runFile)).length;
    const want = named.get(f) ?? 0;
    if (passing < want) {
      failures.push(`${passing === 0 ? "no tests ran at head" : "tests missing at head"}: ${f} (${passing} passing, ${want} at the tests commit)`);
    }
  }
  return failures;
}

// The named tests in each file at the tests commit: no file-level entry, no TODO or SKIP.
function namedCount(dir: string, f: string, tests: TapTest[]): number {
  const runFile = testRunDir(dir, f).file;
  return tests.filter((t) => !t.todo && !(t.inconclusive && t.ok) && !isTapFileEntry(t.name, runFile)).length;
}

function computeRed(testsSha: string, testFiles: string[]): { added: (AddedTest & { file: string })[]; named: Map<string, number> } {
  const dir = mkdtempSync(join(tmpdir(), "tests-first-"));
  let added = false;
  try {
    git(undefined, "worktree", "add", "--detach", dir, testsSha);
    added = true;
    if (existsSync(join(dir, "package-lock.json"))) npmCi(dir);
    const after = new Map<string, TapTest[]>();
    for (const f of testFiles) after.set(f, runTap(dir, f, true));
    const before = new Map<string, number>();
    for (const f of testFiles) {
      let exists = true;
      try {
        git(dir, "cat-file", "-e", `${testsSha}^:${f}`);
      } catch {
        exists = false;
      }
      if (!exists) continue;
      git(dir, "checkout", `${testsSha}^`, "--", f);
      for (const t of runTap(dir, f)) {
        const k = `${f}\0${t.name}`;
        before.set(k, (before.get(k) ?? 0) + 1);
      }
      git(dir, "checkout", testsSha, "--", f);
    }
    // Compare name counts, so a new test that reuses an existing name is still new.
    const out: (AddedTest & { file: string })[] = [];
    const named = new Map<string, number>();
    for (const [f, tests] of after) {
      named.set(f, namedCount(dir, f, tests));
      const seen = new Map<string, number>();
      for (const t of tests) {
        const n = (seen.get(t.name) ?? 0) + 1;
        seen.set(t.name, n);
        if (n > (before.get(`${f}\0${t.name}`) ?? 0)) {
          out.push({ file: f, name: t.name, ok: t.ok, inconclusive: t.inconclusive });
          // The CI log is the Red evidence (plan section 4a): list every added test and its result.
          const verdict = t.inconclusive ? "INCONCLUSIVE" : t.ok ? "PASSED (should fail)" : "red";
          console.log(`tests-first: added ${f} :: ${t.name} -> ${verdict}`);
        }
      }
    }
    return { added: out, named };
  } finally {
    if (added) {
      try {
        git(undefined, "worktree", "remove", "--force", dir);
      } catch {
        // fall through to rm and prune
      }
    }
    rmSync(dir, { recursive: true, force: true });
    try {
      git(undefined, "worktree", "prune");
    } catch {
      // best effort
    }
  }
}

// Files a merge commit changed on the branch's behalf; undefined for a non-merge commit.
function mergeTouched(sha: string): string[] | undefined {
  const [first, ...others] = git(undefined, "rev-list", "--parents", "-n", "1", sha).trim().split(" ").slice(1);
  if (others.length === 0) return undefined;
  const fromBranch = new Set(nul(git(undefined, "diff", "--name-only", "--no-renames", "-z", first, sha)));
  const counted = new Set(nul(git(undefined, "diff-tree", "--no-commit-id", "--name-only", "--no-renames", "-r", "-z", "--cc", sha)));
  for (const other of others) {
    // One merge base, not `--all`: after a criss-cross merge, main's own later edit to a tests-commit
    // line counts as main's and passes. Defensible, and cheaper than walking every base.
    const mb = git(undefined, "merge-base", first, other).trim();
    for (const f of nul(git(undefined, "diff", "--name-only", "--no-renames", "-z", mb, first))) counted.add(f);
  }
  return [...fromBranch].filter((f) => counted.has(f));
}

// ---- Dependabot dependency-only bump exemption ----

const DEPENDABOT_LOGIN = "dependabot[bot]";
const DEPENDABOT_EMAIL = "49699333+dependabot[bot]@users.noreply.github.com";
const DEPENDABOT_PATH_RE = /^(package(-lock)?\.json|scripts\/package\.json|(apps|packages)\/[A-Za-z0-9._-]+\/package\.json)$/;
const WORKSPACE_KEY_RE = /^(scripts|(apps|packages)\/[A-Za-z0-9._-]+)$/;
const DEP_SECTIONS = new Set(["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]);
const STRICT_SEMVER_RE = /^(?:[~^]|>=?|<=?)?(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SHA512_RE = /^sha512-[A-Za-z0-9+/]{86}==$/;
const JSON_PRIMITIVE_RE = /(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/y;
const MAX_JSON_DEPTH = 128;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// Recursive-descent JSON parser that rejects duplicate object keys and excessive nesting.
export function parseJsonNoDuplicateKeys(text: string): unknown {
  let i = 0;
  const n = text.length;
  const ws = () => {
    while (i < n && (text[i] === " " || text[i] === "\t" || text[i] === "\r" || text[i] === "\n")) i++;
  };
  const readString = (): string => {
    if (text[i] !== '"') throw new Error(`expected string at offset ${i}`);
    const start = i++;
    while (i < n) {
      const ch = text[i++];
      if (ch === "\\") i++;
      else if (ch === '"') return JSON.parse(text.slice(start, i)) as string;
    }
    throw new Error("unterminated string");
  };
  const readValue = (depth: number): unknown => {
    if (depth > MAX_JSON_DEPTH) throw new Error(`JSON nesting exceeds ${MAX_JSON_DEPTH}`);
    ws();
    if (i >= n) throw new Error("unexpected end of JSON");
    const ch = text[i];
    if (ch === "{") {
      i++;
      ws();
      const obj: Record<string, unknown> = Object.create(null);
      const seen = new Set<string>();
      if (text[i] === "}") {
        i++;
        return obj;
      }
      for (;;) {
        ws();
        const key = readString();
        if (seen.has(key)) throw new Error(`duplicate key "${key}"`);
        seen.add(key);
        ws();
        if (text[i++] !== ":") throw new Error(`expected ':' at offset ${i - 1}`);
        obj[key] = readValue(depth + 1);
        ws();
        const sep = text[i++];
        if (sep === "}") return obj;
        if (sep !== ",") throw new Error(`expected ',' or '}' at offset ${i - 1}`);
      }
    }
    if (ch === "[") {
      i++;
      ws();
      const arr: unknown[] = [];
      if (text[i] === "]") {
        i++;
        return arr;
      }
      for (;;) {
        arr.push(readValue(depth + 1));
        ws();
        const sep = text[i++];
        if (sep === "]") return arr;
        if (sep !== ",") throw new Error(`expected ',' or ']' at offset ${i - 1}`);
      }
    }
    if (ch === '"') return readString();
    JSON_PRIMITIVE_RE.lastIndex = i;
    const m = JSON_PRIMITIVE_RE.exec(text);
    if (!m) throw new Error(`unexpected token at offset ${i}`);
    i += m[0].length;
    return JSON.parse(m[0]) as unknown;
  };
  const result = readValue(0);
  ws();
  if (i !== n) throw new Error(`trailing characters at offset ${i}`);
  return result;
}

function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (isPlainObject(v)) {
    const keys = Object.keys(v).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
}

function sameKeySet(a: Record<string, unknown>, b: Record<string, unknown>): boolean {
  const ka = Object.keys(a).sort();
  const kb = Object.keys(b).sort();
  return ka.length === kb.length && ka.every((k, idx) => k === kb[idx]);
}

function isWorkspaceKey(key: string): boolean {
  if (key === "") return true;
  if (!WORKSPACE_KEY_RE.test(key)) return false;
  return key.split("/").every((seg) => seg !== "." && seg !== "..");
}

function validateManifestObjects(label: string, oldDoc: unknown, newDoc: unknown): string | null {
  if (!isPlainObject(oldDoc) || !isPlainObject(newDoc)) return `invalid JSON object in ${label}`;
  if (!sameKeySet(oldDoc, newDoc)) return `non-dependency field changed in ${label}`;
  for (const key of Object.keys(newDoc)) {
    const ov = oldDoc[key];
    const nv = newDoc[key];
    if (!DEP_SECTIONS.has(key)) {
      if (canonicalJson(ov) !== canonicalJson(nv)) return `non-dependency field changed in ${label} (${key})`;
      continue;
    }
    if (!isPlainObject(ov) || !isPlainObject(nv)) return `non-dependency field changed in ${label} (${key})`;
    if (!sameKeySet(ov, nv)) return `dependency keys changed in ${label} (${key})`;
    for (const dep of Object.keys(nv)) {
      if (typeof ov[dep] !== "string" || typeof nv[dep] !== "string") {
        return `invalid specifier in ${label} (${key}.${dep})`;
      }
      if (nv[dep] !== ov[dep] && !STRICT_SEMVER_RE.test(nv[dep])) {
        return `invalid specifier in ${label} (${key}.${dep}): ${nv[dep]}`;
      }
    }
  }
  return null;
}

function validateDependabotManifest(path: string, oldText: string, newText: string): string | null {
  let oldDoc: unknown;
  let newDoc: unknown;
  try {
    oldDoc = parseJsonNoDuplicateKeys(oldText);
    newDoc = parseJsonNoDuplicateKeys(newText);
  } catch (e) {
    return `invalid JSON in ${path}: ${(e as Error).message}`;
  }
  return validateManifestObjects(path, oldDoc, newDoc);
}

function validateDependabotLockfile(oldText: string, newText: string): string | null {
  let oldDoc: unknown;
  let newDoc: unknown;
  try {
    oldDoc = parseJsonNoDuplicateKeys(oldText);
    newDoc = parseJsonNoDuplicateKeys(newText);
  } catch (e) {
    return `lockfile invalid JSON: ${(e as Error).message}`;
  }
  if (!isPlainObject(oldDoc) || !isPlainObject(newDoc)) return "lockfile invalid JSON object";
  if (oldDoc.lockfileVersion !== newDoc.lockfileVersion) return "lockfile lockfileVersion changed";
  if (!sameKeySet(oldDoc, newDoc)) return "lockfile top-level field changed";
  for (const key of Object.keys(newDoc)) {
    if (key === "packages") continue;
    if (canonicalJson(oldDoc[key]) !== canonicalJson(newDoc[key])) return `lockfile top-level field changed (${key})`;
  }
  if (!isPlainObject(oldDoc.packages) || !isPlainObject(newDoc.packages)) return "lockfile missing packages map";
  for (const key of Object.keys(oldDoc.packages)) {
    if (isWorkspaceKey(key) && !Object.hasOwn(newDoc.packages, key)) {
      return `lockfile deletes workspace entry: ${key || "<root>"}`;
    }
  }
  for (const key of Object.keys(newDoc.packages)) {
    const oldEntry = oldDoc.packages[key];
    const newEntry = newDoc.packages[key];
    if (isWorkspaceKey(key)) {
      if (oldEntry === undefined || !isPlainObject(oldEntry) || !isPlainObject(newEntry)) {
        return `lockfile invalid workspace entry: ${key || "<root>"}`;
      }
      const err = validateManifestObjects(`lockfile workspace "${key || "<root>"}"`, oldEntry, newEntry);
      if (err) return err;
      continue;
    }
    if (oldEntry !== undefined && canonicalJson(oldEntry) === canonicalJson(newEntry)) continue;
    if (!isPlainObject(newEntry)) return `lockfile invalid package entry: ${key}`;
    const oldObj = isPlainObject(oldEntry) ? oldEntry : undefined;
    if (newEntry.link === true) {
      if (oldObj?.link !== true) return `lockfile adds link entry: ${key}`;
      if (newEntry.resolved !== oldObj.resolved) return `lockfile changes link target: ${key}`;
    } else if (newEntry.inBundle === true) {
      if (oldObj?.inBundle !== true) return `lockfile adds inBundle entry: ${key}`;
      if (newEntry.resolved !== oldObj.resolved || newEntry.integrity !== oldObj.integrity) {
        return `lockfile modifies inBundle entry: ${key}`;
      }
    } else {
      if (typeof newEntry.resolved !== "string" || !newEntry.resolved.startsWith("https://registry.npmjs.org/")) {
        return `lockfile off-registry or missing resolved URL: ${key}`;
      }
      if (typeof newEntry.integrity !== "string" || !SHA512_RE.test(newEntry.integrity)) {
        return `lockfile invalid or missing integrity hash: ${key}`;
      }
    }
    if (newEntry.hasInstallScript === true && oldObj?.hasInstallScript !== true) {
      return `lockfile adds install script: ${key}`;
    }
  }
  return null;
}

function parseRawDiff(raw: string): { oldMode: string; newMode: string; status: string; path: string }[] {
  const parts = raw.split("\0");
  const out: { oldMode: string; newMode: string; status: string; path: string }[] = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const meta = parts[i];
    if (meta === "") break;
    const m = /^:(\d{6}) (\d{6}) [0-9a-f]+ [0-9a-f]+ ([A-Z]\d*)$/.exec(meta);
    if (!m) throw new Error(`unexpected git diff --raw entry: ${meta}`);
    out.push({ oldMode: m[1], newMode: m[2], status: m[3], path: parts[i + 1] });
  }
  return out;
}

function isAllowedDependabotPath(path: string): boolean {
  if (!DEPENDABOT_PATH_RE.test(path)) return false;
  return path.split("/").every((seg) => seg !== "." && seg !== "..");
}

function checkDependabotBump(
  base: string,
  head: string,
  commits: { sha: string; subject: string; trailers: string[] }[],
  prAuthor: string | undefined,
): { ok: boolean; reason: string } {
  if (prAuthor !== DEPENDABOT_LOGIN) return { ok: false, reason: "PR_AUTHOR is not dependabot[bot]" };
  if (findTestsCommits(commits).length > 0) return { ok: false, reason: "tests commit present" };
  for (const c of commits) {
    for (const raw of c.trailers) {
      const t = parseTrailer(raw);
      if (t.kind === "invalid") return { ok: false, reason: `invalid Tests-First trailer in ${c.sha}: ${t.raw}` };
    }
  }
  const mergeBase = git(undefined, "merge-base", base, head).trim();
  const authorsRaw = git(undefined, "log", "--format=%an%x1f%ae%x1e", `${mergeBase}..${head}`);
  const authors = authorsRaw
    .split("\x1e")
    .map((r) => r.replace(/^\r?\n/, ""))
    .filter((r) => r !== "");
  if (authors.length === 0) return { ok: false, reason: "no commits in range" };
  for (const row of authors) {
    const [name, email] = row.split("\x1f");
    if (name !== DEPENDABOT_LOGIN || email !== DEPENDABOT_EMAIL) {
      return { ok: false, reason: `commit author is not dependabot[bot] (${name} <${email}>)` };
    }
  }
  const entries = parseRawDiff(git(undefined, "diff", "--raw", "--no-renames", "-z", mergeBase, head));
  if (entries.length === 0) return { ok: false, reason: "empty diff" };
  for (const e of entries) {
    if (e.status !== "M" || e.oldMode !== "100644" || e.newMode !== "100644" || !isAllowedDependabotPath(e.path)) {
      return { ok: false, reason: `disallowed path or status: ${e.path} (${e.status} ${e.oldMode}->${e.newMode})` };
    }
  }
  for (const e of entries) {
    const oldText = git(undefined, "show", `${mergeBase}:${e.path}`);
    const newText = git(undefined, "show", `${head}:${e.path}`);
    const err = e.path === "package-lock.json" ? validateDependabotLockfile(oldText, newText) : validateDependabotManifest(e.path, oldText, newText);
    if (err) return { ok: false, reason: err };
  }
  return { ok: true, reason: "dependabot dependency-only bump" };
}

function main(): void {
  const args = process.argv.slice(2);
  const checkDependabotOnly = args[0] === "--check-dependabot";
  const [base, head] = checkDependabotOnly ? args.slice(1) : args;
  if (!base || !head) {
    console.error("usage: check-tests-first.ts [--check-dependabot] <base> <head>");
    process.exit(1);
  }
  try {
    process.chdir(git(undefined, "rev-parse", "--show-toplevel").trim());
    // Three dots: the branch's own changes since the merge base, not main's later ones.
    const paths = nul(git(undefined, "diff", "--name-only", "--no-renames", "-z", `${base}...${head}`));
    const raw = git(undefined, "log", "--reverse", "--format=%H%x1f%s%x1f%(trailers:key=Tests-First,valueonly,unfold)%x1e", `${base}..${head}`);
    const commits = raw
      .split("\x1e")
      .map((r) => r.trim())
      .filter(Boolean)
      .map((r) => {
        const [sha, subject, tr = ""] = r.split("\x1f");
        return { sha, subject, trailers: lines(tr) };
      });
    if (checkDependabotOnly) {
      const dep = checkDependabotBump(base, head, commits, process.env.PR_AUTHOR);
      if (dep.ok) {
        console.log(`tests-first: ${dep.reason}`);
        console.log("tests-first: ok");
        process.exit(0);
      }
      console.log(`tests-first: dependabot exemption rejected: ${dep.reason}`);
      console.log("tests-first: FAILED");
      process.exit(1);
    }
    let red: AddedTest[] = [];
    let green: string[] = [];
    const laterEditSubjects: string[] = [];
    if (isTestsFirstScope(paths)) {
      const tests = findTestsCommits(commits);
      if (tests.length === 0 && process.env.PR_AUTHOR === DEPENDABOT_LOGIN) {
        const dep = checkDependabotBump(base, head, commits, process.env.PR_AUTHOR);
        if (dep.ok) {
          console.log(`tests-first: ${dep.reason}`);
          console.log("tests-first: ok");
          process.exit(0);
        }
        console.log(`tests-first: dependabot exemption rejected: ${dep.reason}`);
      }
      if (tests.length === 1) {
        const sha = tests[0];
        // Only added or modified files can be run at the tests commit (a rename or delete has no test to run).
        const added = nul(git(undefined, "diff-tree", "--no-commit-id", "--name-only", "--no-renames", "-r", "-z", "--diff-filter=AM", sha));
        const runnable = added.filter((f) => /\.test\.(ts|mjs)$/.test(f));
        const { added: addedTests, named } = computeRed(sha, runnable);
        red = addedTests;
        green = headFailures(runnable, addedTests, named);
        // Any later commit touching a protected test file or fixture (including new ones) must be "test: fix ...".
        // A merge counts a file it changed relative to the branch (first parent) when the merge edited
        // it itself (--cc: differs from every parent) or the branch had changed it since the merge base
        // (taking main's copy would undo the branch's edit). Main's own test files coming in unchanged do not count.
        // Later = not reachable from the tests commit (log order is by date, so a backdated
        // side-branch commit merged in later would sort before it).
        const later = new Set(lines(git(undefined, "rev-list", `${sha}..${head}`)));
        const after = commits.filter((c) => later.has(c.sha));
        for (const c of after) {
          const touched = mergeTouched(c.sha) ?? nul(git(undefined, "diff-tree", "--no-commit-id", "--name-only", "--no-renames", "-r", "-z", c.sha));
          if (touched.some(isProtectedTestFile)) laterEditSubjects.push(c.subject);
        }
      }
    }
    const decided = decide({ paths, commits, red, laterEditSubjects });
    const result = green.length ? { ok: false, messages: [...decided.messages, ...green] } : decided;
    for (const m of result.messages) console.log(`tests-first: ${m}`);
    console.log(`tests-first: ${result.ok ? "ok" : "FAILED"}`);
    process.exit(result.ok ? 0 : 1);
  } catch (e) {
    console.error(`tests-first: could not run the check: ${(e as Error).message}`);
    process.exit(1);
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main();
}
