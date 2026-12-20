import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  checkFixCommits,
  decide,
  evaluateRed,
  findTestsCommits,
  isProtectedTestFile,
  isTapFileEntry,
  isTestsFirstScope,
  parseTap,
  parseTrailer,
  testRunDir,
} from "../check-tests-first.ts";

const script = fileURLToPath(new URL("../check-tests-first.ts", import.meta.url));
const tapDir = fileURLToPath(new URL("./fixtures/tap/", import.meta.url));
const tap = (name: string) => readFileSync(join(tapDir, name), "utf8");

const SRC = ["scripts/check-x.ts"];
const testsCommit = { sha: "aaa", subject: "test: U0.2b expected behaviour", trailers: [] as string[] };
const featCommit = { sha: "bbb", subject: "feat: implement", trailers: [] as string[] };
const redOk = [{ name: "t1", ok: false, inconclusive: false }];

test("scope: source dirs only", () => {
  for (const p of ["scripts/check-x.ts", "packages/matcher/src/a.ts", "supabase/functions/f/index.ts"]) {
    assert.equal(isTestsFirstScope([p]), true, p);
  }
  for (const p of ["docs/a.md", "supabase/migrations/0002_x.sql", "packages/matcher/README.md"]) {
    assert.equal(isTestsFirstScope([p]), false, p);
  }
  assert.equal(isTestsFirstScope(["docs/a.md", "scripts/check-x.ts"]), true);
});

test("trailer: valid and invalid forms", () => {
  assert.deepEqual(parseTrailer("n/a (config only)"), { kind: "n/a", reason: "config only" });
  assert.deepEqual(parseTrailer("manual (G-DB)"), { kind: "manual", reason: "G-DB" });
  assert.deepEqual(parseTrailer("manual (G-DENO)"), { kind: "manual", reason: "G-DENO" });
  for (const raw of ["n/a ()", "n/a", "manual (G-X)", "yes"]) {
    assert.deepEqual(parseTrailer(raw), { kind: "invalid", raw }, raw);
  }
});

test("testsCommit: subject match is exact", () => {
  const commits = [
    { sha: "1", subject: "test: U0.2b expected behaviour" },
    { sha: "2", subject: "test: fix x (y)" },
    { sha: "3", subject: "test: U0.2b expected behaviour!" },
    { sha: "4", subject: "chore: test: U1 expected behaviour" },
  ];
  assert.deepEqual(findTestsCommits(commits), ["1"]);
});

test("protected: tests and fixtures, not stubs", () => {
  assert.equal(isProtectedTestFile("scripts/test/a.test.ts"), true);
  assert.equal(isProtectedTestFile("packages/matcher/fixtures/x.json"), true);
  assert.equal(isProtectedTestFile("scripts/check-x.ts"), false);
});

test("fixCommits: non test-fix subject flagged", () => {
  assert.deepEqual(checkFixCommits(["test: fix a (typo)", "feat: impl"]), ["feat: impl"]);
});

test("tap: assertion failures", () => {
  const r = parseTap(tap("assert.tap"));
  assert.equal(r.length, 2);
  assert.deepEqual(
    r.map((t) => [t.name, t.ok, t.inconclusive]),
    [
      ["first fails", false, false],
      ["second fails", false, false],
    ],
  );
});

test("tap: missing module is inconclusive", () => {
  const r = parseTap(tap("missing.tap"));
  assert.equal(r.length, 1);
  assert.equal(r[0].ok, false);
  assert.equal(r[0].inconclusive, true);
});

test("tap: nested subtests use full names", () => {
  const r = parseTap(tap("nested.tap"));
  assert.deepEqual(
    r.map((t) => [t.name, t.ok, t.inconclusive]),
    [
      ["parent > child passes", true, false],
      ["parent > child fails", false, false],
    ],
  );
});

test("tap: TODO and SKIP directives are inconclusive and lose the directive from the name", () => {
  const r = parseTap(tap("directive.tap"));
  assert.deepEqual(
    r.map((t) => [t.name, t.inconclusive]),
    [
      ["todo one", true],
      ["skip one", true],
    ],
  );
});

test("tap: a TODO directive is kept on the test, a SKIP is not a TODO", () => {
  const r = parseTap(tap("directive.tap"));
  assert.deepEqual(
    r.map((t) => [t.name, t.todo]),
    [
      ["todo one", true],
      ["skip one", false],
    ],
  );
});

test("tap: TAP-like text inside a failure's YAML block is not read as tests", () => {
  // Node's real shape: a failing test whose expected value is TAP text, then a passing test.
  const text = [
    "TAP version 13",
    "# Subtest: t",
    "not ok 1 - t",
    "  ---",
    "  failureType: 'testCodeFailure'",
    "  code: 'ERR_ASSERTION'",
    "  expected: |-",
    "    not ok 1 - fake",
    "      ---",
    "      code: 'ERR_ASSERTION'",
    "      ...",
    "    ok 2 - y",
    "  actual: 'x'",
    "  ...",
    "# Subtest: u",
    "ok 2 - u",
    "  ---",
    "  duration_ms: 0.2713",
    "  ...",
    "1..2",
  ].join("\n");
  assert.deepEqual(
    parseTap(text).map((t) => [t.name, t.ok, t.inconclusive]),
    [
      ["t", false, false],
      ["u", true, false],
    ],
  );
});

test("tap: TypeError without an assertion error is inconclusive", () => {
  const r = parseTap(tap("typeerror.tap"));
  assert.equal(r.length, 1);
  assert.equal(r[0].ok, false);
  assert.equal(r[0].inconclusive, true);
});

test("tap: stub 'not implemented' counts as red, not inconclusive", () => {
  const r = parseTap(tap("stub.tap"));
  assert.equal(r.length, 1);
  assert.equal(r[0].name, "stub");
  assert.equal(r[0].ok, false);
  assert.equal(r[0].inconclusive, false);
});

test("red: a test that already passes fails the check", () => {
  const out = evaluateRed([
    { name: "green one", ok: true, inconclusive: false },
    { name: "red one", ok: false, inconclusive: false },
  ]);
  assert.deepEqual(out, ["passed before implementation: green one"]);
});

test("red: inconclusive fails the check", () => {
  assert.deepEqual(evaluateRed([{ name: "broken", ok: false, inconclusive: true }]), ["inconclusive: broken"]);
});

test("red: no tests added fails", () => {
  assert.deepEqual(evaluateRed([]), ["no tests added"]);
});

test("decide: red tests commit passes", () => {
  const r = decide({ paths: SRC, commits: [testsCommit, featCommit], red: redOk, laterEditSubjects: [] });
  assert.equal(r.ok, true, r.messages.join("; "));
});

test("decide: missing tests commit fails", () => {
  const r = decide({ paths: SRC, commits: [featCommit], red: [], laterEditSubjects: [] });
  assert.equal(r.ok, false);
  assert.ok(r.messages.join("\n").includes("no tests commit"), r.messages.join("; "));
});

test("decide: red violations fail and name the test", () => {
  const red = [{ name: "already green", ok: true, inconclusive: false }];
  const r = decide({ paths: SRC, commits: [testsCommit, featCommit], red, laterEditSubjects: [] });
  assert.equal(r.ok, false);
  assert.ok(r.messages.join("\n").includes("already green"), r.messages.join("; "));
});

test("decide: a later test: fix edit passes", () => {
  const r = decide({ paths: SRC, commits: [testsCommit, featCommit], red: redOk, laterEditSubjects: ["test: fix x (reason)"] });
  assert.equal(r.ok, true, r.messages.join("; "));
});

test("decide: n/a trailer passes", () => {
  const c = { sha: "ccc", subject: "chore: config", trailers: ["n/a (config only)"] };
  const r = decide({ paths: SRC, commits: [c], red: [], laterEditSubjects: [] });
  assert.equal(r.ok, true, r.messages.join("; "));
});

test("decide: invalid trailer fails", () => {
  const c = { sha: "ccc", subject: "chore: config", trailers: ["n/a ()"] };
  const r = decide({ paths: SRC, commits: [c], red: [], laterEditSubjects: [] });
  assert.equal(r.ok, false);
  assert.ok(r.messages.join("\n").includes("n/a ()"), r.messages.join("; "));
});

test("decide: two tests commits fail", () => {
  const second = { sha: "ddd", subject: "test: U0.2c expected behaviour", trailers: [] as string[] };
  const r = decide({ paths: SRC, commits: [testsCommit, second], red: redOk, laterEditSubjects: [] });
  assert.equal(r.ok, false);
  assert.ok(r.messages.join("\n").includes("more than one tests commit"), r.messages.join("; "));
});

test("decide: non test-fix edit to tests file fails", () => {
  const r = decide({ paths: SRC, commits: [testsCommit, featCommit], red: redOk, laterEditSubjects: ["feat: implement"] });
  assert.equal(r.ok, false);
  assert.ok(r.messages.join("\n").includes("feat: implement"), r.messages.join("; "));
});

test("decide: out of scope passes", () => {
  const r = decide({ paths: ["docs/a.md"], commits: [featCommit], red: [], laterEditSubjects: [] });
  assert.equal(r.ok, true);
  assert.ok(r.messages.join("\n").includes("not in scope"), r.messages.join("; "));
});

test("scope: apps/ code is in scope, apps Markdown is not", () => {
  assert.equal(isTestsFirstScope(["apps/web/src/main.tsx"]), true);
  assert.equal(isTestsFirstScope(["apps/web/README.md"]), false);
});

test("tap: an elision line inside a diff does not end the YAML block", () => {
  const text = [
    "TAP version 13",
    "not ok 1 - deep diff",
    "  ---",
    "  duration_ms: 1",
    "  error: |-",
    "    Expected values to be strictly deep-equal:",
    "    ...",
    "    + [1]",
    "  code: 'ERR_ASSERTION'",
    "  ...",
    "1..1",
  ].join("\n");
  const r = parseTap(text);
  assert.deepEqual(
    r.map((t) => [t.name, t.ok, t.inconclusive]),
    [["deep diff", false, false]],
  );
});

test("tap file entry: matches the exact path, or the path after a separator, never a suffix of a name", () => {
  assert.equal(isTapFileEntry("scripts/test/a.test.ts", "scripts/test/a.test.ts"), true);
  assert.equal(isTapFileEntry("C:\\\\repo\\\\scripts\\\\test\\\\a.test.ts", "scripts/test/a.test.ts"), true);
  assert.equal(isTapFileEntry("/repo/scripts/test/a.test.ts", "scripts/test/a.test.ts"), true);
  assert.equal(isTapFileEntry("xscripts/test/a.test.ts", "scripts/test/a.test.ts"), false);
  assert.equal(isTapFileEntry("a real test", "scripts/test/a.test.ts"), false);
});

test("test run dir: the nearest package.json directory, so apps/web tests use their own tsconfig", () => {
  const root = fileURLToPath(new URL("../..", import.meta.url));
  assert.deepEqual(testRunDir(root, "apps/web/test/coverage.test.ts"), { dir: "apps/web", file: "test/coverage.test.ts" });
  assert.deepEqual(testRunDir(root, "scripts/test/a.test.ts"), { dir: "scripts", file: "test/a.test.ts" });
  assert.deepEqual(testRunDir(root, "nothing/here.test.ts"), { dir: "", file: "nothing/here.test.ts" });
});

// ---- I2: integration ----
// The fixture repo has no package.json or package-lock.json, so the CLI must skip `npm ci`.
// Fixture tests are plain .test.mjs on node:test, so no tsx is needed inside the fixture.

const dirs: string[] = [];
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

// Git exports GIT_DIR and friends to hooks (pre-push runs these tests); inherited, they
// override `cwd` and the fixture commits land in the real repo. Never pass them on.
const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], {
    cwd,
    env: cleanEnv,
    encoding: "utf8",
  }).trim();

function put(repo: string, rel: string, content: string) {
  const p = join(repo, rel);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, content);
}

function buildFixture(expected: number): { repo: string; base: string; head: string } {
  const repo = mkdtempSync(join(tmpdir(), "u02b-"));
  dirs.push(repo);
  git(repo, "init", "-q", "-b", "main");
  put(repo, "packages/x/impl.mjs", "export const value = () => 1;\n");
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", "base");
  const base = git(repo, "rev-parse", "HEAD");
  git(repo, "checkout", "-q", "-b", "feature");
  put(
    repo,
    "packages/x/test/value.test.mjs",
    `import assert from "node:assert/strict";
import { test } from "node:test";
import { value } from "../impl.mjs";

test("value is ${expected}", () => {
  assert.equal(value(), ${expected});
});
`,
  );
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  git(repo, "commit", "-q", "-am", "feat: make it pass");
  return { repo, base, head: git(repo, "rev-parse", "HEAD") };
}

test("tests-first cli: red-then-green passes, already-green fails", () => {
  const run = ({ repo, base, head }: { repo: string; base: string; head: string }) =>
    spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, head], { cwd: repo, encoding: "utf8" });

  const red = run(buildFixture(2));
  assert.equal(red.status, 0, `red-then-green: stdout=${red.stdout} stderr=${red.stderr}`);

  const green = run(buildFixture(1));
  assert.equal(green.status, 1, `already-green: stdout=${green.stdout} stderr=${green.stderr}`);
  assert.match(green.stdout + green.stderr, /passed before implementation: value is 1/);
});

test("tests-first cli: a branch behind main is not charged for main's later source changes", () => {
  const { repo } = buildFixture(2);
  git(repo, "checkout", "-q", "main");
  put(repo, "packages/y/other.mjs", "export const other = 1;\n");
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", "main moves on");
  const mainTip = git(repo, "rev-parse", "HEAD");
  git(repo, "checkout", "-q", "-b", "docs-only", "feature~2");
  put(repo, "docs/a.md", "note\n");
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", "docs: a note");
  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, mainTip, git(repo, "rev-parse", "HEAD")], {
    cwd: repo,
    encoding: "utf8",
  });
  assert.equal(r.status, 0, `stdout=${r.stdout} stderr=${r.stderr}`);
  assert.match(r.stdout, /not in scope/);
});

test("tests-first cli: log lists each added test with its result (Red evidence)", () => {
  const { repo, base, head } = buildFixture(2);
  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, head], { cwd: repo, encoding: "utf8" });
  assert.equal(r.status, 0, `stdout=${r.stdout} stderr=${r.stderr}`);
  assert.match(r.stdout, /added packages\/x\/test\/value\.test\.mjs :: value is 2 -> red/);
  assert.match(r.stdout, /not ok \d+ - value is 2/);
});

test("tests-first cli: an added test that still fails at head fails the check", () => {
  // Red at the tests commit (1 != 3), and the implementation commit (2) does not fix it.
  const { repo, base, head } = buildFixture(3);
  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, head], { cwd: repo, encoding: "utf8" });
  assert.equal(r.status, 1, `stdout=${r.stdout} stderr=${r.stderr}`);
  assert.match(r.stdout, /fails at head: packages\/x\/test\/value\.test\.mjs :: value is 3/);
});

test("tests-first cli: run from a subdirectory still checks head", () => {
  const { repo, base, head } = buildFixture(3);
  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, head], {
    cwd: join(repo, "packages"),
    encoding: "utf8",
  });
  assert.equal(r.status, 1, `stdout=${r.stdout} stderr=${r.stderr}`);
  assert.match(r.stdout, /fails at head: packages\/x\/test\/value\.test\.mjs :: value is 3/);
});

test("tests-first cli: an added test skipped at head fails the check", () => {
  const { repo, base } = buildFixture(2);
  put(
    repo,
    "packages/x/test/value.test.mjs",
    `import assert from "node:assert/strict";
import { test } from "node:test";
import { value } from "../impl.mjs";

test("value is 2", { skip: true }, () => {
  assert.equal(value(), 2);
});
`,
  );
  git(repo, "commit", "-q", "-am", "test: fix value (skip it)");
  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, git(repo, "rev-parse", "HEAD")], {
    cwd: repo,
    encoding: "utf8",
  });
  assert.equal(r.status, 1, `stdout=${r.stdout} stderr=${r.stderr}`);
  assert.match(r.stdout, /fails at head: packages\/x\/test\/value\.test\.mjs :: value is 2/);
});

test("tests-first cli: an added test file emptied at head fails the check", () => {
  const { repo, base } = buildFixture(2);
  put(repo, "packages/x/test/value.test.mjs", "// emptied\n");
  git(repo, "commit", "-q", "-am", "test: fix value (empty it)");
  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, git(repo, "rev-parse", "HEAD")], {
    cwd: repo,
    encoding: "utf8",
  });
  assert.equal(r.status, 1, `stdout=${r.stdout} stderr=${r.stderr}`);
  assert.match(r.stdout, /no tests ran at head: packages\/x\/test\/value\.test\.mjs/);
});

test("tests-first cli: an emptied test file inside a package (run from the package dir) fails the check", () => {
  const { repo, base } = buildFixture(2);
  put(repo, "packages/x/package.json", "{}\n");
  put(repo, "packages/x/test/value.test.mjs", "// emptied\n");
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", "test: fix value (empty it)");
  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, git(repo, "rev-parse", "HEAD")], {
    cwd: repo,
    encoding: "utf8",
  });
  assert.equal(r.status, 1, `stdout=${r.stdout} stderr=${r.stderr}`);
  assert.match(r.stdout, /no tests ran at head: packages\/x\/test\/value\.test\.mjs/);
});

test("tests-first cli: an inherited GIT_DIR does not redirect it to another repo", () => {
  const decoy = mkdtempSync(join(tmpdir(), "u02b-decoy-"));
  dirs.push(decoy);
  git(decoy, "init", "-q", "-b", "main");
  const { repo, base, head } = buildFixture(2);
  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, head], {
    cwd: repo,
    env: { ...cleanEnv, GIT_DIR: join(decoy, ".git") },
    encoding: "utf8",
  });
  assert.equal(r.status, 0, `stdout=${r.stdout} stderr=${r.stderr}`);
  const decoyRefs = execFileSync("git", ["for-each-ref"], { cwd: decoy, env: cleanEnv, encoding: "utf8" });
  assert.equal(decoyRefs, "", "the decoy repo gained refs");
});

// ---- more CLI cases ----

const runCli = (repo: string, base: string, head: string) =>
  spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, base, head], { cwd: repo, encoding: "utf8" });

const out = (r: { stdout: string; stderr: string }) => `${r.stdout}${r.stderr}`;

function newRepo(baseFiles: Record<string, string>): { repo: string; base: string } {
  const repo = mkdtempSync(join(tmpdir(), "u02b-"));
  dirs.push(repo);
  git(repo, "init", "-q", "-b", "main");
  for (const [rel, content] of Object.entries(baseFiles)) put(repo, rel, content);
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", "base");
  const base = git(repo, "rev-parse", "HEAD");
  git(repo, "checkout", "-q", "-b", "feature");
  return { repo, base };
}

function commitAll(repo: string, message: string): void {
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", message);
}

const valueTest = (name: string, expected: number, importPath = "../impl.mjs") => `import assert from "node:assert/strict";
import { test } from "node:test";
import { value } from "${importPath}";

test("${name}", () => {
  assert.equal(value(), ${expected});
});
`;

test("tests-first cli: non-ASCII paths are in scope and evaluated", () => {
  const { repo, base } = newRepo({ "packages/x/ü.mjs": "export const value = () => 1;\n" });
  put(repo, "packages/x/test/ü.test.mjs", valueTest("value is 2", 2, "../ü.mjs"));
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/ü.mjs", "export const value = () => 2;\n");
  commitAll(repo, "feat: make it pass");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.equal(r.status, 0, out(r));
  assert.doesNotMatch(out(r), /not in scope/);
  assert.match(out(r), /tests commit is red/);
});

test("tests-first cli: a later feat commit adding a new fixture file fails", () => {
  const { repo, base } = newRepo({ "packages/x/impl.mjs": "export const value = () => 1;\n" });
  put(repo, "packages/x/test/value.test.mjs", valueTest("value is 2", 2));
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  put(repo, "packages/x/fixtures/data.json", "{}\n");
  commitAll(repo, "feat: more");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.equal(r.status, 1, out(r));
  assert.match(out(r), /feat: more/);
});

test("tests-first cli: a later feat commit adding a new test file fails", () => {
  const { repo, base } = newRepo({ "packages/x/impl.mjs": "export const value = () => 1;\n" });
  put(repo, "packages/x/test/value.test.mjs", valueTest("value is 2", 2));
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  put(repo, "packages/x/test/extra.test.mjs", valueTest("extra", 2));
  commitAll(repo, "feat: more");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.equal(r.status, 1, out(r));
  assert.match(out(r), /feat: more/);
});

test("tests-first cli: a tests commit that deletes a test file does not crash", () => {
  const { repo, base } = newRepo({
    "packages/x/impl.mjs": "export const value = () => 1;\n",
    "packages/x/test/old.test.mjs": valueTest("old", 1),
  });
  git(repo, "rm", "-q", "packages/x/test/old.test.mjs");
  put(repo, "packages/x/test/value.test.mjs", valueTest("value is 2", 2));
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  commitAll(repo, "feat: make it pass");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.doesNotMatch(out(r), /could not run the check/);
  assert.equal(r.status, 0, out(r));
});

test("tests-first cli: a tests commit that renames a test file does not crash", () => {
  const { repo, base } = newRepo({
    "packages/x/impl.mjs": "export const value = () => 1;\n",
    "packages/x/test/old.test.mjs": valueTest("old", 1),
  });
  git(repo, "mv", "packages/x/test/old.test.mjs", "packages/x/test/renamed.test.mjs");
  put(repo, "packages/x/test/value.test.mjs", valueTest("value is 2", 2));
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  commitAll(repo, "feat: make it pass");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.doesNotMatch(out(r), /could not run the check/);
  assert.ok(r.status === 0 || r.status === 1, out(r));
});

test("tests-first cli: a duplicate-named new test in an existing file is counted as added", () => {
  // The existing test passes before and after the change, so head is green.
  const { repo, base } = newRepo({
    "packages/x/impl.mjs": "export const value = () => 1;\n",
    "packages/x/test/value.test.mjs": `import assert from "node:assert/strict";
import { test } from "node:test";
import { value } from "../impl.mjs";

test("value is 1", () => {
  assert.ok(value() >= 1);
});
`,
  });
  const existing = readFileSync(join(repo, "packages/x/test/value.test.mjs"), "utf8");
  put(
    repo,
    "packages/x/test/value.test.mjs",
    `${existing}
test("value is 1", () => {
  assert.equal(value(), 2);
});
`,
  );
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  commitAll(repo, "feat: make it pass");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.equal(r.status, 0, out(r));
  assert.doesNotMatch(out(r), /no tests added/);
});

test("tests-first cli: merging main is not a test edit, but a merge that edits a tests file is", () => {
  // CI passes the PR base (main's tip) as base, so base..head holds only the branch's own commits.
  const build = () => {
    const { repo } = newRepo({ "packages/x/impl.mjs": "export const value = () => 1;\n" });
    put(repo, "packages/x/test/value.test.mjs", valueTest("value is 2", 2));
    commitAll(repo, "test: X expected behaviour");
    put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
    commitAll(repo, "feat: make it pass");
    git(repo, "checkout", "-q", "main");
    put(repo, "packages/y/test/other.test.mjs", valueTest("other", 1, "../../x/impl.mjs"));
    commitAll(repo, "main: unrelated test");
    const base = git(repo, "rev-parse", "HEAD");
    git(repo, "checkout", "-q", "feature");
    return { repo, base };
  };

  const clean = build();
  git(clean.repo, "merge", "-q", "--no-edit", "main");
  const ok = runCli(clean.repo, clean.base, git(clean.repo, "rev-parse", "HEAD"));
  assert.equal(ok.status, 0, out(ok));

  const evil = build();
  git(evil.repo, "merge", "-q", "--no-commit", "main");
  put(evil.repo, "packages/x/test/value.test.mjs", valueTest("value is 2", 2).replace("assert.equal", "assert.notEqual"));
  git(evil.repo, "add", "-A");
  git(evil.repo, "commit", "-q", "--no-edit");
  const bad = runCli(evil.repo, evil.base, git(evil.repo, "rev-parse", "HEAD"));
  assert.equal(bad.status, 1, out(bad));
  assert.match(out(bad), /later commit edits tests files but is not "test: fix \.\.\.": Merge branch 'main'/);
});

test("tests-first cli: a merge that keeps main's copy of a tests-commit file fails", () => {
  const { repo } = newRepo({ "packages/x/impl.mjs": "export const value = () => 1;\n" });
  put(repo, "packages/x/test/value.test.mjs", valueTest("value is 2", 2));
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  commitAll(repo, "feat: make it pass");
  git(repo, "checkout", "-q", "main");
  put(repo, "packages/x/test/value.test.mjs", valueTest("value is 1 or 2", 2).replace("assert.equal(value(), 2)", "assert.ok(value() >= 1)"));
  commitAll(repo, "main: weaker test");
  const base = git(repo, "rev-parse", "HEAD");
  git(repo, "checkout", "-q", "feature");
  // Expected to stop on the add/add conflict, so it is not run through git(), which throws on exit 1.
  const merge = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "merge", "-q", "main"], {
    cwd: repo,
    env: cleanEnv,
    encoding: "utf8",
  });
  assert.match(`${merge.stdout}${merge.stderr}`, /CONFLICT/);
  git(repo, "checkout", "--theirs", "packages/x/test/value.test.mjs");
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "--no-edit");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.equal(r.status, 1, out(r));
  assert.match(out(r), /later commit edits tests files but is not "test: fix \.\.\.": Merge branch 'main'/);
});

// The gate's own lines only: the fixture's TAP inside a failure message would read as subtests
// when this file is itself run under the tests-first gate.
const gateOut = (r: { stdout: string; stderr: string }) =>
  out(r)
    .split("\n")
    .filter((l) => l.startsWith("tests-first:"))
    .join("\n");

test("tests-first cli: a test: fix that deletes an added test from a modified file fails", () => {
  const { repo, base } = newRepo({
    "packages/x/impl.mjs": "export const value = () => 1;\n",
    "packages/x/test/value.test.mjs": valueTest("value is at least 1", 1).replace("assert.equal(value(), 1)", "assert.ok(value() >= 1)"),
  });
  const existing = readFileSync(join(repo, "packages/x/test/value.test.mjs"), "utf8");
  put(repo, "packages/x/test/value.test.mjs", `${existing}\ntest("value is 2", () => {\n  assert.equal(value(), 2);\n});\n`);
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  commitAll(repo, "feat: make it pass");
  put(repo, "packages/x/test/value.test.mjs", existing);
  commitAll(repo, "test: fix drop the new test");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.equal(r.status, 1, gateOut(r));
  assert.match(out(r), /tests missing at head: packages\/x\/test\/value\.test\.mjs \(1 passing, 2 at the tests commit\)/);
});

test("tests-first cli: a backdated side-branch commit merged after the tests commit is still checked", () => {
  const { repo, base } = newRepo({ "packages/x/impl.mjs": "export const value = () => 1;\n" });
  put(repo, "packages/x/test/value.test.mjs", valueTest("value is 2", 2));
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  commitAll(repo, "feat: make it pass");
  git(repo, "checkout", "-q", "-b", "side", base);
  put(repo, "packages/x/fixtures/data.json", "{}\n");
  git(repo, "add", "-A");
  const old = "2001-01-01T00:00:00Z";
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "feat: side"], {
    cwd: repo,
    env: { ...cleanEnv, GIT_AUTHOR_DATE: old, GIT_COMMITTER_DATE: old },
  });
  git(repo, "checkout", "-q", "feature");
  git(repo, "merge", "-q", "--no-edit", "side");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.equal(r.status, 1, gateOut(r));
  assert.match(out(r), /later commit edits tests files but is not "test: fix \.\.\.": feat: side/);
});

test("tests-first cli: a TODO test the tests commit did not add does not fail the check at head", () => {
  const { repo, base } = newRepo({
    "packages/x/impl.mjs": "export const value = () => 1;\n",
    "packages/x/test/value.test.mjs": `import assert from "node:assert/strict";
import { test } from "node:test";
import { value } from "../impl.mjs";

test("later", { todo: true }, () => {
  assert.equal(value(), 99);
});
`,
  });
  const existing = readFileSync(join(repo, "packages/x/test/value.test.mjs"), "utf8");
  put(repo, "packages/x/test/value.test.mjs", `${existing}\ntest("value is 2", () => {\n  assert.equal(value(), 2);\n});\n`);
  commitAll(repo, "test: X expected behaviour");
  put(repo, "packages/x/impl.mjs", "export const value = () => 2;\n");
  commitAll(repo, "feat: make it pass");
  const r = runCli(repo, base, git(repo, "rev-parse", "HEAD"));
  assert.equal(r.status, 0, gateOut(r));
});

test("tests-first cli: an unresolvable base exits non-zero with a message", () => {
  const { repo } = newRepo({ "packages/x/impl.mjs": "export const value = () => 1;\n" });
  const r = runCli(repo, "0123456789abcdef0123456789abcdef01234567", "HEAD");
  assert.notEqual(r.status, 0, out(r));
  assert.match(r.stderr, /could not run the check/);
});

// ---- Dependabot dependency-only bump exemption ----

const BOT_NAME = "dependabot[bot]";
const BOT_EMAIL = "49699333+dependabot[bot]@users.noreply.github.com";

function botCommit(repo: string, message: string): void {
  git(repo, "add", "-A");
  execFileSync("git", ["-c", `user.name=${BOT_NAME}`, `-c`, `user.email=${BOT_EMAIL}`, "-c", "commit.gpgsign=false", "commit", "-q", "-m", message], {
    cwd: repo,
    env: cleanEnv,
    encoding: "utf8",
  });
}

function runDep(repo: string, base: string, head: string, author: string | undefined, preflight = true) {
  const env = { ...cleanEnv };
  if (author !== undefined) env.PR_AUTHOR = author;
  else delete env.PR_AUTHOR;
  const args = preflight ? [script, "--check-dependabot", base, head] : [script, base, head];
  return spawnSync(process.execPath, args, { cwd: repo, env, encoding: "utf8" });
}

const baseLock = (resolved = "https://registry.npmjs.org/vite/-/vite-6.4.5.tgz", hasInstallScript = false) =>
  JSON.stringify(
    {
      name: "edge-watchlist",
      lockfileVersion: 3,
      packages: {
        "": { workspaces: ["apps/*", "packages/*", "scripts"] },
        "apps/web": { devDependencies: { vite: "6.4.5" } },
        "node_modules/vite": {
          version: "6.4.5",
          resolved,
          integrity: "sha512-4enwjFfi4IwtEh0w+jPzpLVOFQiPHmmzPxcHXQOyEur47o6u0jE573DmGpjA+7irXoMLYRZD5ZaFUEneS3abPg==",
          ...(hasInstallScript ? { hasInstallScript: true } : {}),
        },
      },
    },
    null,
    2,
  );

function makeDepRepo(extra: Record<string, string> = {}) {
  return newRepo({
    "package.json": JSON.stringify({ name: "root", private: true, devDependencies: { "@types/node": "22.20.7" } }, null, 2),
    "package-lock.json": baseLock(),
    "apps/web/package.json": JSON.stringify(
      { name: "web", scripts: { test: "node --test" }, dependencies: { react: "18.3.1" }, devDependencies: { vite: "6.4.5" } },
      null,
      2,
    ),
    "scripts/package.json": JSON.stringify({ name: "scripts", dependencies: { yaml: "2.9.1" } }, null, 2),
    "packages/matcher/package.json": JSON.stringify({ name: "matcher", devDependencies: { "fast-check": "4.11.0" } }, null, 2),
    ...extra,
  });
}

test("dependabot exemption: allows manifest and lockfile version bumps across apps, scripts, packages, and root", () => {
  const { repo, base } = makeDepRepo();
  put(repo, "package.json", JSON.stringify({ name: "root", private: true, devDependencies: { "@types/node": "22.20.8" } }, null, 2));
  put(
    repo,
    "apps/web/package.json",
    JSON.stringify({ name: "web", scripts: { test: "node --test" }, dependencies: { react: "18.3.1" }, devDependencies: { vite: "6.4.6" } }, null, 2),
  );
  put(repo, "scripts/package.json", JSON.stringify({ name: "scripts", dependencies: { yaml: "2.9.2" } }, null, 2));
  put(repo, "packages/matcher/package.json", JSON.stringify({ name: "matcher", devDependencies: { "fast-check": "4.11.1" } }, null, 2));
  put(repo, "package-lock.json", baseLock("https://registry.npmjs.org/vite/-/vite-6.4.6.tgz"));
  botCommit(repo, "build(deps): bump dependencies");
  const head = git(repo, "rev-parse", "HEAD");

  for (const preflight of [true, false]) {
    const r = runDep(repo, base, head, BOT_NAME, preflight);
    assert.equal(r.status, 0, `preflight=${preflight}: ${out(r)}`);
    assert.match(r.stdout, /dependabot dependency-only bump/);
  }
});

test("dependabot exemption: rejects non-dependabot PR_AUTHOR and unset PR_AUTHOR", () => {
  const { repo, base } = makeDepRepo();
  put(
    repo,
    "apps/web/package.json",
    JSON.stringify({ name: "web", scripts: { test: "node --test" }, dependencies: { react: "18.3.1" }, devDependencies: { vite: "6.4.6" } }, null, 2),
  );
  botCommit(repo, "build(deps): bump vite");
  const head = git(repo, "rev-parse", "HEAD");

  for (const author of ["some-user", undefined, ""]) {
    const r = runDep(repo, base, head, author, true);
    assert.equal(r.status, 1, out(r));
    assert.match(out(r), /dependabot exemption rejected: PR_AUTHOR/);
  }
  const normal = runDep(repo, base, head, "some-user", false);
  assert.equal(normal.status, 1, out(normal));
  assert.match(out(normal), /no tests commit and no valid Tests-First trailer/);
});

test("dependabot exemption: rejects a human commit on a dependabot PR branch", () => {
  const { repo, base } = makeDepRepo();
  put(
    repo,
    "apps/web/package.json",
    JSON.stringify({ name: "web", scripts: { test: "node --test" }, dependencies: { react: "18.3.1" }, devDependencies: { vite: "6.4.6" } }, null, 2),
  );
  commitAll(repo, "chore: human bump");
  const r = runDep(repo, base, git(repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r.status, 1, out(r));
  assert.match(out(r), /dependabot exemption rejected: commit author/);
});

test("dependabot exemption: rejects disallowed paths, added files, and symlinks", () => {
  const mixed = makeDepRepo();
  put(mixed.repo, "apps/web/src/index.ts", "export const x = 1;\n");
  botCommit(mixed.repo, "build(deps): bump with code");
  const r1 = runDep(mixed.repo, mixed.base, git(mixed.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r1.status, 1, out(r1));
  assert.match(out(r1), /dependabot exemption rejected: disallowed path or status/);

  const added = makeDepRepo();
  put(added.repo, "apps/other/package.json", JSON.stringify({ name: "other" }, null, 2));
  botCommit(added.repo, "build(deps): add manifest");
  const r2 = runDep(added.repo, added.base, git(added.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r2.status, 1, out(r2));
  assert.match(out(r2), /dependabot exemption rejected: disallowed path or status/);

  const sym = makeDepRepo();
  const blob = git(sym.repo, "hash-object", "-w", "--stdin").trim();
  execFileSync("git", ["update-index", "--add", "--cacheinfo", "120000", blob, "apps/web/package.json"], {
    cwd: sym.repo,
    env: cleanEnv,
    encoding: "utf8",
  });
  execFileSync("git", ["-c", `user.name=${BOT_NAME}`, "-c", `user.email=${BOT_EMAIL}`, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "symlink"], {
    cwd: sym.repo,
    env: cleanEnv,
    encoding: "utf8",
  });
  const r3 = runDep(sym.repo, sym.base, git(sym.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r3.status, 1, out(r3));
  assert.match(out(r3), /dependabot exemption rejected: disallowed path or status/);
});

test("dependabot exemption: rejects edits to scripts, added dependency keys, duplicate keys, and non-registry specifiers", () => {
  const scriptsEdit = makeDepRepo();
  put(
    scriptsEdit.repo,
    "apps/web/package.json",
    JSON.stringify({ name: "web", scripts: { test: "true" }, dependencies: { react: "18.3.1" }, devDependencies: { vite: "6.4.5" } }, null, 2),
  );
  botCommit(scriptsEdit.repo, "build(deps): change scripts");
  const r1 = runDep(scriptsEdit.repo, scriptsEdit.base, git(scriptsEdit.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r1.status, 1, out(r1));
  assert.match(out(r1), /dependabot exemption rejected: non-dependency field changed/);

  const addedKey = makeDepRepo();
  put(
    addedKey.repo,
    "apps/web/package.json",
    JSON.stringify({ name: "web", scripts: { test: "node --test" }, dependencies: { react: "18.3.1", evil: "1.0.0" }, devDependencies: { vite: "6.4.5" } }, null, 2),
  );
  botCommit(addedKey.repo, "build(deps): add dep");
  const r2 = runDep(addedKey.repo, addedKey.base, git(addedKey.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r2.status, 1, out(r2));
  assert.match(out(r2), /dependabot exemption rejected: dependency keys changed/);

  const dup = makeDepRepo();
  put(
    dup.repo,
    "apps/web/package.json",
    `{"name":"web","scripts":{"test":"node --test"},"scripts":{"test":"true"},"dependencies":{"react":"18.3.1"},"devDependencies":{"vite":"6.4.6"}}`,
  );
  botCommit(dup.repo, "build(deps): duplicate key");
  const r3 = runDep(dup.repo, dup.base, git(dup.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r3.status, 1, out(r3));
  assert.match(out(r3), /dependabot exemption rejected: invalid JSON|duplicate key/);

  for (const badSpec of ["npm:evil@1.0.0", "https://example.com/v.tgz", "file:../evil", "git+https://example.com/repo.git", "*"]) {
    const specRepo = makeDepRepo();
    put(
      specRepo.repo,
      "apps/web/package.json",
      JSON.stringify({ name: "web", scripts: { test: "node --test" }, dependencies: { react: "18.3.1" }, devDependencies: { vite: badSpec } }, null, 2),
    );
    botCommit(specRepo.repo, `build(deps): bad spec ${badSpec}`);
    const r = runDep(specRepo.repo, specRepo.base, git(specRepo.repo, "rev-parse", "HEAD"), BOT_NAME, true);
    assert.equal(r.status, 1, `${badSpec}: ${out(r)}`);
    assert.match(out(r), /dependabot exemption rejected: invalid specifier/);
  }
});

test("dependabot exemption: rejects off-registry lockfile URLs and newly added install scripts", () => {
  const offReg = makeDepRepo();
  put(offReg.repo, "package-lock.json", baseLock("https://evil.example/vite-6.4.6.tgz"));
  botCommit(offReg.repo, "build(deps): off-registry lockfile");
  const r1 = runDep(offReg.repo, offReg.base, git(offReg.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r1.status, 1, out(r1));
  assert.match(out(r1), /dependabot exemption rejected: lockfile/);

  const hook = makeDepRepo();
  put(hook.repo, "package-lock.json", baseLock("https://registry.npmjs.org/vite/-/vite-6.4.6.tgz", true));
  botCommit(hook.repo, "build(deps): new install script");
  const r2 = runDep(hook.repo, hook.base, git(hook.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r2.status, 1, out(r2));
  assert.match(out(r2), /dependabot exemption rejected: lockfile/);
});

test("dependabot exemption: does not bypass an invalid Tests-First trailer", () => {
  const { repo, base } = makeDepRepo();
  put(
    repo,
    "apps/web/package.json",
    JSON.stringify({ name: "web", scripts: { test: "node --test" }, dependencies: { react: "18.3.1" }, devDependencies: { vite: "6.4.6" } }, null, 2),
  );
  botCommit(repo, "build(deps): bump vite\n\nTests-First: n/a ()");
  const r = runDep(repo, base, git(repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r.status, 1, out(r));
  assert.match(out(r), /invalid Tests-First trailer/);
});

test("dependabot exemption: rejects workspace/root lockfile tampering, missing resolved/integrity, new links, top-level lockfile edits, and deep nesting", () => {
  const wsTamper = makeDepRepo();
  const wsLock = JSON.parse(baseLock());
  wsLock.packages["apps/web"].scripts = { postinstall: "true" };
  put(wsTamper.repo, "package-lock.json", JSON.stringify(wsLock, null, 2));
  botCommit(wsTamper.repo, "build(deps): tamper workspace lock entry");
  const r1 = runDep(wsTamper.repo, wsTamper.base, git(wsTamper.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r1.status, 1, out(r1));
  assert.match(out(r1), /non-dependency field changed in lockfile workspace "apps\/web"/);

  const missingResolved = makeDepRepo();
  const mrLock = JSON.parse(baseLock());
  mrLock.packages["node_modules/extra"] = { version: "1.0.0", integrity: "sha512-AAAA" };
  put(missingResolved.repo, "package-lock.json", JSON.stringify(mrLock, null, 2));
  botCommit(missingResolved.repo, "build(deps): missing resolved");
  const r2 = runDep(missingResolved.repo, missingResolved.base, git(missingResolved.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r2.status, 1, out(r2));
  assert.match(out(r2), /lockfile off-registry or missing resolved URL/);

  const badIntegrity = makeDepRepo();
  const biLock = JSON.parse(baseLock());
  biLock.packages["node_modules/vite"].integrity = "sha512-";
  put(badIntegrity.repo, "package-lock.json", JSON.stringify(biLock, null, 2));
  botCommit(badIntegrity.repo, "build(deps): empty sha512");
  const r3 = runDep(badIntegrity.repo, badIntegrity.base, git(badIntegrity.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r3.status, 1, out(r3));
  assert.match(out(r3), /lockfile invalid or missing integrity hash/);

  const linkEntry = makeDepRepo();
  const leLock = JSON.parse(baseLock());
  leLock.packages["node_modules/evil"] = { resolved: "packages/evil", link: true };
  put(linkEntry.repo, "package-lock.json", JSON.stringify(leLock, null, 2));
  botCommit(linkEntry.repo, "build(deps): add link entry");
  const r4 = runDep(linkEntry.repo, linkEntry.base, git(linkEntry.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r4.status, 1, out(r4));
  assert.match(out(r4), /lockfile adds link entry/);

  const dotdot = makeDepRepo();
  const ddLock = JSON.parse(baseLock());
  ddLock.packages["apps/.."] = { version: "1.0.0" };
  put(dotdot.repo, "package-lock.json", JSON.stringify(ddLock, null, 2));
  botCommit(dotdot.repo, "build(deps): dotdot workspace key");
  const r5 = runDep(dotdot.repo, dotdot.base, git(dotdot.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r5.status, 1, out(r5));
  assert.match(out(r5), /lockfile off-registry or missing resolved URL/);

  const topLevel = makeDepRepo();
  const tlLock = JSON.parse(baseLock());
  tlLock.dependencies = { evil: { version: "1.0.0" } };
  put(topLevel.repo, "package-lock.json", JSON.stringify(tlLock, null, 2));
  botCommit(topLevel.repo, "build(deps): top-level lockfile field");
  const r6 = runDep(topLevel.repo, topLevel.base, git(topLevel.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r6.status, 1, out(r6));
  assert.match(out(r6), /lockfile top-level field changed/);

  const deep = makeDepRepo();
  put(deep.repo, "package-lock.json", `${"[".repeat(200)}${"]".repeat(200)}`);
  botCommit(deep.repo, "build(deps): deep json");
  const r7 = runDep(deep.repo, deep.base, git(deep.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r7.status, 1, out(r7));
  assert.match(out(r7), /JSON nesting exceeds/);

  const uniDup = makeDepRepo();
  put(
    uniDup.repo,
    "apps/web/package.json",
    `{"name":"web","\\u0073cripts":{"test":"node --test"},"scripts":{"test":"true"},"dependencies":{"react":"18.3.1"},"devDependencies":{"vite":"6.4.6"}}`,
  );
  botCommit(uniDup.repo, "build(deps): unicode dup key");
  const r8 = runDep(uniDup.repo, uniDup.base, git(uniDup.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r8.status, 1, out(r8));
  assert.match(out(r8), /duplicate key/);
});

test("dependabot exemption: rejects lockfileVersion change, mixed commits, and non-100644 mode changes", () => {
  const ver = makeDepRepo();
  const verLock = JSON.parse(baseLock());
  verLock.lockfileVersion = 2;
  put(ver.repo, "package-lock.json", JSON.stringify(verLock, null, 2));
  botCommit(ver.repo, "build(deps): lockfileVersion");
  const r1 = runDep(ver.repo, ver.base, git(ver.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r1.status, 1, out(r1));
  assert.match(out(r1), /lockfileVersion changed/);

  const mixed = makeDepRepo();
  put(
    mixed.repo,
    "apps/web/package.json",
    JSON.stringify({ name: "web", scripts: { test: "node --test" }, dependencies: { react: "18.3.1" }, devDependencies: { vite: "6.4.6" } }, null, 2),
  );
  botCommit(mixed.repo, "build(deps): bot commit");
  put(mixed.repo, "package.json", JSON.stringify({ name: "root", private: true, devDependencies: { "@types/node": "22.20.8" } }, null, 2));
  commitAll(mixed.repo, "chore: human commit");
  const r2 = runDep(mixed.repo, mixed.base, git(mixed.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r2.status, 1, out(r2));
  assert.match(out(r2), /commit author is not dependabot/);

  const chmodRepo = makeDepRepo();
  execFileSync("git", ["update-index", "--chmod=+x", "apps/web/package.json"], { cwd: chmodRepo.repo, env: cleanEnv, encoding: "utf8" });
  execFileSync("git", ["-c", `user.name=${BOT_NAME}`, "-c", `user.email=${BOT_EMAIL}`, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "chmod"], {
    cwd: chmodRepo.repo,
    env: cleanEnv,
    encoding: "utf8",
  });
  const r3 = runDep(chmodRepo.repo, chmodRepo.base, git(chmodRepo.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r3.status, 1, out(r3));
  assert.match(out(r3), /disallowed path or status/);

  const inBundle = makeDepRepo();
  const ibLock = JSON.parse(baseLock());
  ibLock.packages["node_modules/evil"] = { version: "1.0.0", inBundle: true, resolved: "https://evil.example/x.tgz" };
  put(inBundle.repo, "package-lock.json", JSON.stringify(ibLock, null, 2));
  botCommit(inBundle.repo, "build(deps): inBundle bypass");
  const r4 = runDep(inBundle.repo, inBundle.base, git(inBundle.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r4.status, 1, out(r4));
  assert.match(out(r4), /lockfile adds inBundle entry/);

  const rootTamper = makeDepRepo();
  const rtLock = JSON.parse(baseLock());
  rtLock.packages[""].scripts = { postinstall: "true" };
  put(rootTamper.repo, "package-lock.json", JSON.stringify(rtLock, null, 2));
  botCommit(rootTamper.repo, "build(deps): root lockfile scripts");
  const r5 = runDep(rootTamper.repo, rootTamper.base, git(rootTamper.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r5.status, 1, out(r5));
  assert.match(out(r5), /non-dependency field changed in lockfile workspace "<root>"/);

  const delWs = makeDepRepo();
  const dwLock = JSON.parse(baseLock());
  delete dwLock.packages["apps/web"];
  put(delWs.repo, "package-lock.json", JSON.stringify(dwLock, null, 2));
  botCommit(delWs.repo, "build(deps): delete workspace entry");
  const r6 = runDep(delWs.repo, delWs.base, git(delWs.repo, "rev-parse", "HEAD"), BOT_NAME, true);
  assert.equal(r6.status, 1, out(r6));
  assert.match(out(r6), /lockfile deletes workspace entry/);
});
