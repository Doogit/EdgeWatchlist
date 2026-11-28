import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkMigrations } from "../check-migrations.ts";

const script = fileURLToPath(new URL("../check-migrations.ts", import.meta.url));
const base = { "0001_init.sql": "create table a();" };

test("migrations: unchanged set passes", () => {
  assert.deepEqual(checkMigrations(base, { ...base }), []);
});

test("migrations: new migration passes", () => {
  assert.deepEqual(checkMigrations(base, { ...base, "0002_x.sql": "select 1;" }), []);
});

test("migrations: edited applied migration fails", () => {
  assert.deepEqual(checkMigrations(base, { "0001_init.sql": "create table b();" }), ["modified: 0001_init.sql"]);
});

test("migrations: deleted migration fails", () => {
  assert.deepEqual(checkMigrations(base, {}), ["deleted: 0001_init.sql"]);
});

test("migrations: duplicate number fails", () => {
  const out = checkMigrations(base, { ...base, "0002_a.sql": "a", "0002_b.sql": "b" });
  assert.equal(out.length, 1);
  assert.ok(out[0].startsWith("duplicate number"), out[0]);
  assert.ok(out[0].includes("0002_a.sql") && out[0].includes("0002_b.sql"), out[0]);
});

test("migrations: bad file name fails", () => {
  assert.deepEqual(checkMigrations(base, { ...base, "2_Bad Name.sql": "x" }), ["bad name: 2_Bad Name.sql"]);
});

test("migrations: missing base checks head only", () => {
  assert.deepEqual(checkMigrations(null, { "0001_init.sql": "x" }), []);
  const out = checkMigrations(null, { "0002_a.sql": "a", "0002_b.sql": "b" });
  assert.equal(out.length, 1);
  assert.ok(out[0].startsWith("duplicate number"), out[0]);
});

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
  });

test("migrations cli: edited file exits 1", () => {
  const repo = mkdtempSync(join(tmpdir(), "u02b-"));
  dirs.push(repo);
  git(repo, "init", "-q", "-b", "main");
  mkdirSync(join(repo, "supabase", "migrations"), { recursive: true });
  const f = join(repo, "supabase", "migrations", "0001_init.sql");
  writeFileSync(f, "create table a();\n");
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", "base");
  git(repo, "checkout", "-q", "-b", "feature");
  writeFileSync(f, "create table b();\n");
  git(repo, "commit", "-q", "-am", "edit applied migration");

  const r = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script, "main"], { cwd: repo, encoding: "utf8" });
  assert.equal(r.status, 1, `stdout=${r.stdout} stderr=${r.stderr}`);
  assert.match(r.stdout + r.stderr, /modified: 0001_init\.sql/);
});
