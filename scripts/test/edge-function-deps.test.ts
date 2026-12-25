// The Edge Functions hold the service role key (D-58), so what they import is pinned: every npm: and jsr:
// specifier names one exact version, and the root deno.lock, which the weekly osv-scanner job reads, is
// committed and holds each of them with its integrity hash. CI runs Deno with --frozen and DENO_NO_PACKAGE_JSON=1:
// without that variable Deno 2.8.1 accepts a wrong npm hash and rewrites the file.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const read = (p: string) => readFileSync(join(root, p), "utf8");
const dir = "supabase/functions";
const all = readdirSync(join(root, dir), { recursive: true, encoding: "utf8" });
const files = all.filter((f) => /\.[cm]?[jt]sx?$/.test(f));
const specs = files.flatMap((f) => [...read(join(dir, f)).matchAll(/["'`]((?:npm|jsr):[^"'`]+)["'`]/g)].map((m) => ({ f, spec: m[1] })));

test("every npm: and jsr: import in supabase/functions names one exact version", () => {
  assert.ok(specs.length > 0, "the functions import at least one package");
  const loose = specs.filter(({ spec }) => !/^(npm|jsr):@?[^@]+@\d+\.\d+\.\d+$/.test(spec));
  assert.deepEqual(loose, []);
});

test("supabase/functions imports nothing by URL and has no import map or package.json that could add a package", () => {
  const byUrl = files.filter((f) => /(?:from|import)\s*\(?\s*["'`]https?:/.test(read(join(dir, f))));
  assert.deepEqual(byUrl, []);
  assert.deepEqual(all.filter((f) => /(^|[\\/])(deno\.jsonc?|import_map\.json|package\.json)$/.test(f)), []);
  const config = JSON.parse(read("deno.json")) as Record<string, unknown>;
  assert.deepEqual(["imports", "scopes", "importMap"].filter((k) => k in config), []);
});

test("the root deno.lock is tracked by git and holds each imported version with its integrity", () => {
  assert.ok(existsSync(join(root, "deno.lock")), "deno.lock exists");
  assert.equal(execFileSync("git", ["ls-files", "deno.lock"], { cwd: root, encoding: "utf8" }).trim(), "deno.lock");
  const lock = JSON.parse(read("deno.lock")) as Record<string, Record<string, { integrity?: string }>>;
  for (const { spec } of specs) {
    const [kind, name] = [spec.slice(0, 3), spec.slice(4)];
    assert.ok(lock[kind]?.[name]?.integrity, `${spec} is in deno.lock with an integrity hash`);
  }
});

test("CI checks and tests the functions against the frozen lockfile", () => {
  const runs = read(".github/workflows/ci.yml").split("\n").filter((l) => /\bdeno (check|test)\b.*\bsupabase\/functions\//.test(l));
  assert.equal(runs.length, 2);
  for (const run of runs) assert.match(run, /DENO_NO_PACKAGE_JSON=1 deno (check|test) --frozen /);
});
