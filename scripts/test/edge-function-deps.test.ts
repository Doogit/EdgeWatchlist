// The Edge Functions hold the service role key (D-58), so what they import is pinned: every npm: and jsr:
// specifier names one exact version, and the root deno.lock, which the weekly osv-scanner job reads, is
// committed and holds each of them with its integrity hash. Deno checks what it fetches against that file. CI does
// not use --frozen: Deno also records the npm workspaces' package.json there, so every npm bump would fail it.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const read = (p: string) => readFileSync(join(root, p), "utf8");
const dir = "supabase/functions";
const files = readdirSync(join(root, dir), { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
const specs = files.flatMap((f) => [...read(join(dir, f)).matchAll(/["']((?:npm|jsr):[^"']+)["']/g)].map((m) => ({ f, spec: m[1] })));

test("every npm: and jsr: import in supabase/functions names one exact version", () => {
  assert.ok(specs.length > 0, "the functions import at least one package");
  const loose = specs.filter(({ spec }) => !/^(npm|jsr):@?[^@]+@\d+\.\d+\.\d+$/.test(spec));
  assert.deepEqual(loose, []);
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
