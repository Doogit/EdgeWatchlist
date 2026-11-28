// Checks that applied migrations are never edited, deleted or misnamed.
//
// Rules, per file in supabase/migrations/:
//   - a file present at base must exist at head (`deleted: <name>`)
//   - a file present at base must be unchanged at head (`modified: <name>`)
//   - no two head files share a numeric prefix (`duplicate number <n>: <a>, <b>`)
//   - every head .sql file matches ^\d+_[a-z0-9_]+\.sql$ (`bad name: <name>`)
// If the base is unresolvable, only the head checks run.
//
// Usage: tsx scripts/check-migrations.ts [<base-ref>]   (default origin/main) (DEMO ONLY edit)
// Exit 0 = pass, 1 = violations, 2 = a git error other than "base missing".
import { execFileSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const DIR = "supabase/migrations/";

export function checkMigrations(base: Record<string, string> | null, head: Record<string, string>): string[] {
  const out: string[] = [];
  if (base) {
    for (const [name, value] of Object.entries(base)) {
      if (!(name in head)) out.push(`deleted: ${name}`);
      else if (head[name] !== value) out.push(`modified: ${name}`);
    }
  }
  const byNumber = new Map<number, string[]>();
  for (const name of Object.keys(head)) {
    if (!name.endsWith(".sql")) continue;
    const m = /^(\d+)_/.exec(name);
    if (!m) continue;
    const n = Number(m[1]);
    byNumber.set(n, [...(byNumber.get(n) ?? []), name]);
  }
  for (const [n, names] of byNumber) {
    if (names.length > 1) out.push(`duplicate number ${n}: ${names.join(", ")}`);
  }
  for (const name of Object.keys(head)) {
    if (name.endsWith(".sql") && !/^\d+_[a-z0-9_]+\.sql$/.test(name)) out.push(`bad name: ${name}`);
  }
  return out;
}

// Git exports GIT_DIR and friends to hooks; inherited, they override the cwd repo.
const childEnv = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));

function git(...args: string[]): string {
  return execFileSync("git", args, { env: childEnv, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024 });
}

// Maps file name to blob id for the direct children of supabase/migrations/ at a ref.
function readTree(ref: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const entry of git("ls-tree", "-z", ref, DIR).split("\0")) {
    if (!entry) continue;
    const tab = entry.indexOf("\t");
    const [, type, sha] = entry.slice(0, tab).split(" ");
    if (type !== "blob") continue;
    out[entry.slice(tab + 1).slice(DIR.length)] = sha;
  }
  return out;
}

function main(): void {
  const ref = process.argv[2] ?? "origin/main";
  let base: Record<string, string> | null = null;
  let head: Record<string, string>;
  try {
    let resolvable = true;
    try {
      git("rev-parse", "--verify", "--quiet", `${ref}^{commit}`);
    } catch (e) {
      // rev-parse --verify --quiet exits 1 with no output when the ref does not exist.
      if ((e as { status?: number }).status === 1) resolvable = false;
      else throw e;
    }
    if (resolvable) base = readTree(ref);
    else console.log(`notice: base ref "${ref}" not found; running head checks only`);
    head = readTree("HEAD");
  } catch (e) {
    console.error(`check-migrations: git failed: ${(e as Error).message}`);
    process.exit(2);
  }
  const violations = checkMigrations(base, head);
  for (const v of violations) console.log(`check-migrations: ${v}`);
  if (violations.length > 0) process.exit(1);
  console.log("check-migrations: ok");
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main();
}
