// U4.11c: reads Deno's permission audit log of one CLI run in the namespace run (no-network-run.sh) and
// lists every write the CLI attempted outside the folders the run may write, granted or denied, and
// every `ffi` check (a denied `run` writes no audit line; the run grants none). Deno logs each check at
// the op, whatever API made it (a member bound at load time, node:fs), so the canary test's in-process
// spies cannot be got past here.
// Usage: deno run --cached-only --allow-read=<log> audit-writes.ts <log> <dir>[,<dir>...]
import { posix } from "node:path";

// Deno logs a path as the program gave it, and resolves a relative one against the cwd at the call
// (which a chdir moves), reads a string starting `file:` as a relative path, and on Linux takes `\` as
// a file-name byte. In the namespace run every path the CLI is given is absolute, so any other value
// is reported as logged, never resolved (review r1 S1).
const absolute = (value: string) => value.startsWith("/") && !value.includes("\\");

// Deno 2.8.1 (any OS) logs a `write` check of the same path right after each `read` check (a read,
// stat, readDir or chdir logs both; a write, mkdir or rename logs `write` alone; a dynamic import logs
// `read` alone). So a `write` line straight after a `read` line of the same absolute value is that
// read, and is skipped; any other `write` line is a write.
export function auditWriteProblems(log: string, writeDirs: readonly string[]): string[] {
  const dirs = writeDirs.map((d) => posix.resolve(d));
  const out: string[] = [];
  let lastRead: string | null = null;
  for (const line of log.split("\n")) {
    if (line.trim() === "") continue;
    let e: unknown;
    try {
      e = JSON.parse(line);
    } catch {
      e = null;
    }
    // Deno writes an object with a string `permission` on each line; anything else is not passed over.
    if (typeof e !== "object" || e === null || typeof (e as { permission?: unknown }).permission !== "string") {
      out.push(`not a JSON line: ${line}`);
      lastRead = null;
      continue;
    }
    const perm = (e as { permission: string }).permission;
    const value = String((e as { value?: unknown }).value);
    const readBefore = lastRead;
    lastRead = perm === "read" && absolute(value) ? value : null;
    if (perm === "run" || perm === "ffi") out.push(`${perm} ${value}`);
    if (perm !== "write" || readBefore === value) continue;
    if (!absolute(value)) {
      out.push(`write of a path that is not absolute or holds a backslash: ${value}`);
      continue;
    }
    const p = posix.resolve(value);
    if (!dirs.some((d) => p === d || p.startsWith(`${d}/`))) out.push(`write outside the run's folders: ${p}`);
  }
  return out;
}

if (import.meta.main) {
  const [log, dirs] = Deno.args;
  const problems = auditWriteProblems(Deno.readTextFileSync(log), dirs.split(","));
  for (const p of problems) console.error(p);
  Deno.exit(problems.length === 0 ? 0 : 1);
}
