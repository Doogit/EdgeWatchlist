// U4.11c: reads Deno's permission audit log of one CLI run in the namespace run (no-network-run.sh) and
// lists every write the CLI attempted outside the folders the run may write, granted or denied, and
// every `run` or `ffi` check. Deno logs each check at the op, whatever API made it (a member bound at
// load time, node:fs), so the canary test's in-process spies cannot be got past here.
// Usage: deno run --cached-only --allow-read=<log> audit-writes.ts <log> <cwd> <dir>[,<dir>...]
import { posix } from "node:path";

// A path as Deno logged it (as given: relative paths against cwd), absolute with `.` and `..` resolved.
function resolved(value: string, cwd: string): string {
  const p = value.startsWith("file:") ? decodeURIComponent(new URL(value).pathname) : value;
  return posix.resolve(cwd, p.replaceAll("\\", "/"));
}

// On Linux, Deno 2.8 logs a `write` check of the same path right after each `read` check (a read,
// stat or readDir logs both; a write, mkdir or rename logs `write` alone; seen in the namespace run).
// So a `write` line straight after a `read` line of the same value is that read, and is skipped; any
// other `write` line is a write.
export function auditWriteProblems(log: string, cwd: string, writeDirs: readonly string[]): string[] {
  const dirs = writeDirs.map((d) => posix.resolve(d));
  const out: string[] = [];
  let lastRead: string | null = null;
  for (const line of log.split("\n")) {
    if (line.trim() === "") continue;
    let e: { permission?: unknown; value?: unknown };
    try {
      e = JSON.parse(line);
    } catch {
      out.push(`not a JSON line: ${line}`);
      lastRead = null;
      continue;
    }
    const perm = String(e.permission);
    const readBefore = lastRead;
    lastRead = perm === "read" ? String(e.value) : null;
    if (perm === "run" || perm === "ffi") out.push(`${perm} ${String(e.value)}`);
    if (perm !== "write" || readBefore === String(e.value)) continue;
    const p = resolved(String(e.value), cwd);
    if (!dirs.some((d) => p === d || p.startsWith(`${d}/`))) out.push(`write outside the run's folders: ${p}`);
  }
  return out;
}

if (import.meta.main) {
  const [log, cwd, dirs] = Deno.args;
  const problems = auditWriteProblems(Deno.readTextFileSync(log), cwd, dirs.split(","));
  for (const p of problems) console.error(p);
  Deno.exit(problems.length === 0 ? 0 : 1);
}
