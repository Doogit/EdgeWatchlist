// U4.11c: the namespace run's audit of each CLI run's writes (audit-writes.ts). Runs in the no-network step.
import { strict as assert } from "node:assert";
import { auditWriteProblems } from "./audit-writes.ts";

const line = (permission: string, value: string) => JSON.stringify({ v: 1, datetime: "2026-12-16T00:00:00Z", permission, value });
const DIRS = ["/home/u/.local/state/edge-watchlist", "/tmp/state"];

Deno.test("audit writes: a write inside the run's folders, and reads (with their paired write check), env and net, pass", () => {
  const log = [
    line("write", "/home/u/.local/state/edge-watchlist/output/acme.json"),
    line("write", "/home/u/.local/state/edge-watchlist"),
    line("write", "/tmp/state/acme.json.bak"),
    line("read", "/etc/passwd"),
    line("write", "/etc/passwd"),
    line("env", "HOME"),
    line("net", "example.invalid:443"),
    "",
  ].join("\n");
  assert.deepEqual(auditWriteProblems(log, DIRS), []);
});

Deno.test("audit writes: a write outside the run's folders, run, ffi and a broken line fail", () => {
  for (const [value, want] of [
    ["/dev/shm/leak.log", "/dev/shm/leak.log"],
    ["/home/u/.local/state/edge-watchlist/../../leak.log", "/home/u/.local/leak.log"],
    ["/home/u/.local/state/edge-watchlist-other/x", "/home/u/.local/state/edge-watchlist-other/x"],
  ]) {
    assert.deepEqual(auditWriteProblems(line("write", value), DIRS), [`write outside the run's folders: ${want}`], value);
  }
  // A read logs `read` then `write` of the same path: that pair is a read. A write of the same path
  // after it, or a write after a read of another path, is still a write.
  const pairs = [
    line("read", "/repo/inventory.csv"),
    line("write", "/repo/inventory.csv"),
    line("write", "/repo/inventory.csv"),
    line("read", "/repo/a.csv"),
    line("write", "/repo/b.csv"),
    line("write", "/dev/shm/x"),
  ].join("\n");
  assert.deepEqual(auditWriteProblems(pairs, DIRS), [
    "write outside the run's folders: /repo/inventory.csv",
    "write outside the run's folders: /repo/b.csv",
    "write outside the run's folders: /dev/shm/x",
  ]);
  assert.deepEqual(auditWriteProblems(line("run", "curl"), DIRS), ["run curl"]);
  assert.deepEqual(auditWriteProblems(line("ffi", "/x.so"), DIRS), ["ffi /x.so"]);
  assert.equal(auditWriteProblems("{not json", DIRS).length, 1);
});

// Review r1 S1: Deno logs a write's path as the program gave it and resolves a relative one against
// the cwd at the call (which a chdir moves), takes a string starting `file:` as a relative path, and
// on Linux reads `\` as a file-name byte. In the namespace run every path the CLI is given is
// absolute, so a write of any other value is reported as logged, never resolved.
Deno.test("audit writes: a write of a path that is not absolute, or holds a backslash, fails as logged", () => {
  const notAbsolute = (v: string) => `write of a path that is not absolute or holds a backslash: ${v}`;
  for (const value of [
    "leak.log",
    "../leak.log",
    "file:///home/u/.local/state/edge-watchlist/leak",
    "/dev/shm/x\\..\\..\\..\\home\\u\\.local\\state\\edge-watchlist\\leak",
    "<TMP>",
  ]) {
    assert.deepEqual(auditWriteProblems(line("write", value), DIRS), [notAbsolute(value)], value);
  }
  // A chdir logs a read and write pair of its absolute target (skipped); a relative write after it
  // resolves against the new cwd, which the log does not show.
  const chdir = [line("read", "/usr/share/doc/bash"), line("write", "/usr/share/doc/bash"), line("write", "../../../.local/state/edge-watchlist/leak")];
  assert.deepEqual(auditWriteProblems(chdir.join("\n"), DIRS), [notAbsolute("../../../.local/state/edge-watchlist/leak")]);
  // A dynamic import logs `read` alone; the pair skip applies to absolute values only, so a write
  // of the same non-absolute value right after it is still reported.
  const imported = [line("read", "file:///dev/shm/x"), line("write", "file:///dev/shm/x")];
  assert.deepEqual(auditWriteProblems(imported.join("\n"), DIRS), [notAbsolute("file:///dev/shm/x")]);
  // A read and write pair of the same non-absolute value is reported too.
  assert.deepEqual(auditWriteProblems([line("read", "inventory.csv"), line("write", "inventory.csv")].join("\n"), DIRS), [notAbsolute("inventory.csv")]);
});

// Review r1 N4: Deno writes neither, but a line that is not an object with a string `permission`
// is not passed over.
Deno.test("audit writes: a JSON line that is not an object with a string permission fails", () => {
  for (const text of ["null", "1", '"write"', "[]", '{"value":"/dev/shm/x"}', '{"permission":1,"value":"/dev/shm/x"}']) {
    assert.deepEqual(auditWriteProblems(text, DIRS), [`not a JSON line: ${text}`], text);
  }
});
