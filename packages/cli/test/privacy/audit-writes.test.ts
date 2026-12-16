// U4.11c: the namespace run's audit of each CLI run's writes (audit-writes.ts). Runs in the no-network step.
import { strict as assert } from "node:assert";
import { auditWriteProblems } from "./audit-writes.ts";

const line = (permission: string, value: string) => JSON.stringify({ v: 1, datetime: "2026-12-16T00:00:00Z", permission, value });
const DIRS = ["/home/u/.local/state/edge-watchlist", "/tmp/state"];

Deno.test("audit writes: a write inside the run's folders, and reads (with Linux's paired write check), env and net, pass", () => {
  const log = [
    line("write", "/home/u/.local/state/edge-watchlist/output/acme.json"),
    line("write", "/home/u/.local/state/edge-watchlist"),
    line("write", "/tmp/state/acme.json.bak"),
    line("read", "/etc/passwd"),
    line("write", "/etc/passwd"),
    line("read", "inventory.csv"),
    line("write", "inventory.csv"),
    line("env", "HOME"),
    line("net", "example.invalid:443"),
    "",
  ].join("\n");
  assert.deepEqual(auditWriteProblems(log, "/repo", DIRS), []);
});

Deno.test("audit writes: a write outside the run's folders, run, ffi and a broken line fail", () => {
  for (const [value, want] of [
    ["/dev/shm/leak.log", "/dev/shm/leak.log"],
    ["/home/u/.local/state/edge-watchlist/../../leak.log", "/home/u/.local/leak.log"],
    ["/home/u/.local/state/edge-watchlist-other/x", "/home/u/.local/state/edge-watchlist-other/x"],
    ["leak.log", "/repo/leak.log"],
    ["../leak.log", "/leak.log"],
    ["file:///var/tmp/leak.log", "/var/tmp/leak.log"],
  ]) {
    assert.deepEqual(auditWriteProblems(line("write", value), "/repo", DIRS), [`write outside the run's folders: ${want}`], value);
  }
  // A read logs `read` then `write` of the same path on Linux: that pair is a read. A write of the same
  // path after it, or a write after a read of another path, is still a write.
  const pairs = [
    line("read", "/repo/inventory.csv"),
    line("write", "/repo/inventory.csv"),
    line("write", "/repo/inventory.csv"),
    line("read", "/repo/a.csv"),
    line("write", "/repo/b.csv"),
    line("write", "/dev/shm/x"),
  ].join("\n");
  assert.deepEqual(auditWriteProblems(pairs, "/repo", DIRS), [
    "write outside the run's folders: /repo/inventory.csv",
    "write outside the run's folders: /repo/b.csv",
    "write outside the run's folders: /dev/shm/x",
  ]);
  assert.deepEqual(auditWriteProblems(line("run", "curl"), "/repo", DIRS), ["run curl"]);
  assert.deepEqual(auditWriteProblems(line("ffi", "/x.so"), "/repo", DIRS), ["ffi /x.so"]);
  assert.equal(auditWriteProblems("{not json", "/repo", DIRS).length, 1);
});
