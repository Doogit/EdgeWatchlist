import { strict as assert } from "node:assert";
import { run } from "../src/main.ts";
import { CLI_VERSION } from "../src/version.ts";

// Capture console output. No args prints usage and returns 1 (a missing command is a usage error).
async function capture(args: string[]): Promise<{ code: number; out: string; err: string }> {
  const o = console.log;
  const e = console.error;
  let out = "";
  let err = "";
  console.log = (...a: unknown[]) => {
    out += `${a.join(" ")}\n`;
  };
  console.error = (...a: unknown[]) => {
    err += `${a.join(" ")}\n`;
  };
  try {
    const code = await run(args);
    return { code, out, err };
  } finally {
    console.log = o;
    console.error = e;
  }
}

const commands = ["sync", "check", "ack", "safe-versions"];

Deno.test("--help prints usage listing the four commands and returns 0", async () => {
  const r = await capture(["--help"]);
  assert.equal(r.code, 0);
  for (const c of commands) assert.ok(r.out.includes(c), c);
});

Deno.test("--version prints the CLI version and returns 0 (U4.9b)", async () => {
  const r = await capture(["--version"]);
  assert.equal(r.code, 0);
  assert.equal(r.out, `edge-watchlist ${CLI_VERSION}\n`);
  assert.equal(r.err, "");
});

Deno.test("nit: --help shows check's --inventory and --strict options", async () => {
  const r = await capture(["--help"]);
  assert.ok(r.out.includes("check --inventory <file.csv> [--strict]"), r.out);
  assert.ok(/--strict\s+\S/.test(r.out), "--strict is explained");
});

Deno.test("no args prints usage and returns 1", async () => {
  const r = await capture([]);
  assert.equal(r.code, 1);
  for (const c of commands) assert.ok((r.out + r.err).includes(c), c);
});

Deno.test("unknown command returns 1 with usage on stderr", async () => {
  const r = await capture(["bogus"]);
  assert.equal(r.code, 1);
  for (const c of commands) assert.ok(r.err.includes(c), c);
});

// ack is built (U4.6; test/ack.test.ts). Without arguments it stops before reading any file.
Deno.test("command ack dispatches to its file (no arguments: usage, 1)", async () => {
  const r = await capture(["ack"]);
  assert.equal(r.code, 1);
  assert.ok(r.err.includes("ack: usage: ack <client> <device> <cve>"), r.err);
});

// check is built (U4.5; test/check.test.ts). Without --inventory it stops before reading any file.
Deno.test("command check dispatches to its file (no inventory: usage, 1)", async () => {
  const r = await capture(["check"]);
  assert.equal(r.code, 1);
  assert.ok(r.err.includes("check: usage: check --inventory <file.csv>"), r.err);
});

// sync is built (U4.3; test/sync.test.ts). An argument stops it before any file or network access.
Deno.test("command sync dispatches to its file (an argument is refused, 2)", async () => {
  const r = await capture(["sync", "extra"]);
  assert.equal(r.code, 2);
  assert.ok(r.err.includes("sync: takes no arguments"), r.err);
});

// safe-versions is built (U4.8; test/safe-versions.test.ts). An argument stops it before any file access.
Deno.test("command safe-versions dispatches to its file (an argument is refused, 2)", async () => {
  const r = await capture(["safe-versions", "extra"]);
  assert.equal(r.code, 2);
  assert.ok(r.err.includes("safe-versions: takes no arguments"), r.err);
});

// Seam (review r3 S1/S2): run(argv, deps?) where deps = { commands?, env?, home? }.
//  - commands replaces the command map, so a stub can record what it receives: (args, dirs).
//  - env and home feed resolveDirs, so the expected dirs are deterministic.
// run() must call resolveDirs({ os, env, home, stateDir }) and pass the result to the command as the 2nd argument.
// The cast keeps these files compiling against a run() that does not take deps yet, so the tests fail by assertion.
type Dirs = { data: string; state: string; config: string };
type Cmd = (args: string[], dirs: Dirs) => Promise<number>;
type Deps = { commands?: Record<string, Cmd>; env?: Record<string, string | undefined>; home?: string };
const runWith = run as unknown as (args: string[], deps?: Deps) => Promise<number>;

const isWin = Deno.build.os === "windows";
const home = isWin ? "C:\\Users\\a" : "/home/a";
const env = isWin ? { LOCALAPPDATA: "C:\\Users\\a\\AppData\\Local" } : {};
const abs = isWin ? "C:\\ew-state" : "/srv/ew-state";
const defaultDirs: Dirs = isWin
  ? {
      data: "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\data",
      state: "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\state",
      config: "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\config",
    }
  : {
      data: "/home/a/.local/share/edge-watchlist",
      state: "/home/a/.local/state/edge-watchlist",
      config: "/home/a/.config/edge-watchlist",
    };

function stub(code: number) {
  const calls: { args: string[]; dirs: Dirs }[] = [];
  const fn: Cmd = (args, dirs) => {
    calls.push({ args, dirs });
    return Promise.resolve(code);
  };
  return { calls, fn };
}

async function runStubbed(args: string[], names: string[], code = 7) {
  const stubs = Object.fromEntries(names.map((n) => [n, stub(code)]));
  const commands = Object.fromEntries(names.map((n) => [n, stubs[n].fn]));
  const r = await capture2(() => runWith(args, { commands, env, home }));
  return { ...r, stubs };
}

async function capture2(f: () => Promise<number>): Promise<{ code: number; out: string; err: string }> {
  const o = console.log;
  const e = console.error;
  let out = "";
  let err = "";
  console.log = (...a: unknown[]) => {
    out += `${a.join(" ")}\n`;
  };
  console.error = (...a: unknown[]) => {
    err += `${a.join(" ")}\n`;
  };
  try {
    return { code: await f(), out, err };
  } finally {
    console.log = o;
    console.error = e;
  }
}

Deno.test("S1: --state-dir reaches the command as dirs.state; data and config are unchanged", async () => {
  const r = await runStubbed(["--state-dir", abs, "sync"], ["sync"]);
  assert.equal(r.code, 7);
  const calls = r.stubs.sync.calls;
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].args, []);
  assert.equal(calls[0].dirs.state, abs);
  assert.equal(calls[0].dirs.data, defaultDirs.data);
  assert.equal(calls[0].dirs.config, defaultDirs.config);
});

Deno.test("S1: without --state-dir the command gets the default dirs", async () => {
  const r = await runStubbed(["sync"], ["sync"]);
  assert.equal(r.code, 7);
  assert.deepEqual(r.stubs.sync.calls[0].dirs, defaultDirs);
});

Deno.test("S2: global options after the command name belong to the command", async () => {
  const r = await runStubbed(["ack", "--state-dir", "rel"], ["ack"]);
  assert.equal(r.code, 7);
  assert.deepEqual(r.stubs.ack.calls[0].args, ["--state-dir", "rel"]);
  assert.equal(r.stubs.ack.calls[0].dirs.state, defaultDirs.state);
});

Deno.test("S2: ack --help reaches ack, not the global usage", async () => {
  const r = await runStubbed(["ack", "--help"], ["ack"]);
  assert.equal(r.code, 7);
  assert.deepEqual(r.stubs.ack.calls[0].args, ["--help"]);
  assert.equal(r.out, "");
});

Deno.test("S2: --state-dir=<abs> before the command is supported", async () => {
  const r = await runStubbed([`--state-dir=${abs}`, "sync"], ["sync"]);
  assert.equal(r.code, 7);
  assert.equal(r.stubs.sync.calls[0].dirs.state, abs);
  assert.ok(!r.err.includes("Unknown command"));
});

Deno.test("S2: a global option's own errors stay on the global side", async () => {
  const r = await runStubbed(["--state-dir"], ["sync"]);
  assert.equal(r.code, 1);
  assert.ok(r.err.includes("absolute"));
  assert.equal(r.stubs.sync.calls.length, 0);
});

Deno.test("--state-dir with a relative value returns 1", async () => {
  const r = await capture(["--state-dir", "rel", "sync"]);
  assert.equal(r.code, 1);
  assert.ok(r.err.includes("absolute"));
});

Deno.test("nit: an unknown command token is clipped and control characters are escaped on stderr", async () => {
  const r = await runStubbed([`${"x".repeat(500)}\u001b[31m`], ["sync"]);
  assert.equal(r.code, 1);
  assert.ok(!r.err.includes("\u001b"));
  assert.ok(!r.err.includes("x".repeat(41)), "token not clipped to 40");
  assert.ok(r.err.includes(`${"x".repeat(40)}...`));
  const o = await runStubbed([`${"a".repeat(39)}\u202E`], ["sync"]);
  assert.ok(!o.err.includes("\u202E"));
  const s = await runStubbed(["a".repeat(39) + "\u{1F600}".repeat(3)], ["sync"]);
  assert.ok(s.err.includes(`${"a".repeat(39)}\u{1F600}...`), "clipped on a code point, not mid-surrogate");
  assert.ok(!/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s.err), "no lone surrogate");
  const l = await runStubbed(["a\u2028b\u2029c"], ["sync"]);
  assert.ok(!l.err.includes("\u2028") && !l.err.includes("\u2029"));
  const g = await runStubbed(["a\uD800b"], ["sync"]);
  assert.equal(g.code, 1);
  assert.ok(g.err.includes("Unknown command: a?b"), "lone surrogate masked to ?");
  assert.ok(!g.err.includes("\uD800"));
});

// U7.3i: on Windows, check and ack print one warning when --state-dir is outside the user profile. The path
// cases are in dirs.test.ts. `os` is injected so these run on every OS; the folders named here do not exist.
const profileWarning =
  "warning: --state-dir is outside your Windows user profile; other accounts on this computer may be able to read or change it, and the CLI does not check\n";
const winEnv = { USERPROFILE: "C:\\Users\\me", LOCALAPPDATA: "C:\\Users\\me\\AppData\\Local" };

async function runOs(os: "windows" | "darwin" | "linux", args: string[], env: Record<string, string | undefined>, home: string) {
  const calls: { args: string[]; dirs: Dirs }[] = [];
  const fn: Cmd = (a, dirs) => {
    calls.push({ args: a, dirs });
    return Promise.resolve(7);
  };
  const commands = Object.fromEntries(["sync", "check", "ack", "safe-versions"].map((n) => [n, fn]));
  const deps = { os, commands, env, home };
  const r = await capture2(() => runWith(args, deps));
  return { ...r, calls };
}

Deno.test("U7.3i: check and ack on Windows warn once about a --state-dir outside the profile; exit code unchanged", async () => {
  for (const name of ["check", "ack"]) {
    for (const flag of [["--state-dir", "D:\\ew-state"], ["--state-dir=D:\\ew-state"]]) {
      const r = await runOs("windows", [...flag, name, "x"], winEnv, "C:\\Users\\me");
      assert.equal(r.err, profileWarning, name);
      assert.equal(r.out, "", name);
      assert.equal(r.code, 7, name);
      assert.equal(r.calls.length, 1, name);
      assert.deepEqual(r.calls[0].args, ["x"], name);
      assert.equal(r.calls[0].dirs.state, "D:\\ew-state", name);
    }
  }
});

Deno.test("U7.3i: sync and safe-versions on Windows do not warn", async () => {
  for (const name of ["sync", "safe-versions"]) {
    const r = await runOs("windows", ["--state-dir", "D:\\ew-state", name], winEnv, "C:\\Users\\me");
    assert.equal(r.err, "", name);
    assert.equal(r.code, 7, name);
  }
});

Deno.test("U7.3i: no warning for the default folder or a --state-dir inside the profile", async () => {
  for (const name of ["check", "ack"]) {
    // A redirected LOCALAPPDATA outside the profile is silent: the default folder is not checked.
    for (const env of [winEnv, { ...winEnv, LOCALAPPDATA: "D:\\redirected" }]) {
      const d = await runOs("windows", [name], env, "C:\\Users\\me");
      assert.equal(d.err, "", name);
      assert.equal(d.code, 7, name);
    }
    const i = await runOs("windows", ["--state-dir", "C:\\Users\\me\\ew-state", name], winEnv, "C:\\Users\\me");
    assert.equal(i.err, "", name);
    assert.equal(i.code, 7, name);
  }
});

Deno.test("U7.3i: the profile is USERPROFILE, never HOME; a missing USERPROFILE warns", async () => {
  const home = "D:\\home";
  const env = { ...winEnv, HOME: home };
  assert.equal((await runOs("windows", ["--state-dir", "D:\\home\\s", "check"], env, home)).err, profileWarning);
  assert.equal((await runOs("windows", ["--state-dir", "C:\\Users\\me\\s", "check"], env, home)).err, "");
  const none = await runOs("windows", ["--state-dir", "D:\\home\\s", "check"], { ...env, USERPROFILE: undefined }, home);
  assert.equal(none.err, profileWarning);
  assert.equal(none.code, 7);
});

Deno.test("U7.3i: macOS and Linux are unchanged", async () => {
  for (const os of ["darwin", "linux"] as const) {
    for (const name of ["check", "ack"]) {
      const r = await runOs(os, ["--state-dir", "/srv/ew-state", name], {}, "/home/a");
      assert.equal(r.err, "", `${os} ${name}`);
      assert.equal(r.code, 7, `${os} ${name}`);
      assert.equal(r.calls[0].dirs.state, "/srv/ew-state");
    }
  }
});
