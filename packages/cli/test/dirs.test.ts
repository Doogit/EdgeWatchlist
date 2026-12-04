import { strict as assert } from "node:assert";
import { checkPerms, ensureDir, resolveDirs, writePrivateFile } from "../src/dirs.ts";

const unix = Deno.build.os === "windows";

Deno.test("resolveDirs windows: under LOCALAPPDATA\\EdgeWatchlist", () => {
  const d = resolveDirs({ os: "windows", env: { LOCALAPPDATA: "C:\\Users\\a\\AppData\\Local" }, home: "C:\\Users\\a" });
  assert.equal(d.data, "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\data");
  assert.equal(d.state, "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\state");
  assert.equal(d.config, "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\config");
});

Deno.test("resolveDirs windows: LOCALAPPDATA unset is an error, no fallback", () => {
  assert.throws(() => resolveDirs({ os: "windows", env: {}, home: "C:\\Users\\a" }), /LOCALAPPDATA/);
});

Deno.test("resolveDirs darwin: ~/Library/Application Support/EdgeWatchlist", () => {
  const d = resolveDirs({ os: "darwin", env: {}, home: "/Users/a" });
  assert.equal(d.data, "/Users/a/Library/Application Support/EdgeWatchlist/data");
  assert.equal(d.state, "/Users/a/Library/Application Support/EdgeWatchlist/state");
  assert.equal(d.config, "/Users/a/Library/Application Support/EdgeWatchlist/config");
});

Deno.test("resolveDirs linux: XDG variables when absolute", () => {
  const d = resolveDirs({
    os: "linux",
    env: { XDG_DATA_HOME: "/x/data", XDG_STATE_HOME: "/x/state", XDG_CONFIG_HOME: "/x/config" },
    home: "/home/a",
  });
  assert.equal(d.data, "/x/data/edge-watchlist");
  assert.equal(d.state, "/x/state/edge-watchlist");
  assert.equal(d.config, "/x/config/edge-watchlist");
});

Deno.test("resolveDirs linux: XDG defaults when unset", () => {
  const d = resolveDirs({ os: "linux", env: {}, home: "/home/a" });
  assert.equal(d.data, "/home/a/.local/share/edge-watchlist");
  assert.equal(d.state, "/home/a/.local/state/edge-watchlist");
  assert.equal(d.config, "/home/a/.config/edge-watchlist");
});

Deno.test("resolveDirs linux: relative XDG values are ignored", () => {
  const d = resolveDirs({
    os: "linux",
    env: { XDG_DATA_HOME: "rel/data", XDG_STATE_HOME: "", XDG_CONFIG_HOME: "./c" },
    home: "/home/a",
  });
  assert.equal(d.data, "/home/a/.local/share/edge-watchlist");
  assert.equal(d.state, "/home/a/.local/state/edge-watchlist");
  assert.equal(d.config, "/home/a/.config/edge-watchlist");
});

Deno.test("resolveDirs: --state-dir overrides only the state dir", () => {
  const d = resolveDirs({ os: "linux", env: {}, home: "/home/a", stateDir: "/srv/ew-state" });
  assert.equal(d.state, "/srv/ew-state");
  assert.equal(d.data, "/home/a/.local/share/edge-watchlist");
  assert.equal(d.config, "/home/a/.config/edge-watchlist");
});

Deno.test("resolveDirs: relative --state-dir is an error", () => {
  assert.throws(() => resolveDirs({ os: "linux", env: {}, home: "/home/a", stateDir: "state" }), /absolute/);
});

Deno.test("resolveDirs: never a path next to the binary", () => {
  const exeDir = Deno.execPath().replace(/[\\/][^\\/]*$/, "");
  for (const os of ["darwin", "linux"] as const) {
    const d = resolveDirs({ os, env: {}, home: "/home/a" });
    for (const p of Object.values(d)) assert.ok(!p.startsWith(exeDir), p);
  }
});

Deno.test({
  name: "ensureDir: mode is 0700 even with a permissive umask",
  ignore: unix,
  fn: async () => {
    const root = await Deno.makeTempDir();
    const old = Deno.umask(0o000);
    try {
      const p = `${root}/a/b`;
      ensureDir(p);
      assert.equal(((await Deno.stat(p)).mode ?? 0) & 0o777, 0o700);
    } finally {
      Deno.umask(old);
      await Deno.remove(root, { recursive: true });
    }
  },
});

Deno.test({
  name: "writePrivateFile: mode is 0600",
  ignore: unix,
  fn: async () => {
    const root = await Deno.makeTempDir();
    const old = Deno.umask(0o000);
    try {
      const p = `${root}/f.json`;
      writePrivateFile(p, "{}");
      assert.equal(((await Deno.stat(p)).mode ?? 0) & 0o777, 0o600);
      assert.equal(await Deno.readTextFile(p), "{}");
    } finally {
      Deno.umask(old);
      await Deno.remove(root, { recursive: true });
    }
  },
});

Deno.test({
  name: "checkPerms: warns on a 0755 dir and a 0644 file",
  ignore: unix,
  fn: async () => {
    const root = await Deno.makeTempDir();
    try {
      const d = `${root}/d`;
      const f = `${root}/f`;
      await Deno.mkdir(d);
      await Deno.writeTextFile(f, "x");
      await Deno.chmod(d, 0o755);
      await Deno.chmod(f, 0o644);
      assert.equal(checkPerms(d).length, 1);
      assert.equal(checkPerms(f).length, 1);
    } finally {
      await Deno.remove(root, { recursive: true });
    }
  },
});

Deno.test({
  name: "checkPerms: silent on 0700 dir and 0600 file",
  ignore: unix,
  fn: async () => {
    const root = await Deno.makeTempDir();
    try {
      const d = `${root}/d`;
      const f = `${root}/f`;
      await Deno.mkdir(d);
      await Deno.writeTextFile(f, "x");
      await Deno.chmod(d, 0o700);
      await Deno.chmod(f, 0o600);
      assert.deepEqual(checkPerms(d), []);
      assert.deepEqual(checkPerms(f), []);
    } finally {
      await Deno.remove(root, { recursive: true });
    }
  },
});

Deno.test({
  name: "checkPerms: returns [] on Windows (profile ACLs)",
  ignore: Deno.build.os !== "windows",
  fn: async () => {
    const root = await Deno.makeTempDir();
    try {
      assert.deepEqual(checkPerms(root), []);
    } finally {
      await Deno.remove(root, { recursive: true });
    }
  },
});
