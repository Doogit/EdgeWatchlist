import { strict as assert } from "node:assert";
import * as dirs from "../src/dirs.ts";
import { checkPerms, ensureDir, isAbsolute, resolveDirs, writePrivateFile } from "../src/dirs.ts";

// The cast lets the tests fail by assertion until the function exists.
const stateDirOutsideProfile = (stateDir: string, userProfile: string | undefined): unknown =>
  (dirs as unknown as Record<string, ((s: string, u?: string) => boolean) | undefined>).stateDirOutsideProfile?.(stateDir, userProfile);

// Unix-only tests (file modes, symlinks) are skipped on Windows.
const isWindows = Deno.build.os === "windows";

Deno.test("resolveDirs windows: under LOCALAPPDATA\\EdgeWatchlist", () => {
  const d = resolveDirs({ os: "windows", env: { LOCALAPPDATA: "C:\\Users\\a\\AppData\\Local" }, home: "C:\\Users\\a" });
  assert.equal(d.data, "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\data");
  assert.equal(d.state, "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\state");
  assert.equal(d.config, "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\config");
});

Deno.test("resolveDirs windows: LOCALAPPDATA unset is an error, no fallback", () => {
  assert.throws(() => resolveDirs({ os: "windows", env: {}, home: "C:\\Users\\a" }), /LOCALAPPDATA/);
});

Deno.test("resolveDirs linux and darwin: missing or relative HOME is an error", () => {
  for (const os of ["linux", "darwin"] as const) {
    for (const home of ["", "rel"]) {
      assert.throws(() => resolveDirs({ os, env: {}, home }), /HOME/, `${os} home=${JSON.stringify(home)}`);
    }
  }
});

Deno.test("resolveDirs windows: relative LOCALAPPDATA is an error", () => {
  assert.throws(
    () => resolveDirs({ os: "windows", env: { LOCALAPPDATA: "rel" }, home: "C:\\Users\\a" }),
    /LOCALAPPDATA/,
  );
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

// The old "never a path next to the binary" test was dropped (review r3 N2): it was tautological, because a fixed
// home never shares a prefix with the exe dir. The exact-path tests above already pin that every path derives
// only from env and home.

Deno.test("isAbsolute windows: table", () => {
  for (const p of ["\\x", "/x", "C:x", "x", "", "..\\x"]) assert.equal(isAbsolute(p, "windows"), false, p);
  for (const p of ["C:\\x", "c:/x", "\\\\server\\share", "\\\\server\\share\\dir"]) {
    assert.equal(isAbsolute(p, "windows"), true, p);
  }
});

Deno.test("isAbsolute windows: device-namespace prefixes are rejected", () => {
  for (const p of ["\\\\.\\pipe\\x", "\\\\?\\C:\\x", "\\\\?\\UNC\\server\\share"]) {
    assert.equal(isAbsolute(p, "windows"), false, p);
  }
});

Deno.test("isAbsolute unix: only a leading slash", () => {
  assert.equal(isAbsolute("/x", "linux"), true);
  for (const p of ["x", "C:/x", "", "./x"]) assert.equal(isAbsolute(p, "linux"), false, p);
});

// U7.3i: a pure string comparison, so these run on every OS.
Deno.test("stateDirOutsideProfile: inside the profile (no warning)", () => {
  const me = "C:\\Users\\me";
  for (
    const [dir, profile] of [
      ["C:\\Users\\me\\ew-state", me],
      ["C:\\Users\\me\\AppData\\Local\\EdgeWatchlist\\state", me],
      ["C:\\Users\\me", me],
      ["C:\\Users\\me\\", me],
      ["C:\\Users\\me\\ew-state", "C:\\Users\\me\\"],
      ["c:\\USERS\\Me\\ew-state", me],
      ["C:/Users/me/ew-state", me],
      ["C:\\Users\\me\\ew-state", "C:/Users/me"],
      ["C:\\Users\\me\\.\\a\\..\\ew-state", me],
      ["C:\\Users\\Public\\..\\me\\ew-state", me],
      ["C:\\..\\..\\Users\\me\\ew-state", me], // ".." stops at the drive root
      ["C:\\Users\\\\me\\ew-state", me],
    ]
  ) {
    assert.equal(stateDirOutsideProfile(dir, profile), false, `${dir} in ${profile}`);
  }
});

Deno.test("stateDirOutsideProfile: outside the profile (warning)", () => {
  const me = "C:\\Users\\me";
  for (
    const dir of [
      "C:\\ew-state",
      "D:\\Users\\me\\ew-state",
      "C:\\Users",
      "C:\\Users\\me\\..\\Public",
      "C:/Users/me/../Public",
      "C:\\Users\\me2",
      "C:\\Users\\me2\\ew-state",
      "\\\\server\\share\\ew-state",
      "\\\\C:\\Users\\me\\ew-state",
      "C:\\Users\\ME~1\\ew-state", // an 8.3 short name is not expanded
    ]
  ) {
    assert.equal(stateDirOutsideProfile(dir, me), true, dir);
  }
});

Deno.test("stateDirOutsideProfile: a missing, relative or UNC USERPROFILE warns", () => {
  for (const profile of [undefined, "", "Users\\me", "\\Users\\me", "C:Users\\me"]) {
    assert.equal(stateDirOutsideProfile("C:\\Users\\me\\ew-state", profile), true, String(profile));
  }
  assert.equal(stateDirOutsideProfile("\\\\server\\home\\me\\ew-state", "\\\\server\\home\\me"), true);
});

Deno.test({
  name: "ensureDir: mode is 0700 even with a permissive umask",
  ignore: isWindows,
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
  ignore: isWindows,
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

const mode = async (p: string) => ((await Deno.lstat(p)).mode ?? 0) & 0o777;
const tmpLeft = async (dir: string) => {
  const left: string[] = [];
  for await (const e of Deno.readDir(dir)) if (e.name.endsWith(".tmp")) left.push(e.name);
  return left;
};

Deno.test({
  name: "ensureDir: a pre-existing 0755 dir is tightened to 0700",
  ignore: isWindows,
  fn: async () => {
    const root = await Deno.makeTempDir();
    try {
      const p = `${root}/loose`;
      await Deno.mkdir(p);
      await Deno.chmod(p, 0o755);
      ensureDir(p);
      assert.equal(await mode(p), 0o700);
    } finally {
      await Deno.remove(root, { recursive: true });
    }
  },
});

Deno.test({
  name: "writePrivateFile: a pre-existing 0644 target ends 0600 with the new content",
  ignore: isWindows,
  fn: async () => {
    const root = await Deno.makeTempDir();
    try {
      const p = `${root}/f.json`;
      await Deno.writeTextFile(p, "old");
      await Deno.chmod(p, 0o644);
      writePrivateFile(p, "new");
      assert.equal(await mode(p), 0o600);
      assert.equal(await Deno.readTextFile(p), "new");
      assert.deepEqual(await tmpLeft(root), []);
    } finally {
      await Deno.remove(root, { recursive: true });
    }
  },
});

// "writePrivateFile: a symlink target is replaced, never written through" lives in
// dirs-symlink.unscoped.test.ts: Deno.symlink needs unscoped --allow-read and --allow-write, so CI runs
// that file on its own.

Deno.test({
  name: "writePrivateFile: a forced failure throws and leaves no .tmp file",
  ignore: isWindows,
  fn: async () => {
    const root = await Deno.makeTempDir();
    try {
      const p = `${root}/target`;
      await Deno.mkdir(p); // renaming a file over a directory fails
      assert.throws(() => writePrivateFile(p, "x"));
      assert.deepEqual(await tmpLeft(root), []);
    } finally {
      await Deno.remove(root, { recursive: true });
    }
  },
});

Deno.test({
  name: "checkPerms: warns on a 0755 dir and a 0644 file",
  ignore: isWindows,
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
  name: "checkPerms: warns on group bits (0750 dir, 0640 file, 0770 dir, 0660 file)",
  ignore: isWindows,
  fn: async () => {
    const root = await Deno.makeTempDir();
    try {
      for (const [kind, mode] of [["d", 0o750], ["f", 0o640], ["d", 0o770], ["f", 0o660]] as const) {
        const p = `${root}/${kind}${mode.toString(8)}`;
        if (kind === "d") await Deno.mkdir(p);
        else await Deno.writeTextFile(p, "x");
        await Deno.chmod(p, mode);
        assert.equal(checkPerms(p).length, 1, `mode ${mode.toString(8)}`);
      }
    } finally {
      await Deno.remove(root, { recursive: true });
    }
  },
});

Deno.test({
  name: "checkPerms: silent on 0700 dir and 0600 file",
  ignore: isWindows,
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

Deno.test("nit: a trailing separator on a base path does not double the separator", () => {
  const w = resolveDirs({ os: "windows", env: { LOCALAPPDATA: "C:\\Users\\a\\AppData\\Local\\" }, home: "C:\\Users\\a" });
  assert.equal(w.data, "C:\\Users\\a\\AppData\\Local\\EdgeWatchlist\\data");
  const m = resolveDirs({ os: "darwin", env: {}, home: "/Users/a/" });
  assert.equal(m.data, "/Users/a/Library/Application Support/EdgeWatchlist/data");
  const l = resolveDirs({ os: "linux", env: { XDG_DATA_HOME: "/x/data/" }, home: "/home/a/" });
  assert.equal(l.data, "/x/data/edge-watchlist");
  assert.equal(l.config, "/home/a/.config/edge-watchlist");
});

Deno.test("nit: a root-only XDG base keeps a single separator", () => {
  const l = resolveDirs({ os: "linux", env: { XDG_DATA_HOME: "/" }, home: "/home/a" });
  assert.equal(l.data, "/edge-watchlist");
});

// Nit (output writes): on Windows a rename refused for a moment (an indexer or antivirus holds the file) is
// retried a bounded number of times, as the history's atomic write does; the temp file never stays behind.
Deno.test({
  name: "nit D-56: on Windows writePrivateFile retries a busy rename; after six refusals it throws and leaves no temp file",
  ignore: !isWindows,
  fn: async () => {
    const root = await Deno.makeTempDir();
    const p = `${root}/target`;
    try {
      let calls = 0;
      writePrivateFile(p, "ok", {
        rename: (from, to) => {
          if (++calls <= 2) throw new Deno.errors.PermissionDenied("busy");
          Deno.renameSync(from, to);
        },
      });
      assert.equal(calls, 3);
      assert.equal(Deno.readTextFileSync(p), "ok");
      let n = 0;
      assert.throws(
        () =>
          writePrivateFile(p, "no", {
            rename: () => {
              n++;
              throw new Deno.errors.Busy("busy");
            },
          }),
        Deno.errors.Busy,
      );
      assert.equal(n, 6);
      assert.deepEqual(await tmpLeft(root), []);
      assert.equal(Deno.readTextFileSync(p), "ok");
    } finally {
      for (const f of Deno.readDirSync(root)) Deno.removeSync(`${root}/${f.name}`);
      Deno.removeSync(root);
    }
  },
});

Deno.test("nit D-56: a rename that fails for another reason is not retried and leaves no temp file", async () => {
  const root = await Deno.makeTempDir();
  try {
    let n = 0;
    assert.throws(
      () =>
        writePrivateFile(`${root}/target`, "x", {
          rename: () => {
            n++;
            throw new Deno.errors.NotFound("gone");
          },
        }),
      Deno.errors.NotFound,
    );
    assert.equal(n, 1);
    assert.deepEqual(await tmpLeft(root), []);
  } finally {
    for (const f of Deno.readDirSync(root)) Deno.removeSync(`${root}/${f.name}`);
    Deno.removeSync(root);
  }
});
