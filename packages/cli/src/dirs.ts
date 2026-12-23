export type DirsOpts = {
  os: "windows" | "darwin" | "linux";
  env: Record<string, string | undefined>;
  home: string;
  stateDir?: string;
};

const isWindows = () => Deno.build.os === "windows";

// Per-OS: on Unix only a leading "/" is absolute; on Windows a drive path or a UNC path is.
// "\x" and "/x" are drive-relative on Windows and "C:/x" is relative on Unix, so neither counts.
// Device-namespace paths (\\.\ and \\?\) are rejected.
export function isAbsolute(p: string, os: DirsOpts["os"]): boolean {
  if (os === "windows") {
    if (/^\\\\[.?]\\/.test(p)) return false;
    return /^[A-Za-z]:[\\/]/.test(p) || /^\\\\[^\\]+\\[^\\]+/.test(p);
  }
  return p.startsWith("/");
}

// One trailing separator is dropped so joining with "/" or "\\" never doubles it.
const stripSep = (p: string): string => p.replace(/[\\/]$/, "");

function xdg(env: DirsOpts["env"], name: string, fallback: string): string {
  const v = env[name];
  return stripSep(v?.startsWith("/") ? v : fallback);
}

function requireHome(home: string, os: DirsOpts["os"]): void {
  if (!home || !isAbsolute(home, os)) throw new Error("HOME is not set or not an absolute path");
}

export function resolveDirs(opts: DirsOpts): { data: string; state: string; config: string } {
  const { os, env, home } = opts;
  if (opts.stateDir !== undefined && !isAbsolute(opts.stateDir, os)) {
    throw new Error("--state-dir must be an absolute path");
  }
  let dirs: { data: string; state: string; config: string };
  if (os === "windows") {
    const base = env.LOCALAPPDATA;
    if (!base) throw new Error("LOCALAPPDATA is not set");
    if (!isAbsolute(base, os)) throw new Error("LOCALAPPDATA is not an absolute path");
    const root = `${stripSep(base)}\\EdgeWatchlist`;
    dirs = { data: `${root}\\data`, state: `${root}\\state`, config: `${root}\\config` };
  } else if (os === "darwin") {
    requireHome(home, os);
    const root = `${stripSep(home)}/Library/Application Support/EdgeWatchlist`;
    dirs = { data: `${root}/data`, state: `${root}/state`, config: `${root}/config` };
  } else {
    requireHome(home, os);
    dirs = {
      data: `${xdg(env, "XDG_DATA_HOME", `${stripSep(home)}/.local/share`)}/edge-watchlist`,
      state: `${xdg(env, "XDG_STATE_HOME", `${stripSep(home)}/.local/state`)}/edge-watchlist`,
      config: `${xdg(env, "XDG_CONFIG_HOME", `${stripSep(home)}/.config`)}/edge-watchlist`,
    };
  }
  if (opts.stateDir !== undefined) dirs.state = opts.stateDir;
  return dirs;
}

// Windows path to lower-case folder names, with "." and ".." resolved; the first one is the drive.
function windowsSegments(p: string): string[] {
  const out: string[] = [];
  for (const s of p.toLowerCase().split(/[\\/]+/)) {
    // Windows drops a name made only of dots and spaces, except "..".
    if (s !== ".." && /^[. ]*$/.test(s)) continue;
    if (s !== "..") out.push(s);
    else if (out.length > 1) out.pop();
  }
  return out;
}

// U7.3i, Windows only: true when an absolute `stateDir` is not inside `userProfile`, or when that cannot be
// told. It compares strings and reads no access rules, so false does not mean the folder is private. A UNC
// path is always outside, and an 8.3 short name is not expanded.
export function stateDirOutsideProfile(stateDir: string, userProfile: string | undefined): boolean {
  if (!userProfile || !isAbsolute(userProfile, "windows") || /^[\\/]{2}/.test(stateDir)) return true;
  const dir = windowsSegments(stateDir);
  return !windowsSegments(userProfile).every((s, i) => s === dir[i]);
}

// D-56: Unix dirs 0700, set explicitly with chmod so a pre-existing looser leaf dir is tightened too
// (intermediates made by `recursive` get at most 0700 from mkdir, since the umask only clears bits).
// Windows relies on profile ACLs.
export function ensureDir(path: string): void {
  Deno.mkdirSync(path, { recursive: true, mode: 0o700 });
  if (!isWindows()) Deno.chmodSync(path, 0o700);
}

// D-56: on Windows a rename or a remove may be refused for a moment while another program (an indexer,
// antivirus) holds the file: retried up to five times, 50 ms more each time (as writeFileAtomic in state.ts).
function retryBusy(op: () => void): void {
  for (let i = 0; ; i++) {
    try {
      op();
      return;
    } catch (e) {
      const busy = isWindows() && (e instanceof Deno.errors.PermissionDenied || e instanceof Deno.errors.Busy);
      if (!busy || i >= 5) throw e;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50 * (i + 1));
    }
  }
}

// D-56: the content goes into a new 0600 temp file in the same dir, then replaces the target by rename.
// A pre-existing loose file or symlink at `path` is never written through. A failed write removes its own
// temp file (never any other file). Not the full D-56 write: no fsync and no .bak copy. The history uses
// writeFileAtomic in state.ts (U4.6), which has both.
export function writePrivateFile(path: string, data: string | Uint8Array, ops: { rename?: (from: string, to: string) => void } = {}): void {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const tmp = `${path}.${crypto.randomUUID()}.tmp`;
  const rename = ops.rename ?? Deno.renameSync;
  try {
    Deno.writeFileSync(tmp, bytes, { createNew: true, mode: 0o600 });
    if (!isWindows()) Deno.chmodSync(tmp, 0o600);
    retryBusy(() => rename(tmp, path));
  } catch (e) {
    try {
      retryBusy(() => Deno.removeSync(tmp));
    } catch {
      // temp file was never created or is already gone
    }
    throw e;
  }
}

// D-56 warning: returns the messages; the callers print them (state.ts, for the state folder).
export function checkPerms(path: string): string[] {
  if (isWindows()) return [];
  const mode = (Deno.statSync(path).mode ?? 0) & 0o777;
  if ((mode & 0o077) === 0) return [];
  return [`${path}: permissions are ${mode.toString(8)}, expected owner-only (0700 for dirs, 0600 for files)`];
}
