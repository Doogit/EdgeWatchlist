import { run as ack } from "./commands/ack.ts";
import { run as check } from "./commands/check.ts";
import { run as safeVersions } from "./commands/safe-versions.ts";
import { run as sync } from "./commands/sync.ts";
import { type DirsOpts, isAbsolute, resolveDirs, stateDirOutsideProfile } from "./dirs.ts";
import { CLI_VERSION } from "./version.ts";

export type Dirs = { data: string; state: string; config: string };
export type Command = (args: string[], dirs: Dirs) => Promise<number>;
export type Deps = {
  commands?: Record<string, Command>;
  env?: Record<string, string | undefined>;
  home?: string;
  os?: DirsOpts["os"];
};

const defaultCommands: Record<string, Command> = {
  sync,
  check,
  ack,
  "safe-versions": safeVersions,
};

const usage = `Usage: edge-watchlist [--state-dir <absolute path>] <command>

Options (before the command only):
  --state-dir <path>   use this absolute path for the state dir
  -h, --help           show this help
  --version            print the CLI version

Commands:
  sync            fetch the public data
  check           match an inventory against the data
  ack             acknowledge a finding
  safe-versions   list the lowest version with no listed CVE per product and train (refuses stale data)

check --inventory <file.csv> [--strict]
  --inventory <file.csv>   the inventory to check (required)
  --strict                 exit 2 when anything is unverified (exit 1 still wins)
`;

const realOs = Deno.build.os === "windows" ? "windows" : Deno.build.os === "darwin" ? "darwin" : "linux";

function realEnv(): { env: Record<string, string | undefined>; home: string } {
  const env: Record<string, string | undefined> = {};
  for (const k of ["HOME", "USERPROFILE", "LOCALAPPDATA", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME"]) {
    env[k] = Deno.env.get(k);
  }
  return { env, home: env.HOME ?? env.USERPROFILE ?? "" };
}

export async function run(args: string[], deps: Deps = {}): Promise<number> {
  const commands = deps.commands ?? defaultCommands;
  const os = deps.os ?? realOs;
  // Global options are read only before the command name; everything after it belongs to the command.
  let i = 0;
  let stateDir: string | undefined;
  while (i < args.length && args[i].startsWith("-")) {
    const a = args[i];
    if (a === "--help" || a === "-h") {
      console.log(usage);
      return 0;
    }
    if (a === "--version") {
      console.log(`edge-watchlist ${CLI_VERSION}`);
      return 0;
    }
    if (a === "--state-dir" || a.startsWith("--state-dir=")) {
      const value = a === "--state-dir" ? args[i + 1] : a.slice("--state-dir=".length);
      if (value === undefined || !isAbsolute(value, os)) {
        console.error("--state-dir must be an absolute path");
        return 1;
      }
      stateDir = value;
      i += a === "--state-dir" ? 2 : 1;
      continue;
    }
    break;
  }
  const name = args[i];
  if (name === undefined) {
    console.log(usage);
    return 1;
  }
  const cmd = Object.hasOwn(commands, name) ? commands[name] : undefined;
  if (!cmd) {
    const chars = Array.from(name.replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu, "?"));
    const shown = chars.slice(0, 40).join("") + (chars.length > 40 ? "..." : "");
    console.error(`Unknown ${name.startsWith("-") ? "option" : "command"}: ${shown}\n${usage}`);
    return 1;
  }
  let dirs: Dirs;
  try {
    const { env, home } = deps.env !== undefined || deps.home !== undefined
      ? { env: deps.env ?? {}, home: deps.home ?? "" }
      : realEnv();
    dirs = resolveDirs({ os, env, home, stateDir });
    // Only check and ack use the state folder.
    if (os === "windows" && (name === "check" || name === "ack") && stateDir !== undefined && stateDirOutsideProfile(stateDir, env.USERPROFILE)) {
      console.error(
        "warning: --state-dir is outside your Windows user profile; other accounts on this computer may be able to read or change it, and the CLI does not check",
      );
    }
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    return 1;
  }
  return await cmd(args.slice(i + 1), dirs);
}

if (import.meta.main) {
  Deno.exit(await run(Deno.args));
}
