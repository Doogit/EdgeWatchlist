import type { Dirs } from "../main.ts";
import { DEFAULT_BASE_URL, diskStore, sync } from "../sync.ts";
import { CLI_VERSION } from "../version.ts";

// Exit codes: 0 synced; 2 could not sync, stale data, or an argument given (sync takes none).
export async function run(args: string[], dirs: Dirs): Promise<number> {
  if (args.length > 0) {
    console.error("sync: takes no arguments");
    return 2;
  }
  try {
    const r = await sync(diskStore(dirs.data), {
      fetch: globalThis.fetch,
      baseUrl: DEFAULT_BASE_URL,
      now: () => new Date(),
      cliVersion: CLI_VERSION,
    });
    for (const m of r.messages) console.error(`sync: ${m}`);
    return r.exitCode;
  } catch (e) {
    console.error(`sync: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }
}
