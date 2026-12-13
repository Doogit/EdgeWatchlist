import { type CheckResult, runCheck } from "../check.ts";
import type { Dirs } from "../main.ts";
import { diskStore } from "../sync.ts";

// U4.5: `check --inventory <file.csv>`. Exit 1: the inventory could not be read or has a file error
// (csv-spec section 10); 2: no usable synced data (run sync) or the run could not finish. Output files
// and history come with U4.6 and U4.7; until then the command prints the totals only (no client or
// device names). The writers are injected so U4.6 and U4.7 wire in here and tests can reach them.
export type CheckDeps = {
  now?: () => Date;
  stateWriter?: { write(result: CheckResult): void | Promise<void> };
  outputWriter?: { write(result: CheckResult): void | Promise<void> };
};

export async function run(args: string[], dirs: Dirs, deps: CheckDeps = {}): Promise<number> {
  if (args.length !== 2 || args[0] !== "--inventory") {
    console.error("check: usage: check --inventory <file.csv>");
    return 1;
  }
  let csv: Uint8Array;
  try {
    csv = await Deno.readFile(args[1]);
  } catch {
    console.error("check: the inventory file could not be read");
    return 1;
  }
  try {
    const out = await runCheck({ csv, store: diskStore(dirs.data), now: deps.now ?? (() => new Date()), stateWriter: deps.stateWriter, outputWriter: deps.outputWriter });
    if (!out.ok) {
      console.error(out.message);
      return out.exitCode;
    }
    const c = out.result.counts;
    console.log(`Devices: ${out.result.devices.length}. Affected: ${c.affected}, unverified: ${c.unverified}, not affected: ${c.not_affected}, not listed: ${c.not_listed}.`);
    return 0;
  } catch {
    // A fixed message: an error from a writer or the disk can name a path built from a client or device name (rule 3).
    console.error("check: the check could not be completed");
    return 2;
  }
}
