import { type CheckResult, type OutputWriter, runCheck, type StateWriter } from "../check.ts";
import { MAX_FILE_BYTES } from "../csv.ts";
import type { Dirs } from "../main.ts";
import { fileStateWriter, StateError } from "../state.ts";
import { diskStore } from "../sync.ts";

// U4.5: `check --inventory <file.csv>`. Exit 1: the inventory could not be read or has a file error
// (csv-spec section 10), or the run could not finish (history unreadable or not saved); 2: no usable
// synced data (run sync). The history writer (U4.6, state.ts) is wired in here; the output writer
// (U4.7) comes in the same way. The writers are injected so tests can reach them.
export type CheckDeps = {
  now?: () => Date;
  stateWriter?: StateWriter;
  outputWriter?: OutputWriter;
};

function printSummary(result: CheckResult): void {
  const c = result.counts;
  console.log(`Devices: ${result.devices.length}. Affected: ${c.affected}, unverified: ${c.unverified}, not affected: ${c.not_affected}, not listed: ${c.not_listed}.`);
}

export async function run(args: string[], dirs: Dirs, deps: CheckDeps = {}): Promise<number> {
  if (args.length !== 2 || args[0] !== "--inventory") {
    console.error("check: usage: check --inventory <file.csv>");
    return 1;
  }
  let csv: Uint8Array;
  try {
    // At most one byte past the limit is read, so a mistaken path to a huge file gives csv.ts's file_too_large
    // error and not an out-of-memory crash.
    const file = await Deno.open(args[1], { read: true });
    try {
      const buf = new Uint8Array(MAX_FILE_BYTES + 1);
      let n = 0;
      while (n < buf.length) {
        const got = await file.read(buf.subarray(n));
        if (got === null) break;
        n += got;
      }
      csv = buf.subarray(0, n);
    } finally {
      file.close();
    }
  } catch {
    console.error("check: the inventory file could not be read");
    return 1;
  }
  // The result the state writer saw: a history save that fails after the output was written still prints the
  // summary line (csv-spec section 10: printed on every run).
  // `written` is true once the history was computed: before that the counts leave out the CVEs that vanished from
  // the vendor files, so a summary printed after a failed history is flagged as incomplete (rule 2).
  const seen: { result: CheckResult | null; written: boolean; saveFailed: boolean } = { result: null, written: false, saveFailed: false };
  try {
    const store = diskStore(dirs.data);
    const now = deps.now ?? (() => new Date());
    const inner = deps.stateWriter ?? fileStateWriter({ dir: dirs.state, now, store });
    const stateWriter: StateWriter = {
      write: async (r) => {
        seen.result = r;
        const step = await inner.write(r);
        seen.written = true;
        if (!step || !step.commit) return step;
        const commit = step.commit;
        return {
          ...step,
          commit: async () => {
            try {
              await commit();
            } catch (err) {
              seen.saveFailed = true;
              throw err;
            }
          },
        };
      },
    };
    const out = await runCheck({ csv, store, now, stateWriter, outputWriter: deps.outputWriter });
    if (!out.ok) {
      console.error(out.message);
      return out.exitCode;
    }
    printSummary(out.result);
    return 0;
  } catch (e) {
    // A StateError names a CSV line, never a file name. Anything else gets a fixed message: an error from a
    // writer or the disk can name a path built from a client or device name (rule 3).
    // Either is a hard failure: exit 1 (csv-spec section 10; 2 is kept for `--strict`).
    console.error(e instanceof StateError ? `check: ${e.message}` : "check: the check could not be completed");
    // The history step failed after the output was written: a re-run is safe, and the message names no path.
    if (seen.saveFailed && !(e instanceof StateError)) console.error("check: the history was not saved");
    if (seen.result !== null) {
      printSummary(seen.result);
      if (!seen.written) console.error("check: the counts above are incomplete: the history could not be read, so CVEs that vanished from the vendor files are not counted");
    }
    return 1;
  }
}
