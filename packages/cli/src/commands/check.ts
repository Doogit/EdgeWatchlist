import { type CheckResult, type OutputWriter, runCheck, type StateWriter } from "../check.ts";
import { MAX_FILE_BYTES } from "../csv.ts";
import type { Dirs } from "../main.ts";
import { exitCodeOf, fileOutputWriter, messageLines, OutputCollisionError, OutputWriteError, summaryLines, termSafe } from "../output.ts";
import { fileStateWriter, StateError, takeCheckLock } from "../state.ts";
import { diskStore } from "../sync.ts";

// `check --inventory <file.csv> [--strict]`. Exit codes (csv-spec section 10): 0 the run finished and
// some row got a verdict; 1 a hard failure (bad usage, an unreadable inventory or a file error, no
// usable synced data, a history that cannot be read or saved, a run that could not finish) or no data
// row got a verdict; 2 --strict and something is unverified. The history writer (U4.6, state.ts) reads
// and updates each client's history; U4.7 writes one JSON and one CSV file per client under
// <state>/output, prints the row messages (stderr) and the run summary (stdout). The writers are
// injected so tests can reach them. From the history step to the end of the run the command holds
// <state>/check.lock, so a second check on the same state folder stops with exit 1 (ARCHITECTURE 7.2).
export type CheckDeps = {
  now?: () => Date;
  stateWriter?: StateWriter;
  outputWriter?: OutputWriter;
};

const USAGE = "check: usage: check --inventory <file.csv> [--strict]";

export async function run(args: string[], dirs: Dirs, deps: CheckDeps = {}): Promise<number> {
  let path: string | undefined;
  let strict = false;
  let bad = false;
  for (let i = 0; i < args.length && !bad; i++) {
    // A value that starts with "--" is a flag, not a path (write ./--name.csv for such a file).
    if (args[i] === "--inventory" && path === undefined && i + 1 < args.length && !args[i + 1].startsWith("--")) path = args[++i];
    else if (args[i] === "--strict" && !strict) strict = true;
    else bad = true;
  }
  if (bad || path === undefined) {
    console.error(USAGE);
    return 1;
  }
  let csv: Uint8Array;
  try {
    // At most one byte past the limit is read, so a mistaken path to a huge file gives csv.ts's file_too_large
    // error and not an out-of-memory crash.
    const file = await Deno.open(path, { read: true });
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
  // The result the writers saw, so a run that fails after the verdicts were computed still prints the row
  // messages and the run summary (csv-spec sections 5 and 10).
  // `written` is true once the history was computed: before that the counts leave out the CVEs that vanished from
  // the vendor files, so a summary printed after a failed history is flagged as incomplete (rule 2).
  const seen: { result: CheckResult | null; written: boolean; saveFailed: boolean; outputFailed: boolean } = { result: null, written: false, saveFailed: false, outputFailed: false };
  // The output folder as printed: the separator the state dir already uses, so the path is not mixed on Windows (r20 K-N1).
  const outShown = `${dirs.state}${dirs.state.includes("\\") ? "\\" : "/"}output`;
  let lock: string | null = null;
  try {
    const now = deps.now ?? (() => new Date());
    const store = diskStore(dirs.data);
    const outDir = `${dirs.state}/output`;
    const innerState = deps.stateWriter ?? fileStateWriter({ dir: dirs.state, now, store });
    const stateWriter: StateWriter = {
      write: async (r) => {
        seen.result = r;
        // The lock covers the history read, the output files and the history save, so two runs cannot mix them.
        // An injected history writer (tests) keeps no files in the state folder, so it takes none.
        if (!deps.stateWriter) lock = takeCheckLock(dirs.state);
        const step = await innerState.write(r);
        seen.written = true;
        if (!step?.commit) return step;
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
    // The file header comes from the index runCheck read (result.index), so neither a sync before the run nor a
    // state step that rewrites index.json can make it describe other data than the verdicts used.
    const files = deps.outputWriter ? null : fileOutputWriter({ dir: outDir, store, now });
    const innerOutput = deps.outputWriter ?? files ?? undefined;
    const outputWriter: OutputWriter | undefined = innerOutput && {
      async write(result, history) {
        seen.result = result;
        try {
          await innerOutput.write(result, history);
        } catch (err) {
          // The history is committed after the output is written, so any output failure leaves it unsaved (r10 C-N3).
          seen.outputFailed = true;
          throw err;
        }
      },
    };
    const out = await runCheck({ csv, store, now, stateWriter, outputWriter });
    if (!out.ok) {
      console.error(termSafe(out.message));
      return out.exitCode;
    }
    for (const m of messageLines(out.result)) console.error(m);
    if (files) console.log(termSafe(`Output: ${outShown} (${files.written.length} files).`));
    for (const s of summaryLines(out.result)) console.log(s);
    return exitCodeOf(out.result, strict);
  } catch (e) {
    // A StateError names a CSV line, or the state folder's lock file, never a client's file. Anything else gets a fixed message: an error from a
    // writer or the disk can name a path built from a client or device name (rule 3).
    // Either is a hard failure: exit 1 (csv-spec section 10; 2 is kept for `--strict`).
    console.error(e instanceof StateError ? termSafe(`check: ${e.message}`) : "check: the check could not be completed");
    if (e instanceof OutputCollisionError) console.error("Two clients would share one output file name. Rename one of them in the inventory and run again.");
    else if (e instanceof OutputWriteError) {
      console.error("Some output files may be missing or from an earlier run.");
      if (!deps.outputWriter) console.error(termSafe(`Output: ${outShown}`));
    }
    // The history is saved only after the output is written (U4.5): a failed output leaves it unsaved, a re-run is safe.
    if (e instanceof OutputWriteError || e instanceof OutputCollisionError || seen.outputFailed) console.error("check: the history was not saved");
    // The history step failed after the output was written: a re-run is safe, and the message names no path.
    // Clients are saved one after another, so an earlier one may be saved already (ARCHITECTURE 7.2, known limits).
    else if (seen.saveFailed) {
      if (!(e instanceof StateError)) console.error("check: the history was not saved");
      console.error("Clients are saved one after another, so the history of an earlier client may be saved.");
    }
    // A failure at the state step (any kind) stops before the output is written; one at the save comes after it.
    if (seen.saveFailed) {
      console.error("The output files were written before the history failed, so they may not match the saved history.");
      if (!deps.outputWriter) console.error(termSafe(`Output: ${outShown}`));
    } else if (e instanceof StateError || (seen.result !== null && !seen.written && !seen.outputFailed) || (seen.outputFailed && !(e instanceof OutputWriteError))) {
      // An output failure that is not a write error (a collision, a bad header) stops before any file is written (r12 C-N1).
      console.error("The output files were not changed: those in the output folder are from an earlier run.");
    }
    if (seen.result !== null) {
      for (const m of messageLines(seen.result)) console.error(m);
      for (const s of summaryLines(seen.result)) console.log(s);
      if (!seen.written) console.error("check: the counts above are incomplete: the history step failed, so CVEs that vanished from the vendor files are not counted");
    }
    return 1;
  } finally {
    if (lock !== null) {
      try {
        Deno.removeSync(lock);
      } catch {
        // already gone; a lock left behind is taken over after an hour
      }
    }
  }
}
