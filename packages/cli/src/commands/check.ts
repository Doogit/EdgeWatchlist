import { type CheckResult, type OutputWriter, runCheck, type StateWriter } from "../check.ts";
import { MAX_FILE_BYTES } from "../csv.ts";
import type { Dirs } from "../main.ts";
import { exitCodeOf, fileOutputWriter, messageLines, OutputCollisionError, OutputWriteError, summaryLines, termSafe } from "../output.ts";
import { diskStore, readLocalIndex } from "../sync.ts";

// `check --inventory <file.csv> [--strict]`. Exit codes (csv-spec section 10): 0 the run finished and
// some row got a verdict; 1 a hard failure (bad usage, an unreadable inventory or a file error, no
// usable synced data, a run that could not finish) or no data row got a verdict; 2 --strict and
// something is unverified. U4.7 writes one JSON and one CSV file per client under <state>/output,
// prints the row messages (stderr) and the run summary (stdout). The writers are injected so U4.6
// wires in here and tests can reach them.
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
  const now = deps.now ?? (() => new Date());
  const store = diskStore(dirs.data);
  const outDir = `${dirs.state}/output`;
  // The file header comes from the index as it is before the run, so a state step that rewrites index.json
  // cannot make the header describe other data than the verdicts used.
  // A local index that cannot be read is left to runCheck, which refuses with "run sync" (exit 1).
  let before: ReturnType<typeof readLocalIndex> | undefined;
  try {
    before = readLocalIndex(store);
  } catch {
    before = undefined;
  }
  const files = deps.outputWriter ? null : fileOutputWriter({ dir: outDir, store, now, index: before ?? undefined });
  const inner = deps.outputWriter ?? files ?? undefined;
  // The result is kept so a failed write still prints the row messages and the run summary (csv-spec section 5).
  let computed: CheckResult | undefined;
  const outputWriter: OutputWriter | undefined = inner && {
    write(result, history) {
      computed = result;
      return inner.write(result, history);
    },
  };
  try {
    const out = await runCheck({ csv, store, now, stateWriter: deps.stateWriter, outputWriter });
    // `out.exitCode` (2 for no usable data) is not used: csv-spec section 10 makes that exit 1.
    if (!out.ok) {
      console.error(termSafe(out.message));
      return 1;
    }
    for (const m of messageLines(out.result)) console.error(m);
    if (files) console.log(termSafe(`Output: ${outDir} (${files.written.length} files).`));
    for (const s of summaryLines(out.result)) console.log(s);
    return exitCodeOf(out.result, strict);
  } catch (e) {
    // Fixed messages: an error from a writer or the disk can name a path built from a client or device name (rule 3).
    console.error("check: the check could not be completed");
    if (e instanceof OutputCollisionError) console.error("Two clients would share one output file name. Rename one of them in the inventory and run again.");
    else if (e instanceof OutputWriteError) console.error("Some output files may be missing or from an earlier run.");
    if (computed) {
      for (const m of messageLines(computed)) console.error(m);
      for (const s of summaryLines(computed)) console.log(s);
    }
    return 1;
  }
}
