// U4.9b: the golden output for release.yml's smoke job. fixtures/release-smoke/data is a synced data
// folder (the check test store: published sample files from schemas/v1/fixtures plus the check
// catalog); example.stdout and example.stderr are what `check --inventory
// fixtures/release-smoke/example.csv` prints over it, and example.files lists the output folder's
// file names. The CSV gives every verdict kind: affected, unverified, not affected and not listed.
// The smoke job runs each built binary on the same folder and compares its output with these files;
// here the same run goes through the source, so the binary, the source and the golden cannot drift
// apart. Both reset `last_ingest_at` to the run time (the data is refused when older than 24 hours)
// and normalise only the printed output folder path (it differs per machine).
//
// Regenerating the golden: the files were written by hand from a run of the source (`deno run
// src/main.ts --state-dir <empty dir> check --inventory test/fixtures/release-smoke/example.csv`
// over a copy of data/ with last_ingest_at set to now), and each count was checked by hand against
// the CSV rows and the vendor files in data/. Regenerate them the same way only when check's
// printed output, the output file naming, the CSV or the check test store changes on purpose, and
// check the new counts by hand again; a diff from any other change is a regression.
import { strict as assert } from "node:assert";
import { fileURLToPath } from "node:url";
import { run } from "../src/commands/check.ts";
import { LOCAL_INDEX } from "../src/sync.ts";
import { checkStore } from "./check-fixtures.ts";

const FIXTURE = new URL("./fixtures/release-smoke/", import.meta.url);
const DATA = new URL("data/", FIXTURE);
const CSV = new URL("example.csv", FIXTURE);

// The same two rewrites as the smoke step in release.yml.
export const freshen = (index: string, now: Date): string =>
  index.replace(/"last_ingest_at": "[^"]*"/, `"last_ingest_at": "${now.toISOString()}"`);
export const normalise = (stdout: string): string => stdout.replace(/^Output: .+ \((\d+) files\)\.$/m, "Output: <state>/output ($1 files).");

function filesUnder(dir: URL, prefix = ""): string[] {
  const out: string[] = [];
  for (const e of Deno.readDirSync(dir)) {
    if (e.isDirectory) out.push(...filesUnder(new URL(`${e.name}/`, dir), `${prefix}${e.name}/`));
    else out.push(`${prefix}${e.name}`);
  }
  return out.sort();
}

Deno.test("release smoke fixture: the data folder is the check test store, file for file", async () => {
  const store = await checkStore();
  const index = JSON.parse(new TextDecoder().decode(store.read(LOCAL_INDEX) ?? new Uint8Array()));
  const want = [LOCAL_INDEX, ...index.files.map((f: { path: string }) => f.path)].sort();
  assert.deepEqual(filesUnder(DATA), want);
  for (const path of want) assert.deepEqual(Deno.readFileSync(new URL(path, DATA)), store.read(path), path);
});

Deno.test("release smoke fixture: freshen sets last_ingest_at and normalise rewrites only the output path", () => {
  const now = new Date("2027-01-02T03:04:05.678Z");
  const fresh = freshen(Deno.readTextFileSync(new URL(LOCAL_INDEX, DATA)), now);
  assert.equal(JSON.parse(fresh).status.last_ingest_at, now.toISOString());
  assert.equal(normalise("Output: C:\\x\\EdgeWatchlist\\state\\output (4 files).\nRows read: 5"), "Output: <state>/output (4 files).\nRows read: 5");
  assert.equal(normalise("Rows read: 5"), "Rows read: 5");
});

Deno.test("release smoke fixture: check on the example CSV prints the golden output", async () => {
  const tmp = await Deno.makeTempDir();
  try {
    const data = `${tmp}/data`;
    for (const path of filesUnder(DATA)) {
      const target = `${data}/${path}`;
      Deno.mkdirSync(target.slice(0, target.lastIndexOf("/")), { recursive: true });
      Deno.copyFileSync(new URL(path, DATA), target);
    }
    Deno.writeTextFileSync(`${data}/${LOCAL_INDEX}`, freshen(Deno.readTextFileSync(`${data}/${LOCAL_INDEX}`), new Date()));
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
    let code: number;
    try {
      code = await run(["--inventory", fileURLToPath(CSV)], { data, state: `${tmp}/state`, config: `${tmp}/config` });
    } finally {
      console.log = o;
      console.error = e;
    }
    assert.equal(code, 0);
    assert.equal(normalise(out), Deno.readTextFileSync(new URL("example.stdout", FIXTURE)));
    assert.equal(err, Deno.readTextFileSync(new URL("example.stderr", FIXTURE)));
    // The output folder holds exactly the golden file names (one JSON and one CSV per client).
    const names = [...Deno.readDirSync(`${tmp}/state/output`)].map((e) => e.name).sort();
    assert.equal(`${names.join("\n")}\n`, Deno.readTextFileSync(new URL("example.files", FIXTURE)));
  } finally {
    await Deno.remove(tmp, { recursive: true });
  }
});
