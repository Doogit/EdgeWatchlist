// U4.9b: the golden output for release.yml's smoke job. fixtures/release-smoke/data is a synced data
// folder (the check test store: published sample files from schemas/v1/fixtures plus the check
// catalog); example.stdout and example.stderr are what `check --inventory fixtures/csv/example.csv`
// prints over it. The smoke job runs each built binary on the same folder and compares its output
// with these files; here the same run goes through the source, so the binary, the source and the
// golden cannot drift apart. Both reset `last_ingest_at` to the run time (the data is refused when
// older than 24 hours) and normalise only the printed output folder path (it differs per machine).
import { strict as assert } from "node:assert";
import { run } from "../src/commands/check.ts";
import { LOCAL_INDEX } from "../src/sync.ts";
import { checkStore } from "./check-fixtures.ts";

const FIXTURE = new URL("./fixtures/release-smoke/", import.meta.url);
const DATA = new URL("data/", FIXTURE);
const CSV = new URL("./fixtures/csv/example.csv", import.meta.url);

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
      code = await run(["--inventory", CSV.pathname.replace(/^\/([A-Za-z]:)/, "$1")], { data, state: `${tmp}/state`, config: `${tmp}/config` });
    } finally {
      console.log = o;
      console.error = e;
    }
    assert.equal(code, 0);
    assert.equal(normalise(out), Deno.readTextFileSync(new URL("example.stdout", FIXTURE)));
    assert.equal(err, Deno.readTextFileSync(new URL("example.stderr", FIXTURE)));
  } finally {
    await Deno.remove(tmp, { recursive: true });
  }
});
