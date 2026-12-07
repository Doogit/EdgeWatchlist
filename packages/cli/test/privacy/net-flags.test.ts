// Runs the static net-flag check on the real packages/cli/deno.json and .github/workflows/ci.yml,
// and shows it flags each leaking shape (U4.11a).
import { strict as assert } from "node:assert";
import { checkSources, denoCommands, netProblems, testImportProblems } from "./net-flags.ts";

const read = (rel: string) => Deno.readTextFileSync(new URL(rel, import.meta.url));

// Every .ts file under packages/cli, keyed by its path from there.
function cliSources(dir = new URL("../../", import.meta.url), prefix = ""): Record<string, string> {
  const out: Record<string, string> = {};
  for (const e of Deno.readDirSync(dir)) {
    const url = new URL(e.isDirectory ? `${e.name}/` : e.name, dir);
    if (e.isDirectory) Object.assign(out, cliSources(url, `${prefix}${e.name}/`));
    else if (e.name.endsWith(".ts")) out[`${prefix}${e.name}`] = Deno.readTextFileSync(url);
  }
  return out;
}

// Review r1 S3: a *.net.test.ts that imports another test file runs that file's tests with network.
Deno.test("no file in packages/cli imports a test file", () => {
  assert.deepEqual(testImportProblems(cliSources()), []);
});

Deno.test("testImportProblems: flags each way a module can pull in a test file", () => {
  assert.deepEqual(testImportProblems({ "a.net.test.ts": 'import { startRecorder } from "./recorder.ts";' }), []);
  // Built from T so this file's own source holds no test-file import for the check above to find.
  const T = ".test.ts";
  const cases: [string, RegExp][] = [
    [`import "./sync${T}";`, /a\.net\.test\.ts imports \.\/sync\.test\.ts/],
    [`import { x } from '../sync${T}';`, /imports \.\.\/sync\.test\.ts/],
    [`export * from "./b.net${T}";`, /imports \.\/b\.net\.test\.ts/],
    [`await import("./sync${T}");`, /imports \.\/sync\.test\.ts/],
  ];
  for (const [src, expected] of cases) {
    assert.match(testImportProblems({ "a.net.test.ts": src }).join("\n"), expected, src);
  }
  // A helper that imports a test file is flagged too, so the import cannot go through it.
  assert.match(testImportProblems({ "helper.ts": `import "./sync${T}";` }).join("\n"), /helper\.ts imports/);
});

Deno.test("deno.json tasks and ci.yml CLI steps grant no network beyond the recorder step", () => {
  const problems = checkSources(read("../../deno.json"), read("../../../../.github/workflows/ci.yml"));
  assert.deepEqual(problems, []);
});

Deno.test("allowed: no-net test, 127.0.0.1 on *.net.test.ts, plain run", () => {
  for (const ok of [
    "deno test --config packages/cli/deno.json --allow-read --ignore=**/*.net.test.ts packages/cli/",
    "out=$(deno test --config packages/cli/deno.json --allow-net=127.0.0.1 'packages/cli/**/*.net.test.ts' 2>&1) || status=$?",
    "deno check --config packages/cli/deno.json packages/cli/src/main.ts",
  ]) {
    assert.deepEqual(netProblems(ok), [], ok);
  }
});

Deno.test("flagged: each way a CLI test step could get network", () => {
  const cases: [string, RegExp][] = [
    ["deno test --allow-net packages/cli/", /--allow-net \(only/],
    ["deno test --allow-net=127.0.0.1,example.com x.net.test.ts", /only --allow-net=127.0.0.1 is allowed/],
    ["deno test --allow-net=0.0.0.0 x.net.test.ts", /only --allow-net=127.0.0.1 is allowed/],
    ["deno test --allow-net=127.0.0.1 packages/cli/", /only on `deno test` of \*\.net\.test\.ts/],
    ["deno test --allow-net=127.0.0.1 a.net.test.ts packages/cli/", /only on `deno test` of \*\.net\.test\.ts/],
    ["deno run --allow-net=127.0.0.1 x.net.test.ts", /only on `deno test`/],
    ["deno test -A packages/cli/", /grants every permission/],
    ["deno test --allow-all packages/cli/", /grants every permission/],
    ["deno test -RWN packages/cli/", /is --allow-net/],
    ["deno test -N=127.0.0.1 x.net.test.ts", /is --allow-net/],
    ["deno test --allow-import packages/cli/", /remote imports/],
    ["deno test -P packages/cli/", /permissions from the config file/],
    ["deno test --permission-set=ci packages/cli/", /permissions from the config file/],
    ["deno test '--allow-net' packages/cli/", /--allow-net \(only/],
    // Review r1 M1: a second deno command on the same line.
    ["deno check packages/cli/src/main.ts && deno test --allow-net packages/cli/", /--allow-net \(only/],
    ["deno check packages/cli/src/main.ts; deno test -A packages/cli/", /grants every permission/],
    ["deno check packages/cli/src/main.ts | deno test -A packages/cli/", /grants every permission/],
    // Review r1 M3: flags that reach the network another way, a deno run through a path or a
    // `-c` string, a variable that can hide a flag, and an --ignore that drops the privacy tests.
    ["deno test --allow-run packages/cli/", /--allow-run is not an allowed flag/],
    ["deno test --allow-ffi packages/cli/", /--allow-ffi is not an allowed flag/],
    ["deno test --allow-sys packages/cli/", /--allow-sys is not an allowed flag/],
    ["deno test -R packages/cli/", /-R is not an allowed flag/],
    ["~/.deno/bin/deno test --allow-net packages/cli/", /--allow-net \(only/],
    ["C:/deno/deno.exe test -A packages/cli/", /grants every permission/],
    ["bash -c 'deno test --allow-net packages/cli/'", /--allow-net \(only/],
    ['sh -c "cd x; deno test -A packages/cli/"', /grants every permission/],
    ["deno test $NET packages/cli/", /\$NET: a variable can hide a flag/],
    ["deno test --ignore=**/privacy/** packages/cli/", /--ignore=\*\*\/privacy\/\*\* is not an allowed flag/],
  ];
  for (const [cmd, expected] of cases) {
    const p = netProblems(cmd);
    assert.ok(p.some((x) => expected.test(x)), `${cmd}: ${JSON.stringify(p)}`);
  }
});

Deno.test("denoCommands joins continuations and skips comments", () => {
  const text = "# deno test --allow-net\nrun: |\n  deno test \\\n    --allow-net packages/cli/\n";
  assert.deepEqual(denoCommands(text), ["deno test --allow-net packages/cli/"]);
});

const goodCi = [
  "run: deno test --config packages/cli/deno.json --allow-read --ignore=**/*.net.test.ts packages/cli/",
  "run: deno test --config packages/cli/deno.json --allow-net=127.0.0.1 'packages/cli/**/*.net.test.ts'",
  "run: bash packages/cli/test/privacy/no-network-run.sh",
].join("\n");
const goodJson = '{"tasks":{"test":"deno test --allow-read ."}}';

Deno.test("checkSources: flags a task, a permission set, a missing step and a missing namespace run", () => {
  assert.deepEqual(checkSources(goodJson, goodCi), []);
  assert.match(checkSources('{"tasks":{"test":"deno test -A ."}}', goodCi).join("\n"), /task test: -A grants/);
  assert.match(checkSources('{"tasks":{"t":{"command":"deno test --allow-net ."}}}', goodCi).join("\n"), /task t: --allow-net/);
  assert.match(checkSources('{"permissions":{"default":{"net":true}}}', goodCi).join("\n"), /`permissions` key/);
  const noNet = goodCi.replace(/^.*--allow-net=127\.0\.0\.1.*$/m, "");
  assert.match(checkSources(goodJson, noNet).join("\n"), /no CLI `deno test` step with --allow-net=127\.0\.0\.1/);
  const onlyNet = goodCi.replace(/^.*--ignore.*$/m, "");
  assert.match(checkSources(goodJson, onlyNet).join("\n"), /no CLI `deno test` step without network/);
  const noScript = goodCi.replace(/^run: bash.*$/m, "# run: bash packages/cli/test/privacy/no-network-run.sh");
  assert.match(checkSources(goodJson, noScript).join("\n"), /does not run packages\/cli\/test\/privacy\/no-network-run\.sh/);
});

// Review r1 M2: a step can reach packages/cli through working-directory, and `deno task` appends
// its extra arguments to the task's command.
Deno.test("checkSources: every deno command in ci.yml is checked, not only lines naming packages/cli", () => {
  const cases: [string, RegExp][] = [
    ["      - working-directory: packages/cli\n        run: deno test --allow-net .", /--allow-net \(only/],
    ["      - working-directory: packages/cli\n        run: deno task test -A", /-A grants/],
    ["      - working-directory: packages/cli\n        run: deno task test", /deno task: only `deno test` and `deno check`/],
  ];
  for (const [step, expected] of cases) {
    assert.match(checkSources(goodJson, `${goodCi}\n${step}`).join("\n"), expected, step);
  }
});

// Review r1 M3: YAML folds a `run: >` value, or a plain value that goes on to the next line, into
// one shell line, so the line-by-line check cannot see the whole command. Both are rejected.
Deno.test("checkSources: rejects a run: value the line check cannot read whole", () => {
  const cases: [string, RegExp][] = [
    ["      - run: >\n          deno test\n          --allow-net packages/cli/", /run: > \(folded\)/],
    ["      - run: >-\n          deno test --allow-read packages/cli/", /run: >- \(folded\)/],
    ["      - run: deno test\n          --allow-net packages/cli/", /run: value goes on to the next line/],
  ];
  for (const [step, expected] of cases) {
    assert.match(checkSources(goodJson, `${goodCi}\n${step}`).join("\n"), expected, step);
  }
  const fine = "      - run: deno check packages/cli/src/main.ts\n        env:\n          NO_COLOR: '1'";
  // Before goodCi: its flat run: lines sit at column 0, so an indented line after them would continue them.
  assert.deepEqual(checkSources(goodJson, `${fine}\n${goodCi}`), []);
});
