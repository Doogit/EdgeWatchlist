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

// Every file under .github/workflows and .github/actions except ci.yml, keyed by its path from the repo root.
function otherWorkflows(): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (url: URL, rel: string) => {
    let entries: Deno.DirEntry[];
    try {
      entries = [...Deno.readDirSync(url)];
    } catch (e) {
      if (e instanceof Deno.errors.NotFound) return;
      throw e;
    }
    for (const e of entries) {
      if (e.isDirectory) walk(new URL(`${e.name}/`, url), `${rel}${e.name}/`);
      else if (/\.ya?ml$/.test(e.name) && `${rel}${e.name}` !== ".github/workflows/ci.yml") {
        out[`${rel}${e.name}`] = Deno.readTextFileSync(new URL(e.name, url));
      }
    }
  };
  for (const d of ["workflows", "actions"]) walk(new URL(`../../../../.github/${d}/`, import.meta.url), `.github/${d}/`);
  return out;
}

Deno.test("deno.json tasks and every workflow and action grant no network beyond the recorder step", () => {
  const others = otherWorkflows();
  assert.ok(Object.keys(others).length > 0, "no other workflow files found");
  const problems = checkSources(read("../../deno.json"), read("../../../../.github/workflows/ci.yml"), others);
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

// Review r2 M1: the check found deno only by its literal name, so a deno reached through a variable,
// an escape, eval, xargs, a shell function or another shell was never checked. Each probe from the
// review must now be flagged.
Deno.test("checkSources: flags each review r2 probe that hid deno from the check", () => {
  const probes = [
    "      - run: DENO_BIN=deno; $DENO_BIN test -A packages/cli/",
    "      - run: $D test -A packages/cli/",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: shell text, not a template
    '      - run: "${DENO_BIN:-deno}" test -A packages/cli/',
    "      - run: d\\eno test -A packages/cli/",
    "      - run: eval deno\\ test\\ -A\\ packages/cli/",
    "      - run: echo -A | xargs deno test packages/cli/",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: shell text, not a template
    '      - run: |\n          t() { "$1" "$2" -A "${@:3}"; }\n          t deno test packages/cli/',
    '      - shell: python\n        run: |\n          import subprocess\n          subprocess.run(["deno","test","-A","packages/cli/"])',
  ];
  // The step goes before goodCi: an indented line after goodCi's column-0 run: lines would be read
  // as continuing them, which is flagged for another reason.
  for (const step of probes) {
    assert.notDeepEqual(checkSources(goodJson, `${step}\n${goodCi}`), [], step);
  }
});

// Each rule, with a case that has no -A for the flag scan to catch instead.
Deno.test("checkSources: fails closed on a deno the check cannot read", () => {
  const cases: [string, RegExp][] = [
    ["      - run: $D test packages/cli/", /a variable or expansion as the command word: \$D/],
    // biome-ignore lint/suspicious/noTemplateCurlyInString: shell text, not a template
    ['      - run: "${DENO_BIN:-deno}" test packages/cli/', /a variable or expansion as the command word/],
    ["      - run: $(command -v deno) test packages/cli/", /a variable or expansion as the command word/],
    ["      - run: d\\eno test --allow-run packages/cli/", /--allow-run is not an allowed flag/],
    ["      - run: eval deno\\ test\\ packages/cli/", /eval can hide a deno command/],
    ["      - run: echo packages/cli/ | xargs deno test", /xargs can hide a deno command/],
    ['      - run: |\n          t() { "$@"; }\n          t deno test packages/cli/', /a shell function can hide a deno command/],
    ['      - run: python3 -c \'import subprocess; subprocess.run(["deno","test","packages/cli/"])\'', /deno is named but not run as a deno command/],
    ["      - run: node run.js -A packages/cli/", /flag -A grants a permission/],
    ["      - run: node run.js --allow-all packages/cli/", /flag --allow-all grants a permission/],
    ["      - run: node run.js --allow-net=example.com packages/cli/", /flag --allow-net=example\.com grants a permission/],
    ["      - run: node run.js --allow-ffi packages/cli/", /flag --allow-ffi grants a permission/],
    ['      - env:\n          CMD: x\n        run: bash -c "$CMD" packages/cli/', /-c with a variable can hide a deno command/],
    ["      - shell: sh\n        run: deno check packages/cli/src/main.ts", /shell: sh \(only bash\)/],
    ["      - shell: pwsh\n        run: echo hi", /shell: pwsh \(only bash\)/],
  ];
  for (const [step, expected] of cases) {
    assert.match(checkSources(goodJson, `${step}\n${goodCi}`).join("\n"), expected, step);
  }
});

// In a job that sets up deno, every run step is scanned, even one that names neither deno nor packages/cli.
Deno.test("checkSources: every run step of a job that sets up deno is scanned", () => {
  const job = (run: string) =>
    `jobs:\n  t:\n    steps:\n      - uses: actions/checkout@x\n      - uses: denoland/setup-deno@x\n      - run: ${run}\n`;
  assert.match(checkSources(goodJson, `${job("$RUNNER test")}${goodCi}`).join("\n"), /variable or expansion as the command word: \$RUNNER/);
  assert.match(checkSources(goodJson, `${job("node x.js -A")}${goodCi}`).join("\n"), /flag -A grants/);
  // A step outside any deno job that names neither deno nor packages/cli may use a variable command.
  const other = 'jobs:\n  s:\n    steps:\n      - uses: actions/checkout@x\n      - run: |\n          "$dir/$file" scan source\n';
  assert.deepEqual(checkSources(goodJson, `${other}${goodCi}`), []);
});

// Review r2 S1: only ci.yml jobs that check out the repo were checked.
Deno.test("checkSources: checks every workflow and action file and jobs with no checkout", () => {
  const cliYml = "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@x\n      - run: deno test --allow-net packages/cli/\n";
  assert.match(checkSources(goodJson, goodCi, { ".github/workflows/cli.yml": cliYml }).join("\n"), /\.github\/workflows\/cli\.yml: --allow-net \(only/);
  const action = "runs:\n  using: composite\n  steps:\n    - run: deno test -A packages/cli/\n      shell: bash\n";
  assert.match(
    checkSources(goodJson, goodCi, { ".github/actions/cli-tests/action.yml": action }).join("\n"),
    /\.github\/actions\/cli-tests\/action\.yml: -A grants every permission/,
  );
  const artifact = "jobs:\n  t:\n    steps:\n      - uses: actions/download-artifact@x\n      - run: deno test -A packages/cli/\n";
  assert.match(checkSources(goodJson, `${artifact}${goodCi}`).join("\n"), /-A grants every permission/);
  // A job that runs no action and fetches nothing (ci-ok) has no repository, so a bare word deno is fine.
  const twoJobs = [
    "jobs:",
    "  t:",
    "    steps:",
    "      - uses: actions/checkout@x",
    ...goodCi.split("\n").map((l) => `      - ${l}`),
    "  ok:",
    "    steps:",
    "      - run: |",
    '          check() { echo "$1"; }',
    '          check deno "$R_DENO"',
  ].join("\n");
  assert.deepEqual(checkSources(goodJson, twoJobs), []);
});
