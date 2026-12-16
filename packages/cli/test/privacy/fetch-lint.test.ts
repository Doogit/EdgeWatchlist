// U4.11b: a fetch outside the sync module fails (CLAUDE.md rule 3). Runs in the no-network step.
import { strict as assert } from "node:assert";
import { fetchLintProblems, moduleGraph } from "./fetch-lint.ts";

const REPO = new URL("../../../../", import.meta.url);

Deno.test("fetch lint: the CLI's code calls fetch only in the sync module and uses no other network API", () => {
  const files = moduleGraph(REPO, "packages/cli/src/main.ts");
  const paths = files.map((f) => f.path);
  // The walk reaches every command, the sync module and the shared packages the CLI imports.
  for (const p of [
    "packages/cli/src/commands/ack.ts",
    "packages/cli/src/commands/check.ts",
    "packages/cli/src/commands/safe-versions.ts",
    "packages/cli/src/commands/sync.ts",
    "packages/cli/src/sync.ts",
    "packages/cli/src/output.ts",
    "packages/cli/src/state.ts",
    "packages/matcher/src/evaluate.ts",
    "packages/display/src/priority.ts",
  ]) {
    assert.ok(paths.includes(p), `the import walk did not reach ${p}`);
  }
  // Every file under packages/cli/src is reached, so a new file cannot sit outside the walk.
  const walk = (dir: URL, rel: string): string[] =>
    [...Deno.readDirSync(dir)].flatMap((e) =>
      e.isDirectory ? walk(new URL(`${e.name}/`, dir), `${rel}${e.name}/`) : /\.(ts|tsx|js|mjs|mts|jsx)$/.test(e.name) ? [`${rel}${e.name}`] : []
    );
  const unreached = walk(new URL("packages/cli/src/", REPO), "packages/cli/src/").filter((p) => !paths.includes(p));
  assert.deepEqual(unreached, [], "files under src/ that main.ts does not import are not linted");
  assert.deepEqual(fetchLintProblems(files), []);
});

Deno.test("fetch lint: flags each fetch shape outside the sync module, and other network APIs anywhere", () => {
  const src = (path: string, text: string) => ({ path, text });
  const outside = "packages/cli/src/check.ts";
  for (const text of [
    'await fetch("https://example.invalid/x")',
    "const r = await fetch (url)",
    "const f = globalThis.fetch;",
    "const f = globalThis . fetch;",
    'const f = globalThis["fetch"];',
    "self.fetch(u)",
    // Aliases (review r1 standards-1): a bare reference, a default parameter, a key, and a call split
    // over two lines.
    "const f = fetch;",
    "function get(u: string, send = fetch) {",
    "const deps = { fetch, now };",
    "const r = await fetch\n  (u);",
    "export const send: typeof fetch = (u) => go(u);",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: source text for the lint, a template inside it
    "const t = `fetch ${`${a}`} ${fetch} b`;",
    // Review r2: a `/` after `++`, `--`, `)`, `]` or `}` divides, so the rest of the line is code.
    "const h = i++ / 2; const f = fetch;",
    "const h = i-- / 2; const f = fetch;",
    "const h = (a + b) / 2; const f = fetch;",
    "const h = xs[0] / 2; const f = fetch;",
    "const h = {}.n / 2 + ({ a: 1 }) / 2; const f = fetch;",
    // Review r3 adversary-3 (U4.11c): a regular expression after the `)` of `if (...)`, `while (...)`
    // or `for (...)`, or after the `}` that ends a block, holding a quote, must not open a fake string
    // that hides a later call on that line.
    "if (ok) /\"/.test(s); fetch(u);",
    "while (ok) /'/.test(s) && fetch(u);",
    "for (;;) /`/.test(s); fetch(u);",
    "if (ok) { go(); } /\"/.test(s); fetch(u);",
    "function g() {}\n/'/.test(s); fetch(u);",
    // Review r1 S2 (U4.11c): the `}` of a function, arrow or class expression, and the `)` of a
    // method named like a keyword, are followed by division, which must not hide a later call.
    "const h = function () { return 1; } / 2; fetch(u);",
    "const g = async function () {} / 1; fetch(u);",
    "const w = x => {} / 1; fetch(u);",
    "const n = class {} / 2; fetch(u);",
    "const v = obj.for(a) / 2; fetch(u);",
    // The same with a second `/` later on the line, so it would close a misread regular expression.
    "const h = function () {} / 2; fetch(u); const k = a / b;",
  ]) {
    assert.equal(fetchLintProblems([src(outside, text)]).length, 1, `not flagged in check.ts: ${text}`);
    assert.equal(fetchLintProblems([src("packages/matcher/src/evaluate.ts", text)]).length, 1, `not flagged in the matcher: ${text}`);
    assert.deepEqual(fetchLintProblems([src("packages/cli/src/sync.ts", text)]), [], `flagged in the sync module: ${text}`);
  }
  for (const text of [
    'const c = await Deno.connect({ hostname: "x", port: 80 });',
    "Deno.resolveDns(name, 'A')",
    "new WebSocket(u)",
    "navigator.sendBeacon(u, body)",
    'import { request } from "node:https";',
    'import net from "net";',
    // Review r1 standards-2 and adversary-7: a subprocess, a worker, a remote import at run time.
    'new Deno.Command("curl", { args: [u] }).outputSync();',
    'import { spawn } from "node:child_process";',
    'import { Worker as W } from "node:worker_threads";',
    "const w = new Worker(u, { type: 'module' });",
    'await import("https://example.invalid/x.ts");',
    'await import("npm:left-pad");',
    "await import(name);",
    // Review r1 adversary-1 and tests-spy-bypass: past the canary test's spies.
    'import { writeFileSync } from "node:fs";',
    'import { writeFile } from "node:fs/promises";',
    "const { writeTextFileSync: keep } = Deno;",
    "const { connect } = Deno;",
    // Review r3 adversary-2 and adversary-4: storage outside the machine folders, a template import.
    'localStorage.setItem("k", v);',
    "sessionStorage.setItem(k, v);",
    "const db = indexedDB.open(n);",
    'const c = await caches.open("x");',
    "const kv = await Deno.openKv();",
    "await import(`./leak.ts`);",
    // Review r4: the bracket form.
    'globalThis["localStorage"].setItem("k", v);',
    "const kv = await Deno['openKv']();",
    'new (globalThis["WebSocket"])(u);',
    'Deno["connect"]({ port: 80 });',
  ]) {
    assert.equal(fetchLintProblems([src("packages/cli/src/sync.ts", text)]).length, 1, `not flagged in sync: ${text}`);
    assert.equal(fetchLintProblems([src(outside, text)]).length, 1, `not flagged in check.ts: ${text}`);
  }
  // Destructuring fetch off the global object fails everywhere, sync included.
  assert.equal(fetchLintProblems([src("packages/cli/src/sync.ts", "const { fetch: send } = globalThis;")]).length, 1);
  // Prose that names fetching is not a call: comments, strings, templates and regular expressions.
  assert.deepEqual(
    fetchLintProblems([
      src(
        outside,
        [
          "// sync fetches the public data; fetch it",
          'const usage = "sync  fetch the public data";',
          "const help = `Commands:",
          "  sync    fetch the public data",
          "`;",
          "/* a block comment that says fetch",
          "   over two lines: fetch */",
          "const re = /fetch \\/ [/\"]/;",
          "const half = a / b; // fetch",
          'await import("./local.ts");',
          // Review r2: no pattern counts inside a comment or a string.
          "// sync checks the index, then fetch each file next.",
          "// calls fetch (the index); see globalThis.fetch and globalThis[\"fetch\"]",
          "// never new Worker(u), Deno.connect(x), navigator.sendBeacon or import(\"https://x\")",
          "// not from \"node:net\" or 'node:fs', and no { a } = Deno",
          "const note = \"uses 'node:net' or fetch(x) nowhere; import(name) neither\";",
          "const re2 = /Deno\\.connect\\(|new Worker\\(/;",
        ].join("\n"),
      ),
    ]),
    [],
  );
});
