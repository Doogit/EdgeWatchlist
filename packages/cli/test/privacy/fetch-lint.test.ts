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
  ]) {
    assert.equal(fetchLintProblems([src("packages/cli/src/sync.ts", text)]).length, 1, `not flagged in sync: ${text}`);
    assert.equal(fetchLintProblems([src(outside, text)]).length, 1, `not flagged in check.ts: ${text}`);
  }
  // Prose that names fetching is not a call.
  assert.deepEqual(fetchLintProblems([src(outside, '// sync fetches the public data\nconst usage = "sync  fetch the public data";')]), []);
});
