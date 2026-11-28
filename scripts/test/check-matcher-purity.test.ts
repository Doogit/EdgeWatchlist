import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkManifest, checkMatcher, checkSource, type Violation } from "../check-matcher-purity.ts";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const fx = fileURLToPath(new URL("./fixtures/purity/", import.meta.url));
const script = fileURLToPath(new URL("../check-matcher-purity.ts", import.meta.url));

const show = (v: Violation[]) => JSON.stringify(v);

function expectOne(text: string, rule: Violation["rule"], line = 1): Violation {
  const v = checkSource("src/x.ts", text);
  assert.equal(v.length, 1, show(v));
  assert.equal(v[0].rule, rule, show(v));
  assert.equal(v[0].line, line, show(v));
  assert.equal(v[0].file, "src/x.ts");
  return v[0];
}

test("purity: real tree passes", () => {
  assert.deepEqual(checkMatcher(repoRoot), []);
});

test("purity: relative ./*.ts imports pass", () => {
  const text = [
    'import { a } from "./compare.ts";',
    'import type { T } from "./types.ts";',
    "import {",
    "  b,",
    "  type U,",
    '} from "./profiles.ts";',
    'export { c } from "./normalize.ts";',
    "export const d = a + b;",
  ].join("\n");
  assert.deepEqual(checkSource("src/x.ts", text), []);
});

test("purity: node: import fails", () => {
  const v = checkSource("src/x.ts", 'import x from "node:fs";\n');
  assert.ok(v.length >= 1, show(v));
  assert.ok(
    v.some((x) => x.rule === "import" && x.line === 1),
    show(v),
  );
});

test("purity: bare package import fails", () => {
  expectOne('import x from "lodash";\n', "import");
});

test("purity: parent-directory import fails", () => {
  expectOne('import x from "../cli/x.ts";\n', "import");
});

test("purity: subdirectory import fails", () => {
  expectOne('import x from "./sub/x.ts";\n', "import");
});

test("purity: relative import without .ts fails", () => {
  expectOne('import x from "./side.js";\n', "import");
});

test("purity: side-effect import fails", () => {
  expectOne('\nimport "./side.js";\n', "import", 2);
});

test("purity: re-export from a package fails", () => {
  expectOne('export * from "zod";\n', "import");
});

test("purity: multi-line import from a package fails on its from line", () => {
  expectOne('import {\n  a,\n  b,\n} from "lodash";\n', "import", 4);
});

test("purity: comment inside a multi-line import does not hide a package import", () => {
  expectOne('import {\n  a, // don\'t use b here\n  c, /* x */\n} from "lodash";\n', "import", 4);
});

test("purity: namespace import from a package fails", () => {
  expectOne('import * as z from "zod";\n', "import");
});

test("purity: default plus named import from a package fails", () => {
  expectOne('import z, { y } from "zod";\n', "import");
});

test("purity: export type from a package fails", () => {
  expectOne('export type { T } from "zod";\n', "import");
});

test("purity: CRLF source reports the right line", () => {
  expectOne('const a = 1;\r\nimport x from "lodash";\r\n', "import", 2);
});

test("purity: Date.now() fails with token Date on its line", () => {
  const v = expectOne("const a = 1;\nconst b = 2;\nexport const t = Date.now();\n", "token", 3);
  assert.match(v.detail, /\bDate\b/);
});

test("purity: new Intl.Collator fails with token Intl", () => {
  const v = expectOne("export const c = new Intl.Collator();\n", "token");
  assert.match(v.detail, /\bIntl\b/);
});

const banned: Record<string, string> = {
  fetch: 'export const r = fetch("https://example.org");',
  XMLHttpRequest: "export const r = new XMLHttpRequest();",
  WebSocket: 'export const r = new WebSocket("wss://example.org");',
  "Deno.": "export const r = Deno.env;",
  "process.": "export const r = process.env;",
  "require(": 'export const r = require("x");',
  "import(": 'export const r = import("x");',
  "globalThis[": 'export const r = globalThis["f" + "etch"];',
  "node:": 'export const r = "node:fs";',
  Date: "export const r = new Date();",
  "Math.random": "export const r = Math.random();",
  crypto: "export const r = crypto.randomUUID();",
  localeCompare: 'export const r = "a".localeCompare("b");',
  toLocale: "export const r = (1).toLocaleString();",
  Intl: "export const r = Intl.DateTimeFormat;",
  // Added after review: other clock and locale reads.
  performance: "export const r = performance.now();",
  Temporal: "export const r = Temporal.Now.instant();",
  navigator: "export const r = navigator.language;",
};

for (const [token, text] of Object.entries(banned)) {
  test(`purity: banned token ${token} fails`, () => {
    const v = checkSource("src/x.ts", `${text}\n`);
    assert.ok(
      v.some((x) => x.rule === "token" && x.line === 1 && x.detail.includes(token)),
      show(v),
    );
  });
}

test("purity: substrings inside longer identifiers do not trip", () => {
  const text = [
    "export function update(candidate: string): string {",
    "  const prefetchable = candidate;",
    "  const validated = prefetchable.trim();",
    "  return validated;",
    "}",
  ].join("\n");
  assert.deepEqual(checkSource("src/x.ts", text), []);
});

test("purity: banned token in a comment is still reported (raw-text scan limit)", () => {
  expectOne("// uses Date for nothing\nexport const a = 1;\n", "token");
});

for (const key of ["dependencies", "peerDependencies", "optionalDependencies", "bundledDependencies"]) {
  test(`purity: manifest with ${key} fails`, () => {
    const v = checkManifest("packages/matcher/package.json", JSON.stringify({ name: "m", [key]: {} }));
    assert.equal(v.length, 1, show(v));
    assert.equal(v[0].rule, "dependencies");
    assert.equal(v[0].file, "packages/matcher/package.json");
    assert.match(v[0].detail, new RegExp(key));
  });
}

test("purity: manifest with only devDependencies and scripts passes", () => {
  const text = JSON.stringify({ name: "m", scripts: { test: "x" }, devDependencies: { tsx: "1" } });
  assert.deepEqual(checkManifest("packages/matcher/package.json", text), []);
});

test("purity: malformed manifest reports a parse violation and does not throw", () => {
  const v = checkManifest("packages/matcher/package.json", "{ not json");
  assert.equal(v.length, 1, show(v));
  assert.equal(v[0].rule, "parse");
  assert.equal(v[0].file, "packages/matcher/package.json");
});

test("purity: checkMatcher finds source and manifest violations in a fixture root", () => {
  const v = checkMatcher(`${fx}bad-root`);
  assert.deepEqual(
    v.map((x) => `${x.file}:${x.line}:${x.rule}`).sort(),
    ["packages/matcher/package.json:1:dependencies", "packages/matcher/src/nested/clock.ts:1:token"],
  );
});

test("purity: checkMatcher passes a clean fixture root", () => {
  assert.deepEqual(checkMatcher(`${fx}clean-root`), []);
});

test("purity: CLI exits 1 and names the file on a bad root", () => {
  const r = spawnSync(process.execPath, ["--import", "tsx", script, `${fx}bad-root`], { encoding: "utf8" });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout + r.stderr, /packages\/matcher\/src\/nested\/clock\.ts:1/);
});

test("purity: CLI exits 0 on a clean root", () => {
  const r = spawnSync(process.execPath, ["--import", "tsx", script, `${fx}clean-root`], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
