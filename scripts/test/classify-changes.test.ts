import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { classify, isDocsPath } from "../classify-changes.ts";

const script = fileURLToPath(new URL("../classify-changes.ts", import.meta.url));

function runCli(input: string) {
  return spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), script], { input, encoding: "utf8" });
}

test("classify: docs-only list is code=false", () => {
  assert.deepEqual(classify(["docs/a.md", "NOTICE", "README.md"]), { code: false });
});

test("classify: rename into docs lists both paths and is code", () => {
  assert.deepEqual(classify(["docs/x.md", "packages/matcher/src/compare.ts"]), { code: true });
});

test("classify: empty list fails safe to code", () => {
  assert.deepEqual(classify([]), { code: true });
});

test("classify: .github markdown is code", () => {
  assert.deepEqual(classify([".github/pull_request_template.md"]), { code: true });
});

test("classify: packages markdown is code", () => {
  assert.deepEqual(classify(["packages/matcher/README.md"]), { code: true });
});

test("isDocsPath: rejects lookalikes", () => {
  for (const p of ["", "docs\\a.md", "/docs/a.md", "docsx/a.txt", "NOTICE.txt"]) {
    assert.equal(isDocsPath(p), false, `expected false for ${JSON.stringify(p)}`);
  }
  // sanity on the accepted side, so a constant-false implementation fails
  for (const p of ["NOTICE", "docs/a.md", "README.md"]) {
    assert.equal(isDocsPath(p), true, `expected true for ${JSON.stringify(p)}`);
  }
});

test("isDocsPath: markdown outside .github and packages is docs", () => {
  for (const p of ["prompts/k.md", "apps/web/README.md", "scripts/README.md"]) {
    assert.equal(isDocsPath(p), true, p);
  }
  for (const p of ["packages/x/y.md", ".github/x.md"]) {
    assert.equal(isDocsPath(p), false, p);
  }
});

test("cli: empty stdin prints code=true", () => {
  const r = runCli("");
  assert.equal(r.status, 0);
  assert.equal(r.stdout.trim(), "code=true");
});

test("cli: docs stdin prints code=false", () => {
  const r = runCli("docs/a.md\n\n");
  assert.equal(r.status, 0);
  assert.equal(r.stdout.trim(), "code=false");
});
