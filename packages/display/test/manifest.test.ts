import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const manifestPath = fileURLToPath(new URL("../package.json", import.meta.url));

function loadManifest(): Record<string, unknown> {
  assert.ok(existsSync(manifestPath), "packages/display/package.json must exist");
  return JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
}

test("manifest exists and is named @edge-watchlist/display", () => {
  assert.equal(loadManifest().name, "@edge-watchlist/display");
});

test("manifest is licensed Apache-2.0", () => {
  assert.equal(loadManifest().license, "Apache-2.0");
});

test("manifest defines test and typecheck scripts", () => {
  const scripts = loadManifest().scripts as Record<string, unknown> | undefined;
  assert.ok(scripts, "scripts must exist");
  assert.equal(typeof scripts.test, "string");
  assert.equal(typeof scripts.typecheck, "string");
});

test("manifest has no runtime dependencies", () => {
  const deps = loadManifest().dependencies;
  if (deps === undefined) return;
  assert.equal(typeof deps, "object");
  assert.ok(deps !== null);
  assert.deepEqual(Object.keys(deps as object), []);
});
