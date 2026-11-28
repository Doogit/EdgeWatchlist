// DEMO ONLY (U0.2b): a later non-"test: fix" edit to this file must turn tests-first red.
import assert from "node:assert/strict";
import { test } from "node:test";
import { nine } from "../demo9.ts";

// edited in a non-"test: fix" commit
test("demo9 returns nine", () => {
  assert.equal(nine(), 9);
});
