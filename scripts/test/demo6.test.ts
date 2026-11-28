// DEMO ONLY (U0.2b): a new test that already passes must turn tests-first red.
import assert from "node:assert/strict";
import { test } from "node:test";

test("demo6 already passes", () => {
  assert.equal(1 + 1, 2);
});
