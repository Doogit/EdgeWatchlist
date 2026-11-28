// DEMO ONLY (U0.2b): a new test that fails on a missing import is inconclusive (tests-first red).
import assert from "node:assert/strict";
import { test } from "node:test";
import { seven } from "../demo7.ts";

test("demo7 returns seven", () => {
  assert.equal(seven(), 7);
});
