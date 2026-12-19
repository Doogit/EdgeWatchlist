// Expected behaviour (ARCHITECTURE 5.1): the sample generator gives a fix hint only when the matcher, run over all
// the entries, calls the hinted version (first_fixed) or the next one (later_than) not_affected. A bound alone
// is not enough: another entry can make the bound affected, and a bound the product's pattern rejects is not
// a version the record calls fixed.
import assert from "node:assert/strict";
import { test } from "node:test";
import { evaluate } from "../../packages/matcher/src/evaluate.ts";
import { normalizeEntry } from "../../packages/matcher/src/normalize.ts";
import type { CnaAffected } from "../../packages/matcher/src/types.ts";
import * as samples from "../schema-samples.ts";

const range = (version: string, bound: { lessThan: string } | { lessThanOrEqual: string }): CnaAffected => ({
  vendor: "v",
  product: "p",
  defaultStatus: "unaffected",
  versions: [{ version, status: "affected", ...bound }],
});

const hintFor = (installed: string, affected: CnaAffected[], pattern: string | null) => {
  assert.equal(typeof samples.fixOf, "function", "schema-samples.ts exports fixOf(verdict, entries, pattern)");
  const entries = affected.map((a) => normalizeEntry(a));
  const v = evaluate(entries, { version: installed, versionPattern: pattern });
  return { status: v.status, fix: samples.fixOf(v, entries, pattern) };
};

test("another entry that makes the bound affected removes the hint", () => {
  const r = hintFor("1.2", [range("1.0", { lessThan: "2.0" }), range("1.5", { lessThan: "3.0" })], "^\\d+\\.\\d+$");
  assert.equal(r.status, "affected");
  assert.equal(r.fix, null);
});

test("a lone exclusive bound gives first_fixed", () => {
  assert.deepEqual(hintFor("1.2", [range("1.0", { lessThan: "2.0" })], "^\\d+\\.\\d+$").fix, { kind: "first_fixed", version: "2.0" });
});

test("a lone inclusive bound gives later_than, even when the next version does not fit the pattern", () => {
  const r = hintFor("1.2", [range("1.0", { lessThanOrEqual: "1.9" })], "^\\d\\.\\d$");
  assert.deepEqual(r.fix, { kind: "later_than", version: "1.9" });
});

test("a bound the product pattern rejects removes the hint", () => {
  const r = hintFor("1.2", [range("1.0", { lessThan: "3.0" })], "^[12]\\.\\d$");
  assert.equal(r.status, "affected");
  assert.equal(r.fix, null);
});

test("a bound the matcher calls not_listed (default unknown, D-21) removes the hint", () => {
  const a: CnaAffected = { ...range("1.0", { lessThan: "2.0" }), defaultStatus: "unknown" };
  const r = hintFor("1.2", [a], "^\\d+\\.\\d+$");
  assert.equal(r.status, "affected");
  assert.equal(r.fix, null);
  assert.equal(evaluate([normalizeEntry(a)], { version: "2.0", versionPattern: "^\\d+\\.\\d+$" }).status, "not_listed");
});

test("a verdict that is not affected gives no hint, even from an affected rule", () => {
  const entries = [normalizeEntry(range("1.0", { lessThan: "2.0" }))];
  const affected = evaluate(entries, { version: "1.2", versionPattern: "^\\d+\\.\\d+$" });
  assert.equal(affected.status, "affected");
  for (const status of ["unverified", "not_affected", "not_listed"] as const) {
    assert.equal(samples.fixOf({ ...affected, status }, entries, "^\\d+\\.\\d+$"), null, status);
  }
});
