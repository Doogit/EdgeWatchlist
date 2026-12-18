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
