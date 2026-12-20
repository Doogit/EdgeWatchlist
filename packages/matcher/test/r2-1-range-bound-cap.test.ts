// R2-1: a cap on the length of a range bound (NORMALIZER_VERSION 10; D-22 extended to range bounds).
// Expected behaviour, written before the change (rule 2: never not_affected by mistake):
//   1. A range statement whose lower or upper bound, trimmed, is longer than MAX_VERSION (64) characters is not read:
//      it becomes an unparsed rule (parser "generic:range") with the statement's status. A bound of exactly 64
//      characters is read as before.
//   2. Such a rule gives no clear verdict it gave before: an unaffected range no longer clears (under default affected
//      the default decides; otherwise the entry is unverified), an affected one blocks the versions above it; an affected
//      hit from another statement still stands.
//   3. Cost: SonicWall's train scoping padded every open bound to the longest bound's width, so R short bounds and
//      one bound of W parts built R x W train parts (R = 200, W = 100,000: 4 s). The long bound is now
//      unparsed before scoping, so the record normalises and evaluates quickly.
// Exact values are unchanged: one over 64 characters was already unread.
// SYNTHETIC: no real record has a range bound over 64 characters (the longest in the fixtures is 37); the hosted
// count is in the PR's test evidence.
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeEntry } from "../src/normalize.ts";
import { MAX_VERSION } from "../src/evaluate.ts";
import { evaluate } from "./any-version.ts";
import type { CnaAffected, Rule } from "../src/types.ts";

const VENDOR = { filedByVendor: true } as const;
// "10.0.0 ... .0": compares equal to 10, `length` characters long (an even length).
const ten = (length: number) => `10${".0".repeat((length - 2) / 2)}`;
// "1.0.0 ... .0": compares equal to 1, `length` characters long (an odd length).
const one = (length: number) => `1${".0".repeat((length - 1) / 2)}`;
const wg = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "WatchGuard",
  product: "Fireware OS",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const rulesOf = (e: CnaAffected): Rule[] => normalizeEntry(e, VENDOR).rules;
const status = (e: CnaAffected, version: string) => evaluate([normalizeEntry(e, VENDOR)], { version }).status;

test("(+) 64 vs 65: a range bound of 65 characters is unparsed, one of 64 is read", () => {
  assert.equal(MAX_VERSION, 64);
  assert.equal(ten(64).length, 64);
  assert.equal(one(65).length, 65);
  // Upper bound.
  const at64 = rulesOf(wg([{ version: "0", status: "affected", lessThan: ten(64), versionType: "custom" }]));
  assert.equal(at64[0].kind, "range");
  const at65 = rulesOf(wg([{ version: "0", status: "affected", lessThan: `${ten(64)}0`, versionType: "custom" }]));
  assert.deepEqual([at65[0].kind, at65[0].parser, at65[0].status], ["unparsed", "generic:range", "affected"]);
  // Lower bound, and lessThanOrEqual.
  const lo65 = rulesOf(wg([{ version: one(65), status: "unaffected", lessThanOrEqual: "2.0", versionType: "custom" }]));
  assert.deepEqual([lo65[0].kind, lo65[0].parser, lo65[0].status], ["unparsed", "generic:range", "unaffected"]);
  const lo63 = rulesOf(wg([{ version: one(63), status: "unaffected", lessThanOrEqual: "2.0", versionType: "custom" }]));
  assert.equal(lo63[0].kind, "range");
  const lo64 = rulesOf(wg([{ version: ten(64), status: "unaffected", lessThanOrEqual: "20.0", versionType: "custom" }]));
  assert.equal(lo64[0].kind, "range");
  // SonicWall prose ("X and older versions") takes its bound from `version`: 65 characters is unparsed, 64 is read.
  const prose = (bound: string) => normalizeEntry({ vendor: "SonicWall", product: "SonicOS", versions: [{ version: `${bound} and older versions`, status: "affected" }] }, VENDOR).rules[0];
  const prose65 = prose(one(65));
  assert.deepEqual([prose65.kind, prose65.parser, prose65.status], ["unparsed", "sonicwall:prose", "affected"]);
  assert.equal(prose(ten(64)).kind, "range");
  // The bound is measured trimmed: spaces around 64 characters do not make it 65.
  const padded = rulesOf(wg([{ version: "0", status: "affected", lessThan: `  ${ten(64)} `, versionType: "custom" }]));
  assert.equal(padded[0].kind, "range");
});

// An unparsed unaffected rule clears nothing; under default affected the default decides (not a clear verdict).
test("(+) an unaffected range with a 66-character bound no longer clears: 5.0 under default affected is affected", () => {
  const e = wg([{ version: "1.0", status: "unaffected", lessThan: ten(66), versionType: "custom" }], "affected");
  assert.equal(status(e, "5.0"), "affected");
  // With a 64-character bound it still clears.
  assert.equal(status(wg([{ version: "1.0", status: "unaffected", lessThan: ten(64), versionType: "custom" }], "affected"), "5.0"), "not_affected");
});

test("(+) an affected range with a 66-character bound blocks the versions above it; an affected exact still stands", () => {
  const e = wg(
    [
      { version: "0", status: "affected", lessThan: ten(66), versionType: "custom" },
      { version: "12.0", status: "affected" },
    ],
    "unaffected",
  );
  assert.equal(status(e, "11.0"), "unverified");
  assert.equal(status(e, "12.0"), "affected");
  assert.equal(status(e, "5.0"), "unverified");
});

// R is kept small: train scoping is also quadratic in R alone (3,000 short bounds take about 10 s with or without a
// long one), which is a separate fix. Here R x W is what costs: 4 s before the cap, about 60 ms after (2026-12-19).
test("(+) R2-1 shape: 200 SonicWall open bounds and one of 100,000 parts normalise and evaluate in under 1 s", () => {
  const versions: CnaAffected["versions"] = Array.from({ length: 200 }, (_, i) => ({ version: "0", status: "affected", lessThan: `7.0.${i + 1}`, versionType: "custom" }));
  versions.push({ version: "0", status: "affected", lessThan: `7${".1".repeat(99999)}`, versionType: "custom" });
  const e: CnaAffected = { vendor: "SonicWall", product: "SonicOS", defaultStatus: "unaffected", versions };
  const start = performance.now();
  const n = normalizeEntry(e, VENDOR);
  const v = evaluate([n], { version: "7.0.5000" });
  const ms = performance.now() - start;
  assert.equal(n.rules.at(-1)?.kind, "unparsed");
  assert.equal(v.status, "unverified");
  assert.ok(ms < 1000, `took ${Math.round(ms)} ms`);
});

test("(+) R2-1 shape, prose: 200 SonicWall open bounds and one prose bound of 100,000 parts normalise and evaluate in under 1 s", () => {
  const versions: CnaAffected["versions"] = Array.from({ length: 200 }, (_, i) => ({ version: "0", status: "affected", lessThan: `7.0.${i + 1}`, versionType: "custom" }));
  versions.push({ version: `7${".1".repeat(99999)} and older versions`, status: "affected" });
  const e: CnaAffected = { vendor: "SonicWall", product: "SonicOS", defaultStatus: "unaffected", versions };
  const start = performance.now();
  const n = normalizeEntry(e, VENDOR);
  const v = evaluate([n], { version: "7.0.5000" });
  const ms = performance.now() - start;
  assert.equal(n.rules.at(-1)?.kind, "unparsed");
  assert.equal(v.status, "unverified");
  assert.ok(ms < 1000, `took ${Math.round(ms)} ms`);
});
