// Train-scoped statements in linear time: expected behaviour, written before the change.
//   scopeTrains (src/normalize.ts) compared every bound with every other bound to merge equal ones and to find each
//   bound's train, and evaluate's train check (contains() in src/evaluate.ts) asked, for every train-scoped rule, whether
//   the version sits in any stated train. One CNA entry with thousands of "X and older versions" statements (ingest caps
//   a container's size, not its statements per entry), or one published entry with thousands of train-scoped rules, took
//   seconds to tens of seconds: a hang a fetched record or file can cause in the worker, the web page and the CLI.
//   Rules and verdicts must not change (scoped-trains-diff.test.ts checks them against the snapshot of origin/main).
// Labels: (+) asserts new behaviour and fails before the change (the time bounds).
// Data: built here, in the shapes measured before the change (2,000 statements or rules, one train each).
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, CnaVersion, NormalizedEntry } from "../src/types.ts";

const ANY = "^.+$";
const N = 2000;
const BOUND_MS = 1000;
// One full build per train ("1.0.0-1" .. "2000.0.0-1"), so scopeTrains scopes each statement hard to its own train.
const SHAPES: Record<string, (i: number) => CnaVersion> = {
  "X and older versions": (i) => ({ version: `${i + 1}.0.0-1 and older versions`, status: "affected" }),
  "0 .. <= X": (i) => ({ version: "0", lessThanOrEqual: `${i + 1}.0.0-1`, status: "affected", versionType: "custom" }),
};
const entry = (shape: string): CnaAffected => ({
  vendor: "SonicWall",
  product: "SonicOS",
  defaultStatus: "unaffected",
  versions: Array.from({ length: N }, (_, i) => SHAPES[shape](i)),
});
const timed = <T>(f: () => T): [T, number] => {
  const start = performance.now();
  const out = f();
  return [out, performance.now() - start];
};

for (const shape of Object.keys(SHAPES)) {
  test(`(+) 2,000 SonicWall "${shape}" statements: normalizeEntry takes under 1 s and scopes each to its train`, () => {
    const [e, ms] = timed(() => normalizeEntry(entry(shape), { filedByVendor: true }));
    assert.equal(e.rules.filter((r) => r.prefix !== undefined).length, N);
    assert.equal(e.rules.find((r) => r.hi === "17.0.0-1")?.prefix, "17");
    assert.ok(ms < BOUND_MS, `normalizeEntry took ${Math.round(ms)} ms`);
  });

  test(`(+) 2,000 SonicWall "${shape}" statements: evaluating a version below every train takes under 1 s`, () => {
    const e = normalizeEntry(entry(shape), { filedByVendor: true });
    const [v, ms] = timed(() => evaluate([e], { version: "0.1.0-1", versionPattern: ANY }));
    assert.equal(v.status, "unverified");
    assert.match(v.reason, /did not state this version's train/);
    assert.ok(ms < BOUND_MS, `evaluate took ${Math.round(ms)} ms`);
  });
}

// One long bound beside short ones: trains are worked out on bounds padded with zeros to the longest bound's length,
// and that padding must not be built for every bound. 100 statements and one 20,000-component bound (about 40 KB)
// took 478 MB of heap before the fix; the bounds below leave 10x headroom over the fixed code.
test("(+) 100 SonicWall statements and one 20,000-component bound: normalizeEntry takes under 200 ms and 40 MB of heap", () => {
  const long = `1.${Array(19_998).fill("0").join(".")}.1`;
  const versions: CnaVersion[] = Array.from({ length: 100 }, (_, i) => ({ version: `${i + 1}.0.0-1 and older versions`, status: "affected" }));
  versions.push({ version: `${long} and older versions`, status: "affected" });
  const before = process.memoryUsage().heapUsed;
  const [e, ms] = timed(() => normalizeEntry({ vendor: "SonicWall", product: "SonicOS", defaultStatus: "unaffected", versions }, { filedByVendor: true }));
  const mb = (process.memoryUsage().heapUsed - before) / 1e6;
  assert.equal(e.rules.find((r) => r.hi === "17.0.0-1")?.softPrefix, "17");
  assert.equal(e.rules.find((r) => r.hi === "1.0.0-1")?.softPrefix, "1.0.0.1");
  assert.ok(ms < 200, `normalizeEntry took ${Math.round(ms)} ms`);
  assert.ok(mb < 40, `normalizeEntry grew the heap by ${Math.round(mb)} MB`);
});

test("(+) a published entry of 2,000 train-scoped rules: evaluating a version below every train takes under 1 s", () => {
  const rules = Array.from({ length: N }, (_, i) => ({ kind: "range", status: "affected", hi: `${i + 1}.5`, prefix: `${i + 1}`, parser: "generic:range", raw: {} }));
  const e = { vendor: "V", product: "P", defaultStatus: "unaffected", profile: "fortinet", rules } as unknown as NormalizedEntry;
  const [v, ms] = timed(() => evaluate([e], { version: "0.1", versionPattern: ANY }));
  assert.equal(v.status, "unverified");
  assert.ok(ms < BOUND_MS, `evaluate took ${Math.round(ms)} ms`);
});
