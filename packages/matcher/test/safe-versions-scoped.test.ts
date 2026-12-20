// Safe-version table over many train-scoped statements: expected behaviour, written before the change.
//   buildSafeVersionTable asked, for every train and every train-scoped rule, whether another of the entry's stated
//   trains holds the train, by walking all of the entry's rules again: trains x rules x statements, about cubic in
//   "X and older" statements. One CNA entry with a few hundred such statements took seconds, past the worker's 2 s CPU
//   limit (a fetched record can hold that many; ingest caps a container's size, not its statements per entry).
//   Rows must not change (safe-versions-diff.test.ts checks them against the baseline snapshot).
// Labels: (+) asserts new behaviour and fails before the change (the time bound).
// Data: built here, in the shape measured before the change (400 statements, one train each).
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeEntry } from "../src/normalize.ts";
import { buildSafeVersionTable } from "../src/safe-versions.ts";
import type { CnaVersion } from "../src/types.ts";

const B = 400;
// Measured locally: about 10 s before the change, about 0.7 s after. CI machines are slower, so the bound leaves room
// both ways.
const BOUND_MS = 3000;
const SONICOS = String.raw`^\d+\.\d+\.\d+(\.\d+)?(-\d+)?$`;

test(`(+) ${B} SonicWall "0 .. <= X" statements in distinct trains: buildSafeVersionTable takes under 3 s and gives one unparsed row per train`, () => {
  const versions: CnaVersion[] = Array.from({ length: B }, (_, i) => ({
    version: "0",
    lessThanOrEqual: `${i + 1}.0.1.${i + 5}`,
    status: "affected",
    versionType: "custom",
  }));
  const entry = normalizeEntry({ vendor: "SonicWall", product: "SonicOS", defaultStatus: "unaffected", versions }, { filedByVendor: true });
  assert.equal(entry.rules.filter((r) => r.kind === "range" && r.lo === undefined && typeof r.prefix === "string").length, B);
  const start = performance.now();
  const rows = buildSafeVersionTable({
    product: { id: "sonicos", vendor: "SonicWall", versionPattern: SONICOS },
    cves: [{ id: "CVE-2026-0001", entries: [entry] }],
    unmappedCount: 0,
    asOf: "2026-12-19",
    coverage: { since: "2024-01-01", plus_kev: true },
  });
  const ms = performance.now() - start;
  assert.equal(rows.length, B);
  assert.deepEqual([...new Set(rows.map((r) => r.status))], ["unparsed"]);
  assert.ok(rows.every((r) => r.lowest_clear === null && r.cves === 1));
  assert.ok(ms < BOUND_MS, `buildSafeVersionTable took ${Math.round(ms)} ms`);
});
