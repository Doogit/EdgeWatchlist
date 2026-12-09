// The owner's v-strip regression (K-CATALOG panel, 2026-12-06, line 128): the Fortinet version_pattern
// admits a leading v or V, so the matcher must strip it. Oracle: the real record CVE-2026-126258
// (FortiOS 8.0.0 and 7.6.7 affected, default unaffected). Reads the matcher; does not change it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { evaluate } from "../../packages/matcher/src/evaluate.ts";
import { normalizeEntry } from "../../packages/matcher/src/normalize.ts";
import type { CnaAffected } from "../../packages/matcher/src/types.ts";

const fixtures: { id: string; affected: CnaAffected[] }[] = JSON.parse(
  readFileSync(new URL("../../packages/matcher/fixtures/pilot-cves.json", import.meta.url), "utf8"),
);
const record = fixtures.find((f) => f.id === "CVE-2026-126258");
const entries = (record?.affected ?? []).map(normalizeEntry).filter((e) => e.product === "FortiOS");
const fortios = JSON.parse(readFileSync(new URL("../../catalog/vendors/fortinet.json", import.meta.url), "utf8")).products.find(
  (p: { slug: string }) => p.slug === "fortios",
);

test("CVE-2026-126258 is in the fixtures with a FortiOS entry", () => {
  assert.ok(record);
  assert.equal(entries.length, 1);
});

for (const [version, want] of [
  ["8.0.0", "affected"],
  ["v8.0.0", "affected"],
  ["V8.0.0", "affected"],
  ["v7.6.7", "affected"],
  ["7.6.8", "not_affected"],
  ["v7.6.6", "not_affected"],
] as const) {
  test(`CVE-2026-126258 FortiOS ${version}: the catalog pattern admits it and the verdict is ${want}`, () => {
    assert.match(version, new RegExp(fortios.version_pattern));
    assert.equal(evaluate(entries, { version, versionPattern: fortios.version_pattern }).status, want);
  });
}
