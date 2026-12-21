// The within-train skip rule (withinTrainSkip) in linear time: expected behaviour, written before the change.
//   withinTrainSkip looked for the nearest pair of affected exact releases around the installed version by scanning
//   every exact peer once per peer below it, so one published entry with thousands of affected exact releases in one
//   train and no usable default took seconds per evaluate call (a review measured 8 to 17 s at about 5,000 peers), and
//   the web page and the CLI call evaluate once per device with no rule cap: a hang a fetched file can cause.
//   The rule's answer must not change: same status, reason and rule as the snapshot of origin/main.
// Labels: (+) asserts new behaviour and fails before the change (the time bound); (-) behaviour that must not change,
// checked against the snapshot of origin/main (fixtures/nv7-matcher).
// Data: built here. The hostile entry has the shape the review measured (one range and about 5,000 exact releases).
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, Verdict } from "../src/types.ts";
import { evaluate as evaluateBefore } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as normalizeBefore } from "./fixtures/nv7-matcher/normalize.ts";
import { prng, trainSkipRecord } from "./nv7-diff.ts";

const ANY = "^.+$";
const PEERS = 4997;
// Ascending order: every listed release below the installed version is a nearer lower peer than the last.
const hostile = (defaultStatus?: string, peers = PEERS): CnaAffected => ({
  vendor: "Ubiquiti Inc",
  product: "UniFi Network Application",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions: [
    { version: "0", status: "affected", lessThan: "1.0", versionType: "custom" },
    ...Array.from({ length: peers }, (_, i) => ({ version: `8.4.${i + 1}`, status: "affected" })),
  ],
});

test("(+) one train of about 5,000 affected exact releases, no usable default: four evaluate calls take under 6 s", () => {
  const cases: [CnaAffected, string, Verdict["status"]][] = [
    [hostile("unknown"), "8.4.2500.5", "unverified"],
    [hostile("unknown"), "8.4.9999", "not_listed"],
    [hostile(), "8.4.4996.1", "unverified"],
    [hostile(), "8.4.0.5", "not_listed"],
  ];
  const entries = cases.map(([e]) => normalizeEntry(e, { filedByVendor: true }));
  const start = performance.now();
  const got = cases.map(([, version], i) => evaluate([entries[i]], { version, versionPattern: ANY }).status);
  const ms = performance.now() - start;
  assert.deepEqual(
    got,
    cases.map(([, , s]) => s),
  );
  // 6 s, not 2 s: the full suite runs it at 1.3-1.5 s, and the quadratic code needs 21-26 s, so it still tells them apart.
  assert.ok(ms < 6000, `four evaluate calls took ${Math.round(ms)} ms`);
});

// 400 releases, so the snapshot's quadratic scan stays quick.
test("(-) the hostile shape's verdicts and reasons are the snapshot's", () => {
  const e = hostile("unknown", 400);
  const now = normalizeEntry(e, { filedByVendor: true });
  const before = normalizeBefore(e, { filedByVendor: true });
  for (const version of ["8.4.200.5", "8.4.1.1", "8.4.399.9", "8.4.200", "8.4.9999"]) {
    const installed = { version, versionPattern: ANY };
    assert.deepEqual(evaluate([now], installed), evaluateBefore([before], installed), version);
  }
});

test("(-) generated within-train records: every verdict, reason and rule is the snapshot's", () => {
  let skipped = 0;
  for (const seed of [41, 42, 43, 44]) {
    const r = prng(seed);
    for (let i = 0; i < 100; i++) {
      const { rec, versions } = trainSkipRecord(r);
      const opts = { filedByVendor: rec.filedByVendor, partialList: rec.partialList };
      const now = rec.entries.map((e) => normalizeEntry(e, opts));
      // NORMALIZER_VERSION 12 reads Ubiquiti's affected "X .. < X" anew (U2.18), so those records differ from the
      // snapshot on purpose; nv7-diff.test.ts checks them (no clearer verdict).
      if (now.some((e) => e.rules.some((x) => x.parser === "ubiquiti:fixed-at"))) continue;
      const before = rec.entries.map((e) => normalizeBefore(e, opts));
      for (const version of versions) {
        const installed = { version, versionPattern: ANY };
        const a = evaluate(now, installed);
        assert.deepEqual(a, evaluateBefore(before, installed), `${JSON.stringify(rec.entries)} ${version}`);
        if (a.reason.endsWith("which falls between them; check the advisory")) skipped++;
      }
    }
  }
  assert.ok(skipped > 500, `only ${skipped} pairs reach the within-train skip rule`);
});
