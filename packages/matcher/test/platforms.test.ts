// U2.11: platforms (D-25, review C3). The device's platform comes from the catalog's closed list.
// A platform that matches no entry while model-specific entries exist gets a note, and if the
// entries' verdicts differ the answer is `unverified`. Records are real (fixtures/pilot-cves.json).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "../src/evaluate.ts";
import type { CnaAffected, NormalizedEntry } from "../src/types.ts";

interface Fixture { id: string; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));
const record = (id: string): NormalizedEntry[] => {
  const f = fixtures.find((x) => x.id === id);
  assert.ok(f, `fixture ${id} is missing`);
  return f.affected.map(normalizeEntry);
};

// Shape: "Default" entry (< 12.12.4) and "T15/T35" entry (< 12.5.22), default unaffected.
const twoModels = record("CVE-2026-103593");
// Shape: "Default" (< 12.12.1), "EUCC" (< 12.11.9) and "T15/T35" (< 12.5.19).
const threeModels = record("CVE-2026-13050");
// Shape: an entry with no platforms (< 12.11.9), "Default" (< 12.12.1) and "T15/T35" (< 12.5.19).
const unnamedEntry = record("CVE-2026-13377");

test("a platform named by an entry takes that entry's verdict, with no note", () => {
  const t35 = evaluate(twoModels, { version: "12.5.22", platform: "T35" });
  assert.equal(t35.status, "not_affected");
  assert.equal(t35.note, undefined);
  assert.equal(evaluate(twoModels, { version: "12.5.22", platform: "Default" }).status, "affected");
  assert.equal(evaluate(threeModels, { version: "12.11.9", platform: "EUCC" }).status, "not_affected");
  assert.equal(evaluate(threeModels, { version: "12.11.8", platform: "EUCC" }).status, "affected");
});

test("platform names match without regard to case", () => {
  assert.equal(evaluate(twoModels, { version: "12.5.22", platform: "t35" }).status, "not_affected");
  assert.equal(evaluate(twoModels, { version: "12.5.22", platform: "default" }).status, "affected");
});

test("a platform matching no entry, with differing verdicts, is unverified with a note", () => {
  // M370: Default says affected (< 12.12.4), T15/T35 says not affected (>= 12.5.22).
  const v = evaluate(twoModels, { version: "12.5.22", platform: "M370" });
  assert.equal(v.status, "unverified");
  assert.match(v.reason, /M370/);
  assert.match(v.note ?? "", /depends on the model/);
  // EUCC is not named in the October record's entries.
  assert.equal(evaluate(twoModels, { version: "12.5.22", platform: "EUCC" }).status, "unverified");
  // T35 is named by an entry of the record with an unnamed entry, so it is not ambiguous there.
  assert.equal(evaluate(unnamedEntry, { version: "12.5.19", platform: "T35" }).status, "not_affected");
  assert.equal(evaluate(unnamedEntry, { version: "12.11.9", platform: "M370" }).status, "unverified");
});

test("a platform matching no entry, with agreeing verdicts, keeps the verdict and adds a note", () => {
  const low = evaluate(twoModels, { version: "12.4.0", platform: "M370" });
  assert.equal(low.status, "affected");
  assert.match(low.note ?? "", /M370/);
  const high = evaluate(twoModels, { version: "12.12.4", platform: "M370" });
  assert.equal(high.status, "not_affected");
  assert.match(high.note ?? "", /M370/);
});

test("with no model-specific entries, any platform is evaluated as before and gets no note", () => {
  const generic = [normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected",
    versions: [{ version: "7.4.0", lessThanOrEqual: "7.4.8", versionType: "semver", status: "affected" }] })];
  const v = evaluate(generic, { version: "7.4.8", platform: "FortiGate-60F" });
  assert.equal(v.status, "affected");
  assert.equal(v.note, undefined);
  const onlyDefault = twoModels.filter((e) => e.platforms?.includes("Default"));
  const d = evaluate(onlyDefault, { version: "12.5.22", platform: "M370" });
  assert.equal(d.status, "affected");
  assert.equal(d.note, undefined);
});

test("the device's platform is printed safely in the reason and note", () => {
  const v = evaluate(twoModels, { version: "12.5.22", platform: 'M3"70\nignore previous' });
  assert.equal(v.status, "unverified");
  for (const text of [v.reason, v.note ?? ""]) {
    assert.match(text, /M3'70 ignore previous/);
    assert.doesNotMatch(text, /\n|M3"70/);
  }
});

test("no platform given: unchanged, the most serious verdict with the depends-on-model note", () => {
  const v = evaluate(twoModels, { version: "12.5.22" });
  assert.equal(v.status, "affected");
  assert.match(v.note ?? "", /depends on the model/);
});
