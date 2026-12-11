// U2.11: platforms (D-25, review C3). The device's platform comes from the catalog's closed list.
// A platform that matches no entry while model-specific entries exist gets a note, and if the
// entries' verdicts differ the answer is `unverified`. Records are real (fixtures/pilot-cves.json).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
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
  assert.equal(evaluate(unnamedEntry, { version: "12.11.9", platform: "M370" }).status, "unverified");
});

test("an entry with no platforms applies to every model, including a named one", () => {
  // Both entries apply to the device, so the most serious answer wins, with a note.
  // CVE-2026-13377 at 12.5.19: the unnamed entry (< 12.11.9) says affected, T15/T35 (< 12.5.19) says not.
  const t35 = evaluate(unnamedEntry, { version: "12.5.19", platform: "T35" });
  assert.equal(t35.status, "affected");
  assert.match(t35.note ?? "", /the entries that apply to platform "T35" give different answers/);
  // Default (< 12.12.1) and the unnamed entry agree that 12.11.8 is affected.
  assert.equal(evaluate(unnamedEntry, { version: "12.11.8", platform: "Default" }).status, "affected");
  // 12.11.9: Default says affected, the unnamed entry says not.
  assert.equal(evaluate(unnamedEntry, { version: "12.11.9", platform: "Default" }).status, "affected");
  // Neither says affected: not_affected vs not_listed is not a doubt about the device's exposure.
  const own = normalizeEntry({ vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", platforms: ["T15/T35"],
    versions: [{ version: "12.0", lessThan: "12.1", versionType: "custom", status: "affected" }] });
  const wide = normalizeEntry({ vendor: "WatchGuard", product: "Fireware OS",
    versions: [{ version: "12.0", lessThan: "12.1", versionType: "custom", status: "affected" }] });
  assert.equal(evaluate([own, wide], { version: "12.5", platform: "T35" }).status, "not_listed");
  // Every entry clear: no doubt to report.
  assert.equal(evaluate(unnamedEntry, { version: "12.12.1", platform: "T35" }).status, "not_affected");
});

test("surrounding spaces in the device's platform are ignored; a blank platform is no platform", () => {
  assert.equal(evaluate(twoModels, { version: "12.5.22", platform: " T35 " }).status, "not_affected");
  const blank = evaluate(twoModels, { version: "12.5.22", platform: "   " });
  assert.equal(blank.status, "affected");
  assert.doesNotMatch(blank.note ?? "", /matches no entry/);
});

test("an entry naming Default and a model is not model-specific for an unnamed platform", () => {
  const mixed = [normalizeEntry({ vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", platforms: ["Default", "T35"],
    versions: [{ version: "12.0", lessThan: "12.12.4", versionType: "custom", status: "affected" }] })];
  const v = evaluate(mixed, { version: "12.5.22", platform: "M370" });
  assert.equal(v.status, "affected");
  assert.equal(v.note, undefined);
});

test("a product-wide entry that says affected decides for a platform no entry names", () => {
  // CVE-2026-13377 at 12.5.19: the unnamed entry (< 12.11.9) certainly applies to M370 and says affected.
  const v = evaluate(unnamedEntry, { version: "12.5.19", platform: "M370" });
  assert.equal(v.status, "affected");
  assert.match(v.note ?? "", /M370" matches no entry/);
  // Same with an entry this version cannot read beside it: the applicable affected answer still wins.
  const odd = { ...unnamedEntry[1], profile: "future-profile" };
  assert.equal(evaluate([...unnamedEntry, odd], { version: "12.5.19", platform: "M370" }).status, "affected");
  // Nothing product-wide says affected and the answers differ: unverified, keeping "update the CLI".
  const v2 = evaluate([...twoModels, { ...twoModels[1], profile: "future-profile" }], { version: "12.5.22", platform: "M370" });
  assert.equal(v2.status, "unverified");
  assert.match(v2.reason, /update the CLI/);
});

test("an entry whose platforms are only blank names is product-wide", () => {
  const blank = { ...unnamedEntry[0], platforms: ["", "  "] };
  const t35 = unnamedEntry[2];
  assert.deepEqual(t35.platforms, ["T15/T35"]);
  assert.equal(evaluate([blank, t35], { version: "12.5.19", platform: "T35" }).status, "affected");
  const m370 = evaluate([blank, t35], { version: "12.5.19", platform: "M370" });
  assert.equal(m370.status, "affected");
  assert.match(m370.note ?? "", /model: any vs T15\/T35/);
});

test("a note is added when applicable entries differ for a platform no entry names, with no model-specific entry", () => {
  // Product-wide (< 12.11.9) and Default (< 12.12.1) at 12.11.9: affected by Default only.
  const v = evaluate([unnamedEntry[0], unnamedEntry[1]], { version: "12.11.9", platform: "M370" });
  assert.equal(v.status, "affected");
  assert.match(v.note ?? "", /M370" matches no entry/);
});

test("platform names that differ only in case or spacing are one model for the no-platform note", () => {
  const a = { ...twoModels[1], platforms: ["T15"] };
  const b = { ...twoModels[1], platforms: ["t15 "], rules: twoModels[0].rules };
  const v = evaluate([a, b], { version: "12.5.22" });
  assert.equal(v.status, "affected");
  assert.equal(v.note, undefined);
});

test("beside an unreadable entry, a product-wide entry that says affected still applies to a named platform", () => {
  const wide = normalizeEntry({ vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected",
    versions: [{ version: "12.0", lessThan: "12.6", versionType: "custom", status: "affected" }] });
  const v = evaluate([42 as unknown as NormalizedEntry, wide], { version: "12.5", platform: "T35" });
  assert.equal(v.status, "affected");
  const blind = evaluate([42 as unknown as NormalizedEntry, { ...wide, platforms: [] }], { version: "12.5" });
  assert.match(blind.note ?? "", /model: any vs an entry/);
});

test("an empty platforms list is shown as any in the note", () => {
  const empty = { ...twoModels[0], platforms: [] };
  const v = evaluate([empty, twoModels[1]], { version: "12.5.22", platform: "M370" });
  // An empty list is product-wide (r3): it certainly applies to M370 and says affected.
  assert.equal(v.status, "affected");
  assert.match(v.note ?? "", /model: any vs T15\/T35/);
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

const fireware = (platforms: string[] | undefined, lessThan: string): NormalizedEntry =>
  normalizeEntry({ vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", platforms,
    versions: [{ version: "12.0", lessThan, versionType: "custom", status: "affected" }] });

test("only product-wide entries and a platform given: most serious wins with no model note", () => {
  // r4 should-fix 1: every entry is product-wide, so the device's platform is not in doubt.
  const v = evaluate([fireware(undefined, "12.6"), fireware(undefined, "12.4")], { version: "12.5", platform: "M370" });
  assert.equal(v.status, "affected");
  assert.equal(v.note, undefined);
});

test("beside an unreadable entry, a named platform gets the same notes as the main path", () => {
  // r4 should-fix 2: [unreadable, T35 < 12.4, product-wide < 12.6] at 12.5.
  const entries = [42 as unknown as NormalizedEntry, fireware(["T35"], "12.4"), fireware(undefined, "12.6")];
  const m370 = evaluate(entries, { version: "12.5", platform: "M370" });
  assert.equal(m370.status, "affected");
  assert.match(m370.note ?? "", /platform "M370" matches no entry; answer depends on the model: T35 vs any vs an entry this version cannot read/);
  const t35 = evaluate(entries, { version: "12.5", platform: "T35" });
  assert.equal(t35.status, "affected");
  assert.match(t35.note ?? "", /the entries that apply to platform "T35" give different answers/);
});

test("two entries for the same model that disagree get a note", () => {
  // r4 N3: no product-wide entry, but the model's own entries differ.
  const v = evaluate([fireware(["T35"], "12.4"), fireware(["T35"], "12.6")], { version: "12.5", platform: "T35" });
  assert.equal(v.status, "affected");
  assert.match(v.note ?? "", /the entries that apply to platform "T35" give different answers/);
});

test("platform lists that differ only in blanks or order are one model for the no-platform note", () => {
  // r4 N4: [] vs ["", ""], and T15/T35 vs T35/T15.
  const blind = evaluate([fireware([], "12.6"), fireware(["", ""], "12.4")], { version: "12.5" });
  assert.equal(blind.status, "affected");
  assert.equal(blind.note, undefined);
  const order = evaluate([fireware(["T15", "T35"], "12.6"), fireware(["T35", "T15"], "12.4")], { version: "12.5" });
  assert.equal(order.status, "affected");
  assert.equal(order.note, undefined);
});

test("beside an unreadable entry, a platform no entry names gets the note even when nothing says affected", () => {
  // r5 N1: [unreadable, T35 < 12.4] at 12.5 for M370.
  const v = evaluate([42 as unknown as NormalizedEntry, fireware(["T35"], "12.4")], { version: "12.5", platform: "M370" });
  assert.equal(v.status, "unverified");
  assert.match(v.reason, /update the CLI/);
  assert.match(v.note ?? "", /platform "M370" matches no entry; answer depends on the model: T35 vs an entry this version cannot read/);
});

test("a platform no entry names, with differing answers and none affected, is unverified", () => {
  // r5 N2: T35 says not affected, the product-wide entry says not listed (no default).
  const t35 = fireware(["T35"], "12.4");
  const wide = normalizeEntry({ vendor: "WatchGuard", product: "Fireware OS",
    versions: [{ version: "12.0", lessThan: "12.1", versionType: "custom", status: "affected" }] });
  const v = evaluate([t35, wide], { version: "12.5", platform: "M370" });
  assert.equal(v.status, "unverified");
  assert.match(v.note ?? "", /platform "M370" matches no entry/);
});

test("entries that agree because none can be read keep the update-the-CLI reason for a platform no entry names", () => {
  // r1 N6b: both model entries carry an unknown profile, so every entry gives the same unverified answer.
  const odd = twoModels.map((e) => ({ ...e, profile: "future-profile" }));
  const v = evaluate(odd, { version: "12.5.22", platform: "M370" });
  assert.equal(v.status, "unverified");
  assert.match(v.reason, /update the CLI/);
  assert.match(v.note ?? "", /M370" matches no entry; every entry/);
});

test("every entry unreadable with a platform given: no model note with an empty label", () => {
  // r6 N1: [42] for T35 read "answer depends on the model:  vs an entry this version cannot read".
  const v = evaluate([42 as unknown as NormalizedEntry], { version: "12.5", platform: "T35" });
  assert.equal(v.status, "unverified");
  assert.match(v.reason, /update the CLI/);
  assert.equal(v.note, undefined);
});

test("blank platform names are left out of the model label in the note", () => {
  // r5 N3: ["T15/T35", ""] showed as "T15/T35/".
  const v = evaluate([fireware(["T15/T35", ""], "12.6"), fireware(["Default"], "12.4")], { version: "12.5" });
  assert.equal(v.status, "affected");
  assert.match(v.note ?? "", /model: T15\/T35 vs Default$/);
});

test("no platform given: unchanged, the most serious verdict with the depends-on-model note", () => {
  const v = evaluate(twoModels, { version: "12.5.22" });
  assert.equal(v.status, "affected");
  assert.match(v.note ?? "", /depends on the model/);
});
