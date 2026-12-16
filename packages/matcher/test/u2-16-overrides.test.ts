// U2.16: expected behaviour, written before the change (rule 2: never not_affected or not_listed by mistake).
//   Some vendor-filed records leave out versions the vendor's advisory calls affected. A hand-reviewed catalog row
//   (`unverified_overrides`: CVE id and products) makes ingest normalise those entries with `override: true`, which
//   appends one rule after every other rule (after the empty-rules fallback and the profile hook):
//   { kind: "unparsed", status: "unknown", parser: OVERRIDE_PARSER, raw: {} }, OVERRIDE_PARSER = "u2-16:override".
//   The rule cannot be compared, so every clear verdict of the entry (not_affected, including an explicit unaffected
//   statement's, and not_listed) becomes unverified with its own reason; an affected hit and default affected stand.
//   An entry with no versions keeps its `unspecified` affected rule. The safe-version table gives cause `unparsed` for
//   the entry's trains (no lowest_clear). Without the option, output is unchanged (no NORMALIZER_VERSION bump).
//   An evaluator that predates the rule reads it as an ordinary unparsed rule: unverified, "could not evaluate".
// Labels: (+) asserts new behaviour and fails by assertion before the change; (+/-) puts the new behaviour first, then
// the negative cases (behaviour that must not change).
// Fixtures: fixtures/u2-16-cves.json (provenance in fixtures/u2-16-cves.md).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { buildSafeVersionTable } from "../src/safe-versions.ts";
import * as types from "../src/types.ts";
import type { CnaAffected, CnaVersion, NormalizedEntry, Rule } from "../src/types.ts";
import { evaluate } from "./any-version.ts";
import { evaluate as evaluateBefore } from "./fixtures/nv7-matcher/evaluate.ts";

// Written out here so this file loads before the constant exists; the first test pins it to the export.
const OVERRIDE = "u2-16:override";
const REASON = "the vendor's advisory names affected versions that this record leaves out; check the advisory";
const OVERRIDE_RULE: Rule = { kind: "unparsed", status: "unknown", parser: OVERRIDE, raw: {} };

interface Fixture {
  id: string;
  filedBy: string;
  filedByVendor: boolean;
  affected: CnaAffected[];
}
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-16-cves.json", import.meta.url), "utf8"));
const cna = (id: string, product: string): CnaAffected => {
  const r = fixtures.find((x) => x.id === id);
  assert.ok(r, `${id} is in the fixtures`);
  const a = r.affected.find((x) => x.product === product);
  assert.ok(a, `${id} has the product ${product}`);
  return a;
};
// A variable, not a literal, so the options type need not know `override` before the change.
const ON = { filedByVendor: true, override: true };
const OFF = { filedByVendor: true };
const withOverride = (a: CnaAffected): NormalizedEntry => normalizeEntry(a, ON);
const without = (a: CnaAffected): NormalizedEntry => normalizeEntry(a, OFF);
const run = (e: NormalizedEntry, version: string) => evaluate([e], { version });

const assertOverridden = (e: NormalizedEntry, version: string) => {
  const v = run(e, version);
  assert.equal(v.status, "unverified", `${version}: ${v.status} (${v.reason})`);
  assert.equal(v.reason, REASON, `${version}: reason`);
  assert.equal(v.rule?.parser, OVERRIDE, `${version}: the blocking rule`);
};
const assertStatus = (e: NormalizedEntry, version: string, status: string) => {
  const v = run(e, version);
  assert.equal(v.status, status, `${version}: ${v.status} (${v.reason})`);
};

const forti = (versions: CnaVersion[] | undefined, defaultStatus?: string): CnaAffected => ({
  vendor: "Fortinet",
  product: "FortiOS",
  ...(defaultStatus ? { defaultStatus } : {}),
  ...(versions ? { versions } : {}),
});

test("(+) OVERRIDE_PARSER is exported from types.ts as u2-16:override", () => {
  assert.equal((types as Record<string, unknown>).OVERRIDE_PARSER, OVERRIDE);
});

test("(+/-) override appends one unparsed unknown rule last; without the option the rules are unchanged", () => {
  const a = cna("CVE-2025-25249", "FortiOS");
  const on = withOverride(a);
  const off = without(a);
  assert.deepEqual(on.rules.at(-1), OVERRIDE_RULE);
  assert.equal(on.rules.length, off.rules.length + 1);
  assert.deepEqual(on.rules.slice(0, -1), off.rules);
  assert.equal(on.defaultStatus, off.defaultStatus);
  assert.equal(on.profile, off.profile);
  assert.ok(!off.rules.some((r) => r.parser === OVERRIDE), "without the option no override rule");
  assert.deepEqual(normalizeEntry(a), off, "no options: the same as filedByVendor only");
});

test("(+/-) CVE-2025-25249 FortiOS (data 7.6.0..<=7.6.2, 7.4.0..<=7.4.7, 7.2.4..<=7.2.11, default unaffected): 7.6.3, 7.4.8, 7.2.0, 7.0.17, 6.4.0 are unverified with the override; not_affected without", () => {
  const a = cna("CVE-2025-25249", "FortiOS");
  const on = withOverride(a);
  const off = without(a);
  for (const v of ["7.6.3", "7.4.8", "7.2.0", "7.0.17", "6.4.0"]) {
    assertOverridden(on, v);
    assertStatus(off, v, "not_affected");
  }
  // An affected version stays affected.
  for (const v of ["7.6.0", "7.6.2", "7.4.7", "7.2.4", "7.2.11"]) assertStatus(on, v, "affected");
});

test("(+/-) CVE-2025-25249 FortiSwitchManager (data 7.2.2..<=7.2.5): 7.2.0, 7.2.6, 7.0.0, 7.0.5 are unverified with the override; not_affected without; 7.2.3 stays affected", () => {
  const a = cna("CVE-2025-25249", "FortiSwitchManager");
  const on = withOverride(a);
  const off = without(a);
  for (const v of ["7.2.0", "7.2.6", "7.0.0", "7.0.5"]) {
    assertOverridden(on, v);
    assertStatus(off, v, "not_affected");
  }
  assertStatus(on, "7.2.3", "affected");
});

test("(+/-) CVE-2025-49784 (FortiAnalyzer data only 7.6.0..<=7.6.3; BigData only 7.6.0): 7.4.7 and 7.6.4 are unverified with the override; not_affected without; 7.6.0 stays affected", () => {
  for (const product of ["FortiAnalyzer", "FortiAnalyzer-BigData"]) {
    const a = cna("CVE-2025-49784", product);
    const on = withOverride(a);
    const off = without(a);
    for (const v of ["7.4.7", "7.4.4", "7.6.4", "7.2.0"]) {
      assertOverridden(on, v);
      assertStatus(off, v, "not_affected");
    }
    assertStatus(on, "7.6.0", "affected");
  }
});

test("(+/-) CVE-2025-64155 FortiSIEM (single points 7.1.8, 7.0.4, 6.7.10 beside 7.3.0..<=7.3.4): 7.1.0, 7.0.0, 6.7.0 are unverified with the override; not_affected without; the listed points stay affected", () => {
  const a = cna("CVE-2025-64155", "FortiSIEM");
  const on = withOverride(a);
  const off = without(a);
  for (const v of ["7.1.0", "7.0.0", "6.7.0", "7.1.5"]) {
    assertOverridden(on, v);
    assertStatus(off, v, "not_affected");
  }
  for (const v of ["7.4.0", "7.3.2", "7.2.6", "7.1.8", "7.0.4", "6.7.10"]) assertStatus(on, v, "affected");
});

test("(+/-) an explicit unaffected statement no longer clears a version: unverified with the override; not_affected without", () => {
  const a = forti([
    { version: "7.6.0", status: "affected", lessThanOrEqual: "7.6.2", versionType: "semver" },
    { version: "7.6.3", status: "unaffected" },
  ]);
  assertOverridden(withOverride(a), "7.6.3");
  assertStatus(without(a), "7.6.3", "not_affected");
  assertStatus(withOverride(a), "7.6.1", "affected");
});

test("(+/-) not_listed (no default) becomes unverified with the override; not_listed without", () => {
  const a = forti([{ version: "7.6.0", status: "affected", lessThanOrEqual: "7.6.2", versionType: "semver" }]);
  assertOverridden(withOverride(a), "7.4.0");
  assertStatus(without(a), "7.4.0", "not_listed");
  assertStatus(withOverride(a), "7.6.2", "affected");
});

test("(+/-) default affected stays affected with the override, and an unaffected statement under it is no longer clear", () => {
  const a = forti([{ version: "7.6.0", status: "unaffected", lessThan: "7.6.4", versionType: "semver" }], "affected");
  const on = withOverride(a);
  assert.deepEqual(on.rules.at(-1), OVERRIDE_RULE);
  assertStatus(on, "7.4.0", "affected");
  assertStatus(without(a), "7.4.0", "affected");
  assertOverridden(on, "7.6.1");
  assertStatus(without(a), "7.6.1", "not_affected");
});

test("(+/-) an entry with no versions keeps its unspecified affected rule first, then the override rule", () => {
  for (const versions of [undefined, []]) {
    const a = forti(versions, "unaffected");
    const on = withOverride(a);
    assert.deepEqual(on.rules, [{ kind: "unspecified", status: "affected", parser: "generic", raw: {} }, OVERRIDE_RULE]);
    assert.deepEqual(without(a).rules, [{ kind: "unspecified", status: "affected", parser: "generic", raw: {} }]);
    assertStatus(on, "7.4.0", "unverified");
  }
});

test("(+/-) safe versions: the overridden CVE gives cause unparsed for its trains (no lowest_clear); without it the 7.6 train is clear from above 7.6.2", () => {
  const a = cna("CVE-2025-25249", "FortiOS");
  const table = (e: NormalizedEntry) =>
    buildSafeVersionTable({
      // FortiOS's catalog pattern (catalog/vendors/fortinet.json).
      product: { id: "fortios", vendor: "fortinet", versionPattern: "^[vV]?\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}$" },
      cves: [{ id: "CVE-2025-25249", entries: [e] }],
      unmappedCount: 0,
      asOf: "2026-12-16",
      coverage: { since: "2020-01-01", plus_kev: true },
    });
  const on = table(withOverride(a));
  assert.ok(on.length > 0, "rows for the stated trains");
  for (const row of on) {
    assert.equal(row.status, "unparsed", `train ${row.train}`);
    assert.equal(row.lowest_clear, null, `train ${row.train}`);
  }
  const off = table(without(a)).find((r) => r.train === "7.6");
  assert.equal(off?.status, "clear_from");
  assert.equal(off?.lowest_clear, "7.6.2");
});

// The snapshot in fixtures/nv7-matcher is origin/main before U2.16 (its README names the commit); once a later refresh
// takes in U2.16 it gives the override reason, so only the status is pinned here.
test("(+) an evaluator that predates the override rule (the matcher snapshot) gives unverified for an overridden entry", () => {
  const on = withOverride(cna("CVE-2025-25249", "FortiOS"));
  for (const version of ["7.6.3", "7.2.0", "6.4.0"]) {
    const v = evaluateBefore([on], { version, versionPattern: "^.+$" });
    assert.equal(v.status, "unverified", `${version}: ${v.status} (${v.reason})`);
  }
});
