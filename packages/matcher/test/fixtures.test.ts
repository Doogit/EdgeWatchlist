// Regression guard over 402 real CVE records (see fixtures/pilot-cves.json).
// If a parser change alters any number here, look at the diff before updating the test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "../src/evaluate.ts";
import type { CnaAffected, NormalizedEntry } from "../src/types.ts";

import { catalogPattern } from "../scripts/catalog-pattern.ts";
import { GOLDEN_HEADER, GOLDEN_URL, diffRows, goldenRows } from "../scripts/golden-verdicts.ts";

interface Fixture { id: string; cohort: string; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));

test("every pilot record normalises with no unparsed rules", () => {
  let rules = 0;
  const bad: string[] = [];
  for (const f of fixtures)
    for (const e of f.affected.map(normalizeEntry))
      for (const r of e.rules) {
        rules++;
        if (r.kind === "unparsed") bad.push(`${f.id} ${e.product}: ${JSON.stringify(r.raw)}`);
      }
  assert.equal(fixtures.length, 402);
  assert.equal(rules, 13440);
  assert.deepEqual(bad, []);
});

test("sample watchlist verdict counts (Oct-Nov cohort)", () => {
  const design = fixtures.filter((f) => f.cohort !== "jul");
  // The real catalog pattern of the sample device's product (D-22); none means "version pattern not set".
  const sample: { vendor: string; product: string }[] = JSON.parse(readFileSync(new URL("../scripts/sample-watchlist.json", import.meta.url), "utf8"));
  const count = (product: string, version: string, platform?: string) => {
    const vendor = sample.find((d) => d.product === product)?.vendor ?? "";
    const versionPattern = catalogPattern(vendor, product);
    const tally = { affected: 0, not_affected: 0, not_listed: 0, unverified: 0 };
    for (const f of design) {
      const entries: NormalizedEntry[] = f.affected.map(normalizeEntry).filter((e) => e.product === product);
      if (entries.length) tally[evaluate(entries, { version, platform, versionPattern }).status]++;
    }
    return [tally.affected, tally.not_affected, tally.not_listed, tally.unverified];
  };
  assert.deepEqual(count("FortiOS", "7.4.8"), [7, 3, 0, 0]);
  assert.deepEqual(count("FortiOS", "7.6.8"), [1, 9, 0, 0]);
  // U2.8 (D-22): SonicOS and Fireware OS have no catalog version_pattern, so every record is unverified.
  // NX-OS, File Station 5, UniFi Access, pfSense CE and pfSense Plus have one (counts below come from the pattern).
  assert.deepEqual(count("SonicOS", "7.1.3-7015"), [0, 0, 0, 7]);
  assert.deepEqual(count("SonicOS", "7.3.4-7020"), [0, 0, 0, 7]);
  assert.deepEqual(count("Cisco NX-OS Software", "9.3(7a)"), [13, 0, 0, 0]);
  // U2.4 Ubiquiti patterns (2026-12-12): 4.3.20 fits the pattern, so the count equals the rule-logic count below.
  assert.deepEqual(count("UniFi Access Application", "4.3.20"), [7, 0, 0, 0]);
  assert.deepEqual(count("Fireware OS", "12.11.2"), [0, 0, 0, 17]);
  assert.deepEqual(count("Fireware OS", "2026.4"), [0, 0, 0, 17]);
  assert.deepEqual(count("File Station 5", "5.5.6.5243"), [0, 3, 0, 0]);
  // U2.4e r2 N13: one build below the fix is affected (the affected-side pin).
  assert.deepEqual(count("File Station 5", "5.5.6.5242"), [3, 0, 0, 0]);
  // U2.4 pfSense CE pattern (2026-12-10): 2.8.1 fits the pattern, so the counts equal the rule-logic counts below.
  assert.deepEqual(count("pfSense CE", "2.8.1"), [17, 0, 0, 0]);
  assert.deepEqual(count("pfSense Plus", "26.07.1"), [0, 17, 0, 0]);
  // A short FortiOS version fails the catalog pattern (three parts), so every record is unverified.
  assert.deepEqual(count("FortiOS", "7.6"), [0, 0, 0, 10]);
  assert.deepEqual(count("SonicOS", "6.5.4.15-117n"), [0, 0, 0, 7]);
});

// U2.8 review r3 SF-B: the rule logic alone, under a test-only any-version pattern. These are the counts
// from before D-22 gated every verdict on a pattern; they must not move.
test("sample watchlist verdict counts under an any-version pattern (rule logic only)", () => {
  const design = fixtures.filter((f) => f.cohort !== "jul");
  const count = (product: string, version: string, platform?: string) => {
    const tally = { affected: 0, not_affected: 0, not_listed: 0, unverified: 0 };
    for (const f of design) {
      const entries: NormalizedEntry[] = f.affected.map(normalizeEntry).filter((e) => e.product === product);
      if (entries.length) tally[evaluate(entries, { version, platform, versionPattern: "^.+$" }).status]++;
    }
    return [tally.affected, tally.not_affected, tally.not_listed, tally.unverified];
  };
  assert.deepEqual(count("FortiOS", "7.4.8"), [7, 3, 0, 0]);
  assert.deepEqual(count("FortiOS", "7.6.8"), [1, 9, 0, 0]);
  assert.deepEqual(count("SonicOS", "7.1.3-7015"), [7, 0, 0, 0]);
  assert.deepEqual(count("SonicOS", "7.3.4-7020"), [0, 0, 7, 0]);
  assert.deepEqual(count("Cisco NX-OS Software", "9.3(7a)"), [13, 0, 0, 0]);
  assert.deepEqual(count("UniFi Access Application", "4.3.20"), [7, 0, 0, 0]);
  assert.deepEqual(count("Fireware OS", "12.11.2"), [16, 1, 0, 0]);
  assert.deepEqual(count("Fireware OS", "2026.4"), [0, 17, 0, 0]);
  assert.deepEqual(count("File Station 5", "5.5.6.5243"), [0, 3, 0, 0]);
  assert.deepEqual(count("pfSense CE", "2.8.1"), [17, 0, 0, 0]);
  assert.deepEqual(count("pfSense Plus", "26.07.1"), [0, 17, 0, 0]);
  // Under any pattern, a short FortiOS version reaches the precision guard (D-22): unverified where it would
  // land outside a more precise bound.
  assert.deepEqual(count("FortiOS", "7.6"), [8, 0, 0, 2]);
  // A Gen6 build under the Gen7/Gen8 "and older" statements is off-train (D-24): unverified, never not_listed.
  assert.deepEqual(count("SonicOS", "6.5.4.15-117n"), [0, 0, 0, 7]);
});

// Per-record golden verdicts (U2.15). Read-only here. To accept an intended change, run
//   npx tsx packages/matcher/scripts/golden-verdicts.ts --write
// and review the diff of test/golden-verdicts.tsv in the same change.
const goldenLines = (): string[] => {
  const lines = readFileSync(GOLDEN_URL, "utf8").split("\n");
  if (lines.pop() !== "") assert.fail("golden file must end with a newline");
  assert.equal(lines.shift(), GOLDEN_HEADER);
  return lines;
};

test("golden verdicts: one row per (record, sample device), none changed, missing or extra", () => {
  const golden = goldenLines();
  const current = goldenRows();
  assert.equal(current.length, new Set(current.map((l) => l.split("\t").slice(0, 2).join("\t"))).size, "duplicate (cve, device) rows");
  assert.deepEqual(current, [...current].sort(), "rows are in stable sorted order");
  const diff = diffRows(golden, current);
  assert.deepEqual(diff, [], `${diff.length} golden verdict row(s) differ:\n${diff.join("\n")}\n`);
});

test("golden diff: changes that cancel out in a count still print as changed rows", () => {
  const golden = ["CVE-1\tV|P|1\taffected\tr1", "CVE-2\tV|P|1\tnot_affected\tr2"];
  const swapped = ["CVE-1\tV|P|1\tnot_affected\tr2", "CVE-2\tV|P|1\taffected\tr1"];
  assert.deepEqual(diffRows(golden, swapped), [
    "CHANGED CVE-1 @ V|P|1: affected | r1 -> not_affected | r2",
    "CHANGED CVE-2 @ V|P|1: not_affected | r2 -> affected | r1",
  ]);
});

test("golden diff: missing and extra rows fail, identical rows do not", () => {
  const row = "CVE-1\tV|P|1\taffected\tr1";
  assert.deepEqual(diffRows([row], [row]), []);
  assert.equal(diffRows([row], []).length, 1);
  assert.match(diffRows([row], [])[0], /^MISSING /);
  assert.match(diffRows([], [row])[0], /^EXTRA /);
});
