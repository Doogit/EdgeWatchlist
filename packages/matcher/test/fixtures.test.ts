// Regression guard over 402 real CVE records (see fixtures/pilot-cves.json).
// If a parser change alters any number here, look at the diff before updating the test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "../src/evaluate.ts";
import type { CnaAffected, NormalizedEntry } from "../src/types.ts";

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
  assert.equal(fixtures.length, 403); // DEMO ONLY: deliberately broken to show CI goes red
  assert.equal(rules, 13440);
  assert.deepEqual(bad, []);
});

test("sample watchlist verdict counts (Oct-Nov cohort)", () => {
  const design = fixtures.filter((f) => f.cohort !== "jul");
  const count = (product: string, version: string, platform?: string) => {
    const tally = { affected: 0, not_affected: 0, not_listed: 0, unverified: 0 };
    for (const f of design) {
      const entries: NormalizedEntry[] = f.affected.map(normalizeEntry).filter((e) => e.product === product);
      if (entries.length) tally[evaluate(entries, { version, platform }).status]++;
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
});
