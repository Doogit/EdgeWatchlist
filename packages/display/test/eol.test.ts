// Expected behaviour for eolDisplay(row, today) (pivot plan P2 and U3.11 "Stale rule").
// Written before the code. All dates are calendar dates; the tests use today = 2026-12-03.
//
// Exp. table (from the pivot plan; (+) positive, (-) negative):
//   (+) end_of_life row, as_of 24 months old       -> { status: end_of_life, stale: true }
//   (+) end_of_life row keeps its status when stale (end of life does not reverse)
//   (+) supported row, eol_date <= today           -> status end_of_life (on the day, and past)
//   (+) supported row, eol_date after today        -> supported
//   (+) fresh supported row                        -> { status: supported, stale: false }
//   (+) supported row, as_of over 12 months old    -> { status: unknown, stale: true }
//   (-) missing row (null or undefined)            -> status unknown, not supported, stale false
//   (-) unrecognised status ("future_value")       -> status unknown
//   (+) unrecognised status, eol_date <= today     -> status end_of_life (the date rule runs first)
//   (-) product-level "*" unknown row              -> status unknown (fresh and stale)
//   (-) as_of exactly 12 months old                -> not stale; one day older is stale
//   (-) src/eol.ts reads no clock                  -> last test (added after the build; it passes on the stub)

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { type EolRow, eolDisplay } from "../src/eol.ts";

const TODAY = "2026-12-03";

function row(over: Partial<EolRow>): EolRow {
  return {
    status: "supported",
    eol_date: null,
    source_url: "https://example.com/lifecycle",
    as_of: "2026-11-01",
    ...over,
  };
}

test("end_of_life row with as_of 24 months old is end_of_life and stale", () => {
  const r = row({ status: "end_of_life", eol_date: "2024-06-30", as_of: "2024-12-03" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "end_of_life", stale: true });
});

test("fresh end_of_life row is end_of_life and not stale", () => {
  const r = row({ status: "end_of_life", eol_date: "2026-01-31" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "end_of_life", stale: false });
});

test("supported row whose eol_date is in the past reads as end_of_life", () => {
  const r = row({ eol_date: "2026-06-30" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "end_of_life", stale: false });
});

test("supported row whose eol_date is exactly today reads as end_of_life", () => {
  const r = row({ eol_date: TODAY });
  assert.equal(eolDisplay(r, TODAY).status, "end_of_life");
});

test("supported row whose eol_date is tomorrow stays supported", () => {
  const r = row({ eol_date: "2026-12-04" });
  assert.equal(eolDisplay(r, TODAY).status, "supported");
});

test("stale supported row with a passed eol_date is still end_of_life (end of life does not reverse)", () => {
  const r = row({ eol_date: "2025-06-30", as_of: "2025-01-15" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "end_of_life", stale: true });
});

test("fresh supported row is supported and not stale", () => {
  assert.deepEqual(eolDisplay(row({}), TODAY), { status: "supported", stale: false });
});

test("supported row with a future eol_date and fresh as_of is supported and not stale", () => {
  const r = row({ eol_date: "2028-01-31" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "supported", stale: false });
});

test("supported row with as_of over 12 months old reads as unknown and stale", () => {
  const r = row({ as_of: "2025-06-01" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "unknown", stale: true });
});

test("supported row with as_of exactly 12 months old is not stale", () => {
  const r = row({ as_of: "2025-12-03" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "supported", stale: false });
});

test("supported row with as_of one day over 12 months is stale", () => {
  const r = row({ as_of: "2025-12-02" });
  assert.equal(eolDisplay(r, TODAY).stale, true);
});

test("missing row (null) reads as unknown, not supported, and not stale", () => {
  assert.deepEqual(eolDisplay(null, TODAY), { status: "unknown", stale: false });
});

test("missing row (undefined) reads as unknown, not supported, and not stale", () => {
  assert.deepEqual(eolDisplay(undefined, TODAY), { status: "unknown", stale: false });
});

test("unrecognised status with a past eol_date reads as end_of_life", () => {
  const r = row({ status: "future_value", eol_date: "2026-06-30" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "end_of_life", stale: false });
});

test("unrecognised status future_value reads as unknown", () => {
  const r = row({ status: "future_value" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "unknown", stale: false });
});

test("published unknown row reads as unknown", () => {
  const r = row({ status: "unknown", source_url: null });
  assert.equal(eolDisplay(r, TODAY).status, "unknown");
});

test("product-level unknown row (train *, no date, no source) reads as unknown and not stale when fresh", () => {
  const r = row({ status: "unknown", eol_date: null, source_url: null });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "unknown", stale: false });
});

test("product-level unknown row reads as unknown and stale when as_of is over 12 months old", () => {
  const r = row({ status: "unknown", eol_date: null, source_url: null, as_of: "2024-12-03" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "unknown", stale: true });
});

// Fix stage (review r1): malformed input never reads as supported.
test("fix r1 must-fix: malformed eol_date on a fresh supported row reads as unknown", () => {
  for (const bad of ["garbage", "2020-01-01T00:00:00Z", "", "20200101"]) {
    const r = row({ eol_date: bad });
    assert.deepEqual(eolDisplay(r, TODAY), { status: "unknown", stale: false }, bad);
  }
});

test("fix r1 must-fix: malformed eol_date on an end_of_life row stays end_of_life", () => {
  const r = row({ status: "end_of_life", eol_date: "garbage" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "end_of_life", stale: false });
});

test("fix r1 should-fix: impossible calendar eol_date is not accepted", () => {
  const r = row({ eol_date: "2026-02-30" });
  assert.equal(eolDisplay(r, "2026-03-01").status, "unknown");
});

test("fix r1 should-fix: impossible calendar as_of is stale", () => {
  const r = row({ as_of: "2025-02-30" });
  assert.deepEqual(eolDisplay(r, "2026-03-01"), { status: "unknown", stale: true });
});

test("fix r1 should-fix: leap day today uses Feb 28 a year earlier as the cutoff", () => {
  const today = "2028-02-29";
  assert.equal(eolDisplay(row({ as_of: "2027-02-28" }), today).stale, false);
  assert.equal(eolDisplay(row({ as_of: "2027-02-27" }), today).stale, true);
});

test("fix r1 should-fix: leap day as_of is stale once today is past 12 months", () => {
  assert.equal(eolDisplay(row({ as_of: "2024-02-29" }), "2025-03-01").stale, true);
  assert.equal(eolDisplay(row({ as_of: "2024-02-29" }), "2025-02-28").stale, false);
});

test("fix r1 should-fix: missing or malformed as_of is stale and a supported row reads unknown", () => {
  for (const bad of [null, undefined, "bad"]) {
    const r = row({ as_of: bad as unknown as string });
    assert.deepEqual(eolDisplay(r, TODAY), { status: "unknown", stale: true }, String(bad));
  }
});

test("fix r1 should-fix: malformed today makes every row stale", () => {
  assert.deepEqual(eolDisplay(row({}), "2026-12-03T10:00:00Z"), { status: "unknown", stale: true });
});

test("fix r1 should-fix: a future as_of is stale and a supported row reads unknown", () => {
  const r = row({ as_of: "2030-01-01" });
  assert.deepEqual(eolDisplay(r, TODAY), { status: "unknown", stale: true });
});

test("fix r1 should-fix: src/eol.ts reads no clock, file or network", () => {
  const src = readFileSync(new URL("../src/eol.ts", import.meta.url), "utf8")
    .split("\n")
    .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
    .join("\n");
  assert.doesNotMatch(
    src,
    /Date\.now|new Date|\bDate\(|performance\.now|\bfetch\b|\bimport\b|\brequire\b|process\./,
  );
});
