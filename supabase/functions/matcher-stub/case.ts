// U0.9 stub: one fixed record, fixed versions. Removed by U1.5.
import { normalizeEntry } from "../../../packages/matcher/src/normalize.ts";
import { evaluate } from "../../../packages/matcher/src/evaluate.ts";
import type { CnaAffected } from "../../../packages/matcher/src/types.ts";

// The record's whole `affected` array (it has one entry), copied from CVE-2026-121637 in
// packages/matcher/fixtures/pilot-cves.json. Re-typed by hand; checked identical to the fixture's bytes.
// The only range is the bounded 1.0 <= version < 7.6.0, with defaultStatus "unaffected".
export const CVE_ID = "CVE-2026-121637";
export const AFFECTED: CnaAffected[] = [
  {
    vendor: "WatchGuard",
    product: "AuthPoint Authentication Gateway",
    defaultStatus: "unaffected",
    versions: [{ version: "1.0", lessThan: "7.6.0", versionType: "semver", status: "affected" }],
  },
];
export const VERSION = "5.0.0";
export const EXPECTED = "affected";
// Expected values are read from the record's range above, not from running the matcher.
export const BOUNDARY_CASES: { version: string; expected: string }[] = [
  { version: "0.9", expected: "not_affected" }, // below the range start
  { version: "1.0", expected: "affected" }, // range start, inclusive
  { version: "7.5.9", expected: "affected" }, // just inside the bound
  { version: "7.6.0", expected: "not_affected" }, // the fixed version: lessThan is exclusive
  { version: "8.0.0", expected: "not_affected" }, // after the fix
];

export function verdictFor(version: string): string {
  return evaluate(AFFECTED.map(normalizeEntry), { version }).status;
}

export function run() {
  const verdict = verdictFor(VERSION);
  return { cve: CVE_ID, version: VERSION, verdict, expected: EXPECTED, match: verdict === EXPECTED };
}
