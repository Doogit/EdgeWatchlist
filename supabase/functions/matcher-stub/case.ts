// U0.9 stub: one fixed record, one fixed version. Removed by U1.5.
import { normalizeEntry } from "../../../packages/matcher/src/normalize.ts";
import { evaluate } from "../../../packages/matcher/src/evaluate.ts";
import type { CnaAffected } from "../../../packages/matcher/src/types.ts";

// Copied verbatim from the CNA `affected` data of CVE-2026-13050 (packages/matcher/fixtures/pilot-cves.json).
export const CVE_ID = "CVE-2026-13050";
export const AFFECTED: CnaAffected[] = [
  {
    vendor: "WatchGuard",
    product: "Fireware OS",
    defaultStatus: "unaffected",
    platforms: ["Default"],
    versions: [
      { version: "2025.1", lessThan: "2026.2.1", versionType: "custom", status: "affected" },
      { version: "12.0", lessThan: "12.12.1", versionType: "custom", status: "affected" },
      { version: "11.8", lessThan: "*", versionType: "custom", status: "affected" },
    ],
  },
];
export const VERSION = "12.11.2";
export const EXPECTED = "affected";

export function run() {
  const verdict = evaluate(AFFECTED.map(normalizeEntry), { version: VERSION });
  return { cve: CVE_ID, version: VERSION, verdict: verdict.status, expected: EXPECTED, match: verdict.status === EXPECTED };
}
