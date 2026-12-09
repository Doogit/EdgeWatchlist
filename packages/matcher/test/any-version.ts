// Test-only: evaluate and evaluateEntry that pass a pattern allowing any version when the call gives none.
// U2.8 (D-22) makes the product's catalog pattern part of every verdict; hand-built entries in these
// tests have no catalog product. Tests that need a real pattern pass `versionPattern` themselves.
import { evaluate as realEvaluate, evaluateEntry as realEvaluateEntry } from "../src/evaluate.ts";
import type { Installed } from "../src/evaluate.ts";
import type { NormalizedEntry } from "../src/types.ts";

export const ANY_VERSION_TEST_ONLY = "^.+$";
const withAny = (i: Installed): Installed => ("versionPattern" in i ? i : { ...i, versionPattern: ANY_VERSION_TEST_ONLY });

export const evaluate = (entries: NormalizedEntry[], installed: Installed) => realEvaluate(entries, withAny(installed));
export const evaluateEntry = (entry: NormalizedEntry, installed: Installed) => realEvaluateEntry(entry, withAny(installed));
