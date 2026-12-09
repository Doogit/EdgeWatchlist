// Release train of a version (U3.6, F-08). Pure: the one rule the safe-version table and later units
// (U3.10, U3.11, U4.13) use to put a version in a train.
//
//   trainOf(product, version)  the version's first two dot-separated numeric components as written, after the
//                              product's version_pattern gate (as evaluate, D-22) and the vendor profile's clean.
//                              "7.10.1" -> "7.10", "7.1.3" -> "7.1", "7.0.1-5145" -> "7.0", "23.05.1" -> "23.05".
//                              No pattern, an unreadable pattern, or a version failing it -> null. Never throws.
import { backtrackChoices } from "./evaluate.ts";
import { genericClean, profileFor } from "./profiles.ts";

export interface TrainProduct {
  /** Vendor name or slug; picks the vendor profile's version cleaning. */
  vendor: string;
  /** The catalog version_pattern (D-22). Unset, null or empty: no train. */
  versionPattern?: string | null;
}

// The same limits as evaluate's pattern gate (D-22): a version over 64 characters, a pattern over 200
// characters or with more than 10 000 backtracking choices, or one that does not compile, is refused.
const MAX_VERSION = 64;
const MAX_PATTERN_LENGTH = 200;
const MAX_BACKTRACK_CHOICES = 10_000;

// One compiled RegExp per pattern string (catalog patterns only); null means the pattern could not be read.
const compiled = new Map<string, RegExp | null>();
function compile(pattern: string): RegExp | null {
  let re = compiled.get(pattern);
  if (re === undefined) {
    try {
      re = pattern.length > MAX_PATTERN_LENGTH || !(backtrackChoices(pattern) <= MAX_BACKTRACK_CHOICES) ? null : new RegExp(pattern);
    } catch {
      re = null;
    }
    compiled.set(pattern, re);
  }
  return re;
}

/** The train with no pattern gate: the vendor profile's clean, then the first two numeric components as written. */
export function trainKey(vendor: string, version: string): string | null {
  if (typeof version !== "string") return null;
  const profile = profileFor(typeof vendor === "string" ? vendor : "");
  const m = /^(\d+)\.(\d+)/.exec((profile.clean ?? genericClean)(version).value);
  return m ? `${m[1]}.${m[2]}` : null;
}

export function trainOf(product: TrainProduct, version: string): string | null {
  const pattern = product?.versionPattern;
  if (typeof pattern !== "string" || pattern === "" || typeof version !== "string") return null;
  const re = compile(pattern);
  const v = version.trim();
  if (!re || v.length > MAX_VERSION || !re.test(v)) return null;
  return trainKey(product.vendor, v);
}
