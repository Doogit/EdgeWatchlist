// Release train of a version (U3.6, F-08). Pure: the one rule the safe-version table and later units
// (U3.10, U3.11, U4.13) use to put a version in a train. Stub: the build stage fills in the body.
//
//   trainOf(product, version)  the version's first two dot-separated numeric components as written, after the
//                              product's version_pattern gate (as evaluate, D-22) and the vendor profile's clean.
//                              "7.10.1" -> "7.10", "7.1.3" -> "7.1", "7.0.1-5145" -> "7.0", "23.05.1" -> "23.05".
//                              No pattern, an unreadable pattern, or a version failing it -> null. Never throws.

export interface TrainProduct {
  /** Vendor name or slug; picks the vendor profile's version cleaning. */
  vendor: string;
  /** The catalog version_pattern (D-22). Unset, null or empty: no train. */
  versionPattern?: string | null;
}

export function trainOf(_product: TrainProduct, _version: string): string | null {
  throw new Error("not implemented");
}
