// U3.11 train keys (F-08, D-67): every catalog lifecycle row's `train` must be a value U3.6's trainOf(product,
// version) returns for some version in that train, so the catalog and the safe-versions table name a train the same
// way and the row's `eol` reaches its table row. The product-level "*" row is exempt.
//
// trainOf needs a version, and a row names only its train, so this tries versions built from the key: each prefix
// and suffix below around it. A key passes when one of them passes the product's version_pattern and trainOf gives
// the key back. A product whose pattern admits none of these shapes fails here, never silently: add its shape.
// Pure; scripts/test/catalog-train-keys.test.ts runs it over every catalog file.
import { trainOf } from "../packages/matcher/src/train.ts";

export interface TrainKeyIssue {
  vendor: string;
  product: string;
  train: string;
  message: string;
}

const PREFIXES = ["", "v", "RoomOS ", "QTS ", "QuTS hero h", "QuTS cloud c"];
const SUFFIXES = [
  "",
  ".0",
  ".1",
  ".0.0",
  ".1.1",
  ".0.0.0",
  ".1.1.1",
  ".0.0.0000",
  ".1.1.1111",
  ".0-00000",
  ".1-12345",
  "(1)",
  "(1a)",
  ".0-RELEASE",
  "-RELEASE",
  ".0 p1",
  " patch 1",
];

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

const produces = (product: { vendor: string; versionPattern: string | null }, train: string): boolean =>
  PREFIXES.some((pre) => SUFFIXES.some((suf) => trainOf(product, `${pre}${train}${suf}`) === train));

/** Issues for every train key trainOf could not produce; [] when every key is one it produces. */
export function trainKeyIssues(files: unknown[]): TrainKeyIssue[] {
  const issues: TrainKeyIssue[] = [];
  for (const f of files) {
    if (!isObj(f) || !isObj(f.vendor) || !Array.isArray(f.products)) continue;
    const vendor = String(f.vendor.slug ?? "");
    for (const p of f.products) {
      if (!isObj(p) || !Array.isArray(p.trains)) continue;
      const product = { vendor, versionPattern: typeof p.version_pattern === "string" ? p.version_pattern : null };
      for (const row of p.trains) {
        const train = isObj(row) && typeof row.train === "string" ? row.train : String(isObj(row) ? row.train : row);
        if (train === "*") continue;
        const found = produces(product, train);
        // trainOf keeps parts as written, so "7.04" round-trips where versions are written "7.4". A leading-zero key
        // is refused when the unpadded key also passes; pfSense Plus "23.05" stays, as its pattern never admits "23.5".
        const unpadded = train.replace(/(^|\.)0+(\d)/g, "$1$2");
        if (found && unpadded !== train && produces(product, unpadded)) {
          issues.push({
            vendor,
            product: String(p.slug),
            train,
            message: `train ${JSON.stringify(train)} is not the spelling versions use: write ${JSON.stringify(unpadded)} (F-08)`,
          });
        } else if (!found) {
          issues.push({
            vendor,
            product: String(p.slug),
            train,
            message: product.versionPattern
              ? `train ${JSON.stringify(train)} is not what trainOf gives for a version in it (F-08)`
              : `train ${JSON.stringify(train)} on a product with no version_pattern: trainOf gives no train (F-08)`,
          });
        }
      }
    }
  }
  return issues;
}
