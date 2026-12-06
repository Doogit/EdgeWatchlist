// Format check for docs/labels/labelled-set.json (U2.13a). Contract: docs/labels/README.md.
import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export interface LabelCatalog {
  vendors: { id: string; products: string[] }[];
}

// Returns a list of errors; an empty list means the data is valid.
export function validateLabels(_data: unknown, _catalog: LabelCatalog): string[] {
  throw new Error("not implemented");
}

// Count of labels whose advisory_revision is "unknown".
export function revisionGaps(_data: unknown): number {
  throw new Error("not implemented");
}

// Same check on raw file text; malformed JSON is an error, not a throw.
export function validateLabelsText(_text: string, _catalog: LabelCatalog): string[] {
  throw new Error("not implemented");
}

export function loadCatalog(repoRoot: string): LabelCatalog {
  const dir = join(repoRoot, "catalog", "vendors");
  const vendors = readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .map((f) => {
      const j = JSON.parse(readFileSync(join(dir, f), "utf8")) as { vendor: { slug: string }; products: { slug: string }[] };
      return { id: j.vendor.slug, products: j.products.map((p) => p.slug) };
    });
  return { vendors };
}

function main(): void {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const path = join(root, "docs", "labels", "labelled-set.json");
  if (!existsSync(path)) {
    console.error("check-labels: docs/labels/labelled-set.json is missing");
    process.exit(1);
  }
  const errors = validateLabelsText(readFileSync(path, "utf8"), loadCatalog(root));
  for (const e of errors) console.error(`check-labels: ${e}`);
  console.log(`check-labels: ${errors.length ? "FAILED" : "ok"}`);
  process.exit(errors.length ? 1 : 0);
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  main();
}
