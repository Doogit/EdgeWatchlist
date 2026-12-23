// U4.20 set A rows (D-49): one CSV row per labelled pair in docs/labels/labelled-set.json. The vendor and
// product cells are the frozen record's own CNA strings for the labelled product (a catalog alias match), so
// the row runs the CLI's CSV parse, catalog resolve and vendor-file read. Expected values are the labels.
import { HEADER } from "../check-fixtures.ts";
import { aliasKey, aliasMap, type CatalogFile, catalogFiles, cell, type Fixture, readFixtures, ROOT } from "./inventory-fixtures.ts";

export type Label = { cve_id: string; vendor: string; product: string; version: string; expected: string };
export type ARow = { label: Label; vendor: string; product: string };

export const LABELLED_CVES = "packages/matcher/fixtures/labelled-cves.json";

export type ASet = {
  labels: Label[];
  rows: ARow[];
  skipped: Array<{ label: Label; why: string }>;
  fixtures: Fixture[];
  files: CatalogFile[];
};

export async function aRows(): Promise<ASet> {
  const labels: Label[] = JSON.parse(await Deno.readTextFile(new URL("docs/labels/labelled-set.json", ROOT))).labels;
  return aRowsFrom(labels, await readFixtures(LABELLED_CVES), await catalogFiles());
}

/** The same rows from data already loaded (the net step has no read permission and passes static imports). */
export function aRowsFrom(labels: Label[], fixtures: Fixture[], files: CatalogFile[]): ASet {
  const where = aliasMap(files);
  const rows: ARow[] = [];
  const skipped: Array<{ label: Label; why: string }> = [];
  for (const label of labels) {
    const record = fixtures.find((f) => f.id === label.cve_id);
    if (!record) {
      skipped.push({ label, why: "no frozen record" });
      continue;
    }
    const entry = record.affected.find((a) => {
      const hit = where.get(aliasKey(a.vendor ?? "", a.product ?? ""));
      return hit?.vendor === label.vendor && hit.product === label.product;
    });
    if (!entry) {
      skipped.push({ label, why: "no CNA entry maps to the labelled product" });
      continue;
    }
    rows.push({ label, vendor: entry.vendor as string, product: entry.product as string });
  }
  return { labels, rows, skipped, fixtures, files };
}

/** The set A rows as CSV lines, header first; row i is CSV line i + 2. */
export function aLines(rows: ARow[]): string[] {
  return [HEADER, ...rows.map((r, i) => `Lab-A,a-${i},${cell(r.vendor)},${cell(r.product)},${cell(r.label.version)},,,`)];
}
