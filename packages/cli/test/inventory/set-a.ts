// U4.20 set A rows (D-49): one CSV row per labelled pair in docs/labels/labelled-set.json. The vendor and
// product cells are the frozen record's own CNA strings for the labelled product (a catalog alias match), so
// the row runs the CLI's CSV parse, catalog resolve and vendor-file read. Expected values are the labels.
import { aliasKey, aliasMap, type CatalogFile, catalogFiles, type Fixture, readFixtures, ROOT } from "./inventory-fixtures.ts";

export type Label = { cve_id: string; vendor: string; product: string; version: string; expected: string };
export type ARow = { label: Label; vendor: string; product: string };

export const LABELLED_CVES = "packages/matcher/fixtures/labelled-cves.json";

export async function aRows(): Promise<{
  labels: Label[];
  rows: ARow[];
  skipped: Array<{ label: Label; why: string }>;
  fixtures: Fixture[];
  files: CatalogFile[];
}> {
  const labels: Label[] = JSON.parse(await Deno.readTextFile(new URL("docs/labels/labelled-set.json", ROOT))).labels;
  const fixtures = await readFixtures(LABELLED_CVES);
  const files = await catalogFiles();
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
