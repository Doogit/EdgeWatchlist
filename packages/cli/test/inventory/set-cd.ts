// U7.9 sets C, C-ID and D: shared loading and running. The store is built from every frozen CVE record under
// packages/matcher/fixtures (the real catalog maps them), so rows meet real rules. Nothing here decides an
// expected value: C's come from expected.json (a separate-context author), D's from its canonical spelling.
import type { CheckDevice, CheckResult } from "../../src/check.ts";
import { runCheck } from "../../src/check.ts";
import { csv, fresh } from "../check-fixtures.ts";
import { type CatalogFile, catalogFiles, type Fixture, ROOT, storeFrom } from "./inventory-fixtures.ts";

export const EXPORTS = "packages/cli/test/fixtures/csv/exports/";
export const SPELLINGS = "packages/cli/test/fixtures/csv/spellings/spellings.jsonl";

/**
 * Parse JSON Lines text: line 1 is the file's header object, each later line is one row. Throws on a line that
 * does not parse and on a blank line (only the final newline may end the text), so no row is skipped.
 */
export function parseJsonl<H, R>(text: string, name: string): { header: H; rows: R[] } {
  if (!text.endsWith("\n")) throw new Error(`${name}: does not end with a newline`);
  const objects = text
    .slice(0, -1)
    .split("\n")
    .map((line, i) => {
      if (line.trim() === "") throw new Error(`${name}: line ${i + 1} is blank`);
      try {
        return JSON.parse(line);
      } catch {
        throw new Error(`${name}: line ${i + 1} is not JSON`);
      }
    });
  const [header, ...rows] = objects;
  return { header: header as H, rows: rows as R[] };
}

/** Every frozen record (arrays of { id, cohort, affected }), first copy of an id wins. */
export async function allFixtures(): Promise<Fixture[]> {
  const dir = new URL("packages/matcher/fixtures/", ROOT);
  const names: string[] = [];
  for await (const f of Deno.readDir(dir)) if (f.name.endsWith(".json")) names.push(f.name);
  names.sort();
  const seen = new Map<string, Fixture>();
  for (const n of names) {
    const data = JSON.parse(await Deno.readTextFile(new URL(n, dir)));
    if (!Array.isArray(data)) continue; // a single raw CVE JSON 5 record, not the frozen-fixture shape
    for (const f of data as Fixture[]) if (Array.isArray(f.affected) && !seen.has(f.id)) seen.set(f.id, f);
  }
  return [...seen.values()];
}

export type Loaded = { fixtures: Fixture[]; files: CatalogFile[] };
let cache: Promise<Loaded> | undefined;
export const loaded = (): Promise<Loaded> => (cache ??= (async () => ({ fixtures: await allFixtures(), files: await catalogFiles() }))());

/** Run CSV text through the CLI's check on a fresh store built from every frozen record. */
export async function checkText(text: string): Promise<CheckResult> {
  const { fixtures, files } = await loaded();
  const store = await storeFrom(fixtures, { files });
  const out = await runCheck({ csv: csv(text.replace(/\r?\n$/, "").split(/\r?\n/)), store, now: fresh });
  if (!out.ok) throw new Error(`check refused the file: ${out.message}`);
  return out.result;
}

/** A device is clear for a CVE when it was checked and the CVE is absent or not_affected/not_listed. */
export function clearFor(d: CheckDevice | undefined, cve: string): boolean {
  if (d?.status !== "checked") return false;
  const item = d.items.find((i) => i.cve === cve);
  return !item || item.verdict === "not_affected" || item.verdict === "not_listed";
}

/** A device gives a clear result at all: checked with no items, or any item not_affected/not_listed. */
export function givesClear(d: CheckDevice): boolean {
  return d.status === "checked" && (d.items.length === 0 || d.items.some((i) => i.verdict === "not_affected" || i.verdict === "not_listed"));
}

export type Spelling = {
  product: string;
  vendor_cell: string;
  product_cell: string;
  canonical: string;
  cna_record: string;
  variant: string;
  kind: string;
  source_url?: string;
  variant_cna_record?: string;
  retrieved_on: string;
  vendor_prints: boolean;
  note?: string;
};

/** The D source rules (panel ruling 1D): problems with one row, empty when it is fine. */
export function lintSpelling(r: Spelling): string[] {
  const bad: string[] = [];
  for (const k of ["product", "vendor_cell", "product_cell", "canonical", "cna_record", "variant", "kind"] as const) {
    if (typeof r[k] !== "string" || r[k].trim() === "") bad.push(`${k} missing`);
  }
  if (!r.source_url && !r.variant_cna_record) bad.push("no source_url or variant_cna_record for the variant");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(r.retrieved_on ?? "")) bad.push("retrieved_on is not a date");
  if (typeof r.vendor_prints !== "boolean") bad.push("vendor_prints is not a boolean");
  if (!/^CVE-\d{4}-\d{4,}$/.test(r.cna_record ?? "")) bad.push("cna_record is not a CVE id");
  if (r.variant_cna_record !== undefined && !/^CVE-\d{4}-\d{4,}$/.test(r.variant_cna_record)) bad.push("variant_cna_record is not a CVE id");
  if (r.source_url !== undefined && !/^https:\/\//.test(r.source_url)) bad.push("source_url is not an https URL");
  // No CPE or NVD source, in any field.
  for (const [k, v] of Object.entries(r)) {
    if (typeof v === "string" && /cpe:|nvd\.nist\.gov/i.test(v)) bad.push(`${k} names a CPE or NVD source`);
  }
  return bad;
}

/** Rows and share of whole-device `unverified` per key, as printed table lines. */
export function shareTable(rows: Array<{ key: string; unverified: boolean }>): string[] {
  const by = new Map<string, { n: number; u: number }>();
  for (const r of rows) {
    const t = by.get(r.key) ?? { n: 0, u: 0 };
    t.n++;
    if (r.unverified) t.u++;
    by.set(r.key, t);
  }
  return [...by].sort(([a], [b]) => a.localeCompare(b)).map(([k, t]) => `${k}: ${t.u}/${t.n} unverified (${Math.round((100 * t.u) / t.n)}%)`);
}
