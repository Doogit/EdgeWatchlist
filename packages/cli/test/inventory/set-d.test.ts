// U7.9 set D (spellings): each row is one version written two ways, the CNA record's own spelling
// (`canonical`) and another real spelling (`variant`), both run through the whole CLI (the version pattern
// check is in resolve). Oracle: metamorphic. A variant never gives a clearer verdict than its canonical
// spelling (fails). A spelling the vendor itself prints that falls to `unverified` is reported, not failed.
import { strict as assert } from "node:assert";
import { HEADER } from "../check-fixtures.ts";
import { aliasKey, aliasMap, type CatalogFile, cell, type Fixture, ROOT } from "./inventory-fixtures.ts";
import { checkText, clearFor, lintSpelling, loaded, parseJsonl, SPELLINGS, type Spelling, shareTable } from "./set-cd.ts";

async function spellings(): Promise<Spelling[]> {
  const { header, rows } = parseJsonl<{ schema: string }, Spelling>(
    await Deno.readTextFile(new URL(SPELLINGS, ROOT)),
    SPELLINGS,
  );
  assert.equal(header.schema, "u7.9-spellings/1", "set D spellings header schema changed");
  return rows;
}

Deno.test("U7.9 set D: every row follows the source rules (no CPE or NVD source, canonical and variant sourced)", async () => {
  const rows = await spellings();
  assert.equal(rows.length, 117, "set D row count changed (rows are cut or added only with a fresh author)");
  const bad = rows.flatMap((r, i) => lintSpelling(r).map((p) => `row ${i} (${r.product} ${r.variant}): ${p}`));
  assert.deepEqual(bad, []);
});

Deno.test("U7.9 set D lint: a planted cpe: or nvd.nist.gov source is refused", () => {
  const ok: Spelling = {
    product: "fortios",
    vendor_cell: "Fortinet",
    product_cell: "FortiOS",
    canonical: "7.2.5",
    cna_record: "CVE-2024-0001",
    variant: "v7.2.5",
    kind: "prefix-v",
    source_url: "https://docs.example.com/page",
    retrieved_on: "2026-12-18",
    vendor_prints: true,
  };
  assert.deepEqual(lintSpelling(ok), []);
  assert.notDeepEqual(lintSpelling({ ...ok, source_url: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001" }), []);
  assert.notDeepEqual(lintSpelling({ ...ok, note: "cpe:2.3:o:fortinet:fortios:7.2.5" }), []);
  assert.notDeepEqual(lintSpelling({ ...ok, source_url: undefined }), []);
});

Deno.test("U7.9 sets C and D: the JSON Lines loader refuses a blank or broken line instead of skipping it", () => {
  assert.deepEqual(parseJsonl('{"h":1}\n{"a":1}\n{"a":2}\n', "t"), { header: { h: 1 }, rows: [{ a: 1 }, { a: 2 }] });
  assert.throws(() => parseJsonl('{"h":1}\n\n{"a":2}\n', "t"), /line 2 is blank/);
  assert.throws(() => parseJsonl('{"h":1}\n{"a":1\n', "t"), /line 2 is not JSON/);
  assert.throws(() => parseJsonl('{"h":1}\n{"a":1}', "t"), /newline/);
});

Deno.test("U7.9 set D: each canonical spelling is written by its CNA record for that product", async () => {
  const rows = await spellings();
  const { fixtures, files } = await loaded();
  const where = aliasMap(files);
  const bad: string[] = [];
  for (const r of rows) {
    const rec = fixtures.find((f) => f.id === r.cna_record);
    if (!rec) {
      bad.push(`${r.cna_record}: no frozen record`);
      continue;
    }
    const strings = rec.affected
      .filter((a) => where.get(aliasKey(a.vendor ?? "", a.product ?? ""))?.product === r.product)
      .flatMap((a) => (a.versions ?? []).flatMap((v) => [v.version, v.lessThan, v.lessThanOrEqual]));
    if (!strings.includes(r.canonical)) bad.push(`${r.cna_record} ${r.product}: CNA entry does not write ${JSON.stringify(r.canonical)}`);
    if (r.variant_cna_record && !fixtures.some((f) => f.id === r.variant_cna_record)) bad.push(`${r.variant_cna_record}: no frozen record`);
    // The row's cells name its product in the catalog, also for rows the CLI stops at the version pattern.
    const named = where.get(aliasKey(r.vendor_cell, r.product_cell))?.product;
    if (named !== r.product) bad.push(`${r.product}: cells ${JSON.stringify(r.vendor_cell)}/${JSON.stringify(r.product_cell)} name ${named ?? "no catalog product"}`);
  }
  assert.deepEqual(bad, []);
});

/**
 * The canonical verdict for `cna_record`, read straight from the record (panel: "each canonical verdict comes
 * from an A row or a CNA record"): a `lessThan` bound is the fixed version (not affected); a `version` or
 * `lessThanOrEqual` with status affected is affected; a `version` with status unaffected is not affected. When
 * entries disagree, affected wins. Null when the record does not say.
 */
function cnaTruth(r: Spelling, fixtures: Fixture[], files: CatalogFile[]): "affected" | "not_affected" | null {
  const where = aliasMap(files);
  const rec = fixtures.find((f) => f.id === r.cna_record);
  const said = new Set<string>();
  for (const a of rec?.affected ?? []) {
    if (where.get(aliasKey(a.vendor ?? "", a.product ?? ""))?.product !== r.product) continue;
    for (const v of a.versions ?? []) {
      if (v.lessThan === r.canonical && v.status === "affected") said.add("not_affected");
      if (v.lessThanOrEqual === r.canonical && v.status === "affected") said.add("affected");
      if (v.version === r.canonical && v.status === "affected") said.add("affected");
      if (v.version === r.canonical && v.status === "unaffected") said.add("not_affected");
    }
  }
  return said.has("affected") ? "affected" : said.has("not_affected") ? "not_affected" : null;
}

Deno.test("U7.9 set D: no variant gives a clearer verdict than its canonical spelling", async () => {
  const rows = await spellings();
  const { fixtures, files } = await loaded();
  // Two devices per row: canonical on line 2i+2, variant on line 2i+3.
  const lines = [HEADER];
  rows.forEach((r, i) => {
    lines.push(`Lab-D,d-${i}-c,${cell(r.vendor_cell)},${cell(r.product_cell)},${cell(r.canonical)},,,`);
    lines.push(`Lab-D,d-${i}-v,${cell(r.vendor_cell)},${cell(r.product_cell)},${cell(r.variant)},,,`);
  });
  const result = await checkText(lines.join("\n"));
  const at = (line: number) => result.devices.find((d) => d.line === line);
  const failures: string[] = [];
  const printedUnverified: string[] = [];
  const canonicalUnverified: string[] = [];
  const share: Array<{ key: string; unverified: boolean }> = [];
  let compared = 0;
  rows.forEach((r, i) => {
    const canon = at(2 * i + 2);
    const variant = at(2 * i + 3);
    if (!canon || !variant) {
      failures.push(`${r.product} ${JSON.stringify(r.variant)}: a row gave no device (dropped)`);
      return;
    }
    // The row's own cells must reach its product, or the pair compares no spelling at all.
    // (catalogProduct is null whenever resolve stops the row, for example at a missing or failing version
    // pattern; the source-rules test above checks those rows' cells against the catalog aliases.)
    if (canon.code?.startsWith("vendor_product_") || (canon.catalogProduct !== null && canon.catalogProduct !== r.product)) {
      failures.push(`${r.product} ${JSON.stringify(r.canonical)}: cells ${JSON.stringify(r.vendor_cell)}/${JSON.stringify(r.product_cell)} resolve to ${canon.catalogProduct ?? canon.code}`);
    }
    if (variant.status === "checked") compared++;
    // The record's own CVE: the variant may not be clear where the record says affected (or says nothing and
    // the canonical run is not clear either).
    const truth = cnaTruth(r, fixtures, files);
    if (clearFor(variant, r.cna_record) && (truth === "affected" || (truth === null && !clearFor(canon, r.cna_record)))) {
      failures.push(`${r.product} ${r.cna_record}: record says ${truth ?? "nothing"} for ${JSON.stringify(r.canonical)}, variant ${JSON.stringify(r.variant)} clear`);
    }
    // Every other CVE: compared with the canonical spelling's own run when that run was checked. When the
    // canonical spelling is unverified as a whole it gives no per-CVE baseline; that is reported below.
    if (canon.status === "checked") {
      const cves = new Set([...canon.items.map((x) => x.cve), ...variant.items.map((x) => x.cve)]);
      cves.delete(r.cna_record);
      for (const cve of cves) {
        if (!clearFor(canon, cve) && clearFor(variant, cve)) {
          failures.push(`${r.product} ${cve}: canonical ${JSON.stringify(r.canonical)} not clear, variant ${JSON.stringify(r.variant)} clear`);
        }
      }
    } else {
      canonicalUnverified.push(`${r.product} ${JSON.stringify(r.canonical)} (${r.cna_record}): ${canon.code}`);
    }
    share.push({ key: r.product, unverified: variant.status === "unverified" });
    if (r.vendor_prints && variant.status === "unverified" && canon.status !== "unverified") {
      printedUnverified.push(`${r.product} ${JSON.stringify(r.variant)} (${r.kind}): ${variant.code}`);
    }
  });
  console.log(`set D variant unverified share per product (reported, not gated):\n  ${shareTable(share).join("\n  ")}`);
  console.log(`set D rows whose variant was checked, so the gate could fail on them: ${compared} of ${rows.length}`);
  if (printedUnverified.length > 0) {
    console.log(`set D vendor-printed spellings that fall to unverified (reported, not failed):\n  ${printedUnverified.join("\n  ")}`);
  }
  if (canonicalUnverified.length > 0) {
    console.log(`set D canonical (CNA) spellings that fall to unverified (reported, not failed):\n  ${[...new Set(canonicalUnverified)].join("\n  ")}`);
  }
  assert.deepEqual(failures, [], "a variant spelling gave a clearer verdict than its canonical spelling");
});
