// U4.20 set G (D-49): an inventory generated from catalog/vendors/*.json, checked by rule-2 invariants that
// are computed from the catalog only. G has no verdict oracle: it says nothing about whether a verdict is right,
// only that no row is dropped, that the catalog's pattern decides `version_pattern_missing` and
// `version_pattern_failed`, and that an end-of-life train row reads as end of life.
import { strict as assert } from "node:assert";
import { runCheck } from "../../src/check.ts";
import { csv, fresh, HEADER } from "../check-fixtures.ts";
import { catalogFiles, readFixtures, storeFrom } from "./inventory-fixtures.ts";
import { LABELLED_CVES } from "./set-a.ts";
import { baseRows, CLIENTS, csvLine, type GRow, SPREAD_ROWS, spread } from "./set-g.ts";

/** What the catalog alone says a row's device must be. */
function expectedOf(r: GRow): { status: string; code: string | null } {
  if (r.pattern === null) return { status: "unverified", code: "version_pattern_missing" };
  if (!new RegExp(r.pattern).test(r.version)) return { status: "unverified", code: "version_pattern_failed" };
  return { status: "checked", code: null };
}

async function setG() {
  const files = await catalogFiles();
  const store = await storeFrom(await readFixtures(LABELLED_CVES), { files });
  const { rows: base, untestableTrains } = baseRows(files);
  const rows = spread(base);
  const out = await runCheck({ csv: csv([HEADER, ...rows.map((r) => csvLine(r))]), store, now: fresh });
  assert.ok(out.ok, out.ok ? "" : out.message);
  return { files, base, rows, untestableTrains, result: out.result };
}

Deno.test("U4.20 set G: the generated inventory covers every catalog product and every end-of-life train", async () => {
  const { files, base, rows, untestableTrains } = await setG();
  const products = files.flatMap((f) => f.products.map((p: { slug: string }) => `${f.vendor.slug}/${p.slug}`));
  const covered = new Set(base.map((r) => `${r.vendorSlug}/${r.productSlug}`));
  assert.deepEqual(products.filter((p) => !covered.has(p)), [], "products with no generated row");
  assert.deepEqual(untestableTrains, [], "end-of-life trains with no version the pattern admits");
  assert.equal(rows.length, Math.max(SPREAD_ROWS, base.length));
  assert.ok(new Set(rows.map((r) => r.client)).size <= CLIENTS);
  console.log(
    `set G: ${base.length} base rows (${base.filter((r) => r.kind === "example").length} examples, ${base.filter((r) => r.kind === "placeholder").length} placeholders, ${base.filter((r) => r.kind === "off_pattern").length} off-pattern, ${base.filter((r) => r.kind === "eol_train").length} end-of-life trains), ${rows.length} spread over ${new Set(rows.map((r) => r.client)).size} clients`,
  );
});

Deno.test("U4.20 set G: rows in equal devices out, nothing dropped, each line once", async () => {
  const { rows, result } = await setG();
  assert.equal(result.devices.length, rows.length);
  const lines = result.devices.map((d) => d.line).sort((a, b) => a - b);
  assert.deepEqual(lines, rows.map((_, i) => i + 2));
  assert.equal(result.warnings.length, 0, JSON.stringify(result.warnings.slice(0, 3)));
});

Deno.test("U4.20 set G: the catalog's pattern decides version_pattern_missing, version_pattern_failed or checked", async () => {
  const { rows, result } = await setG();
  const wrong: string[] = [];
  rows.forEach((r, i) => {
    const d = result.devices.find((x) => x.line === i + 2);
    const want = expectedOf(r);
    const got = d ? { status: d.status, code: d.code } : null;
    if (!got || got.status !== want.status || got.code !== want.code) {
      wrong.push(`${r.productSlug} ${JSON.stringify(r.version)} (${r.kind}): want ${want.status}/${want.code}, got ${got ? `${got.status}/${got.code}` : "no device"}`);
    }
  });
  assert.deepEqual([...new Set(wrong)], []);
});

Deno.test("U4.20 set G: an end-of-life train row reads as end of life on that train", async () => {
  const { rows, result } = await setG();
  const wrong: string[] = [];
  rows.forEach((r, i) => {
    if (r.kind !== "eol_train") return;
    const d = result.devices.find((x) => x.line === i + 2);
    if (d?.eol.status !== "end_of_life" || d.eol.train !== r.train) {
      wrong.push(`${r.productSlug} ${r.version}: want end_of_life on ${r.train}, got ${d ? `${d.eol.status} on ${d.eol.train}` : "no device"}`);
    }
  });
  assert.deepEqual([...new Set(wrong)], []);
});
