// The coverage page's model, read from index.json and the catalog file (ARCHITECTURE 4.1).
// Runs at build time only. Malformed input throws, so a bad file fails the build instead of
// printing a page with missing facts. Unknown fields are ignored (D-47). Imports no fixture (U6.12).

export type CoverageVendor = {
  name: string;
  products: number;
  outOfScope: { product: string; reason: string }[];
};

export type CoverageData = {
  /** True only for a build from the test fixtures (COVERAGE_SAMPLE); the page then says so. */
  sample: boolean;
  generatedAt: string;
  lastIngestAt: string;
  since: string;
  plusKev: boolean;
  vendors: CoverageVendor[];
};

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?Z$/;
const MAX_TEXT = 200;

function fail(path: string, want: string): never {
  throw new Error(`coverage data: ${path} must be ${want}`);
}

const obj = (v: unknown, path: string): Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : fail(path, "an object");

const arr = (v: unknown, path: string): unknown[] => (Array.isArray(v) ? v : fail(path, "an array"));

const text = (v: unknown, path: string): string =>
  typeof v === "string" && v.trim() !== "" && v.length <= MAX_TEXT ? v : fail(path, `a non-empty string of at most ${MAX_TEXT} characters`);

const time = (v: unknown, path: string): string =>
  typeof v === "string" && ISO_TIME.test(v) && !Number.isNaN(Date.parse(v)) ? v : fail(path, "a UTC ISO 8601 time");

function schemaV1(v: unknown, path: string): void {
  // Published files carry "1.<minor>" (schemas/v1).
  if (typeof v !== "string" || !/^1\.(0|[1-9]\d*)$/.test(v)) fail(path, "a 1.x version");
}

export function parseCoverage(indexIn: unknown, catalogIn: unknown, sample: boolean): CoverageData {
  const index = obj(indexIn, "index");
  schemaV1(index.schema_version, "index.schema_version");
  const coverage = obj(index.coverage, "index.coverage");
  const since = coverage.since;
  // Round-trip check: Date.parse rolls "2024-02-30" over to March, so compare the parsed date back.
  const sinceMs = typeof since === "string" && /^\d{4}-\d{2}-\d{2}$/.test(since) ? Date.parse(`${since}T00:00:00Z`) : Number.NaN;
  if (typeof since !== "string" || Number.isNaN(sinceMs) || new Date(sinceMs).toISOString().slice(0, 10) !== since) {
    fail("index.coverage.since", "a YYYY-MM-DD date");
  }
  if (typeof coverage.plus_kev !== "boolean") fail("index.coverage.plus_kev", "a boolean");
  const status = obj(index.status, "index.status");

  const catalog = obj(catalogIn, "catalog");
  schemaV1(catalog.schema_version, "catalog.schema_version");
  const vendors = arr(catalog.vendors, "catalog.vendors").map((vIn, i): CoverageVendor => {
    const at = `catalog.vendors[${i}]`;
    const v = obj(vIn, at);
    // Required (may be empty): a missing or renamed list must fail, not hide the out-of-scope products.
    const outOfScope = arr(v.out_of_scope, `${at}.out_of_scope`).map((aIn, j) => {
      const a = obj(aIn, `${at}.out_of_scope[${j}]`);
      return {
        product: text(a.product, `${at}.out_of_scope[${j}].product`),
        reason: text(a.reason, `${at}.out_of_scope[${j}].reason`),
      };
    });
    return { name: text(v.name, `${at}.name`), products: arr(v.products, `${at}.products`).length, outOfScope };
  });
  if (vendors.length === 0) fail("catalog.vendors", "an array with at least one vendor");
  vendors.sort((a, b) => a.name.localeCompare(b.name));

  return {
    sample,
    generatedAt: time(index.generated_at, "index.generated_at"),
    lastIngestAt: time(status.last_ingest_at, "index.status.last_ingest_at"),
    since,
    plusKev: coverage.plus_kev,
    vendors,
  };
}
