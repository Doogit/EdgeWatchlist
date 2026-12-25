// The coverage page's model, read from index.json and the catalog file (ARCHITECTURE 4.1), and from the
// labelled-set figures (docs/labels/accuracy.json, D-45).
// Runs at build time only. Malformed input throws, so a bad file fails the build instead of
// printing a page with missing facts. Unknown fields are ignored (D-47). Imports no fixture (U6.12).

/** One vendor's labelled-set result (D-45), as counts of the versions its advisories call affected. */
export type VendorAccuracy = {
  affectedLabels: number;
  /** The misses and their 95% interval as fractions; null for a vendor under D-45's minimum of labels. */
  missed: { count: number; interval: [number, number] } | null;
  unverified: number;
  skips: number;
};

export type CoverageVendor = {
  name: string;
  products: number;
  outOfScope: { product: string; reason: string }[];
  /** null when the labelled set holds no label for this vendor. */
  accuracy: VendorAccuracy | null;
};

export type CoverageData = {
  /** True only for a build from the test fixtures (COVERAGE_SAMPLE); the page then says so. */
  sample: boolean;
  generatedAt: string;
  lastIngestAt: string;
  since: string;
  plusKev: boolean;
  accuracyChangedOn: string;
  skipsTotal: number;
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

const date = (v: unknown, path: string): string => {
  // Round-trip check: Date.parse rolls "2024-02-30" over to March, so compare the parsed date back.
  const ms = typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v) ? Date.parse(`${v}T00:00:00Z`) : Number.NaN;
  return typeof v === "string" && !Number.isNaN(ms) && new Date(ms).toISOString().slice(0, 10) === v ? v : fail(path, "a YYYY-MM-DD date");
};

const count = (v: unknown, path: string): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : fail(path, "a whole number, 0 or more"));

function schemaV1(v: unknown, path: string): void {
  // Published files carry "1.<minor>" (schemas/v1).
  if (typeof v !== "string" || !/^1\.(0|[1-9]\d*)$/.test(v)) fail(path, "a 1.x version");
}

function interval(v: unknown, path: string): [number, number] {
  const [lo, hi] = Array.isArray(v) && v.length === 2 ? v : [];
  return typeof lo === "number" && typeof hi === "number" && 0 <= lo && lo <= hi && hi <= 1 ? [lo, hi] : fail(path, "two fractions from 0 to 1, the lower first");
}

function parseAccuracy(accuracyIn: unknown): { changedOn: string; skipsTotal: number; bySlug: Map<string, VendorAccuracy> } {
  const accuracy = obj(accuracyIn, "accuracy");
  schemaV1(accuracy.schema_version, "accuracy.schema_version");
  const bySlug = new Map<string, VendorAccuracy>();
  arr(accuracy.vendors, "accuracy.vendors").forEach((vIn, i) => {
    const at = `accuracy.vendors[${i}]`;
    const v = obj(vIn, at);
    const slug = text(v.vendor, `${at}.vendor`);
    if (bySlug.has(slug)) fail(`${at}.vendor`, "listed once");
    const affectedLabels = count(v.affected_labels, `${at}.affected_labels`);
    const misses = count(v.misses, `${at}.misses`);
    const unverified = count(v.affected_unverified, `${at}.affected_unverified`);
    if (misses + unverified > affectedLabels) fail(`${at}.affected_labels`, "at least the misses and unverified labels together");
    if (typeof v.unvalidated !== "boolean") fail(`${at}.unvalidated`, "a boolean");
    bySlug.set(slug, {
      affectedLabels,
      missed: v.unvalidated ? null : { count: misses, interval: interval(v.fn_interval, `${at}.fn_interval`) },
      unverified,
      skips: count(v.skips, `${at}.skips`),
    });
  });
  return { changedOn: date(accuracy.generated_on, "accuracy.generated_on"), skipsTotal: count(accuracy.skips_total, "accuracy.skips_total"), bySlug };
}

export function parseCoverage(indexIn: unknown, catalogIn: unknown, sample: boolean, accuracyIn: unknown): CoverageData {
  const index = obj(indexIn, "index");
  schemaV1(index.schema_version, "index.schema_version");
  const coverage = obj(index.coverage, "index.coverage");
  const since = date(coverage.since, "index.coverage.since");
  if (typeof coverage.plus_kev !== "boolean") fail("index.coverage.plus_kev", "a boolean");
  const status = obj(index.status, "index.status");

  const accuracy = parseAccuracy(accuracyIn);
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
    return {
      name: text(v.name, `${at}.name`),
      products: arr(v.products, `${at}.products`).length,
      outOfScope,
      accuracy: accuracy.bySlug.get(text(v.slug, `${at}.slug`)) ?? null,
    };
  });
  if (vendors.length === 0) fail("catalog.vendors", "an array with at least one vendor");
  vendors.sort((a, b) => a.name.localeCompare(b.name));

  return {
    sample,
    generatedAt: time(index.generated_at, "index.generated_at"),
    lastIngestAt: time(status.last_ingest_at, "index.status.last_ingest_at"),
    since,
    plusKev: coverage.plus_kev,
    accuracyChangedOn: accuracy.changedOn,
    skipsTotal: accuracy.skipsTotal,
    vendors,
  };
}
