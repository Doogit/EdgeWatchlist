import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export interface LabelCatalog {
  vendors: { id: string; products: string[] }[];
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === "string" && v.trim() !== "";

const CVE = /^CVE-\d{4}-\d{4,}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

export function loadCatalog(repoRoot: string): LabelCatalog {
  const dir = join(repoRoot, "catalog", "vendors");
  const vendors = readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => {
      const j = JSON.parse(readFileSync(join(dir, f), "utf8")) as {
        vendor: { slug: string };
        products: { slug: string }[];
      };
      return { id: j.vendor.slug, products: j.products.map((p) => p.slug) };
    });
  return { vendors };
}

export function validateLabels(data: unknown, catalog: LabelCatalog): string[] {
  const errors: string[] = [];
  if (!isObj(data)) return ["labelled set must be a JSON object"];
  if (data.schema_version !== "1.0") errors.push('schema_version must be "1.0"');
  if (!Number.isInteger(data.seed)) errors.push("seed must be an integer");
  if (!nonEmpty(data.sampling)) errors.push("sampling must be a non-empty string");
  if (!Array.isArray(data.labels) || data.labels.length === 0) {
    errors.push("labels must be a non-empty array");
    return errors;
  }
  const seen = new Set<string>();
  data.labels.forEach((l: unknown, i: number) => {
    const at = `labels[${i}]`;
    if (!isObj(l)) {
      errors.push(`${at} must be an object`);
      return;
    }
    if (typeof l.cve_id !== "string" || !CVE.test(l.cve_id)) errors.push(`${at}.cve_id must look like CVE-YYYY-NNNN`);
    const vendor = catalog.vendors.find((v) => v.id === l.vendor);
    if (!vendor) errors.push(`${at}.vendor is not a catalog vendor`);
    if (!nonEmpty(l.product)) errors.push(`${at}.product is required`);
    else if (vendor && !vendor.products.includes(l.product)) errors.push(`${at}.product is not a product of vendor ${vendor.id}`);
    if (!nonEmpty(l.version)) errors.push(`${at}.version is required`);
    if (l.expected !== "affected" && l.expected !== "not_affected") errors.push(`${at}.expected must be affected or not_affected`);
    if (typeof l.advisory_url !== "string" || !l.advisory_url.startsWith("https://") || l.advisory_url.length <= 8)
      errors.push(`${at}.advisory_url must be an https:// URL`);
    if (!nonEmpty(l.quote)) errors.push(`${at}.quote is required`);
    if (!nonEmpty(l.version_range)) errors.push(`${at}.version_range is required`);
    if (typeof l.labelled_on !== "string" || !DATE.test(l.labelled_on)) errors.push(`${at}.labelled_on must be YYYY-MM-DD`);
    if (l.advisory_revision !== "unknown" && (typeof l.advisory_revision !== "string" || !DATE.test(l.advisory_revision)))
      errors.push(`${at}.advisory_revision must be YYYY-MM-DD or "unknown"`);
    if (typeof l.retrieved_on !== "string" || !DATE.test(l.retrieved_on)) errors.push(`${at}.retrieved_on must be YYYY-MM-DD`);
    if (l.conditions !== undefined && !nonEmpty(l.conditions)) errors.push(`${at}.conditions must be non-empty text when present`);
    const key = `${l.cve_id}|${l.product}|${l.version}`;
    if (seen.has(key)) errors.push(`${at} is a duplicate of an earlier (cve_id, product, version)`);
    seen.add(key);
  });
  return errors;
}

/** Labels whose advisory revision is not yet confirmed (a known gap, reported but not an error). */
export function revisionGaps(data: unknown): number {
  if (!isObj(data) || !Array.isArray(data.labels)) return 0;
  return data.labels.filter((l: unknown) => isObj(l) && l.advisory_revision === "unknown").length;
}

export function distinctCveIdErrors(_data: unknown): string[] {
  throw new Error("not implemented");
}

export function validateLabelsText(text: string, catalog: LabelCatalog): string[] {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (e) {
    return [`invalid JSON: ${(e as Error).message}`];
  }
  return validateLabels(data, catalog);
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const text = readFileSync(join(root, "docs/labels/labelled-set.json"), "utf8");
  const errors = validateLabelsText(text, loadCatalog(root));
  for (const e of errors) console.error(e);
  if (!errors.length) {
    const gaps = revisionGaps(JSON.parse(text));
    if (gaps) console.error(`warning: ${gaps} label(s) have advisory_revision "unknown" (revision not yet confirmed)`);
  }
  process.exit(errors.length ? 1 : 0);
}
