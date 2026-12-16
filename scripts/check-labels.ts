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
// A real calendar day: the regex shape, and it survives a round trip through Date.
const isDay = (v: unknown): v is string =>
  typeof v === "string" && DATE.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00Z`)) && new Date(`${v}T00:00:00Z`).toISOString().slice(0, 10) === v;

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
    if (!isDay(l.labelled_on)) errors.push(`${at}.labelled_on must be a real date, YYYY-MM-DD`);
    if (l.advisory_revision !== "unknown" && !isDay(l.advisory_revision))
      errors.push(`${at}.advisory_revision must be a real date, YYYY-MM-DD, or "unknown"`);
    if (!isDay(l.retrieved_on)) errors.push(`${at}.retrieved_on must be a real date, YYYY-MM-DD`);
    // ISO days compare as strings.
    if (isDay(l.advisory_revision) && isDay(l.retrieved_on) && l.advisory_revision > l.retrieved_on)
      errors.push(`${at}.advisory_revision must not be after retrieved_on`);
    if (isDay(l.retrieved_on) && isDay(l.labelled_on) && l.retrieved_on > l.labelled_on)
      errors.push(`${at}.retrieved_on must not be after labelled_on`);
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

/** The real labelled set must cover at least 30 distinct cve_ids (not applied to small fixtures). No upper limit (D-45, 2026-12-16). */
export function distinctCveIdErrors(data: unknown): string[] {
  if (!isObj(data) || !Array.isArray(data.labels)) return [];
  const ids = new Set(data.labels.map((l: unknown) => (isObj(l) ? l.cve_id : undefined)));
  return ids.size >= 30 ? [] : [`labelled set must cover at least 30 distinct cve_ids, found ${ids.size}`];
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
  if (!errors.length) errors.push(...distinctCveIdErrors(JSON.parse(text)));
  for (const e of errors) console.error(e);
  if (!errors.length) {
    const gaps = revisionGaps(JSON.parse(text));
    if (gaps) console.error(`warning: ${gaps} label(s) have advisory_revision "unknown" (revision not yet confirmed)`);
  }
  process.exit(errors.length ? 1 : 0);
}
