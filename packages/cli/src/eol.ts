// U4.13 (D-67): the end-of-life field of a device. Display only: it takes no part in a verdict, a count or an
// exit code. The catalog rows are fetched data (rule 5): read as data, anything malformed is unknown, and a
// link is carried only when it is a plain https URL.
import { eolDisplay, type EolRow } from "../../display/src/eol.ts";
import { trainOf } from "../../matcher/src/train.ts";

export const EOL_BANNER = "Vendor may no longer assess this release for new CVEs. No listing is not evidence of safety.";
export const HARDWARE_NOTE = "Hardware end of life is not tracked.";

export type DeviceEol = {
  status: "supported" | "end_of_life" | "unknown";
  /** `unknown (stale)` when a supported row is older than the stale limit; otherwise the status in words. */
  label: string;
  train: string | null;
  eol_date: string | null;
  source_url: string | null;
  as_of: string | null;
  stale: boolean;
  banner: string | null;
  hardware: { tracked: false; note: string; url: string | null };
};

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const date = (v: unknown): string | null => (typeof v === "string" && DATE.test(v) ? v : null);
// ASCII printable, no space: no control, no line break, no bidi or other invisible character.
const link = (v: unknown): string | null => (typeof v === "string" && v.length <= 300 && /^https:\/\/[\x21-\x7e]+$/.test(v) ? v : null);

function rowOf(v: unknown, train: string): EolRow | null {
  if (!isObj(v) || v.train !== train || typeof v.status !== "string" || typeof v.as_of !== "string") return null;
  return { status: v.status, eol_date: typeof v.eol_date === "string" ? v.eol_date : null, source_url: link(v.source_url), as_of: v.as_of };
}

/** Catalog row for the device's train; the catalog slugs come from resolve (never looked up again here). */
export function deviceEol(
  catalog: unknown,
  vendorSlug: string | null,
  productSlug: string | null,
  version: string | null,
  today: string,
  notListed: number,
): DeviceEol {
  const vendor = isObj(catalog) && Array.isArray(catalog.vendors) ? catalog.vendors.find((v) => isObj(v) && v.slug === vendorSlug) : undefined;
  const product = isObj(vendor) && Array.isArray(vendor.products) ? vendor.products.find((p) => isObj(p) && p.slug === productSlug) : undefined;
  const hardwareUrl = isObj(vendor) ? link(vendor.hardware_eol_url) : null;
  let train: string | null = null;
  let row: EolRow | null = null;
  if (isObj(product) && typeof vendorSlug === "string" && typeof version === "string") {
    const pattern = typeof product.version_pattern === "string" ? product.version_pattern : null;
    train = trainOf({ vendor: vendorSlug, versionPattern: pattern }, version);
    const rows: unknown[] = Array.isArray(product.trains) ? product.trains : [];
    // No train from the version: only the product-level row ("*") can apply.
    const key = train ?? "*";
    for (const r of rows) {
      row = rowOf(r, key);
      if (row) break;
    }
  }
  const shown = eolDisplay(row, today);
  const asOf = row ? date(row.as_of) : null;
  let banner: string | null = null;
  if (shown.status === "end_of_life" && notListed > 0) {
    banner = shown.stale && asOf ? `${EOL_BANNER} Status as of ${asOf}, not re-checked in 12 months.` : EOL_BANNER;
  }
  return {
    status: shown.status,
    label: shown.status === "unknown" && shown.stale && row ? "unknown (stale)" : shown.status === "end_of_life" ? "end of life" : shown.status,
    train,
    eol_date: row ? date(row.eol_date) : null,
    source_url: row ? row.source_url : null,
    as_of: asOf,
    stale: row ? shown.stale : false,
    banner,
    hardware: { tracked: false, note: HARDWARE_NOTE, url: hardwareUrl },
  };
}
