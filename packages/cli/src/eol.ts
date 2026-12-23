// U4.13 (D-67): the end-of-life field of a device. Display only: it takes no part in a verdict, a count or an
// exit code. The catalog rows are fetched data (rule 5): read as data, anything malformed is unknown, and a
// link is carried only when it is a plain https URL.
import { eolDisplay, type EolRow, isDate } from "../../display/src/eol.ts";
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
// A real calendar date, or null.
const date = (v: unknown): string | null => (isDate(v) ? v : null);
// ASCII printable, no space: no control, no line break, no bidi or other invisible character.
export const link = (v: unknown): string | null => (typeof v === "string" && v.length <= 300 && /^https:\/\/[\x21-\x7e]+$/.test(v) ? v : null);

// The one row for `train`: undefined when no row names it; null (unknown) when more than one does, or when the
// one row is malformed.
function rowOf(rows: unknown[], train: string): EolRow | null | undefined {
  const named = rows.filter((v) => isObj(v) && v.train === train);
  if (named.length === 0) return undefined;
  return named.length > 1 ? null : eolRow(named[0]);
}

/** A published row, or null when malformed: status or as_of not a string, eol_date missing or neither null nor a string. */
export function eolRow(v: unknown): EolRow | null {
  if (!isObj(v) || typeof v.status !== "string" || typeof v.as_of !== "string") return null;
  if (!Object.hasOwn(v, "eol_date") || (v.eol_date !== null && typeof v.eol_date !== "string")) return null;
  return { status: v.status, eol_date: v.eol_date, source_url: link(v.source_url), as_of: v.as_of };
}

/** The status in words; `unknown (stale)` when a row was not re-checked within the stale limit. */
export function eolLabel(row: EolRow | null, today: string): string {
  const shown = eolDisplay(row, today);
  return shown.status === "unknown" && shown.stale ? "unknown (stale)" : shown.status === "end_of_life" ? "end of life" : shown.status;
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
    const own = train === null ? undefined : rowOf(rows, train);
    if (own !== undefined) row = own;
    else {
      // No row names the train (or the version has no train): the product-level "*" row applies, read as
      // unknown whatever its status or date, so it adds only as_of and source_url (U3.11).
      const star = rowOf(rows, "*");
      row = star ? { ...star, status: "unknown", eol_date: null } : null;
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
    label: eolLabel(row, today),
    train,
    eol_date: row ? date(row.eol_date) : null,
    source_url: row ? row.source_url : null,
    as_of: asOf,
    stale: row ? shown.stale : false,
    banner,
    hardware: { tracked: false, note: HARDWARE_NOTE, url: hardwareUrl },
  };
}
