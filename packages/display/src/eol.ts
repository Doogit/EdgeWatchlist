// End-of-life display helper (P2, U3.11 stale rule). STUB: signatures and types only.
// Pure: no file, network or clock access. The caller passes `today`.

/** A published end-of-life row (the `eol` object of a safe-versions row, or a catalog train row). */
export type EolRow = {
  /** `supported`, `end_of_life` or `unknown` as published; any other string is unrecognised. */
  status: string;
  /** Calendar date `YYYY-MM-DD`, or null when no date is published. */
  eol_date: string | null;
  /** Source page for the row, or null (the product-level unknown row has none). */
  source_url: string | null;
  /** Date `YYYY-MM-DD` the row was last checked. */
  as_of: string;
};

/** What a reader should show for a row. */
export type EolStatus = "supported" | "end_of_life" | "unknown";

export type EolDisplay = {
  status: EolStatus;
  /** True when `today - as_of` is more than `STALE_MONTHS` months. */
  stale: boolean;
};

/** A row is stale when its `as_of` is more than this many months before `today`. */
export const STALE_MONTHS = 12;

/**
 * Decide the status and staleness to show for a row.
 * `row` may be missing; `today` is a calendar date `YYYY-MM-DD` from the reader's clock.
 */
export function eolDisplay(row: EolRow | null | undefined, today: string): EolDisplay {
  if (!row) return { status: "unknown", stale: false };
  const stale = isStale(row.as_of, today);
  if (row.status === "end_of_life") return { status: "end_of_life", stale };
  if (row.eol_date !== null && DATE.test(row.eol_date) && row.eol_date <= today) {
    return { status: "end_of_life", stale };
  }
  if (row.status === "supported" && !stale) return { status: "supported", stale };
  return { status: "unknown", stale };
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;

/** True when `asOf` is more than STALE_MONTHS calendar months before `today`. A malformed date is stale. */
function isStale(asOf: string, today: string): boolean {
  if (!DATE.test(asOf) || !DATE.test(today)) return true;
  const year = Number(today.slice(0, 4)) - STALE_MONTHS / 12;
  let monthDay = today.slice(5);
  if (monthDay === "02-29") monthDay = "02-28";
  const cutoff = `${String(year).padStart(4, "0")}-${monthDay}`;
  return asOf < cutoff;
}
