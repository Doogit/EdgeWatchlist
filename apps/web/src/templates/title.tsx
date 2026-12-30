// U6.9 section 1: what the record is and its status, the data's date and any notice about the whole page.
// Every fetched string is escaped and rendered as text (rule 5).
import { CoverageWindow } from "../coverage-window.tsx";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { isDate } from "../../../../packages/display/src/eol.ts";
import { escapeVisible, ROUTE_MAX } from "./escape.ts";

type Obj = Record<string, unknown>;
const TITLE_MAX = 500;

export function calendarDay(at: unknown): string | null {
  const day = typeof at === "string" ? at.slice(0, 10) : "";
  const ok = typeof at === "string" && isDate(day) && (at.length === 10 || (at[10] === "T" && !Number.isNaN(Date.parse(at))));
  return ok ? day : null;
}

export function withdrawnLine(at: unknown): string {
  const day = calendarDay(at);
  return day ? `This CVE was withdrawn by its CNA on ${day}.` : "This CVE was withdrawn by its CNA.";
}

const str = (v: unknown) => (typeof v === "string" ? escapeVisible(v, ROUTE_MAX) : null);

export function Title({ id, cve, vendorNames, notices }: { id: string; cve: Obj | null; vendorNames: string[]; notices: ReactNode }) {
  const title = cve && typeof cve.title === "string" ? escapeVisible(cve.title, TITLE_MAX) : null;
  const published = calendarDay(cve?.published_at);
  const updated = calendarDay(cve?.updated_at);
  const filedBy = cve ? str(cve.filed_by) : null;
  const hasMeta = vendorNames.length > 0 || Boolean(published) || Boolean(updated) || Boolean(filedBy);
  return (
    <section data-testid="cve-title" className="cve-header-card">
      <Link to="/">← Back to Edge Watchlist</Link>
      <h1>{id}</h1>
      {title && <p className="cve-title-text">{title}</p>}
      {hasMeta && (
        <div className="cve-meta-grid">
          {vendorNames.length > 0 && <p>Vendor: {vendorNames.join(", ")}</p>}
          {(published || updated) && (
            <p>
              {published ? `Published ${published}.` : ""} {updated ? `Updated ${updated}.` : ""}
            </p>
          )}
          {filedBy && (
            <p>
              Filed by {vendorNames.find((name) => name.toLowerCase() === filedBy.toLowerCase()) ?? filedBy}
              {cve?.filed_by_vendor === true ? " (vendor)." : "."}
            </p>
          )}
        </div>
      )}
      <CoverageWindow />
      {notices}
    </section>
  );
}
