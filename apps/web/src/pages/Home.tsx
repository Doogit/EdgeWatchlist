// U6.7 home page: split hero + quick one-device checker, searchable/paginated lowest-version table, and CLI callout.
// Reads the one shared data download (data.tsx); nothing it shows is sent anywhere and no version goes in a URL (rule 3, D-68).
import { CoverageWindow } from "../coverage-window.tsx";
import { type ReactElement, useMemo, useRef, useState } from "react";
import { readCatalog, staleWarning } from "../check.ts";
import { type Load, useData } from "../data.tsx";
import { Checker } from "../home-checker.tsx";
import { tableView } from "../home-table.ts";
import { focusText } from "../page-focus.tsx";
import { PILOT_TEXT } from "../pilot.ts";
import { MethodLink, ReleasesLink } from "../templates/links.tsx";

const HEADS = ["Product", "Train", "Lowest version with no listed CVE", "End of life"] as const;
const TITLE_ID = "safe-table-title";
const SAFE_PAGE_SIZE = 25;

export function Home() {
  const { load, retry } = useData();
  const today = new Date().toISOString().slice(0, 10);
  return (
    <>
      <section className="home-hero">
        <div className="home-hero-copy">
          <h1>Which CVEs apply to the exact version you run.</h1>
          <p className="hero-lead">
            Deterministic CVE matching for perimeter firewalls, VPNs, switches, and NAS appliances across 7 vendors. Matching runs in your browser; your
            inventory never leaves this tab.
          </p>
          <ul className="hero-traits">
            <li>7 edge vendors</li>
            <li>Client-side matching</li>
            <li>Zero telemetry</li>
          </ul>
          <div className="hero-actions">
            {/* Static hash link so <Home /> can be server-rendered standalone in unit tests without a Router wrapper. */}
            <a href="/#/check" className="button-secondary">
              Check multiple devices
            </a>
          </div>
          <p className="pilot-subline">
            {PILOT_TEXT} <MethodLink />.
          </p>
        </div>
        <Checker load={load} onRetry={retry} today={today} now={() => new Date()} />
      </section>
      <SafeTable load={load} onRetry={retry} today={today} now={() => new Date()} />
      <section className="cli-band" aria-label="Offline CLI">
        <p>The CLI runs offline for lists of devices.</p>
        <ReleasesLink />
      </section>
    </>
  );
}

export function SafeTable({ load, onRetry, today, now }: { load: Load; onRetry: () => void; today: string; now: () => Date }): ReactElement {
  // One container for every state, so focus has somewhere to stay when Try again removes its own button.
  const region = useRef<HTMLDivElement>(null);
  const retry = () => {
    onRetry();
    region.current?.focus();
  };
  const loading = load.state === "loading";
  return (
    <div className="safe-table-region" tabIndex={-1} ref={region}>
      <h2 id={TITLE_ID}>Lowest version with no listed CVE</h2>
      {/* Mounted in every state, so a screen reader announces the change to "loading". */}
      <p role="status">{loading ? "Loading the table…" : ""}</p>
      {loading && <CoverageWindow />}
      {!loading && <Loaded load={load} onRetry={retry} now={now} today={today} />}
    </div>
  );
}

function Loaded({ load, onRetry, today, now }: { load: Load & { state: "done" }; onRetry: () => void; today: string; now: () => Date }) {
  const [vendorFilter, setVendorFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [hideCauses, setHideCauses] = useState(false);
  const [page, setPage] = useState(0);

  const view = useMemo(
    () => (load.result.ok ? tableView(load.result.safeVersions, today, load.result.index.status.last_ingest_at) : { ok: false as const }),
    [load.result, today],
  );

  // Map product slug/name to vendor display name from the catalog for client-side vendor filter pills.
  const { vendorByProduct, vendors } = useMemo(() => {
    const map = new Map<string, string>();
    const names = new Set<string>();
    if (load.result.ok) {
      for (const v of readCatalog(load.result.catalog) ?? []) {
        for (const p of v.products) {
          map.set(p.slug.toLowerCase(), v.name);
          map.set(p.name.toLowerCase(), v.name);
        }
        names.add(v.name);
      }
    }
    return { vendorByProduct: map, vendors: [...names].sort((a, b) => a.localeCompare(b)) };
  }, [load.result]);

  if (!load.result.ok || !view.ok) {
    return (
      <div className="notice" role="alert">
        <CoverageWindow />
        <p>Could not load the table. Check your connection; the CLI works offline.</p>
        <button type="button" onClick={onRetry}>
          Try again
        </button>
      </div>
    );
  }

  const stale = staleWarning(load.result.index, now);
  const causeCount = view.rows.filter((r) => r.cause).length;
  const q = query.trim().toLowerCase();
  const filtered = view.rows.filter((r) => {
    if (hideCauses && r.cause) return false;
    if (vendorFilter !== "all" && vendorByProduct.get(r.product.toLowerCase()) !== vendorFilter) return false;
    if (q !== "" && !r.product.toLowerCase().includes(q) && !r.train.toLowerCase().includes(q) && !r.lowest.toLowerCase().includes(q)) return false;
    return true;
  });

  const pages = Math.max(1, Math.ceil(filtered.length / SAFE_PAGE_SIZE));
  const at = Math.min(page, pages - 1);
  const start = at * SAFE_PAGE_SIZE;
  const shown = filtered.slice(start, start + SAFE_PAGE_SIZE);
  const showToolbar = view.rows.length > SAFE_PAGE_SIZE || vendors.length > 1;
  // When Previous/Next disables itself at either end, move focus to the pagination bar so keyboard users stay oriented.
  const turn = (to: number, button: HTMLButtonElement) => {
    setPage(to);
    if (to === 0 || to === pages - 1) focusText(button.closest<HTMLElement>(".pagination-bar"));
  };

  // biome-ignore-start lint/a11y/noRedundantRoles: the cards below 640px change the CSS display, which drops native table roles in some browsers
  return (
    <>
      <p>{`${view.window}.`}</p>
      {stale && (
        <p className="notice" role="status">
          {stale}
        </p>
      )}
      {view.ahead && (
        <p className="notice" role="status">
          The table is dated more than 24 hours after the data; its date cannot be trusted.
        </p>
      )}
      {showToolbar && (
        <div className="table-toolbar">
          {vendors.length > 0 && (
            <fieldset className="filter-pills">
              <legend className="sr-only">Filter by vendor</legend>
              <button
                type="button"
                className={vendorFilter === "all" ? "filter-pill is-active" : "filter-pill"}
                aria-pressed={vendorFilter === "all"}
                onClick={() => {
                  setVendorFilter("all");
                  setPage(0);
                }}
              >
                All
              </button>
              {vendors.map((v) => (
                <button
                  key={v}
                  type="button"
                  className={vendorFilter === v ? "filter-pill is-active" : "filter-pill"}
                  aria-pressed={vendorFilter === v}
                  onClick={() => {
                    setVendorFilter(v);
                    setPage(0);
                  }}
                >
                  {v}
                </button>
              ))}
            </fieldset>
          )}
          <div className="table-controls">
            <input
              type="search"
              className="table-search"
              placeholder="Filter products…"
              aria-label="Filter products"
              autoComplete="off"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(0);
              }}
            />
            {causeCount > 0 && (
              <label className="toggle-label">
                <input
                  type="checkbox"
                  checked={hideCauses}
                  onChange={(e) => {
                    setHideCauses(e.target.checked);
                    setPage(0);
                  }}
                />
                Hide unmapped / unverified ({causeCount})
              </label>
            )}
          </div>
        </div>
      )}
      <table className="safe-table" role="table" aria-labelledby={TITLE_ID}>
        <thead role="rowgroup">
          <tr role="row">
            {HEADS.map((h) => (
              <th key={h} role="columnheader" scope="col">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody role="rowgroup">
          {shown.map((r, i) => (
            // Rows have no unique key: a duplicated train is shown, not merged.
            // biome-ignore lint/suspicious/noArrayIndexKey: the list is fixed for one render
            <tr key={start + i} role="row">
              <td role="cell" data-label={HEADS[0]}>
                {r.product}
              </td>
              <td role="cell" data-label={HEADS[1]}>
                {r.train}
              </td>
              <td role="cell" data-label={HEADS[2]} className={r.cause ? "cause" : undefined}>
                {r.lowest}
              </td>
              <td role="cell" data-label={HEADS[3]}>
                {r.eol}
                {r.stale && <span className="stale"> stale</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {filtered.length === 0 && <p className="muted">No products match the current filter.</p>}
      {filtered.length > SAFE_PAGE_SIZE && (
        <div className="pagination-bar">
          <span>
            Showing {start + 1}–{Math.min(start + SAFE_PAGE_SIZE, filtered.length)} of {filtered.length}
            {filtered.length < view.rows.length ? ` (${view.rows.length} total)` : ""}
          </span>
          <div className="pagination-actions">
            <button type="button" className="button-subtle" disabled={at === 0} onClick={(e) => turn(at - 1, e.currentTarget)}>
              Previous
            </button>
            <span>
              Page {at + 1} of {pages}
            </span>
            <button type="button" className="button-subtle" disabled={at >= pages - 1} onClick={(e) => turn(at + 1, e.currentTarget)}>
              Next
            </button>
          </div>
        </div>
      )}
    </>
  );
  // biome-ignore-end lint/a11y/noRedundantRoles: see above
}
