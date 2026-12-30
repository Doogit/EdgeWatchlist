// Home page (D-68, 2026-12-29 amendment): split hero + quick one-device checker, live Active Edge Threats feed
// (CISA KEV / recent CVEs / high EPSS), 7-vendor coverage snapshot, 4-verdict explainer, and CLI & AI-assisted workflows.
// Reads the one shared data download (data.tsx); nothing it shows is sent anywhere and no version goes in a URL (rule 3).
import { type ReactElement, useMemo, useRef, useState } from "react";
import { readCatalog, staleWarning } from "../check.ts";
import { CoverageWindow } from "../coverage-window.tsx";
import { type Load, useData } from "../data.tsx";
import { Checker } from "../home-checker.tsx";
import { tableView } from "../home-table.ts";
import { buildHomeDataView, filterThreats, type HomeDataView, type ThreatTab } from "../home-threats.ts";
import { focusText } from "../page-focus.tsx";
import { PILOT_TEXT } from "../pilot.ts";
import { CveLink, MethodLink, ReleasesLink } from "../templates/links.tsx";

const HEADS = ["Product", "Train", "Lowest version with no listed CVE", "End of life"] as const;
const TITLE_ID = "safe-table-title";
const SAFE_PAGE_SIZE = 25;

const THREAT_HEADS = ["CVE", "Vendor & products", "Signals", "Date"] as const;
const THREAT_PAGE_SIZE = 15;
const THREATS_TITLE_ID = "active-threats-title";

const formatPct = (score: number | null) => (score === null ? "—" : `${Math.round(score * 1000) / 10}%`);
const formatProducts = (products: readonly string[]) =>
  products.length === 0 ? "Unmapped product" : products.length <= 3 ? products.join(", ") : `${products.slice(0, 3).join(", ")} +${products.length - 3} more`;

export function Home() {
  const { load, retry } = useData();
  const today = new Date().toISOString().slice(0, 10);
  const dataView = useMemo<HomeDataView | null>(() => (load.state === "done" && load.result.ok ? buildHomeDataView(load.result) : null), [load]);

  return (
    <>
      <section className="home-hero">
        <div className="home-hero-copy">
          <h1>Find which CVEs apply to your network and edge devices—by exact firmware version.</h1>
          <p className="hero-lead">
            NIST stopped enriching most CVEs with version data. Match vendor CVE records against your exact firmware in milliseconds—in your browser or
            with the offline terminal tool, with zero telemetry.
          </p>
          <ul className="hero-traits">
            <li>7 edge vendors</li>
            <li>Client-side matching</li>
            <li>Zero telemetry</li>
          </ul>
          <div className="hero-actions">
            {/* Static hash link so <Home /> can be server-rendered standalone in unit tests without a Router wrapper, and matched by RouteFocus. */}
            <a href="#/check" className="button-secondary">
              Check multiple devices
            </a>
          </div>
        </div>
        <Checker load={load} onRetry={retry} today={today} now={() => new Date()} />
      </section>

      <ActiveThreats load={load} view={dataView} onRetry={retry} now={() => new Date()} />
      <VendorSnapshotBand view={dataView} />
      <VerdictExplainer />
      <CliWorkflowsBand />
    </>
  );
}

function ActiveThreats({
  load,
  view,
  onRetry,
  now,
}: {
  load: Load;
  view: HomeDataView | null;
  onRetry: () => void;
  now: () => Date;
}): ReactElement {
  const region = useRef<HTMLElement>(null);
  const [tab, setTab] = useState<ThreatTab>("kev");
  const [vendorFilter, setVendorFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);

  const retry = () => {
    onRetry();
    region.current?.focus();
  };
  const loading = load.state === "loading";
  const failed = !loading && (!load.result.ok || !view);
  const activeVendor = view && vendorFilter !== "all" && view.vendors.some((v) => v.slug === vendorFilter) ? vendorFilter : "all";
  const stale = !loading && load.result.ok ? staleWarning(load.result.index, now) : null;
  const filtered = view ? filterThreats(view.threats, tab, activeVendor, query) : [];
  const pages = Math.max(1, Math.ceil(filtered.length / THREAT_PAGE_SIZE));
  const at = Math.min(page, pages - 1);
  const start = at * THREAT_PAGE_SIZE;
  const shown = filtered.slice(start, start + THREAT_PAGE_SIZE);
  const turn = (to: number, button: HTMLButtonElement) => {
    setPage(to);
    if (to === 0 || to === pages - 1) focusText(button.closest<HTMLElement>(".pagination-bar"));
  };

  // biome-ignore-start lint/a11y/noRedundantRoles: card-table CSS display on narrow screens drops native table roles in some browsers
  return (
    <section className="threats-section" aria-labelledby={THREATS_TITLE_ID} tabIndex={-1} ref={region}>
      <div className="section-header-row">
        <div>
          <h2 id={THREATS_TITLE_ID}>Active edge threats</h2>
          {/* Mounted in every state, so a screen reader announces the change to "loading". */}
          <p role="status">{loading ? "Loading published CVE records…" : ""}</p>
          <CoverageWindow />
        </div>
        {view && (
          <fieldset className="threat-tabs">
            <legend className="sr-only">Filter threat view</legend>
            {(
              [
                ["kev", `CISA KEV (${view.kevCount})`],
                ["recent", `Recent CVEs (${view.threats.length})`],
                ["high_epss", `High EPSS ≥ 50% (${view.highEpssCount})`],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={tab === id ? "filter-pill is-active" : "filter-pill"}
                aria-pressed={tab === id}
                onClick={() => {
                  setTab(id);
                  setPage(0);
                }}
              >
                {label}
              </button>
            ))}
          </fieldset>
        )}
      </div>

      {failed && (
        <div className="notice" role="alert">
          <p>Could not load published CVE records. Check your connection; the CLI works offline.</p>
          <button type="button" onClick={retry}>
            Try again
          </button>
        </div>
      )}

      {stale && (
        <p className="notice" role="status">
          {stale}
        </p>
      )}
      {view?.signalsUnavailable && (
        <p className="notice" role="status">
          Signals data (KEV and EPSS) could not be read; badges and counts may be incomplete.
        </p>
      )}
      {view && view.unreadableVendors.length > 0 && (
        <p className="notice" role="status">
          Could not read CVE records for: {view.unreadableVendors.join(", ")}.
        </p>
      )}

      {view && (
        <>
          <div className="table-toolbar">
            {view.vendors.length > 0 && (
              <fieldset className="filter-pills">
                <legend className="sr-only">Filter threats by vendor</legend>
                <button
                  type="button"
                  className={activeVendor === "all" ? "filter-pill is-active" : "filter-pill"}
                  aria-pressed={activeVendor === "all"}
                  onClick={() => {
                    setVendorFilter("all");
                    setPage(0);
                  }}
                >
                  All
                </button>
                {view.vendors.map((v) => (
                  <button
                    key={v.slug}
                    type="button"
                    className={activeVendor === v.slug ? "filter-pill is-active" : "filter-pill"}
                    aria-pressed={activeVendor === v.slug}
                    onClick={() => {
                      setVendorFilter(v.slug);
                      setPage(0);
                    }}
                  >
                    {v.name}
                  </button>
                ))}
              </fieldset>
            )}
            <div className="table-controls">
              <input
                type="search"
                className="table-search"
                placeholder="Filter CVE or product…"
                aria-label="Filter CVE or product"
                autoComplete="off"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setPage(0);
                }}
              />
            </div>
          </div>

          <table className="card-table threats-table" role="table" aria-labelledby={THREATS_TITLE_ID}>
            <thead role="rowgroup">
              <tr role="row">
                {THREAT_HEADS.map((h) => (
                  <th key={h} role="columnheader" scope="col">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody role="rowgroup">
              {shown.map((r) => (
                <tr key={`${r.id}\0${r.vendorSlug}`} role="row">
                  <td role="cell" data-label={THREAT_HEADS[0]} className="mono-cell">
                    <span>{r.id}</span> <CveLink id={r.id} />
                  </td>
                  <td role="cell" data-label={THREAT_HEADS[1]}>
                    <strong>{r.vendorName}</strong> · {formatProducts(r.products)}
                  </td>
                  <td role="cell" data-label={THREAT_HEADS[2]}>
                    <span className="signal-badges">
                      {r.signal.kevAdded && <span className="badge badge-affected">KEV</span>}
                      {r.signal.ransomware && <span className="badge badge-unverified">Ransomware</span>}
                      <span className="badge badge-neutral">EPSS {formatPct(r.signal.epss)}</span>
                    </span>
                  </td>
                  <td role="cell" data-label={THREAT_HEADS[3]} className="mono-cell">
                    {tab === "kev" && r.signal.kevAdded ? r.signal.kevAdded : r.publishedAt || "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {filtered.length === 0 && <p className="muted">No CVEs match the current filter.</p>}
          {filtered.length > THREAT_PAGE_SIZE && (
            <div className="pagination-bar">
              <span>
                Showing {start + 1}–{Math.min(start + THREAT_PAGE_SIZE, filtered.length)} of {filtered.length}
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
      )}
    </section>
  );
  // biome-ignore-end lint/a11y/noRedundantRoles: see above
}

function VendorSnapshotBand({ view }: { view: HomeDataView | null }) {
  return (
    <section className="snapshot-section" aria-labelledby="vendor-snapshot-title">
      <div className="section-header-row">
        <div>
          <h2 id="vendor-snapshot-title">7-vendor catalog snapshot</h2>
          <p className="muted">
            Whole vendor rule files download once into your tab. No per-product query ever leaves your browser.{" "}
            <a href="#/versions">Lowest-version table</a>
          </p>
        </div>
      </div>
      {view && view.vendors.length > 0 && (
        <div className="vendor-grid">
          {view.vendors.map((v) => (
            <div key={v.slug} className="vendor-card">
              <div className="vendor-card-head">
                <h3>{v.name}</h3>
                {v.unreadable ? (
                  <span className="badge badge-unverified">Unverified</span>
                ) : (
                  v.kev > 0 && <span className="badge badge-affected">{v.kev} KEV</span>
                )}
              </div>
              <dl className="vendor-metrics">
                <div>
                  <dt>CVEs</dt>
                  <dd>{v.unreadable ? "—" : v.cves}</dd>
                </div>
                <div>
                  <dt>Products</dt>
                  <dd>{v.products}</dd>
                </div>
                <div>
                  <dt>Patterns</dt>
                  <dd>
                    {v.withPattern}/{v.products}
                  </dd>
                </div>
              </dl>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

const VERDICT_CARDS = [
  ["affected", "badge-affected", "Your installed version falls inside a range the vendor lists as affected."],
  ["not_affected", "badge-neutral", "The vendor explicitly lists this version or default status as unaffected."],
  ["not_listed", "badge-neutral", "Outside every listed range with no default status. Not mentioned is not proof of no flaw."],
  ["unverified", "badge-unverified", "The matcher could not parse or compare the vendor rule. Check the advisory by hand."],
] as const;

function VerdictExplainer() {
  return (
    <section className="verdicts-section" aria-labelledby="verdicts-title">
      <h2 id="verdicts-title">How verdicts work</h2>
      <p className="muted">
        In our October–November 2026 measurement of 1,206 edge CVEs, only 4.3% carried NVD CPE version data. Edge Watchlist parses vendor CNA records
        deterministically and assigns one of four verdicts—never silently dropping unreadable rules.
      </p>
      <div className="verdict-grid">
        {VERDICT_CARDS.map(([label, cls, desc]) => (
          <div key={label} className="verdict-card">
            <span className={`badge ${cls}`}>{label}</span>
            <p>{desc}</p>
          </div>
        ))}
      </div>
      <p className="pilot-subline">
        {PILOT_TEXT} <MethodLink />.
      </p>
    </section>
  );
}

function CliWorkflowsBand() {
  return (
    <section className="cli-band cli-workflows" id="cli-workflows" aria-labelledby="cli-workflows-title">
      <div className="cli-workflows-copy">
        <h2 id="cli-workflows-title">CLI &amp; AI-assisted workflows</h2>
        <p>The CLI runs offline for lists of devices.</p>
        <p className="muted">
          Edge vulnerabilities are disclosed and exploited faster than ever in the age of AI. Use the offline CLI today—and the planned local MCP
          mode—to keep fleet checks fast and deterministic without handing verdicts to an LLM.
        </p>
        <p className="muted">
          <strong>Live now:</strong> single-binary CLI (<code>sync</code>, <code>check</code>, <code>ack</code>) over CSV inventories. Every verdict
          comes from the deterministic matcher—never an LLM. You can run the CLI locally alongside your own AI assistant today (any output you hand to an
          assistant—including product names and versions—goes to its provider by your choice).
        </p>
        <p className="muted">
          <strong>Planned (post-v1):</strong> structured <code>--json</code> agent mode (with stable name-hiding aliases and no fetched free text;
          products and versions still leave the machine if sent to an external assistant), <code>SKILL.md</code>, and a local stdio{" "}
          <code>mcp serve</code> mode built into the same binary—never a hosted MCP server.
        </p>
      </div>
      <div className="cli-workflows-cta">
        <ReleasesLink />
      </div>
    </section>
  );
}

export function VersionsPage() {
  const { load, retry } = useData();
  const today = new Date().toISOString().slice(0, 10);
  return (
    <>
      <h1 id={TITLE_ID}>Lowest version with no listed CVE</h1>
      <p className="muted">
        Per-train lowest version with no listed CVE in the published window. Most rows currently report unmapped product names while catalog mapping
        continues; use the device checker on the home page to test a specific installed version.
      </p>
      <SafeTable load={load} onRetry={retry} today={today} now={() => new Date()} hideHeading />
    </>
  );
}

export function SafeTable({
  load,
  onRetry,
  today,
  now,
  hideHeading = false,
}: {
  load: Load;
  onRetry: () => void;
  today: string;
  now: () => Date;
  hideHeading?: boolean;
}): ReactElement {
  // One container for every state, so focus has somewhere to stay when Try again removes its own button.
  const region = useRef<HTMLDivElement>(null);
  const retry = () => {
    onRetry();
    region.current?.focus();
  };
  const loading = load.state === "loading";
  return (
    <div className="safe-table-region" tabIndex={-1} ref={region}>
      {!hideHeading && <h2 id={TITLE_ID}>Lowest version with no listed CVE</h2>}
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
      <>
        <CoverageWindow />
        <div className="notice" role="alert">
          <p>Could not load the table. Check your connection; the CLI works offline.</p>
          <button type="button" onClick={onRetry}>
            Try again
          </button>
        </div>
      </>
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
            // biome-ignore-start lint/suspicious/noArrayIndexKey: the list is fixed for one render
            <tr key={start + i} role="row">
              {/* biome-ignore-end lint/suspicious/noArrayIndexKey: the list is fixed for one render */}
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
