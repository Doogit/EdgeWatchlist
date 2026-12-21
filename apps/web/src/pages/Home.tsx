// U6.7 home page. This PR: the lowest-version table and its states (spec "Table states"). The page reads the one
// shared data download (data.tsx); nothing it shows is sent anywhere and no version goes in a URL (rule 3, D-68).
import { type ReactElement, useRef } from "react";
import { staleWarning } from "../check.ts";
import { type Load, useData } from "../data.tsx";
import { Checker } from "../home-checker.tsx";
import { tableView } from "../home-table.ts";
import { PILOT_TEXT } from "../pilot.ts";
import { ReleasesLink } from "../templates/links.tsx";

const HEADS = ["Product", "Train", "Lowest version with no listed CVE", "End of life"] as const;
const TITLE_ID = "safe-table-title";

export function Home() {
  const { load, retry } = useData();
  const today = new Date().toISOString().slice(0, 10);
  return (
    <>
      <h1>Which CVEs apply to the exact version you run.</h1>
      <p className="pilot-subline">
        {PILOT_TEXT} <a href="/coverage.html#method">Method</a>.
      </p>
      <Checker load={load} onRetry={retry} today={today} now={() => new Date()} />
      <SafeTable load={load} onRetry={retry} today={today} now={() => new Date()} />
      <p>
        <ReleasesLink />
      </p>
      <p>The CLI runs offline for lists of devices.</p>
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
      {!loading && <Loaded load={load} onRetry={retry} now={now} today={today} />}
    </div>
  );
}

function Loaded({ load, onRetry, today, now }: { load: Load & { state: "done" }; onRetry: () => void; today: string; now: () => Date }) {
  const view = load.result.ok ? tableView(load.result.safeVersions, today, load.result.index.status.last_ingest_at) : { ok: false as const };
  if (!load.result.ok || !view.ok) {
    return (
      <div className="notice" role="alert">
        <p>Could not load the table. Check your connection; the CLI works offline.</p>
        <button type="button" onClick={onRetry}>
          Try again
        </button>
      </div>
    );
  }
  const stale = staleWarning(load.result.index, now);
  // biome-ignore-start lint/a11y/noRedundantRoles: the cards below 640px change the CSS display, which drops native table roles in some browsers
  return (
    <>
      <p>
        Table as of {view.asOfText ? <time dateTime={new Date(view.asOf).toISOString()}>{view.asOfText}</time> : view.asOf}; {view.window}.
      </p>
      {stale && (
        <p className="notice" role="status">
          {stale}
        </p>
      )}
      {view.lags && (
        <p className="notice" role="status">
          The table is more than 24 hours older than the data; it may have stopped being rebuilt.
        </p>
      )}
      {view.ahead && (
        <p className="notice" role="status">
          The table is dated more than 24 hours after the data; its date cannot be trusted.
        </p>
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
          {view.rows.map((r, i) => (
            // Rows have no unique key: a duplicated train is shown, not merged.
            // biome-ignore lint/suspicious/noArrayIndexKey: the list is fixed for one render
            <tr key={i} role="row">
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
    </>
  );
  // biome-ignore-end lint/a11y/noRedundantRoles: see above
}
