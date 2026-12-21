// U6.7 home page. This PR: the lowest-version table and its states (spec "Table states"). The page reads the one
// shared data download (data.tsx); nothing it shows is sent anywhere and no version goes in a URL (rule 3, D-68).
import type { ReactElement } from "react";
import { type Load, useData } from "../data.tsx";
import { tableView } from "../home-table.ts";

const HEADS = ["Product", "Train", "Lowest version with no listed CVE", "End of life"] as const;

export function Home() {
  const { load, retry } = useData();
  return (
    <>
      <h1>Edge Watchlist</h1>
      <p>Checks which vulnerabilities apply to the exact versions of your edge and network gear. Your device list stays in this browser.</p>
      <h2>Lowest version with no listed CVE</h2>
      <SafeTable load={load} onRetry={retry} today={new Date().toISOString().slice(0, 10)} />
    </>
  );
}

export function SafeTable({ load, onRetry, today }: { load: Load; onRetry: () => void; today: string }): ReactElement {
  if (load.state === "loading") return <p role="status">Loading the table…</p>;
  const view = load.result.ok ? tableView(load.result.safeVersions, today, load.result.index.status.last_ingest_at) : { ok: false as const };
  if (!view.ok) {
    return (
      <div className="notice" role="alert">
        <p>Could not load the table. Check your connection; the CLI works offline.</p>
        <button type="button" onClick={onRetry}>
          Try again
        </button>
      </div>
    );
  }
  return (
    <>
      <p>
        Table as of {view.asOf}. {view.window}.
      </p>
      {view.lags && (
        <p className="notice" role="status">
          The table is more than 24 hours older than the data; it may have stopped being rebuilt.
        </p>
      )}
      <table className="safe-table">
        <thead>
          <tr>
            {HEADS.map((h) => (
              <th key={h} scope="col">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {view.rows.map((r, i) => (
            // Rows have no unique key: a duplicated train is shown, not merged.
            // biome-ignore lint/suspicious/noArrayIndexKey: the list is fixed for one render
            <tr key={i}>
              <td data-label={HEADS[0]}>{r.product}</td>
              <td data-label={HEADS[1]}>{r.train}</td>
              <td data-label={HEADS[2]}>{r.lowest}</td>
              <td data-label={HEADS[3]}>
                {r.eol}
                {r.stale && <span className="stale"> stale</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
