// U6.7 PR 3b: the home page's one-device checker and its result states (spec "Checker result states"). The verdict
// comes from checkDevices, the one matcher path (rule 1); this file only chooses the words. The product and version
// live in component state only: never in a URL, storage or a request (rule 3, D-68). Anything that cannot be read
// or compared is shown as unverified (rule 2). Every fetched string renders as text (rule 5). No success styling
// on not_listed or unknown: a clean-looking result would be a claim this page cannot make.
import { type ReactNode, useMemo, useRef, useState } from "react";
import { deviceEol } from "../../../packages/cli/src/eol.ts";
import { type CheckDevice, type CheckItem, checkDevices, type DeviceRow, listedUpTo } from "./check.ts";
import { AddDevice } from "./check-page.tsx";
import type { Load } from "./data.tsx";
import { extractSignalMap, sortAffectedBySignal, type ThreatSignal } from "./home-threats.ts";
import { focusText } from "./page-focus.tsx";
import { CveLink } from "./templates/links.tsx";

const EXPLAINER = "not_listed means no CVE record names this version, not that it is safe. Unverified means we could not decide.";
const TITLE_ID = "checker-title";

export function Checker({ load, onRetry, today, now }: { load: Load; onRetry: () => void; today: string; now: () => Date }) {
  const [row, setRow] = useState<DeviceRow | null>(null);
  const title = useRef<HTMLHeadingElement>(null);
  // Try again goes away once used, so focus moves to this section's heading.
  const retry = () => {
    onRetry();
    focusText(title.current);
  };
  return (
    <section aria-labelledby={TITLE_ID} className="checker">
      <h2 id={TITLE_ID} ref={title}>
        Check one device
      </h2>
      <AddDevice catalog={load.state === "done" && load.result.ok ? load.result.catalog : null} onAdd={setRow} showName={false} submitLabel="Check" />
      <p className="checker-privacy">Your device list stays in this browser.</p>
      <div aria-live="polite">
        <CheckerResult load={load} row={row} today={today} now={now} onRetry={retry} />
      </div>
    </section>
  );
}

const fix = (f: NonNullable<CheckItem["fix"]>) => (f.kind === "first_fixed" ? `fixed in ${f.version}` : listedUpTo(f.version));
const epssLabel = (s: ThreatSignal | undefined) => (s && s.epss !== null ? `EPSS ${Math.round(s.epss * 1000) / 10}%` : null);

export function CheckerResult({ load, row, today, now, onRetry }: { load: Load; row: DeviceRow | null; today: string; now: () => Date; onRetry: () => void }) {
  const signalsById = useMemo(
    () => (load.state === "done" && load.result.ok ? extractSignalMap(load.result.signals).byId : new Map<string, ThreatSignal>()),
    [load],
  );

  // The wrapper in Checker is the one live region; no role here, so nothing is announced twice.
  if (load.state === "loading") return <p className="muted">Loading the data…</p>;
  if (!load.result.ok) {
    return (
      <div className="notice">
        <p>The data could not be loaded, so no result can be given: {load.result.reason}.</p>
        <p>{EXPLAINER}</p>
        <button type="button" onClick={onRetry} aria-label="Try again: load the data for the checker">
          Try again
        </button>
      </div>
    );
  }
  if (!row) return <p className="muted">Choose a vendor and a product, and enter a version.</p>;
  const checked = checkDevices(load.result, [row], now);
  return (
    <div className="checker-result">
      {checked.stale && <p className="notice">Warning: {checked.stale}.</p>}
      <div className="checker-result-header">
        <p className="checker-checked-label">
          Checked: {row.vendor} {row.product} {row.version}
        </p>
      </div>
      <Verdict d={checked.devices[0]} catalog={load.result.catalog} signalsById={signalsById} today={today} />
      <p className="checker-explainer">{EXPLAINER}</p>
    </div>
  );
}

function CveItemList({ items, signalsById }: { items: CheckItem[]; signalsById: ReadonlyMap<string, ThreatSignal> }) {
  return (
    <ul className="checker-cve-list">
      {items.map((i) => {
        const sig = signalsById.get(i.cve);
        const epss = epssLabel(sig);
        return (
          <li key={i.cve}>
            <span className="checker-cve-id">{i.cve}</span>
            <span className={i.verdict === "affected" ? "badge badge-affected" : "badge badge-unverified"}>
              {i.verdict === "affected" ? "affected" : "unverified"}
            </span>
            {sig?.kevAdded && <span className="badge badge-affected">KEV</span>}
            {epss && <span className="badge badge-neutral">{epss}</span>}
            {i.fix && <span className="muted">{fix(i.fix)}</span>}
            <CveLink id={i.cve} />
          </li>
        );
      })}
    </ul>
  );
}

function Verdict({
  d,
  catalog,
  signalsById,
  today,
}: {
  d: CheckDevice | undefined;
  catalog: unknown;
  signalsById: ReadonlyMap<string, ThreatSignal>;
  today: string;
}) {
  if (!d) return <p>Unverified: no result was produced, so we could not decide.</p>;
  if (d.status === "out_of_scope" || d.code === "vendor_product_unknown") return <p>We do not cover this product; this is not a clean result.</p>;
  if (d.code === "version_pattern_failed" || d.code === "row_invalid") {
    return (
      <p>
        Unverified: this version could not be read, so we could not decide. {d.reason ? `(${d.reason})` : ""}
      </p>
    );
  }
  // The end-of-life state comes from the CLI's own lookup (deviceEol), over the catalog's train rows.
  const eol = d.catalogProduct ? deviceEol(catalog, d.catalogVendor, d.catalogProduct, d.row.version.trim(), today, 1) : null;
  // A stale supported row already reads as unknown. A stale end-of-life row reads as unknown too, except under
  // not_listed, where its banner gives the date.
  const eolUnknown = (stale: boolean) => eol && (eol.status === "unknown" || stale) && <p className="muted">End-of-life status unknown{eol.as_of ? ` (as of ${eol.as_of})` : ""}.</p>;

  const affected = sortAffectedBySignal(
    d.items.filter((i) => i.verdict === "affected"),
    signalsById,
  );
  const unverified = d.items.filter((i) => i.verdict === "unverified").sort((a, b) => (a.cve < b.cve ? -1 : 1));
  const c = d.counts;

  const strip = (
    <div className="verdict-strip">
      {c.affected > 0 && <span className="badge badge-affected">{c.affected} affected</span>}
      {c.unverified > 0 && <span className="badge badge-unverified">{c.unverified} unverified</span>}
      {c.not_listed > 0 && <span className="badge badge-neutral">{c.not_listed} not listed</span>}
      {c.not_affected > 0 && <span className="badge badge-neutral">{c.not_affected} not affected</span>}
      {eol && eol.status === "supported" && !eol.stale && eol.train && (
        <span className="badge badge-neutral">Train {eol.train} · supported</span>
      )}
    </div>
  );

  // An unverified device still lists every affected or unverified CVE found for it.
  const lines: ReactNode[] = [];
  if (d.status === "unverified") lines.push(<p key="device">Unverified: {d.reason}.</p>);
  if (c.affected > 0) lines.push(<p key="affected">Affected: {c.affected} CVE record(s) list this version as affected.</p>);
  else if (c.unverified > 0) lines.push(<p key="unverified">Unverified: we could not decide for {c.unverified} CVE record(s).</p>);

  if (lines.length > 0) {
    return (
      <>
        {strip}
        {lines}
        {affected.length > 0 && <CveItemList items={affected} signalsById={signalsById} />}
        {affected.length > 0 && unverified.length > 0 ? (
          <details className="checker-unverified-group">
            <summary>Show {unverified.length} unverified CVE record(s)</summary>
            <CveItemList items={unverified} signalsById={signalsById} />
          </details>
        ) : (
          unverified.length > 0 && <CveItemList items={unverified} signalsById={signalsById} />
        )}
        {eolUnknown(eol?.stale === true)}
      </>
    );
  }
  return (
    <>
      {eol?.banner && <p className="notice">{eol.banner}</p>}
      {strip}
      <p>Not listed: no CVE record lists this version as affected.</p>
      {eolUnknown(false)}
    </>
  );
}
