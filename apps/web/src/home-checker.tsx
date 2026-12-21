// U6.7 PR 3b: the home page's one-device checker and its result states (spec "Checker result states"). The verdict
// comes from checkDevices, the one matcher path (rule 1); this file only chooses the words. The product and version
// live in component state only: never in a URL, storage or a request (rule 3, D-68). Anything that cannot be read
// or compared is shown as unverified (rule 2). Every fetched string renders as text (rule 5). No success styling
// on not_listed or unknown: a clean-looking result would be a claim this page cannot make.
import { useState } from "react";
import { type CheckDevice, type CheckItem, checkDevices, type DeviceRow } from "./check.ts";
import { AddDevice } from "./check-page.tsx";
import type { Load } from "./data.tsx";
import { CveLink } from "./templates/links.tsx";
import { deviceEol } from "../../../packages/cli/src/eol.ts";

const EXPLAINER = "not_listed means no CVE record names this version, not that it is safe. Unverified means we could not decide.";
const TITLE_ID = "checker-title";

export function Checker({ load, onRetry, today, now }: { load: Load; onRetry: () => void; today: string; now: () => Date }) {
  const [row, setRow] = useState<DeviceRow | null>(null);
  return (
    <section aria-labelledby={TITLE_ID} className="checker">
      <h2 id={TITLE_ID}>Check one device</h2>
      <AddDevice catalog={load.state === "done" && load.result.ok ? load.result.catalog : null} onAdd={setRow} showName={false} submitLabel="Check" />
      <p>Your device list stays in this browser.</p>
      <div aria-live="polite">
        <CheckerResult load={load} row={row} today={today} now={now} onRetry={onRetry} />
      </div>
    </section>
  );
}

const fix = (f: NonNullable<CheckItem["fix"]>) => (f.kind === "first_fixed" ? `fixed in ${f.version}` : `later than ${f.version} is not listed`);

export function CheckerResult({ load, row, today, now, onRetry }: { load: Load; row: DeviceRow | null; today: string; now: () => Date; onRetry: () => void }) {
  if (load.state === "loading") return <p role="status">Loading the data…</p>;
  if (!load.result.ok) {
    return (
      <div className="notice" role="alert">
        <p>The data could not be loaded, so no result can be given: {load.result.reason}.</p>
        <p>{EXPLAINER}</p>
        <button type="button" onClick={onRetry}>
          Try again
        </button>
      </div>
    );
  }
  if (!row) return <p>Choose a vendor and a product, and enter a version.</p>;
  const d = checkDevices(load.result, [row], now).devices[0];
  return (
    <div className="checker-result">
      <p>
        Checked: {row.vendor} {row.product} {row.version}
      </p>
      <Verdict d={d} catalog={load.result.catalog} today={today} />
      <p>{EXPLAINER}</p>
    </div>
  );
}

function Verdict({ d, catalog, today }: { d: CheckDevice | undefined; catalog: unknown; today: string }) {
  if (!d) return <p>Unverified: no result was produced, so we could not decide.</p>;
  if (d.status === "out_of_scope" || d.code === "vendor_product_unknown") return <p>We do not cover this product; this is not a clean result.</p>;
  if (d.code === "version_pattern_failed" || d.code === "row_invalid") return <p>Unverified: this version could not be read, so we could not decide. {d.reason ? `(${d.reason})` : ""}</p>;
  if (d.status === "unverified") return <p>Unverified: {d.reason}.</p>;
  const listed = d.items.filter((i) => i.verdict === "affected" || i.verdict === "unverified");
  const list = (
    <ul>
      {listed.map((i) => (
        <li key={i.cve}>
          {i.cve} <CveLink id={i.cve} />: {i.verdict === "affected" ? "affected" : "unverified"}
          {i.fix ? `, ${fix(i.fix)}` : ""}
        </li>
      ))}
    </ul>
  );
  if (d.counts.affected > 0) {
    return (
      <>
        <p>Affected: {d.counts.affected} CVE record(s) list this version as affected.</p>
        {list}
      </>
    );
  }
  if (d.counts.unverified > 0) {
    return (
      <>
        <p>Unverified: we could not decide for {d.counts.unverified} CVE record(s).</p>
        {list}
      </>
    );
  }
  // not_listed: the end-of-life state comes from the CLI's own lookup (deviceEol), over the catalog's train rows.
  const eol = deviceEol(catalog, d.catalogVendor, d.catalogProduct, d.row.version.trim(), today, 1);
  return (
    <>
      {eol.banner && <p className="notice">{eol.banner}</p>}
      <p>Not listed: no CVE record names this version.</p>
      {(eol.status === "unknown" || eol.stale) && <p>End-of-life status unknown{eol.as_of ? ` (as of ${eol.as_of})` : ""}.</p>}
    </>
  );
}
