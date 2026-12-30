// U6.3: the device check page. The data download takes no input from this page (D-53); the device list
// lives in memory (the App-level provider, data.tsx) and in a file the user saves and opens themselves. Nothing typed here is sent
// or kept by the browser (rule 3, D-68). A CVE link in the results puts only the CVE ID in the address fragment and the
// browser history, never a version or a device. Every fetched string renders as text (rule 5).
import { CoverageWindow } from "./coverage-window.tsx";
import { type ChangeEvent, memo, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import {
  type CheckDevice,
  type CheckItem,
  checkDevices,
  type DeviceRow,
  editDevice,
  type ItemCache,
  listedUpTo,
  MAX_DEVICE_FILE_BYTES,
  newItemCache,
  openDeviceFile,
  readCatalog,
  saveDeviceFile,
  staleWarning,
} from "./check.ts";
import { type Load, useData } from "./data.tsx";
import { focusText, thenHeading } from "./page-focus.tsx";
import { CveLink } from "./templates/links.tsx";

const RECHECK_MS = 60_000; // staleness is checked again each minute while the tab stays open
const OPEN_UP_TO = 10; // a list this short shows each device's CVEs at once; a longer one on opening a device
const PAGE = 100; // devices shown at once in the list and in the results

/** The page of a list of `length` devices shown for page index `page` (clamped to the last page). */
export function pageWindow(length: number, page: number): { at: number; start: number; end: number; pages: number } {
  const pages = Math.max(1, Math.ceil(length / PAGE));
  const at = Math.min(Math.max(0, page), pages - 1);
  return { at, start: at * PAGE, end: Math.min(at * PAGE + PAGE, length), pages };
}

const ORDER: Record<CheckItem["verdict"], number> = { affected: 0, unverified: 1, not_listed: 2, not_affected: 3 };
const LABEL: Record<CheckItem["verdict"], string> = { affected: "Affected", unverified: "Unverified", not_listed: "Not listed", not_affected: "Not affected" };
const VERDICT_CELL_CLASS: Record<CheckItem["verdict"], string> = {
  affected: "verdict-cell verdict-affected",
  unverified: "verdict-cell verdict-unverified",
  not_listed: "verdict-cell verdict-neutral",
  not_affected: "verdict-cell verdict-neutral",
};

// The page's tables show each row as a card on a narrow screen (.card-table), as the home page's table does.
// biome-ignore-start lint/a11y/noRedundantRoles: the cards change the CSS display, which drops native table roles in some browsers
const DEVICE_HEADS = ["Name", "Vendor", "Product", "Version", "Action"] as const;
const RESULT_HEADS = ["CVE", "Verdict", "Why", "Fixed version"] as const;
/** A word longer than any in the catalog's names, which only a device file edited by hand can hold, may be cut to wrap. */
const longWord = (s: string) => (/[^\s-]{19}/.test(s) ? "long-word" : undefined);

function CardHead({ heads }: { heads: readonly string[] }) {
  return (
    <thead role="rowgroup">
      <tr role="row">
        {heads.map((h) => (
          <th key={h} role="columnheader" scope="col">
            {h}
          </th>
        ))}
      </tr>
    </thead>
  );
}

export function CheckPage() {
  // The download and the device list live in the App-level provider (data.tsx), so they outlast this page.
  const { load, rows, setRows, retry, cancel } = useData();
  const [fileNotes, setFileNotes] = useState<string[]>([]);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), RECHECK_MS);
    return () => clearInterval(t);
  }, []);

  const result = load.state === "done" ? load.result : null;
  // A long list is shown a page at a time, so typing redraws at most PAGE rows; the check and counts cover every row.
  const [page, setPage] = useState(0);
  const { at, start, pages } = pageWindow(rows.length, page);
  // Deferred, so typing in a long list stays responsive while the check and results catch up.
  const checkRows = useDeferredValue(rows);
  const checking = result !== null && rows.length > 0 && checkRows !== rows;
  // Items kept between checks, so an edit evaluates only a product and version not seen before; checkDevices
  // empties it whenever the downloaded result changes.
  const cache = useRef<ItemCache>(newItemCache()).current;
  const checked = useMemo(() => (result ? checkDevices(result, checkRows, () => new Date(), cache) : null), [result, checkRows, cache]);
  const shown = useMemo(() => checked?.devices.slice(start, start + PAGE), [checked, start]); // stable, so Results stays memoised
  // Each tick rechecks staleness only and swaps that line in; the device check does not run again.
  const warnings = useMemo(() => {
    void tick;
    if (!checked || !result?.ok) return checked?.warnings ?? [];
    const live = staleWarning(result.index, () => new Date());
    return [...checked.warnings.filter((w) => w !== checked.stale), ...(live ? [live] : [])];
  }, [checked, result, tick]);

  const save = () => {
    const blob = new Blob([saveDeviceFile(rows)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "edge-watchlist-devices.json";
    document.body.append(a); // some browsers start a download only from an attached link
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const devicesHeading = useRef<HTMLHeadingElement>(null);
  // Another row takes the removed one's place, and its button keeps focus; after the last row, none does.
  const remove = (i: number, button: HTMLButtonElement) => {
    if (i === rows.length - 1) {
      const before = button.closest("tr")?.previousElementSibling?.querySelector("button");
      if (before) before.focus();
      else focusText(devicesHeading.current);
    }
    setRows(rows.filter((_, k) => k !== i));
  };
  // At either end the button used is disabled, so focus moves to the line it changed.
  const turn = (to: number, button: HTMLButtonElement) => {
    setPage(to);
    if (to === 0 || to === pages - 1) focusText(button.closest("p"));
  };

  const opening = useRef(0);
  const open = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const mine = ++opening.current; // a later open wins over a slower earlier one
    if (file.size > MAX_DEVICE_FILE_BYTES) {
      setFileNotes([`The file was not opened: it is ${file.size} bytes, over the limit of ${MAX_DEVICE_FILE_BYTES} bytes.`]);
      return;
    }
    let text: string;
    try {
      text = await file.text();
    } catch {
      if (mine === opening.current) setFileNotes(["The file was not opened: it could not be read."]);
      return;
    }
    if (mine !== opening.current) return;
    const opened = openDeviceFile(text);
    if (!opened.ok) {
      setFileNotes([`The file was not opened: ${opened.reason}.`]);
      return;
    }
    setRows(opened.devices);
    setPage(0);
    setFileNotes(opened.rejected.map((r) => `Entry ${r.position} of the file was not read: ${r.reason}.`));
  };

  return (
    <>
      <div className="page-header-row">
        <div>
          <h1>Check your devices</h1>
          <CoverageWindow />
          <p className="muted">
            The page downloads the whole public data set, the same files for everyone, and checks your devices here in the browser. Your device list is not
            sent anywhere; save it to a file to keep it.
          </p>
        </div>
      </div>

      <DataStatus load={load} onCancel={thenHeading(cancel)} onRetry={thenHeading(retry)} />
      {warnings.length > 0 && (
        <div className="notice" role="status">
          {warnings.map((w) => (
            <p key={w}>{w}</p>
          ))}
        </div>
      )}

      <h2 ref={devicesHeading}>Devices</h2>
      <AddDevice catalog={result?.ok ? result.catalog : null} onAdd={(r) => setRows([...rows, r])} />
      <div className="file-toolbar">
        <label className="file-picker-label">
          <span>Open a saved list:</span>
          <input type="file" accept=".json,application/json" onChange={open} />
        </label>
        <button type="button" className="button-subtle" onClick={save} disabled={rows.length === 0}>
          Save list to a file
        </button>
      </div>
      {rows.length === 0 && (
        <p className="muted">
          JSON example: <code>{'[{"vendor": "fortinet", "product": "fortios", "version": "7.2.1"}]'}</code>.
          Each device can also have a <code>name</code>.
          For large CSV exports, use the offline CLI.
        </p>
      )}
      {fileNotes.length > 0 && (
        <div className="notice" role="status">
          {fileNotes.map((n) => (
            <p key={n}>{n}</p>
          ))}
        </div>
      )}
      {rows.length > PAGE && (
        <p className="pagination-bar">
          <span>
            Devices {start + 1} to {Math.min(start + PAGE, rows.length)} of {rows.length}.
          </span>
          <span className="pagination-actions">
            <button type="button" className="button-subtle" onClick={(e) => turn(at - 1, e.currentTarget)} disabled={at === 0}>
              Previous
            </button>
            <button type="button" className="button-subtle" onClick={(e) => turn(at + 1, e.currentTarget)} disabled={at >= pages - 1}>
              Next
            </button>
          </span>
        </p>
      )}
      {rows.length > 0 && (
        <table className="card-table device-table" role="table">
          <CardHead heads={DEVICE_HEADS} />
          <tbody role="rowgroup">
            {rows.slice(start, start + PAGE).map((r, n) => {
              const i = start + n;
              return (
                // Keyed by position: rows have no identity of their own; the list is edited by position.
                <tr key={i} role="row">
                  <td role="cell" data-label={DEVICE_HEADS[0]}>
                    {r.name ?? ""}
                  </td>
                  <td role="cell" data-label={DEVICE_HEADS[1]} className={longWord(r.vendor)}>
                    {r.vendor}
                  </td>
                  <td role="cell" data-label={DEVICE_HEADS[2]} className={longWord(r.product)}>
                    {r.product}
                  </td>
                  <td role="cell" data-label={DEVICE_HEADS[3]}>
                    <input
                      aria-label={`Version of device ${i + 1}`}
                      autoComplete="off"
                      value={r.version}
                      onChange={(e) => setRows(editDevice(rows, i, { version: e.target.value }))}
                    />
                  </td>
                  <td role="cell">
                    <button
                      type="button"
                      className="button-subtle"
                      aria-label={`Remove device ${i + 1}${r.name ? `, ${r.name}` : ""}`}
                      onClick={(e) => remove(i, e.currentTarget)}
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {/* Mounted in every state, so a screen reader announces the change; .check-status reserves its height. */}
      <p role="status" className="check-status">
        {checking && (checkRows.length > 0 ? "Checking your devices… The results shown are for the previous list." : "Checking your devices…")}
      </p>
      {/* Not drawn until the deferred check has rows, so a first device never shows counts of 0. */}
      {checked && shown && rows.length > 0 && checkRows.length > 0 && (
        <Results devices={shown} first={start} total={checked.devices.length} counts={checked.counts} />
      )}
    </>
  );
}

function DataStatus({ load, onCancel, onRetry }: { load: Load; onCancel: () => void; onRetry: () => void }) {
  if (load.state === "loading") {
    return (
      <p role="status" className="muted">
        Downloading the public data…{" "}
        <button type="button" className="button-subtle" onClick={onCancel}>
          Cancel
        </button>
      </p>
    );
  }
  const r = load.result;
  if (!r.ok) {
    return (
      <div className="notice" role="alert">
        <p>The data could not be loaded, so every result is unverified: {r.reason}.</p>
        <button type="button" onClick={onRetry}>
          Try again
        </button>
      </div>
    );
  }
  const unverified = [...r.unverifiedVendors.keys()];
  return (
    <p role="status" className="muted">
      Data from {r.index.status.last_ingest_at} (index {r.index.seq}).
      {unverified.length > 0 && ` Results for ${unverified.join(", ")} are unverified: their data did not pass its checks.`}
    </p>
  );
}

/** `showName` and `submitLabel` let the home page's one-device checker reuse the form without the Name field. */
export function AddDevice({
  catalog,
  onAdd,
  showName = true,
  submitLabel = "Add",
}: { catalog: unknown; onAdd: (r: DeviceRow) => void; showName?: boolean; submitLabel?: string }) {
  const vendors = useMemo(() => readCatalog(catalog) ?? [], [catalog]);
  const [vendor, setVendor] = useState("");
  const [product, setProduct] = useState("");
  const [version, setVersion] = useState("");
  const [name, setName] = useState("");
  const v = vendors.find((x) => x.slug === vendor);
  const p = v?.products.find((x) => x.slug === product);
  const submit = () => {
    if (!v || !p || version.trim() === "") return;
    onAdd(name.trim() === "" ? { vendor: v.name, product: p.name, version } : { vendor: v.name, product: p.name, version, name });
    setVersion("");
    setName("");
  };
  return (
    <form
      autoComplete="off"
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      <label>
        Vendor
        <select
          value={vendor}
          onChange={(e) => {
            setVendor(e.target.value);
            setProduct("");
          }}
          disabled={vendors.length === 0}
        >
          <option value="">Choose…</option>
          {vendors.map((x) => (
            <option key={x.slug} value={x.slug}>
              {x.name}
            </option>
          ))}
        </select>
      </label>
      <label>
        Product
        <select value={product} onChange={(e) => setProduct(e.target.value)} disabled={!v}>
          <option value="">Choose…</option>
          {v?.products.map((x) => (
            <option key={x.slug} value={x.slug}>
              {x.name}
            </option>
          ))}
        </select>
      </label>
      <label>
        {/* Required, with a character that is not a space: the browser says so, and the button stays enabled and keeps focus. */}
        Version
        <input autoComplete="off" required pattern=".*\S.*" title="Enter the version the device runs." value={version} onChange={(e) => setVersion(e.target.value)} />
      </label>
      {showName && (
        <label>
          Name (optional)
          <input autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
        </label>
      )}
      <button type="submit" disabled={!v || !p}>
        {submitLabel}
      </button>
    </form>
  );
}

// Memoised: the minute tick re-renders the page but not the results, which change only with the check.
export const Results = memo(function Results({
  devices,
  counts,
  first = 0,
  total = devices.length,
}: { devices: CheckDevice[]; counts: Record<CheckItem["verdict"], number>; first?: number; total?: number }) {
  return (
    <>
      <h2>Results</h2>
      {total > devices.length && (
        <p className="muted">
          Showing devices {first + 1} to {first + devices.length} of {total}; the counts cover every device.
        </p>
      )}
      <div className="kpi-grid" aria-hidden="true">
        <div className={counts.affected > 0 ? "kpi-card kpi-card-affected" : "kpi-card"}>
          <div className="kpi-value">{counts.affected}</div>
          <div className="kpi-label">Affected</div>
        </div>
        <div className={counts.unverified > 0 ? "kpi-card kpi-card-unverified" : "kpi-card"}>
          <div className="kpi-value">{counts.unverified}</div>
          <div className="kpi-label">Unverified</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-value">{counts.not_listed}</div>
          <div className="kpi-label">Not listed</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-value">{counts.not_affected}</div>
          <div className="kpi-label">Not affected</div>
        </div>
      </div>
      <p className="muted">
        {counts.affected} affected, {counts.unverified} unverified, {counts.not_listed} not listed, {counts.not_affected} not affected. Unverified means the page
        could not decide: check the vendor's advisory.
      </p>
      {total > OPEN_UP_TO && <p className="muted">Open a device to see its CVEs.</p>}
      {devices.map((d, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: keyed by position and row, so a moved or changed device does not inherit another's open state
        <DeviceResult key={`${first + i}\0${d.row.vendor}\0${d.row.product}\0${d.row.version}\0${d.row.name ?? ""}`} d={d} startOpen={total <= OPEN_UP_TO} />
      ))}
    </>
  );
});

/** One device: its counts always; its CVE table drawn only while it is open, so a full list stays light. */
function DeviceResult({ d, startOpen }: { d: CheckDevice; startOpen: boolean }) {
  const [open, setOpen] = useState(startOpen);
  const c = d.counts;
  return (
    <section>
      <details open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
        <summary>
          {d.row.name ? `${d.row.name}: ` : ""}
          {d.row.vendor} {d.row.product} {d.row.version}: {c.affected} affected, {c.unverified} unverified, {c.not_listed} not listed, {c.not_affected} not
          affected
        </summary>
        {open && <DeviceDetail d={d} />}
      </details>
      {d.status === "unverified" && <p className="notice">Unverified: {d.reason}.</p>}
      {d.status === "out_of_scope" && (
        <p className="notice">
          Out of scope: {d.reason}
          {d.catalogReason ? ` (${d.catalogReason})` : ""}.
        </p>
      )}
    </section>
  );
}

type VerdictFilter = "all" | CheckItem["verdict"];

function DeviceDetail({ d }: { d: CheckDevice }) {
  const [filter, setFilter] = useState<VerdictFilter>("all");
  const sorted = useMemo(() => [...d.items].sort((a, b) => ORDER[a.verdict] - ORDER[b.verdict] || (a.cve < b.cve ? -1 : 1)), [d.items]);
  const c = d.counts;
  const activeFilter: VerdictFilter = filter === "all" || c[filter] > 0 ? filter : "all";
  const visible = activeFilter === "all" ? sorted : sorted.filter((it) => it.verdict === activeFilter);
  const tabs: { key: VerdictFilter; label: string; count: number }[] = [
    { key: "all", label: "All", count: d.items.length },
    { key: "affected", label: "Affected", count: c.affected },
    { key: "unverified", label: "Unverified", count: c.unverified },
    { key: "not_listed", label: "Not listed", count: c.not_listed },
    { key: "not_affected", label: "Not affected", count: c.not_affected },
  ];

  return (
    <>
      {d.items.length > 0 && (
        <>
          <fieldset className="device-filter-bar">
            <legend className="sr-only">Filter CVEs by verdict</legend>
            {tabs
              .filter((t) => t.key === "all" || t.count > 0)
              .map((t) => (
                <button
                  key={t.key}
                  type="button"
                  className={activeFilter === t.key ? "filter-pill is-active" : "filter-pill"}
                  aria-pressed={activeFilter === t.key}
                  onClick={() => setFilter(t.key)}
                >
                  {t.label} ({t.count})
                </button>
              ))}
          </fieldset>
          <table className="card-table cve-results-table" role="table">
            <CardHead heads={RESULT_HEADS} />
            <tbody role="rowgroup">
              {visible.map((it) => (
                <tr key={it.cve} role="row">
                  <td role="cell" data-label={RESULT_HEADS[0]}>
                    {it.cve} <CveLink id={it.cve} />
                  </td>
                  <td role="cell" data-label={RESULT_HEADS[1]} className={VERDICT_CELL_CLASS[it.verdict]}>
                    {LABEL[it.verdict]}
                  </td>
                  <td role="cell" data-label={RESULT_HEADS[2]}>
                    {it.reason}
                    {it.note ? ` (${it.note})` : ""}
                  </td>
                  <td role="cell" data-label={RESULT_HEADS[3]}>
                    {it.fix ? (it.fix.kind === "first_fixed" ? it.fix.version : listedUpTo(it.fix.version)) : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {d.status === "checked" && d.items.length === 0 && <p className="muted">No published CVE in the data names this product.</p>}
    </>
  );
}
// biome-ignore-end lint/a11y/noRedundantRoles: end of the page's tables
