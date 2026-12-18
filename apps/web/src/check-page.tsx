// U6.3: the device check page. The data download takes no input from this page (D-53); the device list
// lives in component state and in a file the user saves and opens themselves. Nothing typed here is sent,
// put in the address bar or kept by the browser (rule 3, D-68). Every fetched string renders as text (rule 5).
import { type ChangeEvent, memo, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { type CheckDevice, type CheckItem, checkDevices, type DeviceRow, editDevice, type ItemCache, MAX_DEVICE_FILE_BYTES, newItemCache, openDeviceFile, readCatalog, saveDeviceFile, staleWarning } from "./check.ts";
import { pageSyncDeps, type SyncResult, syncWithDeadline } from "./sync.ts";

// About 19 MB today; at the per-request limit's assumed 100 KB/s that is a little over 3 minutes.
const SYNC_DEADLINE_MS = 5 * 60_000;
const RECHECK_MS = 60_000; // staleness is checked again each minute while the tab stays open
const OPEN_UP_TO = 10; // a list this short shows each device's CVEs at once; a longer one on opening a device
const PAGE = 100; // devices shown at once in the list and in the results

/** The page of a list of `length` devices shown for page index `page` (clamped to the last page). */
export function pageWindow(length: number, page: number): { at: number; start: number; end: number; pages: number } {
  const pages = Math.max(1, Math.ceil(length / PAGE));
  const at = Math.min(Math.max(0, page), pages - 1);
  return { at, start: at * PAGE, end: Math.min(at * PAGE + PAGE, length), pages };
}

type Load ={ state: "loading" } | { state: "done"; result: SyncResult };

const ORDER: Record<CheckItem["verdict"], number> = { affected: 0, unverified: 1, not_listed: 2, not_affected: 3 };
const LABEL: Record<CheckItem["verdict"], string> = { affected: "Affected", unverified: "Unverified", not_listed: "Not listed", not_affected: "Not affected" };

export function CheckPage() {
  const [load, setLoad] = useState<Load>({ state: "loading" });
  const [run, setRun] = useState(0);
  const cancel = useRef<AbortController | null>(null);
  const [rows, setRows] = useState<DeviceRow[]>([]);
  const [fileNotes, setFileNotes] = useState<string[]>([]);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    // `run` restarts the download when the user asks to try again.
    void run;
    const ac = new AbortController();
    let live = true; // false once this run is replaced or the page closes, so its late result is ignored
    cancel.current = ac;
    setLoad({ state: "loading" });
    const done = (result: SyncResult) => live && setLoad({ state: "done", result });
    syncWithDeadline(pageSyncDeps(), { deadlineMs: SYNC_DEADLINE_MS, signal: ac.signal }).then(
      done,
      (e: unknown) => done({ ok: false, reason: `the data download failed: ${e instanceof Error ? e.message : String(e)}` }),
    );
    return () => {
      live = false;
      ac.abort();
    };
  }, [run]);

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
      <h1>Check your devices</h1>
      <p>
        The page downloads the whole public data set, the same files for everyone, and checks your devices here in the browser. Your device list is not sent
        anywhere; save it to a file to keep it.
      </p>
      <DataStatus load={load} onCancel={() => cancel.current?.abort()} onRetry={() => setRun((n) => n + 1)} />
      {warnings.length > 0 && (
        <div className="notice" role="status">
          {warnings.map((w) => (
            <p key={w}>{w}</p>
          ))}
        </div>
      )}

      <h2>Devices</h2>
      <AddDevice catalog={result?.ok ? result.catalog : null} onAdd={(r) => setRows([...rows, r])} />
      <p>
        <button type="button" onClick={save} disabled={rows.length === 0}>
          Save list to a file
        </button>{" "}
        <label>
          Open a saved list: <input type="file" accept=".json,application/json" onChange={open} />
        </label>
      </p>
      {fileNotes.length > 0 && (
        <div className="notice" role="status">
          {fileNotes.map((n) => (
            <p key={n}>{n}</p>
          ))}
        </div>
      )}
      {rows.length > PAGE && (
        <p>
          Devices {start + 1} to {Math.min(start + PAGE, rows.length)} of {rows.length}.{" "}
          <button type="button" onClick={() => setPage(at - 1)} disabled={at === 0}>
            Previous
          </button>{" "}
          <button type="button" onClick={() => setPage(at + 1)} disabled={at >= pages - 1}>
            Next
          </button>
        </p>
      )}
      {rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Vendor</th>
              <th>Product</th>
              <th>Version</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.slice(start, start + PAGE).map((r, n) => {
              const i = start + n;
              return (
                // Keyed by position: rows have no identity of their own; the list is edited by position.
                <tr key={i}>
                  <td>{r.name ?? ""}</td>
                  <td>{r.vendor}</td>
                  <td>{r.product}</td>
                  <td>
                    <input aria-label={`Version of device ${i + 1}`} autoComplete="off" value={r.version} onChange={(e) => setRows(editDevice(rows, i, { version: e.target.value }))} />
                  </td>
                  <td>
                    <button type="button" onClick={() => setRows(rows.filter((_, k) => k !== i))}>
                      Remove
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {checked && shown && rows.length > 0 && <Results devices={shown} first={start} total={checked.devices.length} counts={checked.counts} />}
    </>
  );
}

function DataStatus({ load, onCancel, onRetry }: { load: Load; onCancel: () => void; onRetry: () => void }) {
  if (load.state === "loading") {
    return (
      <p role="status">
        Downloading the public data…{" "}
        <button type="button" onClick={onCancel}>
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
    <p role="status">
      Data from {r.index.status.last_ingest_at} (index {r.index.seq}).
      {unverified.length > 0 && ` Results for ${unverified.join(", ")} are unverified: their data did not pass its checks.`}
    </p>
  );
}

function AddDevice({ catalog, onAdd }: { catalog: unknown; onAdd: (r: DeviceRow) => void }) {
  const vendors = useMemo(() => readCatalog(catalog) ?? [], [catalog]);
  const [vendor, setVendor] = useState("");
  const [product, setProduct] = useState("");
  const [version, setVersion] = useState("");
  const [name, setName] = useState("");
  const v = vendors.find((x) => x.slug === vendor);
  const p = v?.products.find((x) => x.slug === product);
  const submit = () => {
    if (!v || !p) return;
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
        Vendor{" "}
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
      </label>{" "}
      <label>
        Product{" "}
        <select value={product} onChange={(e) => setProduct(e.target.value)} disabled={!v}>
          <option value="">Choose…</option>
          {v?.products.map((x) => (
            <option key={x.slug} value={x.slug}>
              {x.name}
            </option>
          ))}
        </select>
      </label>{" "}
      <label>
        Version <input autoComplete="off" value={version} onChange={(e) => setVersion(e.target.value)} />
      </label>{" "}
      <label>
        Name (optional) <input autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </label>{" "}
      <button type="submit" disabled={!v || !p || version.trim() === ""}>
        Add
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
        <p>
          Showing devices {first + 1} to {first + devices.length} of {total}; the counts cover every device.
        </p>
      )}
      <p>
        {counts.affected} affected, {counts.unverified} unverified, {counts.not_listed} not listed, {counts.not_affected} not affected. Unverified means the page
        could not decide: check the vendor's advisory.
      </p>
      {total > OPEN_UP_TO && <p>Open a device to see its CVEs.</p>}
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
      {d.status === "unverified" && <p>Unverified: {d.reason}.</p>}
      {d.status === "out_of_scope" && (
        <p>
          Out of scope: {d.reason}
          {d.catalogReason ? ` (${d.catalogReason})` : ""}.
        </p>
      )}
    </section>
  );
}

function DeviceDetail({ d }: { d: CheckDevice }) {
  return (
    <>
      {d.items.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>CVE</th>
              <th>Verdict</th>
              <th>Why</th>
              <th>Fixed in</th>
            </tr>
          </thead>
          <tbody>
            {[...d.items]
              .sort((a, b) => ORDER[a.verdict] - ORDER[b.verdict] || (a.cve < b.cve ? -1 : 1))
              .map((it) => (
                <tr key={it.cve}>
                  <td>{it.cve}</td>
                  <td>{LABEL[it.verdict]}</td>
                  <td>
                    {it.reason}
                    {it.note ? ` (${it.note})` : ""}
                  </td>
                  <td>{it.fix ? (it.fix.kind === "first_fixed" ? it.fix.version : `later than ${it.fix.version}`) : ""}</td>
                </tr>
              ))}
          </tbody>
        </table>
      )}
      {d.status === "checked" && d.items.length === 0 && <p>No published CVE in the data names this product.</p>}
    </>
  );
}
