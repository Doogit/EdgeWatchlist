// U6.3: the device check page. The data download takes no input from this page (D-53); the device list
// lives in component state and in a file the user saves and opens themselves. Nothing typed here is sent,
// put in the address bar or kept by the browser (rule 3, D-68). Every fetched string renders as text (rule 5).
import { type ChangeEvent, useEffect, useMemo, useRef, useState } from "react";
import { type CheckDevice, type CheckItem, checkDevices, type DeviceRow, editDevice, MAX_DEVICE_FILE_BYTES, openDeviceFile, readCatalog, saveDeviceFile, staleWarning } from "./check.ts";
import { pageSyncDeps, type SyncResult, syncWithDeadline } from "./sync.ts";

// About 19 MB today; at the per-request limit's assumed 100 KB/s that is a little over 3 minutes.
const SYNC_DEADLINE_MS = 5 * 60_000;
const RECHECK_MS = 60_000; // P-6: re-render so staleness is checked again while the tab stays open

type Load = { state: "loading" } | { state: "done"; result: SyncResult };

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
  const checked = useMemo(() => (result ? checkDevices(result, rows, () => new Date()) : null), [result, rows]);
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
            {rows.map((r, i) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: rows have no identity of their own; the list is edited by position
              <tr key={i}>
                <td>{r.name ?? ""}</td>
                <td>{r.vendor}</td>
                <td>{r.product}</td>
                <td>
                  <input aria-label={`Version of device ${i + 1}`} value={r.version} onChange={(e) => setRows(editDevice(rows, i, { version: e.target.value }))} />
                </td>
                <td>
                  <button type="button" onClick={() => setRows(rows.filter((_, n) => n !== i))}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {checked && rows.length > 0 && <Results devices={checked.devices} counts={checked.counts} />}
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
        Version <input value={version} onChange={(e) => setVersion(e.target.value)} />
      </label>{" "}
      <label>
        Name (optional) <input value={name} onChange={(e) => setName(e.target.value)} />
      </label>{" "}
      <button type="submit" disabled={!v || !p || version.trim() === ""}>
        Add
      </button>
    </form>
  );
}

function Results({ devices, counts }: { devices: CheckDevice[]; counts: Record<CheckItem["verdict"], number> }) {
  return (
    <>
      <h2>Results</h2>
      <p>
        {counts.affected} affected, {counts.unverified} unverified, {counts.not_listed} not listed, {counts.not_affected} not affected. Unverified means the page
        could not decide: check the vendor's advisory.
      </p>
      {devices.map((d, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: one result per row, in list order
        <section key={i}>
          <h3>
            {d.row.name ? `${d.row.name}: ` : ""}
            {d.row.vendor} {d.row.product} {d.row.version}
          </h3>
          {d.status === "unverified" && <p>Unverified: {d.reason}.</p>}
          {d.status === "out_of_scope" && (
            <p>
              Out of scope: {d.reason}
              {d.catalogReason ? ` (${d.catalogReason})` : ""}.
            </p>
          )}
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
        </section>
      ))}
    </>
  );
}
