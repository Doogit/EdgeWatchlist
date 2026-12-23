// U6.9 (spec Q1): the one data download and the device list, held above the routes so that /check and
// /cve/:id read the same sync and leaving /check keeps the list. This is CheckPage's sync effect and rows state,
// moved unchanged, except that the provider starts idle: the first page that calls `useData` starts the one
// download, so the home page and a not-found route fetch nothing. The download takes no input from any page
// (D-53); the rows stay in memory only (rule 3).
import { createContext, type ReactNode, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { DeviceRow } from "./check.ts";
import { focusPageHeading } from "./page-focus.tsx";
import { pageSyncDeps, type SyncResult, syncWithDeadline } from "./sync.ts";

// About 19 MB today; at the per-request limit's assumed 100 KB/s that is a little over 3 minutes.
const SYNC_DEADLINE_MS = 5 * 60_000;

export type Load = { state: "loading" } | { state: "done"; result: SyncResult };

export type DataValue = {
  load: Load;
  rows: DeviceRow[];
  setRows: (rows: DeviceRow[]) => void;
  retry: () => void;
  cancel: () => void;
};

export const DataContext = createContext<DataValue | null>(null);
// Starts the download if it has not started yet; a no-op afterwards. Kept apart from `DataValue` so a page
// rendered with a fixed value (as in tests) needs no start function.
const StartContext = createContext<() => void>(() => {});

export function useData(): DataValue {
  const v = useContext(DataContext);
  const start = useContext(StartContext);
  useEffect(() => start(), [start]);
  if (!v) throw new Error("the page is not inside its data provider");
  return v;
}

export function DataProvider({ children }: { children: ReactNode }) {
  // A page that reads the data is shown "loading" until its effect starts the download.
  const [load, setLoad] = useState<Load>({ state: "loading" });
  // 0: idle, nothing fetched yet. Each later value is one download; `retry` moves to the next.
  const [run, setRun] = useState(0);
  const cancel = useRef<AbortController | null>(null);
  const [rows, setRows] = useState<DeviceRow[]>([]);
  const start = useCallback(() => setRun((n) => (n === 0 ? 1 : n)), []);

  useEffect(() => {
    if (run === 0) return;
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

  // The Try again and Cancel buttons go away once used, so focus moves to the page's heading.
  const retry = () => {
    setRun((n) => n + 1);
    focusPageHeading();
  };
  const stop = () => {
    cancel.current?.abort();
    focusPageHeading();
  };
  const value: DataValue = { load, rows, setRows, retry, cancel: stop };
  return (
    <StartContext.Provider value={start}>
      <DataContext.Provider value={value}>{children}</DataContext.Provider>
    </StartContext.Provider>
  );
}
