// Test-only wrappers. Production `check` loads the files itself and calls resolveRows and prioritise
// directly, so these live here and not in src.
import { loadLocalFile } from "../src/local-data.ts";
import {
  type DeviceTags,
  type MatchVerdict,
  prioritise,
  type SignalsTable,
} from "../src/priority/adapter.ts";
import type { PriorityOptions, PriorityResult } from "../../display/src/priority.ts";
import type { UnverifiedRow, ValidRow } from "../src/csv.ts";
import { MISSING_UNREADABLE, type ResolveResult, resolveRows } from "../src/resolve.ts";
import { type MissingRecord, readMissingRecords, type Store } from "../src/sync.ts";

/** Each item with its priority added; the input items are not changed. */
export function prioritiseAll<T extends { verdict: MatchVerdict; cve: unknown }>(
  items: readonly T[],
  device: DeviceTags,
  signals: SignalsTable,
  opts?: PriorityOptions,
): Array<T & { priority: PriorityResult | null }> {
  return items.map((it) => ({ ...it, priority: prioritise(it, device, signals, opts) }));
}

/** Reads the synced copy through the shared loader (missing, stale and mismatched data are refused there). */
export async function resolveFromStore(
  store: Store,
  parsed: { rows: ValidRow[]; unverified: UnverifiedRow[] },
  now: () => Date,
): Promise<ResolveResult> {
  const loaded = await loadLocalFile(store, "catalog", now);
  if (!loaded.ok) return resolveRows(parsed, { ok: false, code: "data_unavailable", reason: loaded.reason });
  let missing: MissingRecord[];
  try {
    missing = readMissingRecords(store);
  } catch {
    return resolveRows(parsed, { ok: false, code: "data_unreadable", reason: MISSING_UNREADABLE });
  }
  return resolveRows(parsed, { ok: true, index: loaded.index, catalog: loaded.data, missing });
}
