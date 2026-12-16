// U6.3: the page's device check and device file. Stub for the expected-behaviour commit.
import type { VerdictStatus } from "../../../packages/matcher/src/types.ts";
import type { SyncDeps, SyncResult } from "./sync.ts";

export type DeviceRow = { vendor: string; product: string; version: string; name?: string };
export type CheckFix = { kind: "first_fixed" | "later_than"; version: string };
export type CheckItem = { cve: string; verdict: VerdictStatus; reason: string; note: string | null; code: string | null; fix: CheckFix | null };
export type VerdictCounts = Record<VerdictStatus, number>;
export type CheckDevice = {
  row: DeviceRow;
  status: "checked" | "unverified" | "out_of_scope";
  code: string | null;
  reason: string | null;
  catalogReason: string | null;
  catalogVendor: string | null;
  catalogProduct: string | null;
  items: CheckItem[];
  counts: VerdictCounts;
};
export type CheckResult = { devices: CheckDevice[]; counts: VerdictCounts; warnings: string[] };
export type DeviceFileResult = { ok: true; devices: DeviceRow[]; rejected: { position: number; reason: string }[] } | { ok: false; reason: string };

export const MAX_DEVICE_FILE_BYTES = 0;

export function checkDevices(_sync: SyncResult, _rows: DeviceRow[], _now: () => Date): CheckResult {
  return { devices: [], counts: { affected: 0, not_affected: 0, not_listed: 0, unverified: 0 }, warnings: [] };
}

export function editDevice(list: DeviceRow[], _at: number, _change: Partial<DeviceRow>): DeviceRow[] {
  return list;
}

export function saveDeviceFile(_rows: DeviceRow[]): string {
  return "";
}

export function openDeviceFile(_text: string): DeviceFileResult {
  return { ok: false, reason: "" };
}

export async function syncWithDeadline(_deps: SyncDeps, _opts: { deadlineMs: number; signal?: AbortSignal }): Promise<SyncResult> {
  return { ok: false, reason: "" };
}
