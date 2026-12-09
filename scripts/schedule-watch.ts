// D3 schedule watch (D-44, C29 panel 2026-12-09): stub for the tests-first commit. The implementation replaces it.
export const WATCHED: readonly string[] = [];
export const WARN_AFTER_DAYS = 45;
export const MAX_BODY_BYTES = 256 * 1024;
export const FUTURE_SKEW_MS = 5 * 60 * 1000;

export type InactivityResult = { ok: true; days: number } | { ok: false; reason: string };
export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;
export interface RunDeps {
  argv: string[];
  repo: string | undefined;
  token: string | undefined;
  fetch: FetchLike;
  now: () => Date;
  log: (line: string) => void;
  timeoutMs?: number;
}

export function checkStates(_body: string, _expected: readonly string[]): string[] {
  throw new Error("schedule-watch: not implemented");
}

export function inactivityDays(_lastCommitIso: string, _now: Date): InactivityResult {
  throw new Error("schedule-watch: not implemented");
}

export async function runScheduleWatch(_d: RunDeps): Promise<number> {
  throw new Error("schedule-watch: not implemented");
}
