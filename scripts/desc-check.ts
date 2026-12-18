// U2.16 step 2 desc-check, the run: stub for the tests-first commit.
import type { CatalogVendor, PairResult, PublishedCve } from "./desc-check-eval.ts";

export const MAX_FETCH_FAILURES = 5;
export const FETCH_CAP = 3000;
export const RUN_DEADLINE_MS = 0;
export const FETCH_CONCURRENCY = 8;
export const FETCH_TIMEOUT_MS = 15_000;
export const MAX_RECORD_BYTES = 4 * 1024 * 1024;
export const OVERRIDE_PARSER = "u2-16:override";
export const CVELIST_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";

export type FailureClass = "flag" | "override" | "ack-list" | "published" | "cvelist-fetch" | "fetch-cap" | "deadline";
export interface OverrideCheck {
  vendor: string;
  cve: string;
  product: string;
  status: "ok" | "pending" | "fail";
  reason?: string;
}
export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;
export interface RunDeps {
  fetch: FetchLike;
  gitLastChange: (vendor: string, cveId: string) => string | null;
  now: () => Date;
  catalogs: readonly CatalogVendor[];
  acks: readonly unknown[];
  fetchTimeoutMs?: number;
  runDeadlineMs?: number;
}
export interface RunResult {
  exitCode: 0 | 1;
  lines: string[];
  summary: string;
  failures: FailureClass[];
  results: PairResult[];
  overrides: OverrideCheck[];
}
const stub = (): never => {
  throw new Error("not implemented");
};
export const cvelistUrl = (_id: string): string => stub();
export const gitLogArgs = (_v: string, _id: string): string[] => stub();
export const readCatalogs = (): CatalogVendor[] => stub();
export const checkOverrides = (_i: {
  catalogs: readonly CatalogVendor[];
  published: ReadonlyMap<string, readonly PublishedCve[]>;
  indexGeneratedAt: string;
  gitLastChange: (vendor: string, cveId: string) => string | null;
  now: Date;
}): OverrideCheck[] => stub();
export const runDescCheck = async (_d: RunDeps): Promise<RunResult> => stub();
