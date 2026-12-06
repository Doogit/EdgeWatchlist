// STUB (U2.2 test stage): the planned API, not yet implemented. Every function throws.
//
// Planned API (see tests in scripts/test/unmapped-report.test.ts):
//   fetchIssues   pages /rest/v1/ingest_issues with `limit` and `offset` query params and
//                 `Prefer: count=exact`; checks the total from the Content-Range header.
//   buildReport   groups rows by (vendor key, product key), key = trim().toLowerCase().
//   renderMarkdown / renderCsv   output; fetched strings are untrusted.
//   runUnmappedReport   the CLI; returns the exit code (0, 1 or 2).

export interface Group {
  vendor: string; // most common original spelling
  product: string;
  vendorKey: string;
  productKey: string;
  cves: number; // distinct CVE ids
  issues: number;
  firstSeen: string; // earliest first_seen_at, as given
  examples: string[]; // up to 3 CVE ids, sorted
}

export interface Report {
  groups: Group[]; // already sorted
  openIssues: number; // readable rows
  distinct: number; // groups.length
  unreadable: number; // rows that failed validation
}

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

export interface RunDeps {
  env: Record<string, string | undefined>;
  argv: string[]; // arguments after the script name, e.g. ["--csv", "out.csv"]
  fetch: FetchLike;
  now: () => Date;
  out: (text: string) => void; // stdout
  err: (text: string) => void; // stderr
  writeFile: (path: string, text: string) => void;
  pageSize?: number;
}

export function buildReport(_rows: unknown[]): Report {
  throw new Error("not implemented");
}

export function renderMarkdown(_report: Report, _generatedAt: Date): string {
  throw new Error("not implemented");
}

export function renderCsv(_report: Report): string {
  throw new Error("not implemented");
}

export async function fetchIssues(_opts: {
  url: string;
  key: string;
  fetch: FetchLike;
  pageSize?: number;
}): Promise<unknown[]> {
  throw new Error("not implemented");
}

export async function runUnmappedReport(_d: RunDeps): Promise<number> {
  throw new Error("not implemented");
}
