// U2.12 renormalize_cve handler. STUB from the test stage: the types are the
// contract, the handler throws. Pure logic: all I/O goes through RenormalizeDeps,
// so it runs in Deno tests with fakes and no stack.
import type { Catalog, EntryRow, IssueRow } from "../ingest-cves/parse.ts";
import type { Handler } from "./loop.ts";

// Arguments of the RPC renormalize_cve_apply(p_job_id, p_attempts, p_cve_id,
// p_version, p_entries, p_issues). It replaces the CVE's affected_entries.
export interface ApplyArgs {
  jobId: number;
  attempts: number;
  cveId: string;
  version: string;
  entries: EntryRow[];
  issues: IssueRow[];
}

export interface RenormalizeDeps {
  // The worker's own NORMALIZER_VERSION.
  version: string;
  // cve_records.raw for the CVE; null if the row is gone.
  loadRecord(cveId: string): Promise<unknown | null>;
  loadCatalog(): Promise<Catalog>;
  // Calls renormalize_cve_apply; resolves to the number of entries written.
  apply(args: ApplyArgs): Promise<number>;
}

export function makeRenormalizeHandler(_deps: RenormalizeDeps): Handler {
  return () => Promise.reject(new Error("not implemented"));
}
