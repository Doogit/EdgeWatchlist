// U2.12 renormalize_cve handler. Pure logic: all I/O goes through
// RenormalizeDeps, so it runs in Deno tests with fakes and no stack.
import { type Catalog, type EntryRow, type IssueRow, parseRecord } from "../ingest-cves/parse.ts";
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

const CVE_ID = /^CVE-\d{4}-\d{4,12}$/;

// Re-parses the stored record with ingest-cves' own parser and the current
// catalog, then applies it with the job's version. Anything unexpected throws,
// so the loop fails the job (retried, then failed for the ops check): a job
// queued for another version, a malformed payload, a missing record, a record
// that no longer parses or is no longer published and in scope, and any RPC
// refusal. Nothing is applied in those cases.
export function makeRenormalizeHandler(deps: RenormalizeDeps): Handler {
  return async (job) => {
    const p = job.payload as Record<string, unknown> | null;
    const cveId = p !== null && typeof p === "object" && !Array.isArray(p) ? p.cve_id : undefined;
    const version = p !== null && typeof p === "object" && !Array.isArray(p) ? p.normalizer_version : undefined;
    if (typeof cveId !== "string" || !CVE_ID.test(cveId) || typeof version !== "string") {
      throw new Error("renormalize_cve payload must be {cve_id, normalizer_version}");
    }
    if (version !== deps.version) {
      throw new Error(`job queued for normalizer version ${version}, worker is at version ${deps.version}`);
    }
    const raw = await deps.loadRecord(cveId);
    if (raw === null || raw === undefined) throw new Error(`record ${cveId} not found`);
    const catalog = await deps.loadCatalog();
    // upstreamAt is only read for an out-of-scope record, which is refused below.
    const out = await parseRecord(JSON.stringify(raw), { cveId, upstreamAt: "" }, catalog);
    if (out.kind !== "record" || out.row.state !== "published") {
      const why = out.kind === "invalid" ? out.issues[0]?.raw_value ?? "invalid" : out.kind === "record" ? out.row.state : out.kind;
      throw new Error(`record ${cveId} cannot be re-normalised: ${why}`);
    }
    await deps.apply({
      jobId: job.id,
      attempts: job.attempts,
      cveId,
      version,
      entries: out.row.entries,
      issues: out.issues,
    });
  };
}
