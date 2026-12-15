// U2.12 renormalize_cve handler. Pure logic: all I/O goes through
// RenormalizeDeps, so it runs in Deno tests with fakes and no stack.
import { type Catalog, type EntryRow, type IssueRow, parseRecord, STALE_ATTRIBUTION } from "../ingest-cves/parse.ts";
import type { Handler } from "./loop.ts";

// Arguments of the RPC renormalize_cve_apply(p_job_id, p_attempts, p_cve_id,
// p_version, p_raw_sha256, p_entries, p_issues, p_kev_rev) (0024's overload of
// 0012's). It replaces the CVE's affected_entries.
export interface ApplyArgs {
  jobId: number;
  attempts: number;
  cveId: string;
  version: string;
  rawSha256: string;
  entries: EntryRow[];
  issues: IssueRow[];
  // The catalog's kevRev (null if it had none). The worker reads the catalog
  // once per run, so a seed may change an attribution row while the run is
  // still claiming; the database refuses a stale rev (40001) and the job is
  // retried by a later run that reads the new rows (review r3 S1).
  kevRev: string | null;
}

// Arguments of the RPC renormalize_cve_descope(p_job_id, p_attempts, p_cve_id,
// p_version, p_raw_sha256, p_issues, p_kev_rev) (0024). It keeps the record
// with in_scope 'none' and no entries.
export interface DescopeArgs {
  jobId: number;
  attempts: number;
  cveId: string;
  version: string;
  rawSha256: string;
  issues: IssueRow[];
  kevRev: string | null; // as ApplyArgs.kevRev
}

/**
 * The apply and descope RPCs (index.ts passes its rpc). p_kev_rev is always in the body, null included: it
 * names 0024's overloads, which check the rev. Without it PostgREST would pick 0012's 7-argument apply, which
 * checks nothing (review r4 tests S1; renormalize_rpc_test.ts).
 */
export function renormalizeRpcs(
  rpc: (fn: string, args: Record<string, unknown>) => Promise<unknown>,
): Pick<RenormalizeDeps, "apply" | "descope"> {
  return {
    apply: async (a) =>
      (await rpc("renormalize_cve_apply", {
        p_job_id: a.jobId,
        p_attempts: a.attempts,
        p_cve_id: a.cveId,
        p_version: a.version,
        p_raw_sha256: a.rawSha256,
        p_entries: a.entries,
        p_issues: a.issues,
        p_kev_rev: a.kevRev,
      })) as number,
    descope: async (a) =>
      (await rpc("renormalize_cve_descope", {
        p_job_id: a.jobId,
        p_attempts: a.attempts,
        p_cve_id: a.cveId,
        p_version: a.version,
        p_raw_sha256: a.rawSha256,
        p_issues: a.issues,
        p_kev_rev: a.kevRev,
      })) as number,
  };
}

// A stored record: cve_records.raw and cve_records.raw_sha256.
export interface StoredRecord {
  raw: unknown;
  rawSha256: string;
}

export interface RenormalizeDeps {
  // The worker's own NORMALIZER_VERSION.
  version: string;
  // The CVE's stored record; null if the row is gone.
  loadRecord(cveId: string): Promise<StoredRecord | null>;
  // Read once before the run claims any job (index.ts), so a failed catalog
  // read fails the run and charges no job an attempt (review r2 C2).
  catalog: Catalog;
  // Calls renormalize_cve_apply; resolves to the number of entries written.
  apply(args: ApplyArgs): Promise<number>;
  // Calls renormalize_cve_descope; resolves to 1 if it descoped the record, else 0.
  descope(args: DescopeArgs): Promise<number>;
}

const CVE_ID = /^CVE-\d{4}-\d{4,12}$/;

// Re-parses the stored record with ingest-cves' own parser and the current
// catalog, then applies it with the job's version and the raw's hash.
//
// A job queued for another version fails and never stamps (execution plan
// U2.12, the owner; review r2 C1 restored this over r1's "complete as superseded").
// A failed job for an older version does not block queue_renormalize from
// queuing the CVE for the running version, nor does a job that failed with this
// text (0012 matches its "renormalize_cve job for normalizer version " prefix;
// renormalize_test.ts pins it, review r3 A2).
//
// A stored record that parses as withdrawn (withdrawn after the job was
// queued) is a no-op: the handler resolves without calling apply, so the loop
// completes it (review r2 A1).
//
// A stored record that parses as out of scope (its CVE left KEV, or a catalog
// change) is descoped as ingest does for an upstream update (D-13): kept with
// in_scope 'none' and no entries, its out-of-scope issues written. When an
// attribution row names it and the CVE is no longer on KEV, the row would sit
// inert with no trace, so an unmapped_product issue says so ("...: not on KEV").
//
// Anything else unexpected throws, so the loop fails the job (retried, then
// failed for the ops check): a malformed payload, a missing record, a record
// that no longer parses, and any RPC refusal. Nothing is applied in those cases.
export function makeRenormalizeHandler(deps: RenormalizeDeps): Handler {
  return async (job) => {
    const p = job.payload as Record<string, unknown> | null;
    const cveId = p !== null && typeof p === "object" && !Array.isArray(p) ? p.cve_id : undefined;
    const version = p !== null && typeof p === "object" && !Array.isArray(p) ? p.normalizer_version : undefined;
    if (typeof cveId !== "string" || !CVE_ID.test(cveId) || typeof version !== "string") {
      throw new Error("renormalize_cve payload must be {cve_id, normalizer_version}");
    }
    if (version !== deps.version) {
      throw new Error(`renormalize_cve job for normalizer version ${version}, worker runs ${deps.version}`);
    }
    const rec = await deps.loadRecord(cveId);
    if (rec === null || rec === undefined) throw new Error(`record ${cveId} not found`);
    // upstreamAt is only read for an out-of-scope record's descoped row, which is not used here.
    const out = await parseRecord(JSON.stringify(rec.raw), { cveId, upstreamAt: "" }, deps.catalog);
    const kevRev = deps.catalog.kevRev ?? null;
    if (out.kind === "record" && out.row.state === "withdrawn") return;
    if (out.kind === "out_of_scope") {
      const issues = [...out.issues];
      const row = deps.catalog.kevAttributions?.find((r) => r.cveId === cveId);
      if (row !== undefined && deps.catalog.kevIds?.has(cveId) !== true) {
        issues.push({
          kind: "unmapped_product",
          cve_id: cveId,
          vendor_raw: row.cnaVendor,
          product_raw: row.cnaProduct,
          raw_value: `${STALE_ATTRIBUTION}: not on KEV`,
        });
      }
      await deps.descope({ jobId: job.id, attempts: job.attempts, cveId, version, rawSha256: rec.rawSha256, issues, kevRev });
      return;
    }
    if (out.kind !== "record" || out.row.state !== "published") {
      const why = out.kind === "invalid" ? out.issues[0]?.raw_value ?? "invalid" : out.row.state;
      throw new Error(`record ${cveId} cannot be re-normalised: ${why}`);
    }
    await deps.apply({
      jobId: job.id,
      attempts: job.attempts,
      cveId,
      version,
      rawSha256: rec.rawSha256,
      entries: out.row.entries,
      issues: out.issues,
      kevRev,
    });
  };
}
