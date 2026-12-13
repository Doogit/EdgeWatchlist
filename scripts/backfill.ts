// U1.7 backfill: loads cvelistV5 records published in a date window and writes
// them through the same path as the ingest-cves function (same parse, same
// ingest_cvelist_apply RPC), so a backfilled record and an ingested record are
// the same rows. Also the recovery procedure (D-44, docs/ops/backfill-recovery.md).
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx backfill.ts \
//     --from 2026-10-01 --to 2026-11-24 --dir <cvelistV5 checkout>/cves
//
// Window: cveMetadata.datePublished in [from 00:00Z, the day after to 00:00Z).
// Records come from a cvelistV5 baseline zip or shallow clone (C18) on disk;
// the script itself fetches nothing but the database API.
//
// Cursor and lock rule (ingest_state 'cvelist', 0007):
//   - Refused before any write when ingest_state has no cursor yet (run
//     ingest-cves once first).
//   - Each batch takes the ingest lock with ingest_cvelist_start, so it never
//     races the scheduled ingest; while the lock is held by another run it waits
//     LOCK_WAIT_MS, at most LOCK_WAITS times, then fails.
//   - Each batch applies with p_cursor_from = p_cursor_to = the cursor that start
//     returned: the deltaLog cursor never moves. The apply clears the lock.
//   - Under the lock it reads the stored record_updated_at of the batch's ids and
//     drops any file older than the stored row (skipped_newer), so a stale
//     snapshot never overwrites a newer ingested version.
//   - The apply sets last_ok_at as an ingest run does. After it, the batch puts
//     back the finished_at of the newest ok live (non-backfill) ingest run, read
//     under the lock (null if none), but only while last_ok_at still equals its
//     own run's finished_at (the same now()), so a backfill never reads as a
//     healthy ingest and a real ingest's stamp is never undone. A stamp left by a
//     lost apply response or a killed run is replaced on the retry or re-run.
//   - The run's stats carry "backfill": true, so its ingest_runs rows are
//     distinguishable.
//
// Out-of-scope records are sent as descoped rows only when their id is stored
// (read once, before the first batch); for any other id the apply changes
// nothing. A batch left with no rows and no issues is not applied.
//
// Resume: re-run the same command. Applied batches are unchanged rows to the
// RPC, so they write nothing again.
//
// The key is only ever sent as a request header; it is redacted from every
// message, including database error bodies.

import { readdir, readFile, stat } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
// parse.ts is imported, not copied, so the parse cannot drift. handler.ts is not
// imported (its auth import needs Deno); RunStats and ApplyArgs mirror its shapes.
import {
  type Catalog,
  type Change,
  clip,
  type DescopedRow,
  type IssueRow,
  LIMITS,
  normalizeUpstreamAt,
  parseRecord,
  type RecordRow,
} from "../supabase/functions/ingest-cves/parse.ts";

export class BackfillArgError extends Error {}

/**
 * A failed database call. retryable: a network error, HTTP 429 or 5xx, or
 * SQLSTATE 40001 (the stored cursor moved: retry from a new start). Any other
 * error fails the run at once. The message never holds the key.
 */
export class DbError extends Error {
  constructor(
    message: string,
    readonly retryable: boolean,
  ) {
    super(message);
  }
}

export const DEFAULT_BATCH_RECORDS = 50; // records + descoped rows per apply
export const DEFAULT_BATCH_BYTES = 4_000_000; // JSON size of one apply body (one larger record goes alone)
/** Size of a value as JSON on the wire. */
export function jsonBytes(v: unknown): number {
  return Buffer.byteLength(JSON.stringify(v), "utf8");
}
export const MAX_ATTEMPTS = 3; // per batch, for a network error, 429, 5xx or SQLSTATE 40001
export const RETRY_DELAY_MS = 2_000; // x attempt
export const LOCK_WAITS = 20; // times start() may find the lock held, per batch
export const LOCK_WAIT_MS = 15_000;

const RPC_TIMEOUT_MS = 60_000; // one database call
const CATALOG_ROW_LIMIT = 1000; // PostgREST max_rows; a full page may be truncated
// UTF-8 spends at most 3 bytes per UTF-16 code unit, so a file over this many
// bytes is longer than LIMITS.maxRecordChars whatever it holds: it is refused
// without being read (parseRecord checks the exact length of the rest).
const MAX_FILE_BYTES = LIMITS.maxRecordChars * 3;
const RECORD_FILE = /^(CVE-\d{4}-\d{4,12})\.json$/;
const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;

export interface Config {
  from: string; // ISO UTC, inclusive: the start of the --from day
  to: string; // ISO UTC, exclusive: the start of the day after --to
  dir: string; // the cvelistV5 cves/ directory
  url: string;
  key: string;
  batchRecords: number;
  batchBytes: number;
}

/** One record file under cves/; name is the file name (CVE-YYYY-N.json). */
export interface RecordFile {
  name: string;
  size: number; // bytes on disk
  read(): Promise<string>;
}

export interface RecordSource {
  list(): AsyncIterable<RecordFile>; // every CVE-*.json under the root, any order
}

// ingest-cves handler.ts RunStats, plus the backfill marker. Fields that only
// mean something for a deltaLog run (lag_seconds, entries, items) are null/0.
export interface RunStats {
  backfill: true;
  duration_ms: number;
  cpu_ms: number;
  lag_seconds: null;
  entries: number;
  items: number;
  fetched: number; // record files read in this batch
  stored: number;
  out_of_scope: number;
  invalid: number;
  refs_dropped: number;
  skipped_newer: number;
}

// ingest-cves handler.ts ApplyArgs (cursorFrom equals cursorTo for a backfill).
export interface ApplyArgs {
  runId: number;
  cursorFrom: string;
  cursorTo: string;
  records: RecordRow[];
  issues: IssueRow[];
  changes: Change[];
  descoped: DescopedRow[];
  stats: RunStats;
}

export interface BackfillDb {
  state(): Promise<{ cursor: string | null; lockedUntil: string | null } | null>; // ingest_state 'cvelist'
  catalog(): Promise<Catalog>; // vendors + product_aliases (source cna), as ingest-cves reads them
  storedIds(): Promise<Set<string>>; // every cve_records.cve_id
  start(): Promise<{ runId: number; cursor: string | null } | null>; // ingest_cvelist_start
  storedUpdatedAt(ids: string[]): Promise<Map<string, string | null>>; // cve_records.record_updated_at by id
  apply(args: ApplyArgs): Promise<{ replay: boolean; written: number; skipped: number }>; // ingest_cvelist_apply
  fail(runId: number, error: string, stats: RunStats): Promise<void>; // ingest_cvelist_fail
  // finished_at of the newest ok cvelist ingest_runs row with no stats.backfill (a live
  // ingest), or null. 0007 stamps that run's finished_at and last_ok_at with the same now().
  lastLiveOkAt(): Promise<string | null>;
  // Sets ingest_state.last_ok_at back to prev only while it still equals the run's
  // finished_at (apply stamps both with the same now()); false when it no longer does.
  restoreLastOkAt(runId: number, prev: string | null): Promise<boolean>;
}

export interface Report {
  scanned: number; // record files listed
  in_window: number;
  stored: number; // record rows sent (published and withdrawn)
  withdrawn: number;
  out_of_scope: number; // in-window records out of scope (sent as descoped rows only when stored)
  invalid: number; // invalid_record issues (malformed, oversized, no datePublished, ...)
  skipped_newer: number; // the stored row is newer than the file
  batches: number;
  written: number; // summed from apply
  skipped: number; // summed from apply
  per_vendor: Record<string, number>; // vendor slug -> in-window records with a CNA entry matched to it
}

export interface BackfillDeps {
  db: BackfillDb;
  source: RecordSource;
  log(line: string): void;
  sleep(ms: number): Promise<void>;
}

export interface MainDeps {
  fetch: typeof fetch;
  openSource(dir: string): RecordSource;
  log(line: string): void; // stdout
  error(line: string): void; // stderr
  sleep(ms: number): Promise<void>;
}

// ---------------------------------------------------------------- arguments

function day(flag: string, value: string): number {
  const m = DAY.exec(value);
  const t = m ? Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])) : Number.NaN;
  if (!m || Number.isNaN(t) || new Date(t).toISOString().slice(0, 10) !== value) {
    throw new BackfillArgError(`${flag} must be a calendar day as YYYY-MM-DD`);
  }
  return t;
}

function positive(flag: string, value: string): number {
  const n = /^\d{1,9}$/.test(value) ? Number(value) : 0;
  if (n < 1) throw new BackfillArgError(`${flag} must be a positive whole number`);
  // The stored-rows read refuses 1000 or more (PostgREST's row cap), so a batch stays under it.
  if (flag === "--batch-records" && n > 999) throw new BackfillArgError("--batch-records must be at most 999");
  return n;
}

/** Reads argv (--from, --to, --dir, optional --batch-records, --batch-bytes) and env (SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY). */
export function parseArgs(argv: string[], env: Record<string, string | undefined>): Config {
  const flags = new Map<string, string>();
  const known = ["--from", "--to", "--dir", "--batch-records", "--batch-bytes"];
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i];
    // The flag name is ours to print only when it is one we know.
    if (!known.includes(flag)) throw new BackfillArgError("unknown argument (expected --from, --to, --dir, --batch-records, --batch-bytes)");
    if (flags.has(flag)) throw new BackfillArgError(`${flag} is given twice`);
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) throw new BackfillArgError(`${flag} needs a value`);
    flags.set(flag, value);
  }
  for (const f of ["--from", "--to", "--dir"]) if (!flags.has(f)) throw new BackfillArgError(`${f} is required`);
  const from = day("--from", flags.get("--from") as string);
  const to = day("--to", flags.get("--to") as string);
  if (from > to) throw new BackfillArgError("--from is after --to");

  const url = env.SUPABASE_URL ?? "";
  const key = env.SUPABASE_SERVICE_ROLE_KEY ?? "";
  if (url === "") throw new BackfillArgError("SUPABASE_URL is not set");
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new BackfillArgError("SUPABASE_URL is not a URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") throw new BackfillArgError("SUPABASE_URL must be http(s)");
  if (key === "") throw new BackfillArgError("SUPABASE_SERVICE_ROLE_KEY is not set");

  return {
    from: new Date(from).toISOString(),
    to: new Date(to + 86_400_000).toISOString(),
    dir: flags.get("--dir") as string,
    url: url.replace(/\/+$/, ""),
    key,
    batchRecords: flags.has("--batch-records") ? positive("--batch-records", flags.get("--batch-records") as string) : DEFAULT_BATCH_RECORDS,
    batchBytes: flags.has("--batch-bytes") ? positive("--batch-bytes", flags.get("--batch-bytes") as string) : DEFAULT_BATCH_BYTES,
  };
}

// ---------------------------------------------------------------- record files

/** Walks a cves/ directory with node:fs. */
export function dirSource(root: string): RecordSource {
  async function* walk(dir: string): AsyncIterable<RecordFile> {
    const entries = await readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      const path = join(dir, e.name);
      if (e.isDirectory()) {
        yield* walk(path);
      } else if (e.isFile() && RECORD_FILE.test(e.name)) {
        // Symbolic links and other non-regular files are not followed.
        const { size } = await stat(path);
        yield { name: e.name, size, read: () => readFile(path, "utf8") };
      }
    }
  }
  return { list: () => walk(root) };
}

// ---------------------------------------------------------------- database

/** The database over PostgREST with plain fetch, as ingest-cves/index.ts does it. */
export function restDb(url: string, key: string, fetchFn: typeof fetch): BackfillDb {
  const base = `${url.replace(/\/+$/, "")}/rest/v1`;
  const headers: Record<string, string> = { apikey: key, "Content-Type": "application/json" };
  // A legacy service_role JWT also goes in Authorization; a new sb_secret_ key must not.
  if (key.split(".").length === 3) headers.Authorization = `Bearer ${key}`;

  async function call(path: string, init: RequestInit = {}, extra: Record<string, string> = {}): Promise<unknown> {
    const name = path.split("?")[0];
    let res: Response;
    let text: string;
    try {
      res = await fetchFn(`${base}${path}`, { ...init, headers: { ...headers, ...extra }, signal: AbortSignal.timeout(RPC_TIMEOUT_MS) });
      text = await res.text();
    } catch {
      // The cause is not chained or printed: it may hold request details, so the key.
      throw new DbError(`${name}: could not reach the database API (network error or timeout)`, true);
    }
    if (!res.ok) {
      let code = "";
      try {
        code = String((JSON.parse(text) as { code?: unknown })?.code ?? "");
      } catch {
        // not JSON: no SQLSTATE
      }
      const retryable = res.status === 429 || res.status >= 500 || code === "40001";
      // Redact before cutting: a cut through the key would leave a prefix that no longer matches it.
      throw new DbError(`${name} returned HTTP ${res.status}: ${redact(text, key).slice(0, 500)}`, retryable);
    }
    try {
      return text === "" ? null : JSON.parse(text);
    } catch {
      throw new DbError(`${name} returned a body that is not JSON`, false);
    }
  }
  const rpc = (name: string, args: Record<string, unknown>) => call(`/rpc/${name}`, { method: "POST", body: JSON.stringify(args) });

  async function rows(path: string): Promise<Record<string, unknown>[]> {
    const r = await call(path);
    if (!Array.isArray(r)) throw new DbError(`${path.split("?")[0]} did not return rows`, false);
    if (r.length >= CATALOG_ROW_LIMIT) throw new DbError(`${path.split("?")[0]} may be truncated at ${r.length} rows`, false);
    return r;
  }

  return {
    async state() {
      const r = await rows("/ingest_state?select=cursor,locked_until&source=eq.cvelist");
      if (r.length === 0) return null;
      return {
        cursor: (r[0].cursor as string | null) ?? null,
        lockedUntil: (r[0].locked_until as string | null) ?? null,
      };
    },
    async storedIds() {
      // Keyset pages, so the 1000-row cap never truncates; cve_records rows are never deleted (D-47).
      const out = new Set<string>();
      for (let last = ""; ; ) {
        const page = await call(`/cve_records?select=cve_id&order=cve_id&limit=${CATALOG_ROW_LIMIT}${last ? `&cve_id=gt.${encodeURIComponent(last)}` : ""}`);
        if (!Array.isArray(page)) throw new DbError("/cve_records did not return rows", false);
        for (const row of page) out.add(String((row as Record<string, unknown>).cve_id));
        if (page.length < CATALOG_ROW_LIMIT) return out;
        last = String((page[page.length - 1] as Record<string, unknown>).cve_id);
      }
    },
    async catalog(): Promise<Catalog> {
      const vendors = await rows("/vendors?select=id,slug,name,own_filers,own_filer_org_ids&order=id");
      const aliases = await rows(
        "/product_aliases?select=vendor_id,vendor_string,product_string,product_id,out_of_scope_reason&source=eq.cna&order=id",
      );
      const partial = await rows("/products?select=id&partial_exact_lists=is.true&order=id");
      return {
        vendors: vendors.map((v) => ({
          id: v.id as number,
          slug: v.slug as string,
          name: v.name as string,
          vendorStrings: [...new Set(aliases.filter((a) => a.vendor_id === v.id).map((a) => a.vendor_string as string))],
          ownFilers: v.own_filers as string[],
          ownFilerOrgIds: v.own_filer_org_ids as string[],
        })),
        aliases: aliases.map((a) => ({
          vendorId: a.vendor_id as number,
          vendorString: a.vendor_string as string,
          productString: a.product_string as string,
          productId: (a.product_id as number | null) ?? null,
          outOfScope: a.out_of_scope_reason !== null,
        })),
        partialListProductIds: partial.map((p) => p.id as number),
      };
    },
    async start() {
      const r = (await rpc("ingest_cvelist_start", {})) as { run_id: number; cursor: string | null } | null;
      return r === null ? null : { runId: r.run_id, cursor: r.cursor };
    },
    async storedUpdatedAt(ids: string[]) {
      const out = new Map<string, string | null>();
      if (ids.length === 0) return out;
      // ids are checked CVE ids (RECORD_FILE), so they are safe inside in.(...).
      const r = await rows(`/cve_records?select=cve_id,record_updated_at&cve_id=in.(${ids.join(",")})`);
      for (const row of r) out.set(row.cve_id as string, (row.record_updated_at as string | null) ?? null);
      return out;
    },
    async apply(a: ApplyArgs) {
      const r = (await rpc("ingest_cvelist_apply", {
        p_run_id: a.runId,
        p_cursor_from: a.cursorFrom,
        p_cursor_to: a.cursorTo,
        p_records: a.records,
        p_issues: a.issues,
        p_changes: a.changes,
        p_stats: a.stats,
        p_descoped: a.descoped,
      })) as { replay?: boolean; written?: number; skipped?: number } | null;
      return { replay: r?.replay === true, written: Number(r?.written ?? 0), skipped: Number(r?.skipped ?? 0) };
    },
    async fail(runId, error, stats) {
      // Redacted before it is clipped, for the same reason as in call().
      await rpc("ingest_cvelist_fail", { p_run_id: runId, p_error: clip(redact(error, key), LIMITS.maxErrorText), p_stats: stats });
    },
    async lastLiveOkAt() {
      const r = await rows("/ingest_runs?select=finished_at&source=eq.cvelist&status=eq.ok&stats->>backfill=is.null&order=finished_at.desc&limit=1");
      return (r[0]?.finished_at as string | null | undefined) ?? null;
    },
    async restoreLastOkAt(runId, prev) {
      const run = await rows(`/ingest_runs?select=finished_at&id=eq.${runId}`);
      const stamp = run[0]?.finished_at;
      if (typeof stamp !== "string") throw new DbError(`/ingest_runs has no finished_at for run ${runId}`, false);
      const r = await call(
        `/ingest_state?source=eq.cvelist&last_ok_at=eq.${encodeURIComponent(stamp)}`,
        { method: "PATCH", body: JSON.stringify({ last_ok_at: prev }) },
        { Prefer: "return=representation" },
      );
      if (!Array.isArray(r)) throw new DbError("/ingest_state did not return rows", false);
      return r.length > 0;
    },
  };
}

function redact(text: string, key: string): string {
  return key === "" ? text : text.split(key).join("[redacted]");
}

// ---------------------------------------------------------------- the backfill

/** Ascending CVE order: year, then number. */
function byCve(a: string, b: string): number {
  const [, ya, na] = a.split("-");
  const [, yb, nb] = b.split("-");
  return Number(ya) - Number(yb) || Number(na) - Number(nb);
}

interface Candidate {
  id: string;
  file: RecordFile;
  upstreamAt: string;
}

type Row = { kind: "record"; row: RecordRow; size: number } | { kind: "descoped"; row: DescopedRow; size: number };

interface Batch {
  rows: Row[];
  issues: IssueRow[];
  invalid: number;
  refsDropped: number;
  fetched: number;
}

// '{"p_records":[],"p_descoped":[],"p_issues":[]}': each item adds its JSON plus a comma.
const BODY_OVERHEAD = 46;

const invalidIssue = (cveId: string, why: string): IssueRow => ({
  kind: "invalid_record",
  cve_id: clip(cveId, LIMITS.maxIssueText),
  vendor_raw: "",
  product_raw: "",
  raw_value: why,
});

const newestOf = (row: Row): string | null => (row.kind === "record" ? row.row.record_updated_at : row.row.date_updated);

export async function backfill(cfg: Config, deps: BackfillDeps): Promise<Report> {
  const { db, log } = deps;
  const report: Report = {
    scanned: 0,
    in_window: 0,
    stored: 0,
    withdrawn: 0,
    out_of_scope: 0,
    invalid: 0,
    skipped_newer: 0,
    batches: 0,
    written: 0,
    skipped: 0,
    per_vendor: {},
  };

  const state = await db.state();
  if (state === null || state.cursor === null) {
    throw new Error("ingest_state has no cvelist cursor yet: run ingest-cves once first, then the backfill");
  }
  const catalog = await db.catalog();
  // An out-of-scope record whose id is not stored changes nothing in the apply
  // (0007 skips it), so it is not sent: on a fresh database most of the window is
  // out of scope, and sending it would cost an ingest run per batch (review R5).
  const storedIds = await db.storedIds();
  const slugOf = new Map(catalog.vendors.map((v) => [v.id, v.slug]));
  const from = Date.parse(cfg.from);
  const to = Date.parse(cfg.to);

  // ---- scan: pick the in-window files; a file that cannot be placed is an issue.
  const scanIssues: IssueRow[] = [];
  const bad = (id: string, why: string) => {
    scanIssues.push(invalidIssue(id, why));
    report.invalid++;
    log(`backfill: invalid_record ${id}: ${why}`);
  };
  const candidates: Candidate[] = [];
  for await (const file of deps.source.list()) {
    report.scanned++;
    const m = RECORD_FILE.exec(file.name);
    if (!m) {
      report.invalid++;
      log("backfill: invalid_record: a file whose name is not CVE-<year>-<n>.json (not read)");
      continue;
    }
    const id = m[1];
    if (file.size > MAX_FILE_BYTES) {
      bad(id, `record file is larger than ${MAX_FILE_BYTES} bytes (not read)`);
      continue;
    }
    let text: string;
    try {
      text = await file.read();
    } catch {
      bad(id, "record file could not be read");
      continue;
    }
    let meta: Record<string, unknown>;
    try {
      const rec = JSON.parse(text) as { cveMetadata?: unknown };
      if (typeof rec?.cveMetadata !== "object" || rec.cveMetadata === null) throw new Error();
      meta = rec.cveMetadata as Record<string, unknown>;
    } catch {
      // A fixed message: the parser's own message can quote the record's text.
      bad(id, "record is not JSON or has no cveMetadata");
      continue;
    }
    if (meta.cveId !== id) {
      bad(id, "record cveId does not match its file name");
      continue;
    }
    const published = normalizeUpstreamAt(meta.datePublished);
    if (published === null) {
      // A REJECTED record that was never published is in no window.
      if (meta.state === "REJECTED" && (meta.datePublished === undefined || meta.datePublished === null)) continue;
      bad(id, "record has no valid datePublished");
      continue;
    }
    const t = Date.parse(published);
    if (t < from || t >= to) continue;
    report.in_window++;
    candidates.push({ id, file, upstreamAt: normalizeUpstreamAt(meta.dateUpdated) ?? published });
  }
  candidates.sort((a, b) => byCve(a.id, b.id));

  // ---- batches: parse in id order (the ingest-cves parse), cut by rows and bytes.
  let lastApplied: string | null = null;
  let pending: Batch = { rows: [], issues: scanIssues, invalid: 0, refsDropped: 0, fetched: 0 };
  let pendingBytes = BODY_OVERHEAD + scanIssues.reduce((n, i) => n + jsonBytes(i) + 1, 0);

  // A batch whose apply response was lost may have committed, and an apply stamps last_ok_at
  // (put back only after a success), so with nothing confirmed the text says so.
  // The same holds for any later batch: the failing one may have committed, so name last_ok_at then too.
  const whereStopped = (applying = false): string => {
    const stamp = "ingest_state.last_ok_at may read as fresh until the next ingest run";
    if (lastApplied === null) return `no batch is confirmed applied, though one may have been applied if a response was lost; ${stamp}`;
    return applying
      ? `the last applied record is ${lastApplied}; the failing batch may also have been applied if a response was lost, and ${stamp}`
      : `the last applied record is ${lastApplied}`;
  };

  const flush = async () => {
    if (pending.rows.length === 0 && pending.issues.length === 0) return;
    const b = pending;
    pending = { rows: [], issues: [], invalid: 0, refsDropped: 0, fetched: 0 };
    pendingBytes = BODY_OVERHEAD;
    report.batches++;
    try {
      await applyBatch(b, report.batches);
    } catch (e) {
      throw new Error(`stopped in batch ${report.batches} (${whereStopped(true)}; run the same command again to resume): ${message(e)}`);
    }
  };

  // Applies one batch, retrying from a new start; returns the run and the live ingest's last_ok_at, read under the lock.
  const applyWithRetries = async (b: Batch, n: number, t0: number): Promise<{ runId: number; prev: string | null }> => {
    for (let attempt = 1; ; attempt++) {
      const run = await startWithLock();
      const stats: RunStats = {
        backfill: true,
        duration_ms: 0,
        cpu_ms: 0,
        lag_seconds: null,
        entries: 0,
        items: 0,
        fetched: b.fetched,
        stored: 0,
        out_of_scope: 0,
        invalid: b.invalid,
        refs_dropped: b.refsDropped,
        skipped_newer: 0,
      };
      try {
        if (run.cursor === null) throw new DbError("ingest_state has no cvelist cursor: run ingest-cves once first", false);
        // last_ok_at as the last live ingest set it, from its ingest_runs row, never from
        // ingest_state: a lost apply response or a killed run can leave a backfill's own stamp
        // there (review U1.7-R2-1). Read under the lock, so no ingest ends in between.
        const prev = await db.lastLiveOkAt();
        // Read under the lock, so the scheduled ingest cannot store a newer version in between.
        const ids = b.rows.map((r) => r.row.cve_id);
        const stored = await db.storedUpdatedAt(ids);
        const records: RecordRow[] = [];
        const descoped: DescopedRow[] = [];
        const newer: string[] = [];
        for (const r of b.rows) {
          const had = stored.get(r.row.cve_id);
          const mine = newestOf(r);
          if (had && mine && Date.parse(had) > Date.parse(mine)) {
            newer.push(r.row.cve_id);
            continue;
          }
          if (r.kind === "record") records.push(r.row);
          else descoped.push(r.row);
        }
        stats.stored = records.length;
        stats.out_of_scope = descoped.length;
        stats.skipped_newer = newer.length;
        stats.duration_ms = Math.round(performance.now() - t0);
        const res = await db.apply({
          runId: run.runId,
          cursorFrom: run.cursor,
          cursorTo: run.cursor,
          records,
          issues: b.issues,
          changes: [],
          descoped,
          stats,
        });
        for (const id of newer) log(`backfill: ${id} skipped: the stored version is newer than the file`);
        report.stored += records.length;
        report.withdrawn += records.filter((r) => r.state === "withdrawn").length;
        report.skipped_newer += newer.length;
        report.written += res.written;
        report.skipped += res.skipped;
        if (ids.length > 0) lastApplied = ids[ids.length - 1];
        log(
          `backfill: batch ${n} applied (run ${run.runId}): ${records.length} records, ${descoped.length} descoped, ${b.issues.length} issues, written ${res.written}` +
            (ids.length > 0 ? `; ${ids[0]} to ${ids[ids.length - 1]}` : ""),
        );
        return { runId: run.runId, prev };
      } catch (e) {
        const text = message(e);
        stats.duration_ms = Math.round(performance.now() - t0);
        try {
          await db.fail(run.runId, text, stats);
        } catch (f) {
          log(`backfill: marking run ${run.runId} failed also failed: ${message(f)}`);
        }
        const retryable = e instanceof DbError && e.retryable;
        log(`backfill: batch ${n} attempt ${attempt} failed: ${text}`);
        if (!retryable || attempt >= MAX_ATTEMPTS) throw e;
        await deps.sleep(RETRY_DELAY_MS * attempt);
      }
    }
  };

  const applyBatch = async (b: Batch, n: number): Promise<void> => {
    const applied = await applyWithRetries(b, n, performance.now());
    // The apply stamped last_ok_at as if an ingest had run; put back the value it had,
    // so the lag alert (D-44, U1.8) still sees the real ingest (review R4).
    for (let attempt = 1; ; attempt++) {
      try {
        if (!(await db.restoreLastOkAt(applied.runId, applied.prev))) {
          log(`backfill: batch ${n}: last_ok_at was not put back: an ingest run has set it since`);
        }
        return;
      } catch (e) {
        const retryable = e instanceof DbError && e.retryable;
        if (!retryable || attempt >= MAX_ATTEMPTS) {
          throw new Error(
            `batch ${n} was applied, but putting back ingest_state.last_ok_at failed, so last_ok_at may read as fresh until the next ingest run: ${message(e)}`,
          );
        }
        await deps.sleep(RETRY_DELAY_MS * attempt);
      }
    }
  };

  const startWithLock = async (): Promise<{ runId: number; cursor: string | null }> => {
    for (let waits = 0; ; ) {
      const run = await db.start();
      if (run !== null) return run;
      waits++;
      if (waits > LOCK_WAITS) {
        throw new Error(`the ingest lock was held by another run through ${LOCK_WAITS} waits of ${LOCK_WAIT_MS} ms; nothing was written for this batch`);
      }
      log(`backfill: the ingest lock is held by another run; waiting ${LOCK_WAIT_MS} ms (${waits}/${LOCK_WAITS})`);
      await deps.sleep(LOCK_WAIT_MS);
    }
  };

  for (const c of candidates) {
    let text: string;
    try {
      text = await c.file.read();
    } catch (e) {
      // The pending batch is not applied; the same command resumes from the last applied record.
      throw new Error(`stopped in batch ${report.batches + 1} (${whereStopped()}; run the same command again to resume): reading ${c.id} failed: ${message(e)}`);
    }
    const o = await parseRecord(text, { cveId: c.id, upstreamAt: c.upstreamAt }, catalog);
    let row: Row | null = null;
    if (o.kind === "record") {
      row = { kind: "record", row: o.row, size: jsonBytes(o.row) + 1 };
      const vendors = new Set<string>();
      for (const e of o.row.entries) {
        if (e.container === "cna" && e.vendor_id !== null) vendors.add(slugOf.get(e.vendor_id) ?? `vendor-${e.vendor_id}`);
      }
      for (const v of vendors) report.per_vendor[v] = (report.per_vendor[v] ?? 0) + 1;
    } else if (o.kind === "out_of_scope") {
      report.out_of_scope++;
      if (storedIds.has(c.id)) row = { kind: "descoped", row: o.descoped, size: jsonBytes(o.descoped) + 1 };
    } else {
      report.invalid++;
      log(`backfill: invalid_record ${c.id}`);
    }
    const issueBytes = o.issues.reduce((n, i) => n + jsonBytes(i) + 1, 0);
    const add = (row?.size ?? 0) + issueBytes;
    const full =
      (row !== null && pending.rows.length >= cfg.batchRecords) || (pending.rows.length > 0 && pendingBytes + add > cfg.batchBytes);
    if (full) await flush();
    pending.fetched++;
    pending.issues.push(...o.issues);
    pendingBytes += add;
    if (o.kind === "invalid") pending.invalid++;
    if (row !== null) pending.rows.push(row);
    if (o.kind === "record") pending.refsDropped += o.refsDropped;
  }
  await flush();

  const sorted = Object.fromEntries(Object.entries(report.per_vendor).sort(([a], [b]) => (a < b ? -1 : 1)));
  report.per_vendor = sorted;
  for (const [v, n] of Object.entries(sorted)) log(`backfill: vendor ${v} ${n}`);
  return report;
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// ---------------------------------------------------------------- entry

/** Exit code: 0 ok (issues are reported, not fatal), 1 failed or refused. */
export async function main(argv: string[], env: Record<string, string | undefined>, deps: MainDeps): Promise<number> {
  let cfg: Config;
  try {
    cfg = parseArgs(argv, env);
  } catch (e) {
    const key = env.SUPABASE_SERVICE_ROLE_KEY ?? "";
    deps.error(`backfill: ${redact(message(e), key)}`);
    return 1;
  }
  const out = (l: string) => deps.log(redact(l, cfg.key));
  try {
    const report = await backfill(cfg, {
      db: restDb(cfg.url, cfg.key, deps.fetch),
      source: deps.openSource(cfg.dir),
      log: out,
      sleep: deps.sleep,
    });
    out(`backfill: OK ${JSON.stringify(report)}`);
    return 0;
  } catch (e) {
    deps.error(redact(`backfill: failed: ${message(e)}`, cfg.key));
    return 1;
  }
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  main(process.argv.slice(2), process.env, {
    fetch,
    openSource: dirSource,
    log: (l) => console.log(l),
    error: (l) => console.error(l),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  }).then((code) => {
    process.exitCode = code;
  });
}
