// U2.16 step 2: weekly check of CNA descriptions against CNA `affected` data (build spec in the U2.16 step 2 plan,
// "Build spec", as amended by "Decided by panel 2").
//
//   npx tsx scripts/desc-check.ts   (weekly.yml, job desc-check; contents: read, no secret)
//
// The check is never in the verdict path: nothing in packages/ imports it, and it reads no NVD data. It reads only
// public files (the published index and vendor files, cvelistV5 raw records, the catalog in the checkout) and writes
// only stdout and $GITHUB_STEP_SUMMARY. Contracts:
//
// - cvelistUrl(id): the raw cvelistV5 URL on `main`, `<CVELIST_BASE>/<year>/<n>xxx/<id>.json` (n = the id's number
//   without its last three digits). Throws on a malformed id.
// - gitLogArgs(vendor, cveId): the argument list for `git log -1 --first-parent -S<cve> --format=%cI --
//   catalog/vendors/<vendor>.json`. Throws on a vendor that is not a plain slug or a malformed CVE id.
// - findNames(desc, names): every literal, case-insensitive occurrence of each name in `desc` (words may be split by
//   whitespace or a hyphen), as analyze.js findNames's per-name regex finds them, but with no regex and in time linear
//   in the description per distinct name length. Names are literal: never a pattern. Names that compile to the same
//   pattern (same words, case-folded as the regex compares them) are matched once, under the first.
// - parseDescription(raw, vendor): cuts `raw` (the CNA English description) to DESC_MAX_CHARS characters before any
//   other step, then runs the analyze.js engDesc clean-up and description parser (all nine patterns) over it.
//   `truncated` is true when the cut removed anything.
// - evaluateRecord(input): one PairResult per (CVE, patterned product) among the published CVE's entries (two entries
//   with one product give one result). CNA `affected` items map to a slug by trimmed, lower-cased product string
//   against the vendor's `source: "cna"` aliases, and only when that slug is a published entry product. Before any
//   regex, an item whose product string is over AFFECTED_MAX_CHARS is skipped, and a version item with a version,
//   lessThan or lessThanOrEqual string over it, or one that is neither a string nor a finite number, is unparsed. Order:
//     1. the pair has a catalog `unverified_overrides` row          -> override
//     2. no CNA item maps to the published product, or any item's
//        product string is over AFFECTED_MAX_CHARS                 -> not_covered: mapping
//     3. the description parsed to nothing, or to no point to test  -> not_covered: truncated if cut, else
//                                                                     no_version_in_description
//     4. every mapped data item is unparsed                         -> not_covered: data_unparsed
//     5. one or more type-A points (description versions the data does not cover):
//          a valid ack whose cna_date equals the record's CNA providerMetadata.dateUpdated -> acked
//          otherwise -> flag (an ack with another cna_date: ack = "void")
//     6. no type-A point -> not_covered: truncated if cut, else clean.
//   `points` are the type-A points as dotted strings (e.g. "7.2.8"), sorted, without duplicates; also set on override.
// - checkOverrides(input): for each catalog override row and each product it lists, `ok` when the published CVE has an
//   entry for the product with a rule whose parser is OVERRIDE_PARSER. Otherwise `pending` when gitLastChange gives a
//   commit instant later than the index's generated_at (compared as instants) and no more than PENDING_MAX_DAYS before
//   now; else `fail` (CVE not published, withdrawn with no such entry, no commit, or the commit is too old).
// - validateDescAcks(acks): problems with the ack list, [] when valid (as ops-check validateAcks): each ack an object
//   with a CVE id, a product slug, a reason from ACK_REASONS, a cna_date ISO timestamp and a one-line note of at most
//   ACK_MAX_NOTE characters; no duplicate (cve, product).
// - runDescCheck(deps): the whole run. Reads INDEX_URL, then every vendor file and every vendor-part set it lists,
//   each checked against the index sha256 (a fetch failure or mismatch fails the run; so does a path listed twice, a
//   file over MAX_PUBLISHED_BYTES, or published bytes past MAX_PUBLISHED_TOTAL_BYTES in total: all `published`).
//   Pairs on a patterned product of a vendor in PARSER_VENDORS are evaluated from cvelistV5 records (fetched once per CVE, at most FETCH_CONCURRENCY in
//   flight, one retry each; each record evaluated as soon as it is read, keeping only its PairResults); pairs of other
//   vendors are not_covered: no_parser and fetch nothing. More than FETCH_CAP records to fetch fails the run before
//   any fetch. A fetch failure, a body over MAX_RECORD_BYTES, a JSON parse failure, a state other than PUBLISHED, no
//   CNA container, a CNA container over MAX_CNA_CHARS, more than MAX_AFFECTED_ENTRIES CNA `affected` items, or
//   any throw while the record is read or evaluated makes that CVE's pairs not_covered: fetch; on failure
//   number MAX_FETCH_FAILURES + 1 fetching stops and the run fails. Once RUN_DEADLINE_MS (deps.runDeadlineMs in tests)
//   has passed, no fetch or evaluation starts and fetches in flight are aborted; records not read by then leave their
//   pairs not_covered: fetch (not counted as fetch failures) and the run fails as `deadline`. Exit 1 on any flag,
//   override `fail`, invalid ack list, published-file problem, fetch cap, too many fetch failures or the deadline; else 0.
//   Lines: `<result> <CVE> <vendor>/<product> <points comma-joined or -> src=cvelistV5@<cna_date> published@<updated_at>`
//   (not_covered lines put `not_covered:<reason>` as the result; a point that is not all digits and dots prints as
//   `non-numeric`; a date that is not an ISO-8601 timestamp prints as `invalid-date`), plus `ack void (record changed) ...`,
//   `ack unused ...`, `pending publish ...` and `override fail ...` lines. Every printed field goes through
//   ops-check's sanitize. No description, `affected` text or ack note is ever printed. `summary` is markdown with
//   per-vendor counts of each result and reason, and names each failing class.
//
// STUB (tests commit): every function throws "not implemented"; the build commit replaces this file.
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { sanitize } from "./ops-check.ts";

export const MAX_FETCH_FAILURES = 5;
export const FETCH_CAP = 3000;
export const DESC_MAX_CHARS = 4000;
// A fetched `affected` string (version, lessThan, lessThanOrEqual, product) longer than this is never run through a
// regex: an over-cap version is unparsed, an over-cap product name is skipped (it maps to nothing).
export const AFFECTED_MAX_CHARS = 128;
// Ingest's limit on CNA `affected` items (supabase/functions/ingest-cves/parse.ts:32, LIMITS.maxAffectedEntries; a
// record over it is invalid_record there). Mirrored, not imported across workspaces. A record over it is a fetch failure.
export const MAX_AFFECTED_ENTRIES = 1000;
// Ingest's limit on the CNA container (supabase/functions/ingest-cves/parse.ts:26, LIMITS.maxCnaChars: "a CNA container
// longer than this, minified, is invalid_record"). Mirrored, not imported across workspaces. A record over it, measured
// as JSON.stringify(containers.cna), is a fetch failure. With MAX_AFFECTED_ENTRIES it bounds the work per record.
export const MAX_CNA_CHARS = 1_048_576;
// 15 minutes (decided by review panel, 2026-12-18). Wall-clock limit on the whole run, inside weekly.yml's `timeout-minutes: 20`, so no total
// amount of fetching or evaluation can let the platform stop the job with no summary. Past it no fetch or evaluation
// starts, fetches in flight are aborted, unread records' pairs are not_covered: fetch, and the run fails (`deadline`).
export const RUN_DEADLINE_MS = 0; // placeholder in the stub; the build sets the decided value
export const FETCH_CONCURRENCY = 8;
export const FETCH_TIMEOUT_MS = 15_000;
export const MAX_RECORD_BYTES = 4 * 1024 * 1024;
export const MAX_PUBLISHED_BYTES = 10 * 1024 * 1024;
// The most published-file bytes one run reads in total; the same 256 MiB as the CLI's MAX_TOTAL_BYTES
// (packages/cli/src/sync.ts), so a fetched index cannot grow the heap past it.
export const MAX_PUBLISHED_TOTAL_BYTES = 256 * 1024 * 1024;
export const PENDING_MAX_DAYS = 7;
export const ACK_MAX_NOTE = 200;
export const OVERRIDE_PARSER = "u2-16:override";
export const PARSER_VENDORS: ReadonlySet<string> = new Set(["fortinet", "qnap"]);
export const PUBLISHED_BASE = "https://ujrvslhtxmigiztsiwdo.supabase.co/storage/v1/object/public/published/";
export const INDEX_URL = `${PUBLISHED_BASE}v1/index.json`;
export const CVELIST_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";
export const ACK_REASONS = ["description typo", "wider wording", "parser noise"] as const;

export type AckReason = (typeof ACK_REASONS)[number];
export interface DescAck {
  cve: string;
  product: string;
  reason: AckReason;
  cna_date: string;
  note: string;
}
// Triaged flags (spec "First run and the initial ack list"): each checked by hand against NVD API 2.0, 2026-12-17.
// Data errors and unclear pairs are override rows in catalog/vendors/fortinet.json, never acks.
export const DESC_ACKS: readonly DescAck[] = [
  { cve: "CVE-2023-39300", product: "qts", reason: "parser noise", cna_date: "2024-09-06T16:27:04.275Z", note: "4.2.0/4.3.0 are implied train starts; NVD lists only 4.3.3/4.3.4/4.3.6/4.2.6 builds; data agrees" },
  { cve: "CVE-2023-44253", product: "fortianalyzer", reason: "description typo", cna_date: "2024-03-11T21:46:18.584Z", note: "NVD [7.2.0,<=7.2.3] 7.4.0 7.4.1; 7.2.4 not listed; data agrees" },
  { cve: "CVE-2023-44253", product: "fortimanager", reason: "description typo", cna_date: "2024-03-11T21:46:18.584Z", note: "NVD [7.2.0,<=7.2.3] 7.4.0 7.4.1; 7.2.4 not listed; data agrees" },
  { cve: "CVE-2023-44254", product: "fortianalyzer", reason: "description typo", cna_date: "2024-09-10T14:37:45.294Z", note: "NVD [6.2.0,<7.2.5] 7.4.0; 7.4.1 not listed; data agrees" },
  { cve: "CVE-2023-44254", product: "fortimanager", reason: "description typo", cna_date: "2024-09-10T14:37:45.294Z", note: "NVD [6.2.0,<7.2.5] 7.4.0; 7.4.1 not listed; data agrees" },
  { cve: "CVE-2024-32123", product: "fortianalyzer", reason: "wider wording", cna_date: "2025-03-11T14:54:38.345Z", note: "NVD fortianalyzer [6.2.0,<7.2.6] [7.4.0,<7.4.4]; trains below 6.2 are FortiManager only; data agrees" },
  { cve: "CVE-2024-33503", product: "fortimanager-cloud", reason: "wider wording", cna_date: "2026-07-08T12:59:10.104Z", note: "NVD [7.0.1,<7.2.7] [7.4.1,<7.4.4]; 7.0.0 not listed; data agrees" },
  { cve: "CVE-2024-35276", product: "fortianalyzer-cloud", reason: "wider wording", cna_date: "2026-07-08T12:53:13.789Z", note: "NVD [6.4.1,<7.0.12]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-35276", product: "fortimanager-cloud", reason: "wider wording", cna_date: "2026-07-08T12:53:13.789Z", note: "NVD [6.4.1,<7.0.12]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-35278", product: "fortiportal", reason: "description typo", cna_date: "2025-01-14T14:09:45.115Z", note: "NVD [7.0.0,<7.0.9] [7.2.0,<7.2.5]; 7.2.8 not listed; data agrees" },
  { cve: "CVE-2024-36505", product: "fortios", reason: "wider wording", cna_date: "2024-08-13T15:51:56.981Z", note: "NVD [6.4.13,<=6.4.15]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-40584", product: "fortianalyzer", reason: "parser noise", cna_date: "2025-02-11T16:09:07.423Z", note: "FortiAnalyzer BigData 7.2.x range read as FortiAnalyzer; NVD [6.2.2,<7.2.6]; data agrees" },
  { cve: "CVE-2024-46667", product: "fortisiem", reason: "wider wording", cna_date: "2025-01-14T14:09:58.844Z", note: "NVD 6.x ranges start at 6.1.0; no 6.0 train; data agrees" },
  { cve: "CVE-2024-47570", product: "fortios", reason: "wider wording", cna_date: "2026-01-14T09:18:59.532Z", note: "NVD [7.0.4,<=7.0.17]; 7.0.0 not listed; data agrees" },
  { cve: "CVE-2024-48889", product: "fortimanager", reason: "wider wording", cna_date: "2024-12-18T12:44:38.675Z", note: "NVD [6.4.10,<6.4.15] [7.0.5,<7.0.13] [7.2.3,<7.2.8]; train starts not listed; data agrees" },
  { cve: "CVE-2024-50571", product: "fortianalyzer-cloud", reason: "wider wording", cna_date: "2026-10-22T13:48:37.213Z", note: "NVD [6.4.1,<7.0.14]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-50571", product: "fortimanager-cloud", reason: "wider wording", cna_date: "2026-10-22T13:48:37.213Z", note: "NVD [6.4.1,<7.0.14]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-52965", product: "fortios", reason: "wider wording", cna_date: "2025-07-08T14:41:38.347Z", note: "NVD [7.0.1,<7.0.17]; 7.0.0 not listed; data agrees" },
  { cve: "CVE-2025-48418", product: "fortianalyzer-cloud", reason: "wider wording", cna_date: "2026-03-10T16:44:17.571Z", note: "NVD [6.4.1,<7.0.15]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2025-48418", product: "fortimanager-cloud", reason: "wider wording", cna_date: "2026-03-10T16:44:17.571Z", note: "NVD [6.4.1,<7.0.15]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2025-54973", product: "fortianalyzer", reason: "wider wording", cna_date: "2026-01-14T09:17:50.150Z", note: "NVD [7.0.9,<7.0.14]; 7.0.0 not listed; data agrees" },
];

export type Result = "flag" | "override" | "acked" | "clean" | "not_covered";
export type NotCoveredReason = "no_parser" | "no_version_in_description" | "mapping" | "data_unparsed" | "fetch" | "truncated";
export type FailureClass = "flag" | "override" | "ack-list" | "published" | "cvelist-fetch" | "fetch-cap" | "deadline";

export interface CatalogAlias {
  source: string;
  vendor?: string;
  product?: string;
}
export interface CatalogProduct {
  slug: string;
  version_pattern?: string | null;
  aliases?: CatalogAlias[];
}
export interface OverrideRow {
  cve_id: string;
  products: string[];
  reason?: string;
  evidence?: string;
  reviewed?: string;
}
export interface CatalogVendor {
  vendor: { slug: string };
  products: CatalogProduct[];
  unverified_overrides?: OverrideRow[];
}
export interface PublishedRule {
  kind: string;
  status: string;
  parser: string;
  [k: string]: unknown;
}
export interface PublishedEntry {
  product: string;
  rules: PublishedRule[];
  [k: string]: unknown;
}
export interface PublishedCve {
  id: string;
  state: string;
  updated_at: string | null;
  entries: PublishedEntry[];
  [k: string]: unknown;
}
export interface PublishedVendorFile {
  schema_version: string;
  vendor: string;
  cves: PublishedCve[];
  [k: string]: unknown;
}

export type VersionTokens = Array<number | string>;
export interface DescItem {
  kind: string;
  lo: VersionTokens | null;
  hi: VersionTokens | null;
  hiInclusive: boolean;
}
export interface ParsedDescription {
  items: DescItem[];
  truncated: boolean;
}

export interface PairResult {
  cve: string;
  vendor: string;
  product: string;
  result: Result;
  reason?: NotCoveredReason;
  points: string[];
  truncated: boolean;
  ack?: "used" | "void";
  cnaDate: string | null;
  publishedUpdatedAt: string | null;
}
export interface EvaluateInput {
  vendor: string;
  record: unknown;
  catalog: CatalogVendor;
  published: PublishedCve;
  acks: readonly DescAck[];
}

export interface OverrideCheck {
  vendor: string;
  cve: string;
  product: string;
  status: "ok" | "pending" | "fail";
  reason?: string;
}
export interface OverrideInput {
  catalogs: readonly CatalogVendor[];
  published: ReadonlyMap<string, readonly PublishedCve[]>;
  indexGeneratedAt: string;
  gitLastChange: (vendor: string, cveId: string) => string | null;
  now: Date;
}

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;
export interface RunDeps {
  fetch: FetchLike;
  gitLastChange: (vendor: string, cveId: string) => string | null;
  now: () => Date;
  catalogs: readonly CatalogVendor[];
  acks: readonly unknown[];
  fetchTimeoutMs?: number; // tests only; defaults to FETCH_TIMEOUT_MS
  runDeadlineMs?: number; // tests only; defaults to RUN_DEADLINE_MS
  maxPublishedTotalBytes?: number; // tests only; defaults to MAX_PUBLISHED_TOTAL_BYTES
}
export interface RunResult {
  exitCode: 0 | 1;
  lines: string[];
  summary: string;
  failures: FailureClass[];
  results: PairResult[];
  overrides: OverrideCheck[];
}

interface DataRange {
  status: "affected" | "unaffected" | "unknown";
  exact?: boolean;
}
interface CnaItem {
  product: string;
  defAffected: boolean;
  ranges: Array<DataRange | null>;
}

export function cvelistUrl(_cveId: string): string {
  throw new Error("not implemented");
}

export function gitLogArgs(_vendor: string, _cveId: string): string[] {
  throw new Error("not implemented");
}

export function parseDescription(_raw: string, _vendor: string): ParsedDescription {
  throw new Error("not implemented");
}

export function findNames(_desc: string, _names: readonly string[]): Array<{ name: string; start: number; end: number }> {
  throw new Error("not implemented");
}

export interface ReadRecord {
  id: string;
  cnaDate: string | null;
  description: string;
  affected: CnaItem[];
  overCapName: boolean;
}
export function readRecord(_record: unknown): ReadRecord | null {
  throw new Error("not implemented");
}

export function evaluateRecord(_input: EvaluateInput): PairResult[] {
  throw new Error("not implemented");
}

export function checkOverrides(_input: OverrideInput): OverrideCheck[] {
  throw new Error("not implemented");
}

export function validateDescAcks(_acks: readonly unknown[]): string[] {
  throw new Error("not implemented");
}

export async function runDescCheck(_deps: RunDeps): Promise<RunResult> {
  throw new Error("not implemented");
}

// Kept referenced so the stub imports what the build pass needs (sanitize is imported, never copied).
export const _sanitize = sanitize;

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  throw new Error("not implemented");
}

