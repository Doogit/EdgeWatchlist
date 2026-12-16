// U2.16 step 2: weekly check of CNA descriptions against CNA `affected` data (build spec in the U2.16 step 2 plan,
// "Build spec", as amended by "Decided by panel 2").
//
//   npx tsx scripts/desc-check.ts   (weekly.yml, job desc-check; contents: read, no secret)
//
// STUB (tests first). The tests in test/desc-check.test.ts define the behaviour; every function below throws until
// the build pass implements it. Contracts:
//
// - cvelistUrl(id): the raw cvelistV5 URL on `main`, `<CVELIST_BASE>/<year>/<n>xxx/<id>.json` (n = the id's number
//   without its last three digits). Throws on a malformed id.
// - gitLogArgs(vendor, cveId): the argument list for `git log -1 --first-parent -S<cve> --format=%cI --
//   catalog/vendors/<vendor>.json`. Throws on a vendor that is not a plain slug or a malformed CVE id.
// - findNames(desc, names): every literal, case-insensitive occurrence of each name in `desc` (words may be split by
//   whitespace or a hyphen), ported from analyze.js findNames. Names are regex-escaped: never a pattern.
// - parseDescription(raw, vendor): cuts `raw` (the CNA English description) to DESC_MAX_CHARS characters before any
//   other step, then runs the analyze.js engDesc clean-up and description parser (all nine patterns) over it.
//   `truncated` is true when the cut removed anything.
// - evaluateRecord(input): one PairResult per (CVE, patterned product) among the published CVE's entries (two entries
//   with one product give one result). CNA `affected` items map to a slug by trimmed, lower-cased product string
//   against the vendor's `source: "cna"` aliases, and only when that slug is a published entry product. Order:
//     1. the pair has a catalog `unverified_overrides` row          -> override
//     2. no CNA item maps to the published product                 -> not_covered: mapping
//     3. the description parsed to nothing                         -> not_covered: truncated if cut, else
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
//   each checked against the index sha256 (a fetch failure or mismatch fails the run). Pairs on a patterned product of
//   a vendor in PARSER_VENDORS are evaluated from cvelistV5 records (fetched once per CVE, at most FETCH_CONCURRENCY in
//   flight, one retry each); pairs of other vendors are not_covered: no_parser and fetch nothing. More than FETCH_CAP
//   records to fetch fails the run before any fetch. A fetch failure, a body over MAX_RECORD_BYTES, a JSON parse
//   failure, a state other than PUBLISHED or no CNA container makes that CVE's pairs not_covered: fetch; on failure
//   number MAX_FETCH_FAILURES + 1 fetching stops and the run fails. Exit 1 on any flag, override `fail`, invalid ack
//   list, published-file problem, fetch cap or too many fetch failures; else 0.
//   Lines: `<result> <CVE> <vendor>/<product> <points comma-joined or -> src=cvelistV5@<cna_date> published@<updated_at>`
//   (not_covered lines put `not_covered:<reason>` as the result), plus `ack void (record changed) ...`,
//   `ack unused ...`, `pending publish ...` and `override fail ...` lines. Every printed field goes through
//   ops-check's sanitize. No description, `affected` text or ack note is ever printed. `summary` is markdown with
//   per-vendor counts of each result and reason, and names each failing class.
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { sanitize } from "./ops-check.ts";

export const MAX_FETCH_FAILURES = 5;
export const FETCH_CAP = 3000;
export const DESC_MAX_CHARS = 4000;
export const FETCH_CONCURRENCY = 8;
export const FETCH_TIMEOUT_MS = 15_000;
export const MAX_RECORD_BYTES = 4 * 1024 * 1024;
export const MAX_PUBLISHED_BYTES = 10 * 1024 * 1024;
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
// Triaged flags (spec "First run and the initial ack list"). Empty until the first run.
export const DESC_ACKS: readonly DescAck[] = [];

export type Result = "flag" | "override" | "acked" | "clean" | "not_covered";
export type NotCoveredReason = "no_parser" | "no_version_in_description" | "mapping" | "data_unparsed" | "fetch" | "truncated";
export type FailureClass = "flag" | "override" | "ack-list" | "published" | "cvelist-fetch" | "fetch-cap";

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
}
export interface RunResult {
  exitCode: 0 | 1;
  lines: string[];
  summary: string;
  failures: FailureClass[];
  results: PairResult[];
  overrides: OverrideCheck[];
}

export function cvelistUrl(_cveId: string): string {
  throw new Error("not implemented");
}

export function gitLogArgs(_vendor: string, _cveId: string): string[] {
  throw new Error("not implemented");
}

export function findNames(_desc: string, _names: readonly string[]): Array<{ name: string; start: number; end: number }> {
  throw new Error("not implemented");
}

export function parseDescription(_raw: string, _vendor: string): ParsedDescription {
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
