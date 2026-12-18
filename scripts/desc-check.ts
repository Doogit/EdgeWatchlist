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
//   file over MAX_PUBLISHED_BYTES, or published bytes past MAX_PUBLISHED_TOTAL_BYTES in total: all `published`). Pairs on a patterned product of
//   a vendor in PARSER_VENDORS are evaluated from cvelistV5 records (fetched once per CVE, at most FETCH_CONCURRENCY in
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
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, readdirSync, readFileSync, realpathSync } from "node:fs";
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
export const RUN_DEADLINE_MS = 15 * 60_000;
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

const CVE_ID = /^CVE-(\d{4})-(\d{4,})$/;
const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const INVALID_DATE = "invalid-date"; // printed in place of a fetched date that is not an ISO_INSTANT
const DAY_MS = 86_400_000;
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

export function cvelistUrl(cveId: string): string {
  const m = CVE_ID.exec(cveId);
  if (!m) throw new Error("malformed CVE id");
  return `${CVELIST_BASE}/${m[1]}/${m[2].slice(0, -3)}xxx/${cveId}.json`;
}

export function gitLogArgs(vendor: string, cveId: string): string[] {
  if (!SLUG.test(vendor)) throw new Error("vendor is not a plain slug");
  if (!CVE_ID.test(cveId)) throw new Error("malformed CVE id");
  return ["log", "-1", "--first-parent", `-S${cveId}`, "--format=%cI", "--", `catalog/vendors/${vendor}.json`];
}

// ---------- versions (analyze.js) ----------
const BIG = 1e9;
function toks(s: string): VersionTokens | null {
  let t = s.trim();
  t = t.replace(/^(?:SonicOSv?|SonicOS|QTS|QuTS\s+hero|QuTS\s*cloud|version|v)\s*/i, "");
  t = t.replace(/^[vhc](?=\d)/i, "");
  t = t.replace(/\bbuild\b/gi, " ");
  t = t.replace(/\(build[^)]*\)/gi, " ");
  const out: VersionTokens = [];
  for (const m of t.matchAll(/\d+|[A-Za-z]+/g)) {
    const x = m[0];
    if (/^\d+$/.test(x)) out.push(+x);
    else if (/^x$/i.test(x)) out.push("x");
    else out.push(x.toLowerCase());
  }
  if (!out.length || typeof out[0] !== "number") return null;
  return out;
}
function cmp(a: VersionTokens, b: VersionTokens): number {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    let x = a[i];
    let y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === "x") x = 0;
    if (y === "x") y = 0;
    if (x === y) continue;
    const xn = typeof x === "number";
    const yn = typeof y === "number";
    if (xn && yn) return x < y ? -1 : 1;
    if (xn !== yn) return xn ? 1 : -1; // letters sort before numbers
    return x < y ? -1 : 1;
  }
  return 0;
}
const vstr = (t: VersionTokens): string => t.join(".");
// The SonicWall three-part train (analyze.js TRAIN3) is not needed: only PARSER_VENDORS are parsed.
const trainOf = (t: VersionTokens): number[] =>
  t.map((x) => (x === "x" ? 0 : x)).filter((x): x is number => typeof x === "number").slice(0, 2);
function trainStart(t: VersionTokens): VersionTokens {
  const tr = trainOf(t);
  return tr.length === 2 ? [tr[0], tr[1], 0] : [tr[0], 0, 0];
}
function trainEnd(t: VersionTokens): VersionTokens {
  const tr = trainOf(t);
  return tr.length === 2 ? [tr[0], tr[1], BIG] : [tr[0], BIG];
}
function pred(t: VersionTokens): VersionTokens | null {
  // predecessor only when the last numeric part is > 0 (e.g. 7.2.5 -> 7.2.4); else unknown
  const c = t.slice();
  let i = c.length - 1;
  while (i >= 0 && typeof c[i] !== "number") i--;
  if (i < 1 || c[i] === 0) return null;
  c[i] = (c[i] as number) - 1;
  return c.slice(0, i + 1);
}
interface Span {
  lo: VersionTokens | null;
  hi: VersionTokens | null;
  hiInclusive: boolean;
}

// ---------- CNA data (analyze.js) ----------
interface DataRange extends Span {
  status: "affected" | "unaffected" | "unknown";
  exact?: boolean;
}
// One CNA `affected` item as kept after the read: its product string, whether defaultStatus is "affected", and each
// version item already read (null = unparsed).
interface CnaItem {
  product: string;
  defAffected: boolean;
  ranges: Array<DataRange | null>;
}
// A fetched version, lessThan or lessThanOrEqual is read only when it is a string or a finite number (null when
// absent). Any other value gives undefined, so its version item is unparsed: String() on a fetched object can throw
// ({"toString":1}) or invent a version (["7.0.0"] -> "7.0.0").
const versionField = (x: unknown): string | null | undefined =>
  x == null ? null : typeof x === "string" ? x : typeof x === "number" && Number.isFinite(x) ? String(x) : undefined;
const EARLIER = /\s*(?:and|or)\s+(?:earlier|older|below|prior|lower)(?:\s+versions?)?\s*$/i;
function dataItem(item: unknown): DataRange | null {
  if (!isObj(item)) return null;
  const st = item.status === "unaffected" ? "unaffected" : item.status === "affected" ? "affected" : "unknown";
  const v0 = versionField(item.version);
  const rawLt = versionField(item.lessThan);
  const rawLe = versionField(item.lessThanOrEqual);
  if (v0 === undefined || rawLt === undefined || rawLe === undefined) return null;
  const rawV = v0 ?? "";
  if ([rawV, rawLt, rawLe].some((s) => s !== null && s.length > AFFECTED_MAX_CHARS)) return null;
  const v = rawV.trim();
  const lt = rawLt?.trim() ?? null;
  const le = rawLe?.trim() ?? null;
  if (/^<=\s*/.test(v) && !lt && !le) {
    const t = toks(v.replace(/^<=\s*/, ""));
    return t ? { lo: null, hi: t, hiInclusive: true, status: st } : null;
  }
  if (EARLIER.test(v) && !lt && !le) {
    const t = toks(v.replace(EARLIER, ""));
    return t ? { lo: trainStart(t), hi: t, hiInclusive: true, status: st } : null;
  }
  const lowAny = /^(?:0|\*|-|)$/.test(v);
  let lo = lowAny ? null : toks(v);
  if (!lowAny && !lo) return null;
  if (lt != null || le != null) {
    const ub = (lt != null ? lt : le) as string;
    if (ub === "*") return { lo, hi: null, hiInclusive: false, status: st };
    // "7.2.0 .. < 7.2.*" (or <=, or ".x") is the 7.2 train from the lower bound up, as the matcher reads it
    // (normalize.ts): unparsed for an unaffected strict bound, or a lower bound missing or outside the train.
    const wild = /^(.*\d)\.[x*]$/i.exec(ub);
    if (wild) {
      const pre = toks(wild[1]);
      if (!pre || pre.includes("x") || !lo || (lt != null && st === "unaffected")) return null;
      const loT = lo.includes("x") ? trainStart(lo) : lo;
      if (pre.some((x, i) => loT[i] !== x)) return null;
      return { lo: loT, hi: [...pre, BIG], hiInclusive: true, status: st };
    }
    if (ub.includes("*")) return null;
    const hi = toks(ub);
    if (!hi || hi.includes("x")) return null;
    if (lo && lt != null && cmp(lo, hi) === 0) {
      // Ubiquiti equal-bound: affected "X < X" = "before X"; unaffected "X < X" = "X and later"
      if (st === "unaffected") return { lo, hi: null, hiInclusive: false, status: st };
      lo = null;
    }
    if (lo?.includes("x")) lo = trainStart(lo);
    return { lo, hi, hiInclusive: lt == null, status: st };
  }
  if (lowAny || !lo) return null;
  if (lo.includes("x")) return { lo: trainStart(lo), hi: trainEnd(lo), hiInclusive: true, status: st };
  return { lo, hi: lo, hiInclusive: true, status: st, exact: true };
}
// "Does any range contain v" in O(log n) per point (a record may hold tens of thousands of ranges): the ranges sorted
// by lower bound (none first), each with the highest upper bound among it and those before it. cmp is a total order
// (lexicographic over numbers and letter runs), so the ranges whose lower bound is at most v are a prefix.
interface Stab {
  los: Array<VersionTokens | null>;
  best: Array<{ hi: VersionTokens | null; inc: boolean }>;
}
function stabIndex(ranges: readonly Span[]): Stab {
  const rs = [...ranges].sort((a, b) => (a.lo === null ? (b.lo === null ? 0 : -1) : b.lo === null ? 1 : cmp(a.lo, b.lo)));
  const best: Stab["best"] = [];
  let cur: Stab["best"][number] | null = null;
  for (const r of rs) {
    const c = cur === null || cur.hi === null ? 0 : r.hi === null ? 1 : cmp(r.hi, cur.hi);
    if (cur === null || (cur.hi !== null && (c > 0 || (c === 0 && r.hiInclusive && !cur.inc)))) cur = { hi: r.hi, inc: r.hiInclusive };
    best.push(cur);
  }
  return { los: rs.map((r) => r.lo), best };
}
function stabs(s: Stab, v: VersionTokens): boolean {
  let lo = 0;
  let hi = s.los.length; // find the count of ranges whose lower bound is <= v
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const l = s.los[mid];
    if (l === null || cmp(l, v) <= 0) lo = mid + 1;
    else hi = mid;
  }
  if (lo === 0) return false;
  const b = s.best[lo - 1];
  return b.hi === null || (b.inc ? cmp(v, b.hi) <= 0 : cmp(v, b.hi) < 0);
}
// Tokens as a string key; equal keys exactly when cmp gives 0 ("x" compares as 0).
const tkey = (t: VersionTokens): string => t.map((x) => (x === "x" ? "0" : typeof x === "number" ? String(x) : `_${x}`)).join(".");
interface Data {
  ranges: DataRange[];
  unparsed: number;
  defAffected: boolean;
  exactOnly: boolean;
  affected: Stab; // ranges with status affected or unknown
  unaffected: Stab;
  prefixes: Map<number, Set<string>>; // n -> keys of the first n tokens of each longer non-unaffected lower bound
}
function buildData(items: readonly CnaItem[]): Data {
  const ranges: DataRange[] = [];
  let unparsed = 0;
  let defAffected = false;
  let exactOnly = true;
  for (const a of items) {
    if (a.defAffected) defAffected = true;
    for (const r of a.ranges) {
      if (!r) {
        unparsed++;
        continue;
      }
      if (!r.exact) exactOnly = false;
      ranges.push(r);
    }
  }
  return {
    ranges,
    unparsed,
    defAffected,
    exactOnly,
    affected: stabIndex(ranges.filter((r) => r.status !== "unaffected")),
    unaffected: stabIndex(ranges.filter((r) => r.status === "unaffected")),
    prefixes: new Map(),
  };
}
function dataCovers(d: Data, v: VersionTokens): boolean {
  if (stabs(d.unaffected, v)) return false;
  if (stabs(d.affected, v)) return true;
  return d.defAffected;
}
// Some affected or unknown range has a lower bound longer than lo that starts with lo (7.0.0 vs 7.0.0.0-1).
function hasLongerLo(d: Data, lo: VersionTokens): boolean {
  let set = d.prefixes.get(lo.length);
  if (!set) {
    set = new Set();
    for (const r of d.ranges) if (r.status !== "unaffected" && r.lo && r.lo.length > lo.length) set.add(tkey(r.lo.slice(0, lo.length)));
    d.prefixes.set(lo.length, set);
  }
  return set.has(tkey(lo));
}

// ---------- description (analyze.js) ----------
const V = String.raw`[vhc]?\d+(?:\.(?:\d+|x|X))+(?:\(\d+[a-z]?\)[A-Za-z0-9]*)?(?:[-_+][0-9A-Za-z]+)*(?:\s*build\s*\d+)?|[vhc]?\d+\(\d+[a-z]?\)[A-Za-z0-9]*`;
const PATS: Array<[string, RegExp]> = [
  ["range", new RegExp(String.raw`(?:from\s+)?(?:versions?\s+)?(${V})\s*(?:through|thru|to|up to and including|up to|until|-|–)\s*(?:versions?\s+)?(${V})`, "gi")],
  ["allof", new RegExp(String.raw`all\s+versions?\s+of\s+(?:\w+\s+)?(${V}|\d+)`, "gi")],
  ["all", new RegExp(String.raw`(${V}|\b\d+)(?:\.all|\s+all(?:\s+versions?)?|\s*\(all\s+versions?\))`, "gi")],
  ["le", new RegExp(String.raw`(${V})(?:\s*\([^)]*\))?\s*(?:and|or|&)\s*(?:below|earlier|prior|older|lower)`, "gi")],
  ["ge", new RegExp(String.raw`(${V})\s*(?:and|or)\s*(?:later|above|newer|higher|greater)`, "gi")],
  ["lt", new RegExp(String.raw`(?:before|prior\s+to|earlier\s+than|lower\s+than|older\s+than|below|<)\s*(?:versions?\s+|release\s+)?(${V})`, "gi")],
  ["lei", new RegExp(String.raw`(?:through|up\s+to\s+and\s+including|up\s+to|<=|until)\s*(?:versions?\s+|release\s+)?(${V})`, "gi")],
  ["fixedin", new RegExp(String.raw`(?:fixed|patched|resolved|addressed)\s+(?:version\s+is|in(?:\s+version)?|versions?)\s*:?\s*(${V})`, "gi")],
  ["exact", new RegExp(`(${V})`, "gi")],
];
const PAT_RANK = new Map(PATS.map(([k], i) => [k, i]));
type FixedCtx = "qnap" | "fix" | null;

function parseSeg(seg: string, fixedCtx: FixedCtx): DescItem[] {
  // collect non-overlapping matches, earliest first, pattern priority on ties
  const found: Array<{ kind: string; s: number; e: number; m: RegExpMatchArray }> = [];
  for (const [kind, re] of PATS) {
    for (const m of seg.matchAll(re)) {
      const s = m.index ?? 0;
      found.push({ kind, s, e: s + m[0].length, m });
    }
  }
  found.sort(
    (a, b) => a.s - b.s || (PAT_RANK.get(a.kind) ?? 0) - (PAT_RANK.get(b.kind) ?? 0) || b.e - b.s - (a.e - a.s),
  );
  const taken: Array<[number, number]> = [];
  const items: DescItem[] = [];
  for (const f of found) {
    if (taken.some(([s, e]) => f.s < e && f.e > s)) continue;
    taken.push([f.s, f.e]);
    const m = f.m;
    if (f.kind === "range") {
      let a = toks(m[1]);
      let b = toks(m[2]);
      if (!a || !b) continue;
      if (cmp(a, b) > 0) [a, b] = [b, a];
      if (a.includes("x")) a = trainStart(a);
      items.push({ kind: "range", lo: a, hi: b.includes("x") ? trainEnd(b) : b, hiInclusive: true });
    } else if (f.kind === "all" || f.kind === "allof") {
      const a = toks(m[1]) || (/^\d+$/.test(m[1]) ? [+m[1]] : null);
      if (!a) continue;
      if (a.length === 1) items.push({ kind: "all", lo: [a[0], 0, 0], hi: [a[0], BIG], hiInclusive: true });
      else items.push({ kind: "all", lo: trainStart(a), hi: trainEnd(a), hiInclusive: true });
    } else if (f.kind === "le" || f.kind === "lei") {
      const a = toks(m[1]);
      if (!a) continue;
      items.push({ kind: "le", lo: trainStart(a), hi: a, hiInclusive: true });
    } else if (f.kind === "lt") {
      const a = toks(m[1]);
      if (!a) continue;
      items.push({ kind: "lt", lo: trainStart(a), hi: a, hiInclusive: false });
    } else if (f.kind === "ge") {
      const a = toks(m[1]);
      if (!a) continue;
      if (fixedCtx) items.push({ kind: "fixed", lo: trainStart(a), hi: a, hiInclusive: false });
      else items.push({ kind: "ge", lo: a, hi: null, hiInclusive: false });
    } else if (f.kind === "fixedin") {
      const a = toks(m[1]);
      if (!a) continue;
      items.push({ kind: "fixed", lo: trainStart(a), hi: a, hiInclusive: false });
    } else {
      const a = toks(m[1]);
      if (!a) continue;
      if (a.includes("x")) items.push({ kind: "all", lo: trainStart(a), hi: trainEnd(a), hiInclusive: true });
      else if (
        fixedCtx !== "qnap" &&
        a.filter((x) => typeof x === "number").length < 3 &&
        !/version|release/i.test(seg.slice(Math.max(0, f.s - 12), f.s))
      )
        continue; // "TLS 1.0", "802.1", "7.2" with no version word
      else if (fixedCtx === "qnap") items.push({ kind: "fixed", lo: trainStart(a), hi: a, hiInclusive: false });
      else items.push({ kind: "exact", lo: a, hi: a, hiInclusive: true });
    }
  }
  return items;
}
function testPoints(item: DescItem): VersionTokens[] {
  const pts: Array<VersionTokens | null> = [];
  if (item.kind === "exact") pts.push(item.lo);
  else if (item.kind === "range") pts.push(item.lo, item.hi);
  else if (item.kind === "all") pts.push(item.lo);
  else if (item.kind === "le") pts.push(item.hi, item.lo);
  else if ((item.kind === "lt" || item.kind === "fixed") && item.hi && item.lo) {
    const p = pred(item.hi);
    if (p) pts.push(p);
    if (cmp(item.lo, item.hi) < 0) pts.push(item.lo);
  } else if (item.kind === "ge") pts.push(item.lo);
  return pts.filter((p): p is VersionTokens => !!p && (p[0] as number) < BIG && !p.some((x) => x === BIG));
}

// The analyze.js engDesc clean-up, on a description already cut to DESC_MAX_CHARS.
function engDesc(raw: string): string {
  const s = raw.replace(/<[^>]+>/g, "\n").replace(/&nbsp;/g, " ");
  // drop lines/sentences that state what is NOT affected (e.g. QNAP "QTS 5.x, QuTS hero are not affected.")
  return s
    .split(/\n|(?<=\.)\s+(?=[A-Z])/)
    .filter((l) => !/\bnot\s+(?:be\s+)?affected\b/i.test(l))
    .join("\n")
    .replace(/\s+/g, " ");
}
function cleanDescription(raw: string): { desc: string; truncated: boolean } {
  const truncated = raw.length > DESC_MAX_CHARS;
  const cut = truncated ? raw.slice(0, DESC_MAX_CHARS) : raw;
  return { desc: engDesc(cut).replace(/CVE-\d{4}-\d+/g, " "), truncated };
}
function fixedContext(desc: string, vendor: string): FixedCtx {
  if (vendor === "qnap" && /(?:fixed the vulnerability|following versions?:)/i.test(desc)) return "qnap";
  return /\b(?:fixed|update|upgrade|mitigation|patched|resolved)\b/i.test(desc) ? "fix" : null;
}

export function parseDescription(raw: string, vendor: string): ParsedDescription {
  const { desc, truncated } = cleanDescription(raw);
  return { items: parseSeg(desc, fixedContext(desc, vendor)), truncated };
}

function nameVariants(name: string): string[] {
  const out = new Set<string>();
  const n = name.trim();
  out.add(n);
  out.add(n.replace(/^(?:SonicWall|Fortinet|Ubiquiti|QNAP|WatchGuard|Netgate|Cisco)\s+/i, ""));
  out.add(n.replace(/\s+(?:Firmware|Software|Application)$/i, ""));
  const pf = n.match(/^pfSense\s+(CE|Plus)$/i);
  if (pf) out.add(pf[1]);
  return [...out].filter((x) => x.length >= 3);
}

// One UTF-16 unit as a non-unicode case-insensitive regex compares it (ECMA-262 Canonicalize, no `u` flag).
const canon = (ch: string): string => {
  const u = ch.toUpperCase();
  return u.length !== 1 || (ch.charCodeAt(0) >= 128 && u.charCodeAt(0) < 128) ? ch : u;
};
const SEP = /[\s-]/;
const ALNUM = /[A-Za-z0-9]/;
// Gives what the analyze.js per-name regex `(?<![A-Za-z0-9])w1[\s-]*w2…(?![A-Za-z0-9-])` (flags gi) gives, with no
// regex and in time linear in desc.length × (distinct name lengths), so many long similar names cannot make it slow.
// The description and each name are folded once: separators ([\s-]) dropped, each unit canon()-folded. A name matches at
// a folded position when the folded text there equals the folded name, the original text before it is not [A-Za-z0-9],
// the original text after it is not [A-Za-z0-9-], and every separator run inside it falls between two of the name's
// words (bit sets, 32 offsets per word). Each name's matches do not overlap, leftmost first, as matchAll gives them.
export function findNames(desc: string, names: readonly string[]): Array<{ name: string; start: number; end: number }> {
  // Folded description: chars[k] is the k-th non-separator unit folded, pos[k] its index in desc, and bit k of gaps is
  // set when one or more separators come before it.
  const chars: string[] = [];
  const pos: number[] = [];
  const gapAt: boolean[] = [];
  let gap = false;
  for (let i = 0; i < desc.length; i++) {
    if (SEP.test(desc[i])) {
      gap = true;
      continue;
    }
    chars.push(canon(desc[i]));
    pos.push(i);
    gapAt.push(gap);
    gap = false;
  }
  const n = chars.length;
  const folded = chars.join("");
  const gaps = new Uint32Array((n >>> 5) + 2);
  gapAt.forEach((g, k) => {
    if (g) gaps[k >>> 5] |= 1 << (k & 31);
  });
  const gapWord = (a: number): number => {
    const w = a >>> 5;
    const b = a & 31;
    return (b === 0 ? gaps[w] : (gaps[w] >>> b) | ((gaps[w + 1] ?? 0) << (32 - b))) >>> 0;
  };

  interface Pat {
    name: string;
    forbid: Uint32Array; // bit o: offset o inside the match must not follow a separator (o > 0, not a word start)
    next: number; // the first folded index this name may match at again
    hits: Array<{ name: string; start: number; end: number }>;
  }
  const pats: Pat[] = [];
  const byFolded = new Map<string, Pat[]>();
  const seen = new Set<string>(); // names that compile to one pattern match once, under the first such name
  for (const name of names) {
    const words = name
      .trim()
      .split(/[\s-]+/)
      .filter((w) => w !== "");
    if (!words.length) continue;
    const fw = words.map((w) => Array.from({ length: w.length }, (_, i) => canon(w[i])).join(""));
    const key = fw.join(" ");
    if (seen.has(key)) continue;
    seen.add(key);
    const f = fw.join("");
    const forbid = new Uint32Array((f.length >>> 5) + 1);
    for (let o = 1; o < f.length; o++) forbid[o >>> 5] |= 1 << (o & 31);
    let at = 0;
    for (const w of fw.slice(0, -1)) {
      at += w.length;
      forbid[at >>> 5] &= ~(1 << (at & 31));
    }
    const p: Pat = { name, forbid, next: 0, hits: [] };
    pats.push(p);
    const group = byFolded.get(f);
    if (group) group.push(p);
    else byFolded.set(f, [p]);
  }
  const lengths = [...new Set([...byFolded.keys()].map((k) => k.length))].sort((a, b) => a - b);
  for (let s = 0; s < n; s++) {
    if (pos[s] > 0 && ALNUM.test(desc[pos[s] - 1])) continue;
    for (const len of lengths) {
      const e = s + len - 1; // the last folded index of the match
      if (e >= n) break;
      const after = desc[pos[e] + 1];
      if (after !== undefined && (after === "-" || ALNUM.test(after))) continue;
      const group = byFolded.get(folded.slice(s, s + len));
      if (!group) continue;
      for (const p of group) {
        if (s < p.next) continue;
        let ok = true;
        for (let j = 0; ok && j < p.forbid.length; j++) ok = (gapWord(s + 32 * j) & p.forbid[j]) === 0;
        if (!ok) continue;
        p.hits.push({ name: p.name, start: pos[s], end: pos[e] + 1 });
        p.next = s + len;
      }
    }
  }
  return pats.flatMap((p) => p.hits);
}
const STOP =
  /\b(?:may allow|allows?|could allow|might allow|permits?|enables?|which (?:could|may|allows?)|contains?|is vulnerable|are vulnerable|uses|via|when|if exploited)\b/i;

// ---------- one record ----------
export interface ReadRecord {
  id: string;
  cnaDate: string | null; // INVALID_DATE when the record's string is not an ISO-8601 timestamp
  description: string; // the English description cut to DESC_MAX_CHARS + 1 characters (enough to tell it was cut)
  affected: CnaItem[]; // items with a product string over AFFECTED_MAX_CHARS left out
  overCapName: boolean; // an item's product string was over AFFECTED_MAX_CHARS
}
// The record's CNA parts, or null when it is not a usable published record (fetch-class problem). The run evaluates
// this trimmed read as soon as it is made and keeps only the PairResults; it holds no reference into the parsed record.
export function readRecord(record: unknown): ReadRecord | null {
  if (!isObj(record) || !isObj(record.cveMetadata) || !isObj(record.containers)) return null;
  const meta = record.cveMetadata;
  if (meta.state !== "PUBLISHED" || typeof meta.cveId !== "string") return null;
  const c = record.containers.cna;
  if (!isObj(c)) return null;
  // Throws (stack overflow) on a container nested too deep to measure: the run counts that as a fetch failure.
  if (JSON.stringify(c).length > MAX_CNA_CHARS) return null;
  if (Array.isArray(c.affected) && c.affected.length > MAX_AFFECTED_ENTRIES) return null;
  const pm = isObj(c.providerMetadata) ? c.providerMetadata : {};
  // A non-ISO string can never equal a valid ack's cna_date (validateDescAcks), so keeping the marker in its place
  // gives the same ack outcome as comparing the raw string.
  const cnaDate = typeof pm.dateUpdated === "string" ? (ISO_INSTANT.test(pm.dateUpdated) ? pm.dateUpdated : INVALID_DATE) : null;
  const ds = Array.isArray(c.descriptions) ? c.descriptions.filter(isObj) : [];
  const en = ds.find((d) => /^en/i.test(typeof d.lang === "string" ? d.lang : "")) ?? ds[0];
  // A slice can share the full string's memory: split and join make a fresh copy of the cut.
  const description = en && typeof en.value === "string" ? en.value.slice(0, DESC_MAX_CHARS + 1).split("").join("") : "";
  const items = (Array.isArray(c.affected) ? c.affected : []).filter(isObj);
  const overCap = (a: Record<string, unknown>) => typeof a.product === "string" && a.product.length > AFFECTED_MAX_CHARS;
  const affected: CnaItem[] = items
    .filter((a) => !overCap(a)) // over the cap: never run through a regex
    .map((a) => ({
      product: typeof a.product === "string" ? a.product : "",
      defAffected: a.defaultStatus === "affected",
      ranges: (Array.isArray(a.versions) ? a.versions : []).map(dataItem),
    }));
  return { id: meta.cveId, cnaDate, description, affected, overCapName: items.some(overCap) };
}

const aliasKey = (s: string): string => s.trim().toLowerCase();
const isPatterned = (p: CatalogProduct): boolean => typeof p.version_pattern === "string" && p.version_pattern !== "";
const sortPoints = (pts: VersionTokens[]): string[] => {
  const seen = new Set<string>();
  return [...pts].sort(cmp).flatMap((p) => {
    const s = vstr(p);
    if (seen.has(s)) return [];
    seen.add(s);
    return [s];
  });
};

export function evaluateRecord(input: EvaluateInput): PairResult[] {
  return evaluateRead(input, readRecord(input.record));
}

function evaluateRead(input: Omit<EvaluateInput, "record">, rec: ReadRecord | null): PairResult[] {
  const { vendor, catalog, published, acks } = input;
  const patterned = new Set(catalog.products.filter(isPatterned).map((p) => p.slug));
  const entryProducts = new Set(published.entries.map((e) => e.product));
  const pairs = [...entryProducts].filter((p) => patterned.has(p)).sort();
  const base = (product: string) => ({
    cve: published.id,
    vendor,
    product,
    points: [] as string[],
    truncated: false,
    cnaDate: rec?.cnaDate ?? null,
    publishedUpdatedAt: published.updated_at ?? null,
  });
  if (!rec) return pairs.map((p) => ({ ...base(p), result: "not_covered", reason: "fetch" }));

  const overridden = new Set(
    (catalog.unverified_overrides ?? []).filter((r) => r.cve_id === published.id).flatMap((r) => r.products),
  );
  // An over-cap product name cannot bound description segments: no pair is evaluated (an override row still shows).
  if (rec.overCapName) {
    return pairs.map((p): PairResult => (overridden.has(p) ? { ...base(p), result: "override" } : { ...base(p), result: "not_covered", reason: "mapping" }));
  }
  // CNA product string -> slug, by the hosted alias key; only slugs among the published entry products.
  const aliasToSlug = new Map<string, string>();
  for (const p of catalog.products) {
    for (const a of p.aliases ?? []) {
      if (a.source === "cna" && typeof a.product === "string") aliasToSlug.set(aliasKey(a.product), p.slug);
    }
  }
  const groups = new Map<string, { items: CnaItem[]; names: Set<string> }>();
  for (const a of rec.affected) {
    const slug = aliasToSlug.get(aliasKey(a.product));
    if (slug === undefined || !entryProducts.has(slug)) continue;
    const g = groups.get(slug) ?? { items: [], names: new Set<string>() };
    g.items.push(a);
    g.names.add(a.product);
    groups.set(slug, g);
  }

  const { desc, truncated } = cleanDescription(rec.description);
  // Every product name in the record (mapped or not) splits the description into segments.
  const nameKey = new Map<string, string>();
  for (const a of rec.affected) {
    if (!a.product || /^n\/?a$/i.test(a.product)) continue;
    for (const v of nameVariants(a.product)) if (!nameKey.has(v)) nameKey.set(v, a.product);
  }
  let occ = findNames(desc, [...nameKey.keys()]).map((o) => ({ key: nameKey.get(o.name) as string, s: o.start, e: o.end }));
  if (vendor === "fortinet") {
    const spans = new Set(occ.map((o) => `${o.s}:${o.e}`));
    for (const m of desc.matchAll(/(?<![A-Za-z0-9])Forti[A-Z][A-Za-z0-9]*(?:-[0-9A-Za-z]+)?(?:\s+Cloud)?/g)) {
      const s = m.index ?? 0;
      const e = s + m[0].length;
      if (!spans.has(`${s}:${e}`)) occ.push({ key: `__other:${m[0]}`, s, e });
    }
  }
  occ.sort((a, b) => a.s - b.s || b.e - b.s - (a.e - a.s));
  // Drop an occurrence that overlaps any earlier one in this order, kept or not. Every occurrence is non-empty and
  // earlier ones start no later, so that is "the furthest end so far is past its start": one linear sweep.
  let furthest = Number.NEGATIVE_INFINITY;
  occ = occ.filter((o) => {
    const keep = furthest <= o.s;
    if (o.e > furthest) furthest = o.e;
    return keep;
  });
  const fixedCtx = fixedContext(desc, vendor);

  return pairs.map((product): PairResult => {
    const g = groups.get(product);
    const points = g ? typeAPoints(g, occ, desc, fixedCtx, groups.size) : null;
    const pts = points && points !== "no_items" && points !== "data_unparsed" ? points : [];
    const b = { ...base(product), points: pts, truncated };
    if (overridden.has(product)) return { ...b, result: "override" };
    if (!g) return { ...b, result: "not_covered", reason: "mapping" };
    if (points === "no_items") return { ...b, result: "not_covered", reason: truncated ? "truncated" : "no_version_in_description" };
    if (points === "data_unparsed") return { ...b, result: "not_covered", reason: "data_unparsed" };
    if (pts.length) {
      const ack = acks.find((a) => a.cve === published.id && a.product === product);
      if (ack && rec.cnaDate !== null && ack.cna_date === rec.cnaDate) return { ...b, result: "acked", ack: "used" };
      return ack ? { ...b, result: "flag", ack: "void" } : { ...b, result: "flag" };
    }
    return truncated ? { ...b, result: "not_covered", reason: "truncated" } : { ...b, result: "clean" };
  });
}

// analyze.js type A: description test points the data does not cover, for one mapped product.
function typeAPoints(
  g: { items: CnaItem[]; names: Set<string> },
  occ: Array<{ key: string; s: number; e: number }>,
  desc: string,
  fixedCtx: FixedCtx,
  groupCount: number,
): string[] | "no_items" | "data_unparsed" {
  let segs: string[] = [];
  const mine = occ.filter((o) => g.names.has(o.key));
  for (const o of mine) {
    const next = occ.find((q) => q.s >= o.e);
    let seg = desc.slice(o.e, next ? next.s : desc.length);
    const sm = seg.search(STOP);
    if (sm >= 0) seg = seg.slice(0, sm);
    segs.push(seg);
  }
  if (!mine.length && groupCount === 1 && new Set(occ.map((o) => o.key)).size <= 1) segs = [desc];
  const parsed = segs.flatMap((s) => parseSeg(s, fixedCtx));
  const hasExplicit = parsed.some((i) => i.kind !== "fixed" && i.kind !== "ge");
  // Open-ended upward statements ("ge") are rare and skipped; "fixed in" adds no affected versions next to explicit
  // ones. When every item is skipped nothing was compared: "no_items", never clean.
  const items = parsed.filter((it) => it.kind !== "ge" && !(it.kind === "fixed" && hasExplicit && fixedCtx !== "qnap"));
  if (!items.length) return "no_items";
  const data = buildData(g.items);
  if (data.unparsed && !data.ranges.length) return "data_unparsed";
  const out: VersionTokens[] = [];
  const seen = new Set<string>();
  let tested = false; // some description point was compared with the data
  for (const it of items) {
    const lo = it.lo;
    if (it.kind === "exact" && lo && hasLongerLo(data, lo)) continue; // 7.0.0.0 vs 7.0.0.0-1
    for (const pt of testPoints(it)) {
      // exact-only data: a derived point (a predecessor) of a non-exact item is parser noise
      if (data.exactOnly && it.kind !== "exact" && it.kind !== "range" && pt !== it.hi && pt !== it.lo) continue;
      tested = true;
      if (dataCovers(data, pt) || seen.has(vstr(pt))) continue;
      seen.add(vstr(pt));
      // Every type-A point flags (spec: "flag: one or more type-A points"; panel 2: train-start points are triaged,
      // not filtered). The scan's candidates.js selection is not applied.
      out.push(pt);
    }
  }
  // Items that gave no point to compare (a lone "fixed in 7.2.0", an exact version skipped by the prefix rule)
  // compared nothing: "no_items", never clean.
  if (!tested) return "no_items";
  return sortPoints(out);
}

// ---------- overrides (C2) ----------
export function checkOverrides(input: OverrideInput): OverrideCheck[] {
  const out: OverrideCheck[] = [];
  const generated = Date.parse(input.indexGeneratedAt);
  for (const cat of input.catalogs) {
    const vendor = cat.vendor.slug;
    const cves = input.published.get(vendor) ?? [];
    for (const row of cat.unverified_overrides ?? []) {
      const pub = cves.find((c) => c.id === row.cve_id);
      for (const product of row.products) {
        const ok = pub?.entries.some((e) => e.product === product && e.rules.some((r) => r.parser === OVERRIDE_PARSER));
        if (ok) {
          out.push({ vendor, cve: row.cve_id, product, status: "ok" });
          continue;
        }
        const reason = !pub ? "CVE not in the published files" : pub.state !== "published" ? `CVE is ${pub.state}` : "no u2-16:override rule on the product";
        const commit = input.gitLastChange(vendor, row.cve_id);
        const at = commit === null ? Number.NaN : Date.parse(commit);
        const pending =
          Number.isFinite(at) && Number.isFinite(generated) && at > generated && input.now.getTime() - at <= PENDING_MAX_DAYS * DAY_MS;
        out.push({ vendor, cve: row.cve_id, product, status: pending ? "pending" : "fail", reason });
      }
    }
  }
  return out;
}

// ---------- acks ----------
const ACK_KEYS = new Set(["cve", "product", "reason", "cna_date", "note"]);
export function validateDescAcks(acks: readonly unknown[]): string[] {
  const problems: string[] = [];
  const seen = new Set<string>();
  acks.forEach((a, i) => {
    const name = `ack ${i}`;
    if (!isObj(a)) {
      problems.push(`${name} is not an object`);
      return;
    }
    for (const k of Object.keys(a)) if (!ACK_KEYS.has(k)) problems.push(`${name}: unknown field`);
    if (typeof a.cve !== "string" || !CVE_ID.test(a.cve)) problems.push(`${name}: bad cve`);
    if (typeof a.product !== "string" || !SLUG.test(a.product)) problems.push(`${name}: bad product`);
    if (typeof a.reason !== "string" || !(ACK_REASONS as readonly string[]).includes(a.reason)) problems.push(`${name}: bad reason`);
    if (typeof a.cna_date !== "string" || !ISO_INSTANT.test(a.cna_date) || !Number.isFinite(Date.parse(a.cna_date))) {
      problems.push(`${name}: bad cna_date`);
    }
    if (
      typeof a.note !== "string" ||
      a.note.trim() === "" ||
      a.note.length > ACK_MAX_NOTE ||
      // biome-ignore lint/suspicious/noControlCharactersInRegex: a note is one line with no control characters
      /[\u0000-\u001f\u007f-\u009f]/.test(a.note) ||
      /\p{Zl}|\p{Zp}/u.test(a.note)
    ) {
      problems.push(`${name}: bad note`);
    }
    if (typeof a.cve === "string" && typeof a.product === "string") {
      const key = `${a.cve} ${a.product}`;
      if (seen.has(key)) problems.push(`${name}: duplicate (cve, product)`);
      seen.add(key);
    }
  });
  return problems;
}

// ---------- the run ----------
type Got = { ok: true; bytes: Uint8Array } | { ok: false; why: string };
// why = DEADLINE when the run deadline aborted the fetch (never retried).
const DEADLINE = "run deadline";
async function fetchOnce(f: FetchLike, url: string, max: number, timeoutMs: number, deadline: AbortSignal): Promise<Got & { retry?: boolean }> {
  if (deadline.aborted) return { ok: false, why: DEADLINE };
  try {
    const signal = AbortSignal.any([AbortSignal.timeout(timeoutMs), deadline]);
    const res = await f(url, { method: "GET", redirect: "error", signal });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, why: `http ${res.status}`, retry: true };
    }
    const len = Number(res.headers.get("content-length"));
    if (Number.isFinite(len) && len > max) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, why: "too large" };
    }
    // Read the body in chunks and stop once it passes `max` (a body with no Content-Length is never buffered whole).
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = res.body?.getReader();
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) {
        await reader.cancel().catch(() => {});
        return { ok: false, why: "too large" };
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      bytes.set(c, at);
      at += c.byteLength;
    }
    return { ok: true, bytes };
  } catch {
    return deadline.aborted ? { ok: false, why: DEADLINE } : { ok: false, why: "network error or timeout", retry: true };
  }
}
async function fetchBytes(f: FetchLike, url: string, max: number, deadline: AbortSignal, timeoutMs = FETCH_TIMEOUT_MS): Promise<Got> {
  const first = await fetchOnce(f, url, max, timeoutMs, deadline);
  if (first.ok || !first.retry) return first;
  return fetchOnce(f, url, max, timeoutMs, deadline);
}
const parseJson = (bytes: Uint8Array): unknown => {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return undefined;
  }
};

const DATA_PATH = /^v1\/(?:vendors\/[a-z0-9-]+|vendor-parts\/[a-z0-9-]+\.p[1-9][0-9]?)\.[0-9a-f]{16}\.json$/;

interface Published {
  generatedAt: string;
  byVendor: Map<string, PublishedCve[]>;
}
// Returns null on a problem, or when the run deadline passes (deadline.aborted; no problem is added for that).
async function readPublished(f: FetchLike, problems: string[], deadline: AbortSignal, maxTotal: number): Promise<Published | null> {
  const got = await fetchBytes(f, INDEX_URL, MAX_PUBLISHED_BYTES, deadline);
  if (deadline.aborted) return null;
  if (!got.ok) {
    problems.push(`index.json: ${got.why}`);
    return null;
  }
  const index = parseJson(got.bytes);
  if (!isObj(index) || typeof index.generated_at !== "string" || !Array.isArray(index.files)) {
    problems.push("index.json: not a valid index");
    return null;
  }
  const byVendor = new Map<string, PublishedCve[]>();
  const byId = new Map<string, Map<string, PublishedCve>>(); // vendor -> CVE id -> the CVE in byVendor's list
  const seen = new Set<string>(); // paths already listed: a repeat is a problem and is not read again
  let total = 0; // bytes of the published files read so far
  for (const e of index.files) {
    if (!isObj(e) || (e.kind !== "vendor" && e.kind !== "vendor-part")) continue;
    const vendor = e.kind === "vendor" ? e.name : e.vendor;
    const label = `${typeof e.kind === "string" ? e.kind : "?"} ${typeof e.name === "string" ? e.name : "?"}`;
    if (typeof vendor !== "string" || !SLUG.test(vendor) || typeof e.path !== "string" || !DATA_PATH.test(e.path)) {
      problems.push(`index entry ${label}: bad vendor or path`);
      continue;
    }
    if (typeof e.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(e.sha256)) {
      problems.push(`index entry ${label}: bad sha256`);
      continue;
    }
    if (seen.has(e.path)) {
      problems.push(`index entry ${label}: path listed more than once`);
      continue;
    }
    seen.add(e.path);
    // A size the index gives stops the read before the fetch; the bytes actually read are checked after it.
    if (typeof e.bytes === "number" && total + e.bytes > maxTotal) {
      problems.push(`${label}: published files pass the total size cap of ${maxTotal} bytes`);
      break;
    }
    const file = await fetchBytes(f, `${PUBLISHED_BASE}${e.path}`, MAX_PUBLISHED_BYTES, deadline);
    if (deadline.aborted) return null;
    if (!file.ok) {
      problems.push(`${label}: ${file.why}`);
      continue;
    }
    total += file.bytes.byteLength;
    if (total > maxTotal) {
      problems.push(`${label}: published files pass the total size cap of ${maxTotal} bytes`);
      break;
    }
    if (createHash("sha256").update(file.bytes).digest("hex") !== e.sha256) {
      problems.push(`${label}: sha256 does not match the index`);
      continue;
    }
    const body = parseJson(file.bytes);
    if (!isObj(body) || body.vendor !== vendor || !Array.isArray(body.cves)) {
      problems.push(`${label}: not a vendor file for its index entry`);
      continue;
    }
    const list = byVendor.get(vendor) ?? [];
    const ids = byId.get(vendor) ?? new Map<string, PublishedCve>();
    byId.set(vendor, ids);
    for (const c of body.cves) {
      if (!isObj(c) || typeof c.id !== "string" || !CVE_ID.test(c.id) || typeof c.state !== "string" || !Array.isArray(c.entries)) {
        problems.push(`${label}: a CVE is malformed`);
        continue;
      }
      const entries = c.entries.filter(
        (x): x is PublishedEntry => isObj(x) && typeof x.product === "string" && Array.isArray(x.rules),
      );
      if (entries.length !== c.entries.length) problems.push(`${label}: ${c.id} has a malformed entry`);
      const cve: PublishedCve = {
        ...c,
        id: c.id,
        state: c.state,
        updated_at: typeof c.updated_at === "string" ? c.updated_at : null,
        entries: entries.map((x) => ({ ...x, rules: x.rules.filter(isObj) as PublishedRule[] })),
      };
      const same = ids.get(cve.id);
      if (same) {
        for (const x of cve.entries) same.entries.push(x); // a spread push throws past ~125k arguments
      } else {
        list.push(cve);
        ids.set(cve.id, cve);
      }
    }
    byVendor.set(vendor, list);
  }
  return { generatedAt: index.generated_at, byVendor };
}

const S = (s: string | null | undefined): string => (s == null || s === "" ? "-" : sanitize(s).replace(/ /g, "_"));
// A fetched date prints only in an ISO-8601 timestamp shape, else as INVALID_DATE.
const D = (s: string | null | undefined): string => (s == null || s === "" ? "-" : ISO_INSTANT.test(s) ? S(s) : INVALID_DATE);
const resultLabel = (r: PairResult): string => (r.result === "not_covered" ? `not_covered:${r.reason}` : r.result);
function pairLine(r: PairResult): string {
  // A point can carry letters from the description ("7.2.0-some-words"): only all-numeric points are printed.
  const pts = r.points.length ? r.points.map((p) => (/^\d+(?:\.\d+)*$/.test(p) ? p : "non-numeric")).join(",") : "-";
  return (
    `${resultLabel(r)} ${S(r.cve)} ${S(r.vendor)}/${S(r.product)} ${pts} src=cvelistV5@${D(r.cnaDate)} published@${D(r.publishedUpdatedAt)}` +
    (r.truncated ? " truncated" : "")
  );
}

const FAILURE_TEXT: Record<FailureClass, string> = {
  flag: "a description names an affected version the CNA data does not cover",
  override: "an override row has no published u2-16:override rule",
  "ack-list": "the ack list is invalid",
  published: "a published file could not be read, its sha256 does not match the index, its path is listed twice, or the files pass the total size cap",
  "cvelist-fetch": `more than ${MAX_FETCH_FAILURES} cvelistV5 records could not be read`,
  "fetch-cap": `more than ${FETCH_CAP} cvelistV5 records to fetch`,
  deadline: "the run passed its deadline; records not read by then are not_covered: fetch",
};

function buildSummary(failures: FailureClass[], results: PairResult[], overrides: OverrideCheck[], warns: Record<string, number>): string {
  const lines = ["## Description-data check (U2.16 step 2)", ""];
  if (failures.length) {
    lines.push("**Failed:**", "");
    for (const f of failures) lines.push(`- \`${f}\`: ${FAILURE_TEXT[f]}`);
  } else lines.push("**Passed.**");
  lines.push("");
  const cols = ["flag", "override", "acked", "clean", "not_covered:no_parser", "not_covered:no_version_in_description", "not_covered:mapping", "not_covered:data_unparsed", "not_covered:fetch", "not_covered:truncated"];
  lines.push(`| vendor | ${cols.join(" | ")} |`, `|${" --- |".repeat(cols.length + 1)}`);
  const vendors = [...new Set(results.map((r) => r.vendor))].sort();
  for (const v of vendors) {
    const counts = cols.map((c) => results.filter((r) => r.vendor === v && resultLabel(r) === c).length);
    lines.push(`| ${S(v)} | ${counts.join(" | ")} |`);
  }
  const ov = (s: OverrideCheck["status"]) => overrides.filter((o) => o.status === s).length;
  lines.push("", `Override rows: ${ov("ok")} ok, ${ov("pending")} pending publish, ${ov("fail")} fail.`);
  lines.push(`Acks: ${warns.void} void (record changed), ${warns.unused} unused.`);
  return lines.join("\n");
}

export async function runDescCheck(deps: RunDeps): Promise<RunResult> {
  const failures: FailureClass[] = [];
  const fail = (c: FailureClass) => {
    if (!failures.includes(c)) failures.push(c);
  };
  const lines: string[] = [];
  const results: PairResult[] = [];
  let overrides: OverrideCheck[] = [];
  const warns = { void: 0, unused: 0 };
  const finish = (): RunResult => ({
    exitCode: failures.length ? 1 : 0,
    lines,
    summary: buildSummary(failures, results, overrides, warns),
    failures,
    results,
    overrides,
  });

  const ackProblems = validateDescAcks(deps.acks);
  for (const p of ackProblems) lines.push(`ack list invalid: ${sanitize(p)}`);
  if (ackProblems.length) fail("ack-list");
  // An invalid list is not used: every pair it would cover shows as a flag.
  const acks = ackProblems.length ? [] : (deps.acks as readonly DescAck[]);

  // One timer for the whole run (unref'd by Node, so it never holds the process open).
  const deadline = AbortSignal.timeout(deps.runDeadlineMs ?? RUN_DEADLINE_MS);
  const problems: string[] = [];
  const pub = await readPublished(deps.fetch, problems, deadline, deps.maxPublishedTotalBytes ?? MAX_PUBLISHED_TOTAL_BYTES);
  for (const p of problems) lines.push(`published file problem: ${sanitize(p)}`);
  if (problems.length) fail("published");
  if (!pub && deadline.aborted) {
    lines.push("run deadline: passed while reading the published files");
    fail("deadline");
  }
  if (!pub || problems.length) return finish();

  const catalogOf = new Map(deps.catalogs.map((c) => [c.vendor.slug, c]));
  // Pairs: parser vendors queue their CVE for a fetch; others are no_parser.
  const toFetch: Array<{ vendor: string; cve: PublishedCve }> = [];
  for (const vendor of [...pub.byVendor.keys()].sort()) {
    const cat = catalogOf.get(vendor);
    if (!cat) continue; // a published vendor with no catalog file has no patterned product
    const patterned = new Set(cat.products.filter(isPatterned).map((p) => p.slug));
    for (const cve of pub.byVendor.get(vendor) ?? []) {
      const products = [...new Set(cve.entries.map((e) => e.product))].filter((p) => patterned.has(p)).sort();
      if (!products.length) continue;
      if (!PARSER_VENDORS.has(vendor)) {
        for (const product of products) {
          results.push({ cve: cve.id, vendor, product, result: "not_covered", reason: "no_parser", points: [], truncated: false, cnaDate: null, publishedUpdatedAt: cve.updated_at });
        }
      } else toFetch.push({ vendor, cve });
    }
  }
  // CVE id -> the indexes of its toFetch entries (one per vendor that publishes it).
  const byId = new Map<string, number[]>();
  toFetch.forEach((t, i) => {
    const idx = byId.get(t.cve.id);
    if (idx) idx.push(i);
    else byId.set(t.cve.id, [i]);
  });
  const ids = [...byId.keys()];
  if (ids.length > FETCH_CAP) {
    lines.push(`fetch cap: ${ids.length} cvelistV5 records to fetch, over ${FETCH_CAP}`);
    fail("fetch-cap");
  } else {
    // Each record is evaluated as soon as it is read; only its PairResults are kept, in toFetch order.
    const slots: Array<PairResult[] | undefined> = toFetch.map(() => undefined);
    const inputOf = (i: number) => {
      const { vendor, cve } = toFetch[i];
      return { vendor, catalog: catalogOf.get(vendor) as CatalogVendor, published: cve, acks };
    };
    // Fills the slots of one CVE id: from the read when it is evaluated without a throw (true), else every pair
    // not_covered: fetch (evaluateRead with no read looks only at the published CVE).
    const settle = (id: string, read: ReadRecord | null): boolean => {
      const idx = byId.get(id) ?? [];
      if (read) {
        try {
          const out = idx.map((i) => evaluateRead(inputOf(i), read));
          idx.forEach((i, k) => {
            slots[i] = out[k];
          });
          return true;
        } catch {
          // any throw on a fetched shape is a fetch failure, never a crash
        }
      }
      for (const i of idx) slots[i] = evaluateRead(inputOf(i), null);
      return false;
    };
    let failed = 0;
    let next = 0;
    let unread = 0; // records the deadline left unread (their slots stay empty until the not-fetched pass)
    const worker = async () => {
      while (next < ids.length && failed <= MAX_FETCH_FAILURES) {
        if (deadline.aborted) {
          unread += ids.length - next;
          next = ids.length;
          break;
        }
        const id = ids[next++];
        const got = await fetchBytes(deps.fetch, cvelistUrl(id), MAX_RECORD_BYTES, deadline, deps.fetchTimeoutMs);
        if (deadline.aborted) {
          unread++; // read or not, no evaluation starts past the deadline
          continue;
        }
        let read: ReadRecord | null = null;
        try {
          const rec = got.ok ? parseJson(got.bytes) : undefined;
          read = rec === undefined ? null : readRecord(rec);
        } catch {
          read = null;
        }
        if (!settle(id, read && read.id === id ? read : null)) failed++;
      }
    };
    await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, ids.length) }, worker));
    for (const id of ids) if (slots[(byId.get(id) ?? [])[0]] === undefined) settle(id, null); // not fetched
    for (const s of slots) for (const r of s ?? []) results.push(r);
    if (failed > MAX_FETCH_FAILURES) fail("cvelist-fetch");
    if (unread) {
      lines.push(`run deadline: ${unread} cvelistV5 records not read`);
      fail("deadline");
    }
  }

  for (const r of results) {
    lines.push(pairLine(r));
    if (r.result === "flag") fail("flag");
    if (r.ack === "void") {
      warns.void++;
      lines.push(`ack void (record changed) ${S(r.cve)} ${S(r.vendor)}/${S(r.product)} src=cvelistV5@${D(r.cnaDate)}`);
    }
  }
  for (const a of acks) {
    if (!results.some((r) => r.cve === a.cve && r.product === a.product && r.ack !== undefined)) {
      warns.unused++;
      lines.push(`ack unused ${S(a.cve)} ${S(a.product)} (${sanitize(a.reason)})`);
    }
  }

  overrides = checkOverrides({
    catalogs: deps.catalogs,
    published: pub.byVendor,
    indexGeneratedAt: pub.generatedAt,
    gitLastChange: deps.gitLastChange,
    now: deps.now(),
  });
  for (const o of overrides) {
    if (o.status === "ok") continue;
    const tail = `${S(o.cve)} ${S(o.vendor)}/${S(o.product)}: ${sanitize(o.reason ?? "")}`;
    if (o.status === "pending") lines.push(`pending publish ${tail}`);
    else {
      lines.push(`override fail ${tail}`);
      fail("override");
    }
  }
  return finish();
}

// ---------- main ----------
const ROOT = fileURLToPath(new URL("../", import.meta.url));

function readCatalogs(): CatalogVendor[] {
  const dir = fileURLToPath(new URL("../catalog/vendors/", import.meta.url));
  return readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => JSON.parse(readFileSync(`${dir}${f}`, "utf8")) as CatalogVendor);
}

function gitLastChange(vendor: string, cveId: string): string | null {
  try {
    const out = execFileSync("git", gitLogArgs(vendor, cveId), { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    return out === "" ? null : out;
  } catch {
    return null;
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  const r = await runDescCheck({
    fetch: (url, init) => fetch(url, init),
    gitLastChange,
    now: () => new Date(),
    catalogs: readCatalogs(),
    acks: DESC_ACKS,
  });
  for (const l of r.lines) console.log(l);
  console.log("");
  console.log(r.summary);
  const sink = process.env.GITHUB_STEP_SUMMARY;
  if (sink) appendFileSync(sink, `${r.summary}\n`);
  process.exitCode = r.exitCode;
}
