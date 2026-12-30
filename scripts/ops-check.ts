// U1.8 ops check, every 4 hours (D-44, D-58 dated line 2026-12-03).
//
// Reads the `ops-status` Edge Function with no credential at all (it is public,
// verify_jwt = false) and exits 1 when any rule fails, so the workflow opens or
// comments on one rolling alert issue and GitHub emails the maintainer. A rule with a valid acknowledgement (ACKS, below) prints WARN and does
// not fail while it is within its ceiling and window, so a run whose only
// problems are acknowledged exits 0. The request was the D-44 keepalive on Free; on Pro it is only the health read.
//
//   SUPABASE_URL=https://<ref>.supabase.co npx tsx ops-check.ts   (ops-check.yml)
//
// The status body is untrusted input: size-limited, parsed, type-checked field by
// field; unknown fields are ignored. Text from the response is never interpreted
// and reaches the log only through sanitize().
//
// ops-status 1.6 (U7.3e, 0030) added the non-ackable custom-login-roles rule with custom_login_roles (non-null integer
// >= 0). 1.6 is live (2026-12-21), so a body omitting it fails on any 1.x: a downgrade cannot hide the rule.
// ops-status 1.5 (U7.10, 0028) added the disk-usage rule (warn at 70%, fail at 85% of the provisioned disk, never
// ackable) with the optional database_bytes and wal_bytes; a server older than 1.5 skips it.
// ops-status 1.4 (U7.4, 0027) added kev-lag, epss-lag, publish-lag, index-stale and the issue backlog rules (four
// two warn-only, three ackable with a ceiling, other-issues never), with eight optional fields; a server older than 1.4
// skips all ten.
// ops-status 1.3 (0024) added the kev-not-pulled-in rule, acked per CVE, with the optional kev_not_pulled_in_over_24h.
// U3.7 added the held-jobs, queue-stale and stuck-running rules with the optional ops-status 1.2 queue fields.
// D2 added the cvelist-data-lag rule with the optional cvelist_data_lag_seconds.
// U2.1 added the unmapped-products and alias-reconcile-stale rules with
// unmapped_over_24h and alias_reconcile_last_ok_at. Later units
// (U3.11, U7.4) each add one row to RULES and, if they need a new snapshot
// field, one field to OpsStatus: optional if an older server may omit it (D2),
// otherwise required, which makes a status without it fail closed as
// status-unparseable (U2.1's two fields).
import { appendFileSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { CLEARING_RULE, type ClearingAck, isSha } from "./clearing-series.ts";

export const MAX_BODY_BYTES = 16 * 1024;
export const MAX_INDEX_BYTES = 1024 * 1024;
export const FETCH_TIMEOUT_MS = 15_000;
// U4.21 (D-50, 2026-12-19): the project-owned data URL and the max lag allowed for proxy index.json
// behind the direct bucket read (covers stacked Supabase max-age=60 + Netlify Edge max-age=60 caches).
export const DATA_PROXY_BASE_URL = "https://edgewatchlist.com/data/";
export const PROXY_MAX_LAG_MS = 180_000;
export const STALE_AFTER_MS = 30 * 60 * 1000;
export const FUTURE_SKEW_MS = 5 * 60 * 1000;
export const CVELIST_MAX_LAG_MS = 2 * 60 * 60 * 1000;
export const CVELIST_MAX_DATA_LAG_S = 2 * 60 * 60; // D-44 dated line 2026-12-09 (D2): data lag, 2 hours
export const ALIAS_RECONCILE_MAX_AGE_MS = 60 * 60 * 1000; // the sweep runs every 15 minutes
// U3.7: the oldest pending job may wait this long. 6 hours, not 2, so a normal queue (a safe-versions backlog behind
// vendor runs) does not trip it. A planned re-normalisation drain (about 10,000 jobs at 50 a minute, 3.5 hours) is
// longer than a job that was already pending when it started can wait, plus that job's own turn after the drain
// (about 2 minutes per safe-versions product), so queue-stale and stuck-running can FAIL during a drain and the
// first release drain; the runbook says what to expect. The other rules still print their own lines.
export const QUEUE_MAX_AGE_MS = 6 * 60 * 60 * 1000;
// U7.4 (D-44 dated line 2026-12-16). Each is measured at generated_at, as cvelist-lag; snapshot-fresh covers its age.
export const KEV_MAX_LAG_MS = 2 * 60 * 60 * 1000; // ingest-kev runs hourly
// ingest-epss runs daily between 14:00 and 17:00 UTC, so a normal gap is at most about 24 hours; a whole missed day
// fails by 21:00 UTC.
export const EPSS_MAX_LAG_MS = 28 * 60 * 60 * 1000;
// D-11's target is 60 minutes at p95; this alerts on the oldest unpublished change, not the p95. Publishing waits for a
// re-normalisation drain, so publish-lag and index-stale can FAIL during one, as queue-stale does.
export const PUBLISH_MAX_LAG_MS = 2 * 60 * 60 * 1000;
export const INDEX_MAX_AGE_MS = 2 * 60 * 60 * 1000; // publish-index runs hourly
// U7.10 (P6 panel 2026-12-16). The primary database is provisioned with an 8 GB disk
// (https://supabase.com/docs/guides/platform/database-size, read 2026-12-16). Decimal GB is under 8 GiB, so the
// percentage reads high: the rule fails early, not late. Supabase grows the disk automatically at 90% (+50%); after
// that this constant must be raised, and until then the rule over-reports.
export const DISK_BYTES = 8_000_000_000;
export const DISK_WARN_RATIO = 0.7;
export const DISK_FAIL_RATIO = 0.85;
export const MAX_EXCERPT = 200;

export interface OpsStatus {
  schema_version: string;
  generated_at: string;
  cvelist_last_ok_at: string | null;
  kev_last_ok_at: string | null;
  epss_last_ok_at: string | null;
  alias_reconcile_last_ok_at: string | null; // last successful ops.alias_reconcile() sweep (U2.1)
  failed_jobs: number;
  function_failures: number;
  unmapped_over_24h: number; // open unmapped_product issues first seen over 24 hours ago (U2.1, D-13)
  // Optional: a 1.0 server omits it. Newest deltaLog entry minus the ingest cursor after the newest ok live run; null = never measured (D2).
  cvelist_data_lag_seconds?: number | null;
  // Optional: a 1.1 server omits them (ops-status 1.2, U3.7, 0022); their rules then print a skip line (queueSkip).
  held_jobs?: number; // pending jobs of a kind the worker has no handler for
  oldest_held_at?: string | null;
  queue_depth?: number; // pending jobs, any kind
  oldest_pending_at?: string | null; // null = no pending job
  stuck_running_jobs?: number; // running jobs whose lease expired more than 1 hour ago
  // Optional: a 1.2 server omits it (ops-status 1.3, 0024). CVE ids of KEV records not pulled in after 24 hours.
  kev_not_pulled_in_over_24h?: string[];
  // Optional on the same terms: how many such issues carry a cve_id that is not a CVE id (the list leaves them out).
  kev_not_pulled_in_bad_ids?: number;
  // Optional: a 1.3 server omits them (ops-status 1.4, U7.4, 0027).
  oldest_unpublished_at?: string | null; // oldest unstamped publish_log change that a vendor file will carry; null = none
  index_last_at?: string | null; // newest recorded index.json; null = none
  // Open ingest issues of each kind first seen over 24 hours ago (invalid_record without the no-catalog-vendor
  // not-pulled-in text).
  unparsed_version_over_24h?: number;
  vendor_near_miss_over_24h?: number;
  invalid_record_over_24h?: number;
  invalid_signal_over_24h?: number;
  record_fetch_failed_over_24h?: number;
  other_issues_over_24h?: number; // any kind refresh_status does not name
  // Optional: a 1.4 server omits them (ops-status 1.5, U7.10, 0028). null = not measured.
  database_bytes?: number | null; // the sum of pg_database_size over every database
  wal_bytes?: number | null; // the sum of pg_ls_waldir() sizes
  // ops-status 1.6 (U7.3e, 0030); non-null integer >= 0. Omitted, the custom-login-roles rule fails as not reported.
  custom_login_roles?: number; // pg_roles with rolcanlogin outside ops.allowed_login_roles()
}
export type ParseResult = { ok: true; status: OpsStatus } | { ok: false; problems: string[] };
export interface Rule {
  id: string;
  check: (s: OpsStatus, now: Date) => string | null;
  // A reason when the rule does not apply to this server (it predates the field); the rule then prints a NOTE skip
  // line instead of running.
  skip?: (s: OpsStatus) => string | null;
  // The CVE ids a failing rule names, for a rule acked per CVE (PER_CVE_ACKABLE); see classify().
  cves?: (s: OpsStatus) => readonly string[] | undefined;
  // For a rule acked per CVE: a failure that names no CVE, so no ack covers it.
  unackable?: (s: OpsStatus) => string | null;
  // True when this failing check is only a warning: classify() prints it as WARN, never FAIL, and no ack applies.
  warnOnly?: (s: OpsStatus) => boolean;
}
// Ends every warn-only line, so a reader tells a to-do warning from an acknowledged failure (classify() counts them
// apart in `todo`).
export const TODO_SUFFIX = " (to-do; does not fail the run)";
export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;
export type FetchResult = { ok: true; body: string } | { ok: false; reason: string };
export interface RunDeps {
  supabaseUrl: string | undefined;
  dataProxyUrl?: string; // U4.21 (D-50): when set (buildDeps sets DATA_PROXY_BASE_URL), check proxy index.json against direct
  fetch: FetchLike;
  now: () => Date;
  log: (line: string) => void;
  timeoutMs?: number;
  acks?: readonly unknown[]; // default none; main passes ACKS
  summary?: (markdown: string) => void; // $GITHUB_STEP_SUMMARY sink; default none
  failRules?: (ids: string[]) => void; // $OPS_CHECK_FAIL_RULES_FILE sink (U7.12); default none
  vendors?: readonly unknown[]; // parsed catalog/vendors/*.json for the train warnings; default none
  vendorsError?: string; // why the catalog could not be read; becomes one WARN, the status rules still run
}

// U3.11 (D-67): a train row older than 9 months, or ending within the next 60 days, is a WARN. A passed date needs no
// edit (it reads as end of life), so it does not warn. It never fails the check.
export const TRAIN_MAX_AGE_MONTHS = 9;
export const TRAIN_EOL_SOON_DAYS = 60;

export function trainWarnings(vendors: readonly unknown[], now: Date): string[] {
  const day = (d: Date) => d.toISOString().slice(0, 10);
  // Clamp the day so month-end does not roll over (2026-11-30 minus 9 months is 2026-02-28, not 03-02).
  const oldest = new Date(now);
  const dom = oldest.getUTCDate();
  oldest.setUTCDate(1);
  oldest.setUTCMonth(oldest.getUTCMonth() - TRAIN_MAX_AGE_MONTHS);
  oldest.setUTCDate(Math.min(dom, new Date(Date.UTC(oldest.getUTCFullYear(), oldest.getUTCMonth() + 1, 0)).getUTCDate()));
  const staleBefore = day(oldest);
  const today = day(now);
  const soon = day(new Date(now.getTime() + TRAIN_EOL_SOON_DAYS * 86_400_000));
  // Shape and calendar: 2026-99-99 and 2026-02-30 are not dates (the catalog lint rejects them too).
  const isDate = (v: unknown): v is string => {
    if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
    const d = new Date(`${v}T00:00:00Z`);
    return !Number.isNaN(d.getTime()) && day(d) === v;
  };
  const out: string[] = [];
  for (const v of vendors) {
    const products = (v as { products?: unknown } | null)?.products;
    if (!Array.isArray(products)) continue;
    for (const p of products) {
      const trains = (p as { trains?: unknown } | null)?.trains;
      if (!Array.isArray(trains)) continue;
      const rawSlug = (p as { slug?: unknown }).slug;
      const slug = sanitize(typeof rawSlug === "string" ? rawSlug : "?", 80);
      for (const t of trains) {
        if (t === null || typeof t !== "object") continue;
        const r = t as Record<string, unknown>;
        const who = `${slug} train ${sanitize(typeof r.train === "string" ? r.train : "?", 40)}`;
        if (isDate(r.as_of) && r.as_of < staleBefore) {
          out.push(`train-stale: ${who}: as_of ${r.as_of} is over ${TRAIN_MAX_AGE_MONTHS} months old`);
        }
        if (r.status !== "end_of_life" && isDate(r.eol_date) && r.eol_date >= today && r.eol_date <= soon) {
          out.push(`train-eol-soon: ${who}: eol_date ${r.eol_date} is within ${TRAIN_EOL_SOON_DAYS} days`);
        }
      }
    }
  }
  return out;
}

// Without `onError`, the first bad file throws. With it, each bad file is reported and the others still load.
export function loadVendors(dir: string, onError?: (message: string) => void): unknown[] {
  const out: unknown[] = [];
  for (const f of readdirSync(dir)
    .filter((n) => n.endsWith(".json"))
    .sort()) {
    try {
      out.push(JSON.parse(readFileSync(join(dir, f), "utf8")) as unknown);
    } catch (e) {
      const message = `${f}: ${e instanceof Error ? e.message : String(e)}`;
      if (!onError) throw new Error(message);
      onError(message);
    }
  }
  return out;
}

const ms = (s: string) => Date.parse(s);

// The U3.7 queue fields come with ops-status 1.2. A server older than that (the check runs from main before the
// ops-status deploy) omits them: skip the rule. From 1.2 a missing field fails the rule as "not reported".
const fieldSkip = (k: keyof OpsStatus, minor: number) => (s: OpsStatus) =>
  s[k] === undefined && Number(s.schema_version.split(".")[1]) < minor
    ? `skipped: ops-status ${s.schema_version} does not serve ${k} (1.${minor} does)`
    : null;
const queueSkip = (k: keyof OpsStatus) => fieldSkip(k, 2);
// kev-lag and epss-lag read fields every server serves, but they arrive with ops-status 1.4 (U7.4): an older server
// skips them as it skips the other 1.4 rules, so a check deployed before ops-status 1.4 changes no outcome.
const versionSkip = (minor: number) => (s: OpsStatus) =>
  Number(s.schema_version.split(".")[1]) < minor ? `skipped: ops-status ${s.schema_version} predates this rule (1.${minor} adds it)` : null;

// U7.4: how old `at` was at the snapshot's generated_at; a time more than FUTURE_SKEW_MS ahead of it fails.
function tooOld(what: string, s: OpsStatus, at: string, max: number, unit: "min" | "hours"): string | null {
  const age = ms(s.generated_at) - ms(at);
  if (-age > FUTURE_SKEW_MS) return `${what} is in the future`;
  if (age <= max) return null;
  return unit === "min" ? `${what} is ${Math.round(age / 60000)} min old` : `${what} is ${Math.round(age / 3600000)} hours old`;
}

type IssueField =
  | "unparsed_version_over_24h"
  | "vendor_near_miss_over_24h"
  | "invalid_record_over_24h"
  | "invalid_signal_over_24h"
  | "record_fetch_failed_over_24h";
// U7.4: open issues of one kind first seen over 24 hours ago. Any fails; ACKABLE takes a ceiling, so growth is a new
// failure. With `warn`, a count prints WARN and never fails: only for a kind whose item is still shown to the user
// (review r2), so the standing count is the maintainer's to-do list (docs/ops/unmapped-report.md). A count the server
// does not report still fails.
const issueRule = (id: string, field: IssueField, kind: string, warn = false): Rule => ({
  id,
  skip: fieldSkip(field, 4),
  ...(warn ? { warnOnly: (s: OpsStatus) => s[field] !== undefined } : {}),
  check: (s) => {
    const n = s[field];
    if (n === undefined) return `${kind} issue count not reported`;
    return n > 0 ? `${n} open ${kind} issue${n === 1 ? "" : "s"} older than 24 hours` : null;
  },
});

// ops-status 1.3 lists at most this many CVE ids (0024); a list this long may be cut, so the rule fails on it.
export const KEV_NOT_PULLED_IN_MAX = 400;
export const CVE_ID = /^CVE-\d{4}-\d{4,}$/;
// A line names at most this many CVE ids, then "and N more", so it stays under the log line limit.
const MAX_IDS_IN_LINE = 20;
const idList = (ids: readonly string[]) =>
  ids.length > MAX_IDS_IN_LINE
    ? `${ids.slice(0, MAX_IDS_IN_LINE).join(", ")} and ${ids.length - MAX_IDS_IN_LINE} more`
    : ids.join(", ");
const records = (n: number) => `${n} KEV record${n === 1 ? "" : "s"}`;
// Not-pulled-in issues whose cve_id is not a CVE id: the list leaves them out, so they fail the rule and no ack covers
// them (rule 2: never fail silently).
function kevBadIds(s: OpsStatus): string | null {
  const n = s.kev_not_pulled_in_bad_ids;
  if (n === undefined) return "count of not-pulled-in issues with no CVE id not reported";
  if (n === 0) return null;
  return n === 1
    ? "1 not-pulled-in issue over 24 hours names no well-formed CVE id"
    : `${n} not-pulled-in issues over 24 hours name no well-formed CVE id`;
}

export const RULES: Rule[] = [
  {
    id: "snapshot-fresh",
    check: (s, now) => {
      const age = now.getTime() - ms(s.generated_at);
      if (age > STALE_AFTER_MS) return `snapshot is ${Math.round(age / 60000)} min old`;
      if (-age > FUTURE_SKEW_MS) return "snapshot is in the future";
      return null;
    },
  },
  {
    id: "cvelist-lag",
    // Measured at the snapshot's generated_at, when last_ok_at was read; snapshot-fresh covers its age.
    // So the effective ceiling is CVELIST_MAX_LAG_MS plus up to STALE_AFTER_MS of snapshot age (2 h 30 min).
    check: (s) => {
      if (s.cvelist_last_ok_at === null) return "cvelist never ingested";
      const lag = ms(s.generated_at) - ms(s.cvelist_last_ok_at);
      if (-lag > FUTURE_SKEW_MS) return "cvelist last_ok_at is in the future";
      return lag > CVELIST_MAX_LAG_MS ? `cvelist ${Math.round(lag / 60000)} min behind` : null;
    },
  },
  {
    id: "cvelist-data-lag",
    check: (s) => {
      const lag = s.cvelist_data_lag_seconds;
      if (lag === undefined) return "data lag not reported";
      if (lag === null) return "data lag never measured or unreadable";
      return lag > CVELIST_MAX_DATA_LAG_S ? `${Math.round(lag / 60)} min behind the newest deltaLog entry` : null;
    },
  },
  { id: "failed-jobs", check: (s) => (s.failed_jobs > 0 ? `${s.failed_jobs} failed jobs` : null) },
  { id: "function-failures", check: (s) => (s.function_failures > 0 ? `${s.function_failures} function failures` : null) },
  {
    id: "unmapped-products",
    check: (s) => (s.unmapped_over_24h > 0 ? `${s.unmapped_over_24h} open unmapped_product issues older than 24 hours` : null),
  },
  {
    id: "alias-reconcile-stale",
    check: (s, now) => {
      if (s.alias_reconcile_last_ok_at === null) return "alias reconcile sweep never succeeded";
      const age = now.getTime() - ms(s.alias_reconcile_last_ok_at);
      if (-age > FUTURE_SKEW_MS) return "alias reconcile last_ok_at is in the future";
      return age > ALIAS_RECONCILE_MAX_AGE_MS ? `alias reconcile last succeeded ${Math.round(age / 60000)} min ago` : null;
    },
  },
  // A guard: jobs_kind_check allows only kinds the worker handles, so this reads 0 until a kind is added without a
  // handler. A rolled-back worker is seen by queue-stale (docs/ops/publish-release.md), not by this rule.
  {
    id: "held-jobs",
    skip: queueSkip("held_jobs"),
    check: (s) => {
      if (s.held_jobs === undefined) return "held jobs not reported";
      return s.held_jobs > 0 ? `${s.held_jobs} pending jobs of a kind the worker has no handler for` : null;
    },
  },
  {
    id: "queue-stale",
    skip: queueSkip("oldest_pending_at"),
    // Measured at the snapshot's generated_at, as cvelist-lag; snapshot-fresh covers its age.
    check: (s) => {
      if (s.oldest_pending_at === undefined) return "oldest pending job not reported";
      if (s.oldest_pending_at === null) return null;
      const age = ms(s.generated_at) - ms(s.oldest_pending_at);
      return age > QUEUE_MAX_AGE_MS ? `oldest pending job is ${Math.round(age / 60000)} min old` : null;
    },
  },
  {
    id: "stuck-running",
    skip: queueSkip("stuck_running_jobs"),
    check: (s) => {
      if (s.stuck_running_jobs === undefined) return "stuck running jobs not reported";
      return s.stuck_running_jobs > 0 ? `${s.stuck_running_jobs} running jobs whose lease expired over 1 hour ago` : null;
    },
  },
  // KEV records whose CNA data names no catalog vendor and that no attribution row pulls in, still open after 24
  // hours (D-13, D-47 dated lines 2026-12-14). Acked per CVE (PER_CVE_ACKABLE), so a new one is a new failure.
  {
    id: "kev-not-pulled-in",
    skip: fieldSkip("kev_not_pulled_in_over_24h", 3),
    cves: (s) => s.kev_not_pulled_in_over_24h,
    unackable: kevBadIds,
    check: (s) => {
      const ids = s.kev_not_pulled_in_over_24h;
      if (ids === undefined) return "KEV records not pulled in not reported";
      const parts: string[] = [];
      const bad = kevBadIds(s);
      if (bad !== null) parts.push(bad);
      if (ids.length > 0) parts.push(`${records(ids.length)} not pulled in over 24 hours: ${idList(ids)}`);
      return parts.length ? parts.join("; ") : null;
    },
  },
  // U7.4 (D-44, D-11 dated lines 2026-12-16). The lag rules are liveness rules: never ackable.
  {
    id: "kev-lag",
    skip: versionSkip(4),
    check: (s) => (s.kev_last_ok_at === null ? "KEV never ingested" : tooOld("KEV last ingest", s, s.kev_last_ok_at, KEV_MAX_LAG_MS, "min")),
  },
  {
    id: "epss-lag",
    skip: versionSkip(4),
    check: (s) =>
      s.epss_last_ok_at === null ? "EPSS never ingested" : tooOld("EPSS last ingest", s, s.epss_last_ok_at, EPSS_MAX_LAG_MS, "hours"),
  },
  {
    id: "publish-lag",
    skip: fieldSkip("oldest_unpublished_at", 4),
    check: (s) => {
      if (s.oldest_unpublished_at === undefined) return "oldest unpublished change not reported";
      if (s.oldest_unpublished_at === null) return null;
      return tooOld("oldest unpublished change", s, s.oldest_unpublished_at, PUBLISH_MAX_LAG_MS, "min");
    },
  },
  {
    id: "index-stale",
    skip: fieldSkip("index_last_at", 4),
    check: (s) => {
      if (s.index_last_at === undefined) return "newest index not reported";
      if (s.index_last_at === null) return "no index published";
      return tooOld("newest index", s, s.index_last_at, INDEX_MAX_AGE_MS, "min");
    },
  },
  // Warn-only: an unparsed entry is already unverified; an invalid signal leaves the CVE shown without that signal.
  // A near miss is an entry in no vendor file and an invalid record was not stored: records the user does not see,
  // so those two FAIL, ackable with a ceiling (review r2), and a new one is a new failure.
  issueRule("unparsed-versions", "unparsed_version_over_24h", "unparsed_version", true),
  issueRule("vendor-near-misses", "vendor_near_miss_over_24h", "vendor_near_miss"),
  issueRule("invalid-records", "invalid_record_over_24h", "invalid_record"),
  issueRule("invalid-signals", "invalid_signal_over_24h", "invalid_signal", true),
  // Resolved by a pull-in; 0027 leaves out a CVE with a later fetch outcome (stored or invalid) or that is stored in scope. FAIL, ackable.
  issueRule("record-fetch-failures", "record_fetch_failed_over_24h", "record_fetch_failed"),
  // A kind ops.refresh_status() does not name: it is behind the schema, or the kind is override_no_effect (0032),
  // left unnamed on purpose and resolved when the row takes effect or is removed. Never ackable.
  {
    id: "other-issues",
    skip: fieldSkip("other_issues_over_24h", 4),
    check: (s) => {
      const n = s.other_issues_over_24h;
      if (n === undefined) return "count of issues of other kinds not reported";
      if (n === 0) return null;
      return `${n} open issue${n === 1 ? "" : "s"} of another kind older than 24 hours; ops.refresh_status() does not name the kind (for override_no_effect see "Override rows with no effect" in docs/ops/unmapped-report.md)`;
    },
  },
  // U7.10: database plus WAL against the provisioned disk. Other system files are not counted. Warns from 70%, fails
  // from 85%. Never ackable: a disk that fills stops the project (2026-12-15).
  {
    id: "disk-usage",
    skip: fieldSkip("database_bytes", 5),
    warnOnly: (s) =>
      typeof s.database_bytes === "number" &&
      typeof s.wal_bytes === "number" &&
      s.database_bytes + s.wal_bytes < DISK_FAIL_RATIO * DISK_BYTES,
    check: (s) => {
      const { database_bytes: db, wal_bytes: wal } = s;
      if (db === undefined || wal === undefined) return "disk use not reported";
      if (db === null || wal === null) return "disk use not measured";
      const used = db + wal;
      if (used < DISK_WARN_RATIO * DISK_BYTES) return null;
      const gb = (n: number) => (n / 1e9).toFixed(2);
      // Floored, so a WARN never prints the 85.0% that fails (review r1).
      const pct = (Math.floor((used / DISK_BYTES) * 1000) / 10).toFixed(1);
      return `disk use ${pct}% of the ${DISK_BYTES / 1e9} GB provisioned disk (database ${gb(db)} GB, WAL ${gb(wal)} GB; other system files not counted)`;
    },
  },
  // U7.3e (D-58 panel 2026-12-20): LOGIN roles outside ops.allowed_login_roles(). Never ackable.
  // Never skipped: a body of any 1.x version that omits the count fails as not reported, so a downgrade fails too.
  {
    id: "custom-login-roles",
    check: (s) => {
      const n = s.custom_login_roles;
      if (n === undefined) return "custom login role count not reported";
      return n > 0 ? `${n} login role${n === 1 ? "" : "s"} outside the Supabase-managed set` : null;
    },
  },
];

export function statusUrl(u: string | undefined): string {
  const t = (u ?? "").trim();
  const p = new URL(t);
  if (p.protocol !== "https:") throw new Error("SUPABASE_URL must be https");
  return `${p.origin}/functions/v1/ops-status`;
}

export function directIndexUrl(u: string): string {
  const p = new URL(u.trim());
  if (p.protocol !== "https:") throw new Error("SUPABASE_URL must be https");
  return `${p.origin}/storage/v1/object/public/published/v1/index.json`;
}

export function proxyIndexUrl(base: string): string {
  const t = base.trim();
  const p = new URL(t);
  if (p.protocol !== "https:" || !t.endsWith("/")) throw new Error("dataProxyUrl must be https and end with /");
  return `${t}v1/index.json`;
}

type IndexMeta = { ok: true; seq: number; generated_at: string } | { ok: false; reason: string };

async function readBodyCapped(res: Response, maxBytes: number): Promise<FetchResult> {
  if (!res.body) return { ok: true, body: "" };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "body too large" };
      }
      chunks.push(value);
    }
  } catch (e) {
    await reader.cancel().catch(() => {});
    return { ok: false, reason: sanitize(e instanceof Error ? e.message : String(e)) };
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return { ok: true, body: new TextDecoder("utf-8").decode(out) };
}

async function fetchIndexMeta(url: string, f: FetchLike, timeoutMs: number): Promise<IndexMeta> {
  try {
    const res = await f(url, {
      method: "GET",
      redirect: "error",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, reason: `HTTP ${res.status}` };
    }
    const read = await readBodyCapped(res, MAX_INDEX_BYTES);
    if (!read.ok) return read;
    let parsed: unknown;
    try {
      parsed = JSON.parse(read.body);
    } catch {
      return { ok: false, reason: "not JSON" };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { ok: false, reason: "not an object" };
    const o = parsed as Record<string, unknown>;
    if (typeof o.seq !== "number" || !Number.isSafeInteger(o.seq) || o.seq < 0) return { ok: false, reason: "bad or missing seq" };
    if (typeof o.generated_at !== "string" || !TS.test(o.generated_at) || Number.isNaN(Date.parse(o.generated_at))) {
      return { ok: false, reason: "bad or missing generated_at" };
    }
    return { ok: true, seq: o.seq, generated_at: o.generated_at };
  } catch (e) {
    return { ok: false, reason: sanitize(e instanceof Error ? e.message : String(e)) };
  }
}

export async function checkDataProxy(d: RunDeps): Promise<string | null> {
  if (d.dataProxyUrl === undefined) return null;
  let pUrl: string;
  let dUrl: string;
  try {
    pUrl = proxyIndexUrl(d.dataProxyUrl);
    dUrl = directIndexUrl(d.supabaseUrl ?? "");
  } catch (e) {
    return `data-proxy: ${sanitize(e instanceof Error ? e.message : String(e))}`;
  }
  const timeoutMs = d.timeoutMs ?? FETCH_TIMEOUT_MS;
  const [proxy, direct] = await Promise.all([fetchIndexMeta(pUrl, d.fetch, timeoutMs), fetchIndexMeta(dUrl, d.fetch, timeoutMs)]);
  if (!proxy.ok) return `data-proxy: proxy index.json failed (${proxy.reason})`;
  if (!direct.ok) return `data-proxy: direct index.json failed (${direct.reason})`;
  if (proxy.seq < direct.seq) {
    const ageMs = d.now().getTime() - Date.parse(direct.generated_at);
    if (-ageMs > FUTURE_SKEW_MS) return "data-proxy: direct index.json generated_at is in the future";
    if (ageMs > PROXY_MAX_LAG_MS) {
      return `data-proxy: proxy seq ${proxy.seq} is behind direct seq ${direct.seq} (direct generated ${Math.round(ageMs / 1000)} s ago, past ${PROXY_MAX_LAG_MS / 1000} s window)`;
    }
  }
  return null;
}

export function sanitize(text: string, max: number = MAX_EXCERPT): string {
  let out = "";
  for (const ch of text) {
    const c = ch.codePointAt(0) ?? 0;
    out += c < 0x20 || (c >= 0x7f && c <= 0x9f) ? " " : ch;
  }
  // The Actions runner runs "##[name]" as a command anywhere in a line, not only at its start as with "::name::".
  return out.replaceAll("##[", "# #[").slice(0, max);
}

export async function fetchStatus(url: string, f: FetchLike, timeoutMs: number = FETCH_TIMEOUT_MS): Promise<FetchResult> {
  try {
    const res = await f(url, { method: "GET", redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, reason: `HTTP ${res.status}` };
    }
    return await readBodyCapped(res, MAX_BODY_BYTES);
  } catch (e) {
    return { ok: false, reason: sanitize(e instanceof Error ? e.message : String(e)) };
  }
}

const TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
export function parseStatus(body: string): ParseResult {
  let j: unknown;
  try {
    j = JSON.parse(body);
  } catch {
    return { ok: false, problems: ["not JSON"] };
  }
  if (!j || typeof j !== "object" || Array.isArray(j)) return { ok: false, problems: ["not an object"] };
  const o = j as Record<string, unknown>;
  const p: string[] = [];
  if (typeof o.schema_version !== "string" || !/^1\.\d+$/.test(o.schema_version)) p.push("schema_version");
  const ts = (k: string, nullable: boolean) => {
    const v = o[k];
    if (v === null && nullable) return;
    if (typeof v !== "string" || !TS.test(v) || Number.isNaN(Date.parse(v))) p.push(k);
  };
  ts("generated_at", false);
  for (const k of ["cvelist_last_ok_at", "kev_last_ok_at", "epss_last_ok_at", "alias_reconcile_last_ok_at"]) ts(k, true);
  for (const k of ["failed_jobs", "function_failures", "unmapped_over_24h"]) {
    const v = o[k];
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) p.push(k);
  }
  const dl = o.cvelist_data_lag_seconds;
  if (dl !== undefined && dl !== null && (typeof dl !== "number" || !Number.isSafeInteger(dl) || dl < 0)) {
    p.push("cvelist_data_lag_seconds");
  }
  // U3.7 queue fields: optional (a 1.1 server omits them), but present ones must be well formed. The 1.3 list joins
  // them below.
  const queue: Record<string, unknown> = {};
  for (const k of ["held_jobs", "queue_depth", "stuck_running_jobs"]) {
    const v = o[k];
    if (v === undefined) continue;
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) p.push(k);
    else queue[k] = v;
  }
  for (const k of ["oldest_held_at", "oldest_pending_at"]) {
    const v = o[k];
    if (v === undefined) continue;
    if (v !== null && (typeof v !== "string" || !TS.test(v) || Number.isNaN(Date.parse(v)))) p.push(k);
    else queue[k] = v;
  }
  // ops-status 1.3: optional (a 1.2 server omits it); present, it must be a list of CVE ids.
  const kev = o.kev_not_pulled_in_over_24h;
  if (kev !== undefined) {
    if (!Array.isArray(kev) || !kev.every((x) => typeof x === "string" && CVE_ID.test(x))) p.push("kev_not_pulled_in_over_24h");
    else queue.kev_not_pulled_in_over_24h = kev;
  }
  const bad = o.kev_not_pulled_in_bad_ids;
  if (bad !== undefined) {
    if (typeof bad !== "number" || !Number.isSafeInteger(bad) || bad < 0) p.push("kev_not_pulled_in_bad_ids");
    else queue.kev_not_pulled_in_bad_ids = bad;
  }
  // ops-status 1.4 (U7.4): optional (a 1.3 server omits them); present ones must be well formed.
  for (const k of [
    "unparsed_version_over_24h",
    "vendor_near_miss_over_24h",
    "invalid_record_over_24h",
    "invalid_signal_over_24h",
    "record_fetch_failed_over_24h",
    "other_issues_over_24h",
  ]) {
    const v = o[k];
    if (v === undefined) continue;
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) p.push(k);
    else queue[k] = v;
  }
  for (const k of ["oldest_unpublished_at", "index_last_at"]) {
    const v = o[k];
    if (v === undefined) continue;
    if (v !== null && (typeof v !== "string" || !TS.test(v) || Number.isNaN(Date.parse(v)))) p.push(k);
    else queue[k] = v;
  }
  // ops-status 1.5 (U7.10): optional (a 1.4 server omits them); present, an integer or null.
  for (const k of ["database_bytes", "wal_bytes"]) {
    const v = o[k];
    if (v === undefined) continue;
    if (v !== null && (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0)) p.push(k);
    else queue[k] = v;
  }
  // ops-status 1.6 (U7.3e): omitted, the rule fails as not reported; present, must be a non-null safe integer >= 0.
  const clr = o.custom_login_roles;
  if (clr !== undefined) {
    if (typeof clr !== "number" || !Number.isSafeInteger(clr) || clr < 0) p.push("custom_login_roles");
    else queue.custom_login_roles = clr;
  }
  if (p.length) return { ok: false, problems: p.map((k) => `bad or missing ${k}`) };
  const {
    schema_version,
    generated_at,
    cvelist_last_ok_at,
    kev_last_ok_at,
    epss_last_ok_at,
    alias_reconcile_last_ok_at,
    failed_jobs,
    function_failures,
    unmapped_over_24h,
  } = o as unknown as OpsStatus;
  return {
    ok: true,
    status: {
      schema_version,
      generated_at,
      cvelist_last_ok_at,
      kev_last_ok_at,
      epss_last_ok_at,
      alias_reconcile_last_ok_at,
      failed_jobs,
      function_failures,
      unmapped_over_24h,
      ...(dl === undefined ? {} : { cvelist_data_lag_seconds: dl as number | null }),
      ...queue,
    },
  };
}

export function evaluate(s: OpsStatus, now: Date, rules: Rule[] = RULES): string[] {
  const out: string[] = [];
  for (const r of rules) {
    if (r.skip?.(s)) continue;
    const m = r.check(s, now);
    if (m !== null) out.push(`${r.id}: ${m}`);
  }
  return out;
}

// ---- Acknowledged standing failures (D-44 dated line 2026-12-09, D2b) ----
// A rule on ACKABLE with a numeric metric may be acknowledged so that a red run means
// something new. An ack has a ceiling, a reason and an expiry at most ACK_MAX_DAYS after
// `since` (UTC dates, `until` inclusive). While the metric is at or below the ceiling the
// rule prints WARN and does not fail; above it, after `until`, before `since`, or when the
// list is invalid, it fails as before. Liveness, status, config and job rules are never ackable.
export interface Ack {
  rule: string;
  ceiling: number;
  since: string;
  until: string;
  reason: string;
}
// A rule on PER_CVE_ACKABLE names CVE ids; an ack covers one of them and has no ceiling. The rule fails while any
// listed CVE has no ack within its window, and names only those.
export interface CveAck {
  rule: string;
  cve: string;
  since: string;
  until: string;
  reason: string;
}
export const PER_CVE_ACKABLE: ReadonlySet<string> = new Set(["kev-not-pulled-in"]);
export const ACK_MAX_DAYS = 14;
export const ACK_MAX_REASON = 200;
// The metric may be missing or null (cvelist_data_lag_seconds); isWithin() then fails closed.
export const ACKABLE: Record<string, (s: OpsStatus) => number | null | undefined> = {
  "unmapped-products": (s) => s.unmapped_over_24h,
  "cvelist-data-lag": (s) => s.cvelist_data_lag_seconds,
  // U7.4. The lag rules and other-issues are never ackable; the warn-only issue rules never fail, so need no ack.
  "vendor-near-misses": (s) => s.vendor_near_miss_over_24h,
  "invalid-records": (s) => s.invalid_record_over_24h,
  "record-fetch-failures": (s) => s.record_fetch_failed_over_24h,
};
// unmapped_over_24h read from the open issues with Supabase execute_sql on 2026-12-26 at 05:45Z: 52.
// The ceiling is that count, not rounded up (alert-masking panel): growth is a new failure.
// invalid-records: read the same way on 2026-12-26, the count of open issues of that kind first seen over 24 hours ago
// (without the no-catalog-vendor not-pulled-in text), as ops.refresh_status() counts them: 1.
// Ceilings are re-read at merge.
// clearing-moves: a ClearingAck, no ceiling, read by clearing-run.ts; docs/ops/clearing-moves.md says how to write one.
export const ACKS: (Ack | ClearingAck)[] = [
  {
    rule: "unmapped-products",
    ceiling: 52,
    since: "2026-12-26",
    until: "2027-01-09",
    reason: "19 strings held by the alias panel, and UniFi Mobile Routers (6 CVEs), not reviewed yet (D-48)",
  },
  { rule: "invalid-records", ceiling: 1, since: "2026-12-26", until: "2027-01-09", reason: "CVE-2026-5667: Mitsubishi air conditioners, 2480 entries, over the 1000 cap; no catalog vendor" },
  {
    rule: "clearing-moves",
    baseline: "0742241dc5db1f563b7e5e5ba52b0abeba4858050974d882c50359b79e8df4d3",
    moves_hash: "6dfc68a716ccc87ce53e92cf3d1dc5315f43199e9fc17afb2c6e1dcf5ef6c79b",
    since: "2026-12-25",
    until: "2027-01-05",
    reason: "first version patterns for SonicOS (#381, 36 CVEs) and Meraki MX (#375, 17 CVEs)",
  },
  {
    rule: "clearing-moves",
    baseline: "6cd99c34fbad208dfdf17f8a6dd0c106ca4f405c87d80d601837adb24beb471e",
    moves_hash: "bca2d3dd5d30641ad1cba3ed20ca540bb59d35d9394674960e3590a121e83541",
    since: "2026-12-30",
    until: "2027-01-06",
    reason: "version patterns (#389, #394, #399, #401, #403), airmax-m hint (#389), watchguard-ap 3.4 safe-version (#401) — 370 moves across 52 products",
  },
];

const DAY_MS = 24 * 60 * 60 * 1000;
function dayMs(s: unknown): number | null {
  if (typeof s !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  const t = Date.parse(`${s}T00:00:00.000Z`);
  return Number.isNaN(t) || new Date(t).toISOString().slice(0, 10) !== s ? null : t;
}

export function validateAcks(acks: readonly unknown[]): string[] {
  const problems: string[] = [];
  const seen = new Set<string>();
  acks.forEach((a, i) => {
    if (!a || typeof a !== "object" || Array.isArray(a)) {
      problems.push(`ack ${i} is not an object`);
      return;
    }
    const o = a as Record<string, unknown>;
    const name = `ack ${i} (${sanitize(typeof o.rule === "string" ? o.rule : String(o.rule), 40)})`;
    if (typeof o.rule === "string" && PER_CVE_ACKABLE.has(o.rule)) {
      if (typeof o.cve !== "string" || !CVE_ID.test(o.cve)) problems.push(`${name}: bad cve`);
      else if (seen.has(`${o.rule} ${o.cve}`)) problems.push(`${name}: duplicate cve`);
      else seen.add(`${o.rule} ${o.cve}`);
      if (o.ceiling !== undefined) problems.push(`${name}: a per-CVE ack has no ceiling`);
    } else if (o.rule === CLEARING_RULE) {
      // U7.3g: names the baseline and the hash of one approved move list (ClearingAck).
      const list = `${o.rule} ${o.baseline} ${o.moves_hash}`;
      if (!isSha(o.baseline)) problems.push(`${name}: bad baseline`);
      if (!isSha(o.moves_hash)) problems.push(`${name}: bad moves_hash`);
      if (seen.has(list)) problems.push(`${name}: duplicate move list`);
      seen.add(list);
      if (o.ceiling !== undefined) problems.push(`${name}: a clearing-moves ack has no ceiling`);
      if (o.cve !== undefined) problems.push(`${name}: cve is only for a per-CVE rule`);
    } else {
      if (typeof o.rule !== "string" || !Object.hasOwn(ACKABLE, o.rule)) problems.push(`${name}: rule is not ackable`);
      else if (seen.has(o.rule)) problems.push(`${name}: duplicate rule`);
      else seen.add(o.rule);
      if (typeof o.ceiling !== "number" || !Number.isSafeInteger(o.ceiling) || o.ceiling < 0) problems.push(`${name}: bad ceiling`);
      if (o.cve !== undefined) problems.push(`${name}: cve is only for a per-CVE rule`);
    }
    const since = dayMs(o.since);
    const until = dayMs(o.until);
    if (since === null) problems.push(`${name}: bad since`);
    if (until === null) problems.push(`${name}: bad until`);
    if (since !== null && until !== null) {
      if (until < since) problems.push(`${name}: until is before since`);
      else if ((until - since) / DAY_MS > ACK_MAX_DAYS) problems.push(`${name}: until is over ${ACK_MAX_DAYS} days after since`);
    }
    // Blank is judged after sanitising: control characters become spaces in the log.
    if (typeof o.reason !== "string" || sanitize(o.reason, ACK_MAX_REASON + 1).trim() === "" || o.reason.length > ACK_MAX_REASON) {
      problems.push(`${name}: bad reason`);
    }
  });
  return problems;
}

export interface Classified {
  fails: string[];
  warns: string[]; // acknowledged failures
  todo: string[]; // warn-only rules' lines
  notes: string[];
}

// Fail closed: a missing, null, NaN or non-integer metric is never within a ceiling.
const isWithin = (v: unknown, ceiling: number): boolean => typeof v === "number" && Number.isSafeInteger(v) && v <= ceiling;
const describeMetric = (v: unknown): string => (typeof v === "number" && Number.isFinite(v) ? String(v) : "an invalid count, treated as");

// `acks` must already have passed validateAcks (runOpsCheck does that).
export function classify(s: OpsStatus, now: Date, acks: readonly (Ack | CveAck)[], rules: Rule[] = RULES): Classified {
  const out: Classified = { fails: [], warns: [], todo: [], notes: [] };
  const today = now.toISOString().slice(0, 10);
  for (const r of rules) {
    const skipped = r.skip?.(s);
    if (skipped) {
      out.notes.push(`${r.id}: ${skipped}`);
      continue;
    }
    const m = r.check(s, now);
    if (PER_CVE_ACKABLE.has(r.id)) {
      classifyPerCve(r, m, r.cves?.(s), r.unackable?.(s) ?? null, acks.filter((x): x is CveAck => x.rule === r.id && "cve" in x), today, out);
      continue;
    }
    const a = acks.find((x): x is Ack => x.rule === r.id && "ceiling" in x);
    const metric = a ? ACKABLE[a.rule] : undefined;
    if (m === null) {
      if (a) out.notes.push(`ack for ${r.id} is no longer needed; remove it`);
      continue;
    }
    const line = `${r.id}: ${m}`;
    if (r.warnOnly?.(s)) out.todo.push(`${line}${TODO_SUFFIX}`);
    else if (!a || !metric || today < a.since) out.fails.push(line);
    else if (today > a.until) out.fails.push(`${line} (ack expired ${a.until})`);
    else if (!isWithin(metric(s), a.ceiling)) out.fails.push(`${line} (${describeMetric(metric(s))} above acknowledged ceiling ${a.ceiling})`);
    else out.warns.push(`${line} (ACK until ${a.until}, ceiling ${a.ceiling}: ${sanitize(a.reason, ACK_MAX_REASON)})`);
  }
  return out;
}

// One FAIL line naming the listed CVEs with no ack in its window (and those whose ack expired); one WARN line per
// ack window and reason for the acked ones; a NOTE for an ack whose CVE is no longer listed. A list at the server's
// cap fails whatever the acks: CVEs past the cap are not shown. So does `hard`, a failure that names no CVE.
function classifyPerCve(
  r: Rule,
  m: string | null,
  ids: readonly string[] | undefined,
  hard: string | null,
  acks: CveAck[],
  today: string,
  out: Classified,
) {
  // A list the server did not report says nothing about which acks are still needed.
  if (ids !== undefined) {
    const listed = new Set(ids);
    for (const a of acks) if (!listed.has(a.cve)) out.notes.push(`ack for ${r.id} ${a.cve} is no longer needed; remove it`);
  }
  if (m === null) return;
  if (ids === undefined || ids.length === 0) {
    out.fails.push(`${r.id}: ${m}`);
    return;
  }
  const unacked: string[] = [];
  const expired: string[] = [];
  const warned = new Map<string, string[]>();
  for (const id of ids) {
    const a = acks.find((x) => x.cve === id);
    if (!a || today < a.since) unacked.push(id);
    else if (today > a.until) expired.push(`${id} (until ${a.until})`);
    else {
      const k = `ACK until ${a.until}: ${sanitize(a.reason, ACK_MAX_REASON)}`;
      warned.set(k, [...(warned.get(k) ?? []), id]);
    }
  }
  const parts: string[] = [];
  if (hard !== null) parts.push(hard);
  if (unacked.length) parts.push(`${records(unacked.length)} not pulled in over 24 hours with no ack: ${idList(unacked)}`);
  if (expired.length) parts.push(`ack expired for ${idList(expired)}`);
  if (ids.length >= KEV_NOT_PULLED_IN_MAX) parts.push(`the list is at the ops-status cap of ${KEV_NOT_PULLED_IN_MAX}; more may be missing`);
  if (parts.length) out.fails.push(`${r.id}: ${parts.join("; ")}`);
  for (const [k, v] of warned) out.warns.push(`${r.id}: ${records(v.length)} not pulled in over 24 hours: ${idList(v)} (${k})`);
}

const cell = (t: string) => t.replace(/\|/g, "\\|");

// The runner decodes %25, %0D and %0A inside a workflow command's data, so a literal % in text
// that came from an ack or a fetch error must be escaped before it goes into an annotation.
const annotation = (l: string) => l.replace(/%/g, "%25");

// One report for every outcome, so an early failure also gets the counts line, an annotation and a summary row.
// `acked` are acknowledged failures, `todo` warn-only rules' lines (each counted apart; both print as WARN);
// `train` are catalog train warnings (not failures, not acks). clearing-run.ts reports with it too, under its own `name`.
export type ReportDeps = Pick<RunDeps, "log" | "summary" | "failRules">;
export function report(d: ReportDeps, fails: string[], acked: string[], todo: string[], notes: string[], train: string[], name = "ops-check"): number {
  const warns = [...acked, ...todo];
  const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
  d.log(
    `${name}: ${fails.length} failing, ${acked.length} acknowledged${todo.length ? `, ${plural(todo.length, "to-do warning")}` : ""}${train.length ? `, ${plural(train.length, "train warning")}` : ""}`,
  );
  for (const l of [...fails, ...warns, ...train, ...notes]) d.log(l);
  for (const l of fails) d.log(`::error::${annotation(l)}`);
  for (const l of [...warns, ...train]) d.log(`::warning::${annotation(l)}`);
  if (fails.length === 0 && warns.length === 0) {
    const skipped = notes.filter((n) => n.includes(": skipped")).length;
    d.log(skipped > 0 ? `ok ${name}: every rule passed (${skipped} skipped)` : `ok ${name}: every rule passed`);
  }
  if (d.summary && (fails.length || warns.length || train.length || notes.length)) {
    const rows = [...fails, ...warns, ...train, ...notes].map((l) => {
      const i = l.indexOf(" ");
      return `| ${l.slice(0, i)} | ${cell(l.slice(i + 1))} |`;
    });
    try {
      d.summary(`### ${name}\n\n| Level | Detail |\n|---|---|\n${rows.join("\n")}\n`);
    } catch (e) {
      // After the counts line, so it also gets its own annotation; the exit code is unchanged.
      const line = `FAIL summary-write: ${sanitize(e instanceof Error ? e.message : String(e))}`;
      d.log(line);
      d.log(`::error::${annotation(line)}`);
    }
  }
  if (d.failRules && fails.length > 0) {
    const ids: string[] = [];
    const seen = new Set<string>();
    for (const l of fails) {
      const m = /^FAIL ([a-z0-9-]+):/.exec(l);
      if (m && !seen.has(m[1])) {
        seen.add(m[1]);
        ids.push(m[1]);
      }
    }
    if (ids.length > 0) {
      try {
        d.failRules(ids);
      } catch (e) {
        const line = `FAIL fail-rules-write: ${sanitize(e instanceof Error ? e.message : String(e))}`;
        d.log(line);
        d.log(`::error::${annotation(line)}`);
      }
    }
  }
  return fails.length ? 1 : 0;
}

export async function runOpsCheck(d: RunDeps): Promise<number> {
  // Local to the checkout, so it does not depend on the status fetch.
  let found: string[] = [];
  let unreadable = d.vendorsError;
  try {
    found = trainWarnings(d.vendors ?? [], d.now());
  } catch (e) {
    // A catalog row that makes the check throw must not stop the status rules or the keepalive fetch.
    unreadable = [unreadable, e instanceof Error ? e.message : String(e)].filter(Boolean).join("; ");
  }
  const train = [...(unreadable === undefined ? [] : [`train-catalog-unreadable: ${sanitize(unreadable, 200)}`]), ...found].map(
    (l) => `WARN ${sanitize(l, 600)}`,
  );
  let url: string;
  try {
    url = statusUrl(d.supabaseUrl);
  } catch {
    return report(d, ["FAIL config: SUPABASE_URL is missing or not https"], [], [], [], train);
  }
  const proxyFail = d.dataProxyUrl !== undefined ? await checkDataProxy(d) : null;
  const f = await fetchStatus(url, d.fetch, d.timeoutMs);
  if (!f.ok) {
    const fails = [`FAIL status-missing: ${sanitize(f.reason)}`, ...(proxyFail ? [`FAIL ${sanitize(proxyFail, 600)}`] : [])];
    return report(d, fails, [], [], [], train);
  }
  const p = parseStatus(f.body);
  if (!p.ok) {
    const fails = [`FAIL status-unparseable: ${sanitize(p.problems.join("; "))}`, ...(proxyFail ? [`FAIL ${sanitize(proxyFail, 600)}`] : [])];
    return report(d, fails, [], [], [], train);
  }
  const given = d.acks ?? [];
  const invalid = validateAcks(given);
  // An invalid list fails closed: report it, apply no ack, hide nothing.
  const c = classify(p.status, d.now(), invalid.length ? [] : (given as Ack[]), RULES);
  if (invalid.length) c.fails.unshift(`ack-invalid: ${sanitize(invalid.join("; "), 500)}`);
  if (proxyFail) c.fails.push(proxyFail);
  return report(
    d,
    c.fails.map((l) => `FAIL ${sanitize(l, 600)}`),
    c.warns.map((l) => `WARN ${sanitize(l, 600)}`),
    c.todo.map((l) => `WARN ${sanitize(l, 600)}`),
    c.notes.map((l) => `NOTE ${sanitize(l, 600)}`),
    train,
  );
}

// The wiring main uses: the shipped ACKS, a step-summary sink ($GITHUB_STEP_SUMMARY), and a failing-rules sink ($OPS_CHECK_FAIL_RULES_FILE).
export function buildDeps(
  env: Record<string, string | undefined>,
  vendorsDir: string = fileURLToPath(new URL("../catalog/vendors", import.meta.url)),
): RunDeps {
  const summaryFile = env.GITHUB_STEP_SUMMARY;
  const failRulesFile = env.OPS_CHECK_FAIL_RULES_FILE;
  let vendors: unknown[] = [];
  let vendorsError: string | undefined;
  const fileErrors: string[] = [];
  try {
    vendors = loadVendors(vendorsDir, (m) => fileErrors.push(m));
  } catch (e) {
    fileErrors.push(e instanceof Error ? e.message : String(e));
  }
  if (fileErrors.length) vendorsError = fileErrors.join("; ");
  return {
    supabaseUrl: env.SUPABASE_URL,
    dataProxyUrl: DATA_PROXY_BASE_URL,
    fetch: (url, init) => fetch(url, init),
    now: () => new Date(),
    log: (line) => console.log(line),
    acks: ACKS,
    vendors,
    ...(vendorsError === undefined ? {} : { vendorsError }),
    ...(summaryFile ? { summary: (md: string) => appendFileSync(summaryFile, md) } : {}),
    ...(failRulesFile ? { failRules: (ids: string[]) => writeFileSync(failRulesFile, `${ids.join("\n")}\n`) } : {}),
  };
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  runOpsCheck(buildDeps(process.env)).then(
    (code) => process.exit(code),
    () => process.exit(1),
  );
}
