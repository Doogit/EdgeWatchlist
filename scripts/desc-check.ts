// U2.16 step 2: weekly check of CNA descriptions against CNA `affected` data (build spec in the U2.16 step 2 plan,
// as amended by panel 2 and the 2026-12-18 rebuild panel). The run; the record and output layers are
// desc-check-compare.ts, desc-check-eval.ts and desc-check-acks.ts.
//
//   npx tsx scripts/desc-check.ts   (weekly.yml, job desc-check; contents: read, no secret)
//
// Never in the verdict path: nothing in packages/ imports it, and it reads no NVD data. It reads only public files
// (the published files, cvelistV5 raw records, the catalog in the checkout) and writes only stdout and
// $GITHUB_STEP_SUMMARY.
//
// - runDescCheck(deps): the whole run.
//   1. The published files are read by the CLI's sync() into a fresh memoryStore(). The run fails as `published`, and
//      reads nothing from the store, when sync exits non-zero (index.json unreachable or invalid, a stale index over
//      24 hours, a catalog, signals or safe-versions file that fails its check), when a vendor is out of sync (a
//      sha256 mismatch or a broken part set: sync exits 0 then), when a record is missing, or when index rules_format
//      has an unsupported major. Each vendor CVE must have a CVE_ID id, state "published" or "withdrawn", and entries
//      that each have a product string and a list of rule objects; each vendor must be a SLUG; and total published
//      pairs must stay within MAX_PUBLISHED_PAIRS. Anything else fails as `published`. Sync messages print through sanitize.
//   2. Pairs on a patterned product of a vendor in PARSER_VENDORS are evaluated from cvelistV5 records (fetched once
//      per CVE, FETCH_CONCURRENCY in flight, one retry, FETCH_TIMEOUT_MS each, a body over MAX_RECORD_BYTES refused);
//      other vendors' pairs are not_covered: no_parser and fetch nothing. Over FETCH_CAP records fails before any
//      fetch. A record whose pairs all come back not_covered: fetch is a fetch failure; failure MAX_FETCH_FAILURES + 1
//      stops fetching and fails the run.
//   3. RUN_DEADLINE_MS bounds the whole run: past it no fetch or evaluation starts, fetches in flight are aborted
//      (sync's fetches too), unread records leave their pairs not_covered: fetch, and the run fails as `deadline`.
//   4. checkOverrides (C2) runs over every catalog override row.
//   Exit 1 on any flag, override `fail`, invalid ack list, published-file problem, fetch cap, too many fetch
//   failures or the deadline; else 0.
// - checkOverrides(input): for each override row and each product it lists, `ok` when the published CVE has an entry
//   for the product with a rule whose parser is OVERRIDE_PARSER. Else `pending` when gitLastChange gives a commit
//   instant later than the index's generated_at and no more than PENDING_MAX_DAYS before now; else `fail`.
import { execFileSync } from "node:child_process";
import { appendFileSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { CLI_VERSION } from "../packages/cli/src/version.ts";
import { DEFAULT_BASE_URL, memoryStore, readLocalIndex, SUPPORTED_RULES_FORMAT_MAJOR, sync } from "../packages/cli/src/sync.ts";
import { countTable, DESC_ACKS, resultLines, validateDescAcks } from "./desc-check-acks.ts";
import { type CatalogVendor, CVE_ID, type DescAck, evaluateRecord, isObj, type PairResult, SLUG } from "./desc-check-eval.ts";
import { sanitize } from "./ops-check.ts";

export const MAX_FETCH_FAILURES = 5;
export const FETCH_CAP = 3000;
// Bounds on published-file work so malformed or huge non-parser vendor sets fail closed before exhausting heap.
export const MAX_PUBLISHED_PROBLEMS = 20;
export const MAX_PUBLISHED_PAIRS = 50_000;
// 15 minutes (review panel, 2026-12-18): inside weekly.yml's `timeout-minutes: 20`, so the platform never stops the
// job before the summary is written.
export const RUN_DEADLINE_MS = 15 * 60_000;
export const FETCH_CONCURRENCY = 8;
export const FETCH_TIMEOUT_MS = 15_000;
// The fetched body cap; ingest's LIMITS.maxRecordChars then bounds the decoded text (desc-check-eval readRecordText).
export const MAX_RECORD_BYTES = 4 * 1024 * 1024;
export const PENDING_MAX_DAYS = 7;
export const OVERRIDE_PARSER = "u2-16:override";
export const PARSER_VENDORS: ReadonlySet<string> = new Set(["fortinet", "qnap"]);
export const CVELIST_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";
const DAY_MS = 86_400_000;

export type FailureClass = "flag" | "override" | "ack-list" | "published" | "cvelist-fetch" | "fetch-cap" | "deadline";
export interface OverrideCheck {
  vendor: string;
  cve: string;
  product: string;
  status: "ok" | "pending" | "fail";
  reason?: string;
}
type Rule = Record<string, unknown>;
// A published CVE as the run reads it: PublishedCve with every entry's rules list checked.
export interface Cve {
  id: string;
  state: string;
  updated_at: string | null;
  entries: Array<{ product: string; rules: Rule[] }>;
  [k: string]: unknown;
}
export interface OverrideInput {
  catalogs: readonly CatalogVendor[];
  published: ReadonlyMap<string, readonly Cve[]>;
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
}
export interface RunResult {
  exitCode: 0 | 1;
  lines: string[];
  summary: string;
  failures: FailureClass[];
  results: PairResult[];
  overrides: OverrideCheck[];
}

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

// ---------- overrides (C2) ----------
export function checkOverrides(input: OverrideInput): OverrideCheck[] {
  const out: OverrideCheck[] = [];
  const generated = Date.parse(input.indexGeneratedAt);
  for (const cat of input.catalogs) {
    const vendor = cat.vendor.slug;
    const cves = input.published.get(vendor) ?? [];
    for (const row of cat.unverified_overrides ?? []) {
      const pub = cves.find((c) => c.id === row.cve_id);
      let cachedCommit: string | null | undefined;
      for (const product of row.products) {
        if (pub?.entries.some((e) => e.product === product && e.rules.some((r) => r.parser === OVERRIDE_PARSER))) {
          out.push({ vendor, cve: row.cve_id, product, status: "ok" });
          continue;
        }
        const reason = !pub ? "CVE not in the published files" : pub.state === "withdrawn" ? "CVE is withdrawn" : pub.state !== "published" ? "CVE is not published" : "no u2-16:override rule on the product";
        if (cachedCommit === undefined) cachedCommit = input.gitLastChange(vendor, row.cve_id);
        const at = cachedCommit === null ? Number.NaN : Date.parse(cachedCommit);
        const pending = Number.isFinite(at) && Number.isFinite(generated) && at > generated && input.now.getTime() - at <= PENDING_MAX_DAYS * DAY_MS;
        out.push({ vendor, cve: row.cve_id, product, status: pending ? "pending" : "fail", reason });
      }
    }
  }
  return out;
}

// ---------- cvelistV5 fetch ----------
type Got = { ok: true; text: string } | { ok: false; retry: boolean };
async function fetchOnce(f: FetchLike, url: string, timeoutMs: number, deadline: AbortSignal): Promise<Got> {
  if (deadline.aborted) return { ok: false, retry: false };
  try {
    const res = await f(url, { method: "GET", redirect: "error", signal: AbortSignal.any([AbortSignal.timeout(timeoutMs), deadline]) });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, retry: true };
    }
    // Read in chunks and stop once past the cap (a body with no Content-Length is never buffered whole).
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = res.body?.getReader();
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_RECORD_BYTES) {
        await reader.cancel().catch(() => {});
        return { ok: false, retry: false };
      }
      chunks.push(value);
    }
    return { ok: true, text: new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)) };
  } catch {
    return { ok: false, retry: !deadline.aborted };
  }
}
async function fetchRecord(f: FetchLike, url: string, timeoutMs: number, deadline: AbortSignal): Promise<string | null> {
  const first = await fetchOnce(f, url, timeoutMs, deadline);
  const got = first.ok || !first.retry ? first : await fetchOnce(f, url, timeoutMs, deadline);
  return got.ok ? got.text : null;
}

// ---------- published files ----------
// Through the CLI's sync() into a fresh memory store. Returns null after adding problems or when the deadline passed.
async function readPublished(deps: RunDeps, deadline: AbortSignal, lines: string[], problems: string[]) {
  const store = memoryStore();
  const guarded = ((url: string, init: RequestInit = {}) => {
    if (deadline.aborted) return Promise.reject(deadline.reason);
    return deps.fetch(url, { ...init, signal: init.signal ? AbortSignal.any([init.signal, deadline]) : deadline });
  }) as typeof fetch;
  const s = await sync(store, { fetch: guarded, baseUrl: DEFAULT_BASE_URL, now: deps.now, cliVersion: CLI_VERSION });
  for (const m of s.messages) lines.push(`sync: ${sanitize(m)}`);
  if (deadline.aborted) return null;
  if (s.exitCode !== 0) problems.push(`sync exited ${s.exitCode}`);
  if (s.outOfSync.length) problems.push(`${s.outOfSync.length} vendor(s) out of sync`);
  if (s.missing.length) problems.push(`${s.missing.length} record(s) missing from the published files`);
  const idx = problems.length ? null : readLocalIndex(store);
  if (!idx) return null;
  const rfMajor = Number(String(idx.rules_format).split(".")[0]);
  if (!Number.isInteger(rfMajor) || rfMajor > SUPPORTED_RULES_FORMAT_MAJOR) {
    problems.push(`unsupported rules_format major ${rfMajor}`);
    return null;
  }
  const addProblem = (msg: string): boolean => {
    problems.push(msg);
    if (problems.length >= MAX_PUBLISHED_PROBLEMS) {
      problems.push("(more published problems omitted)");
      return true;
    }
    return false;
  };
  const byVendor = new Map<string, Cve[]>();
  const byId = new Map<string, Map<string, Cve>>(); // vendor -> CVE id -> the CVE in byVendor's list
  for (const f of idx.files) {
    if (deadline.aborted) return null;
    if (f.kind !== "vendor" && f.kind !== "vendor-part") continue;
    const vendor = f.kind === "vendor" ? f.name : (f.vendor as string);
    if (!SLUG.test(vendor)) {
      if (addProblem("a vendor name is not a plain slug")) return null;
      continue;
    }
    const body = JSON.parse(new TextDecoder().decode(store.read(f.path) as Uint8Array)) as { cves: unknown[] };
    const list = byVendor.get(vendor) ?? [];
    const ids = byId.get(vendor) ?? new Map<string, Cve>();
    byVendor.set(vendor, list);
    byId.set(vendor, ids);
    for (const c of body.cves) {
      if (!isObj(c) || typeof c.id !== "string" || !CVE_ID.test(c.id) || (c.state !== "published" && c.state !== "withdrawn") || !Array.isArray(c.entries)) {
        if (addProblem(`${vendor}: a CVE is malformed`)) return null;
        continue;
      }
      const entries = c.entries.filter((x): x is Cve["entries"][number] => isObj(x) && typeof x.product === "string" && Array.isArray(x.rules) && x.rules.every(isObj));
      if (entries.length !== c.entries.length) {
        if (addProblem(`${vendor}: ${c.id} has a malformed entry`)) return null;
        continue;
      }
      if (problems.length > 0) continue;
      // Keep only the fields evaluateRecord and checkOverrides read; drop bulky unused rule payloads.
      const cve: Cve = {
        id: c.id,
        state: c.state,
        updated_at: typeof c.updated_at === "string" ? c.updated_at : null,
        entries: entries.map((x) => ({
          product: x.product,
          rules: x.rules.some((r) => r.parser === OVERRIDE_PARSER) ? [{ parser: OVERRIDE_PARSER }] : [],
        })),
      };
      const same = ids.get(cve.id);
      if (same) for (const x of cve.entries) same.entries.push(x); // a spread push throws past ~125k arguments
      else {
        list.push(cve);
        ids.set(cve.id, cve);
      }
    }
  }
  if (deadline.aborted) return null;
  return problems.length ? null : { generatedAt: String(idx.generated_at), byVendor };
}

// ---------- the run ----------
const FAILURE_TEXT: Record<FailureClass, string> = {
  flag: "a description names an affected version the CNA data does not cover",
  override: "an override row has no published u2-16:override rule",
  "ack-list": "the ack list is invalid",
  published:
    "the published files could not be synced (index unreachable, invalid or stale; a catalog, signals or safe-versions file failed its check), a vendor is out of sync, or a published CVE is malformed",
  "cvelist-fetch": `more than ${MAX_FETCH_FAILURES} cvelistV5 records could not be read`,
  "fetch-cap": `more than ${FETCH_CAP} cvelistV5 records to fetch`,
  deadline: "the run passed its deadline; records not read by then are not_covered: fetch",
};

export async function runDescCheck(deps: RunDeps): Promise<RunResult> {
  const failures: FailureClass[] = [];
  const fail = (c: FailureClass) => void (failures.includes(c) || failures.push(c));
  const lines: string[] = [];
  const results: PairResult[] = [];
  let overrides: OverrideCheck[] = [];
  const warns = { void: 0, unused: 0 };
  const finish = (): RunResult => {
    const ov = (s: OverrideCheck["status"]) => overrides.filter((o) => o.status === s).length;
    const summary = ["## Description-data check (U2.16 step 2)", ""];
    if (failures.length) summary.push("**Failed:**", "", ...failures.map((f) => `- \`${f}\`: ${FAILURE_TEXT[f]}`));
    else summary.push("**Passed.**");
    summary.push("", ...countTable(results), "", `Override rows: ${ov("ok")} ok, ${ov("pending")} pending publish, ${ov("fail")} fail.`);
    summary.push(`Acks: ${warns.void} void (record changed), ${warns.unused} unused.`);
    return { exitCode: failures.length ? 1 : 0, lines, summary: summary.join("\n"), failures, results, overrides };
  };

  const ackProblems = validateDescAcks(deps.acks);
  for (const p of ackProblems) lines.push(`ack list invalid: ${sanitize(p)}`);
  if (ackProblems.length) fail("ack-list");
  const acks = ackProblems.length ? [] : (deps.acks as readonly DescAck[]); // an invalid list is not used

  // One timer for the whole run (unref'd by Node, so it never holds the process open).
  const deadline = AbortSignal.timeout(deps.runDeadlineMs ?? RUN_DEADLINE_MS);
  const problems: string[] = [];
  const pub = await readPublished(deps, deadline, lines, problems);
  for (const p of problems) lines.push(`published file problem: ${sanitize(p)}`);
  if (problems.length) fail("published");
  if (!pub && deadline.aborted) {
    lines.push("run deadline: passed while reading the published files");
    fail("deadline");
  }
  if (!pub) return finish();

  const catalogOf = new Map(deps.catalogs.map((c) => [c.vendor.slug, c]));
  const toFetch: Array<{ vendor: string; cve: Cve }> = [];
  let pairCount = 0;
  for (const vendor of [...pub.byVendor.keys()].sort()) {
    const cat = catalogOf.get(vendor);
    if (!cat) continue; // a published vendor with no catalog file has no patterned product
    const patterned = new Set(cat.products.filter((p) => typeof p.version_pattern === "string" && p.version_pattern !== "").map((p) => p.slug));
    for (const cve of pub.byVendor.get(vendor) ?? []) {
      const products = [...new Set(cve.entries.map((e) => e.product))].filter((p) => patterned.has(p)).sort();
      if (!products.length) continue;
      pairCount += products.length;
      if (pairCount > MAX_PUBLISHED_PAIRS) {
        results.length = 0;
        lines.push(`published file problem: more than ${MAX_PUBLISHED_PAIRS} published pairs`);
        fail("published");
        return finish();
      }
      if (PARSER_VENDORS.has(vendor)) toFetch.push({ vendor, cve });
      else for (const product of products) results.push({ cve: cve.id, vendor, product, result: "not_covered", reason: "no_parser", points: [], truncated: false, cnaDate: null, publishedUpdatedAt: cve.updated_at });
    }
  }
  const byId = new Map<string, number[]>(); // CVE id -> its toFetch indexes (one per vendor that publishes it)
  for (const [i, t] of toFetch.entries()) byId.set(t.cve.id, [...(byId.get(t.cve.id) ?? []), i]);
  const ids = [...byId.keys()];
  if (ids.length > FETCH_CAP) {
    lines.push(`fetch cap: ${ids.length} cvelistV5 records to fetch, over ${FETCH_CAP}`);
    fail("fetch-cap");
  } else {
    // Each record is evaluated as soon as it is read; only its PairResults are kept, in toFetch order.
    const slots: Array<PairResult[] | undefined> = toFetch.map(() => undefined);
    const settle = (id: string, text: string | null): boolean => {
      let readable = false;
      for (const i of byId.get(id) ?? []) {
        const { vendor, cve } = toFetch[i];
        slots[i] = evaluateRecord({ vendor, text, catalog: catalogOf.get(vendor) as CatalogVendor, published: cve, acks });
        readable ||= slots[i].some((r) => r.reason !== "fetch");
      }
      return readable;
    };
    let failed = 0;
    let next = 0;
    let unread = 0; // records the deadline left unread
    const worker = async () => {
      while (next < ids.length && failed <= MAX_FETCH_FAILURES) {
        if (deadline.aborted) {
          unread += ids.length - next;
          next = ids.length;
          break;
        }
        const id = ids[next++];
        const text = await fetchRecord(deps.fetch, cvelistUrl(id), deps.fetchTimeoutMs ?? FETCH_TIMEOUT_MS, deadline);
        if (deadline.aborted) unread++; // read or not, no evaluation starts past the deadline
        else if (!settle(id, text)) failed++;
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

  const out = resultLines(results, acks);
  for (const l of out.lines) lines.push(l); // a spread push throws past ~125k arguments
  warns.void = out.void;
  warns.unused = out.unused;
  if (results.some((r) => r.result === "flag")) fail("flag");

  overrides = checkOverrides({ catalogs: deps.catalogs, published: pub.byVendor, indexGeneratedAt: pub.generatedAt, gitLastChange: deps.gitLastChange, now: deps.now() });
  for (const o of overrides) {
    if (o.status === "ok") continue;
    const tail = sanitize(`${o.cve} ${o.vendor}/${o.product}: ${o.reason ?? ""}`);
    lines.push(o.status === "pending" ? `pending publish ${tail}` : `override fail ${tail}`);
    if (o.status === "fail") fail("override");
  }
  return finish();
}

// ---------- main ----------
const ROOT = fileURLToPath(new URL("../", import.meta.url));

export function readCatalogs(): CatalogVendor[] {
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
  runDescCheck({ fetch: (url, init) => fetch(url, init), gitLastChange, now: () => new Date(), catalogs: readCatalogs(), acks: DESC_ACKS }).then((r) => {
    for (const l of r.lines) console.log(l);
    console.log("");
    console.log(r.summary);
    const sink = process.env.GITHUB_STEP_SUMMARY;
    if (sink) appendFileSync(sink, `${r.summary}\n`);
    process.exitCode = r.exitCode;
  });
}
