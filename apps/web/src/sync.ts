// U6.2: the page's sync (ARCHITECTURE 4.1, D-53, rule 3). It fetches v1/index.json, then every data
// file it lists, whole, one at a time, in index order, whatever the user runs: the sync takes no
// inventory, so nothing the user types can shape a request. Each file is checked as the CLI checks it
// (packages/cli/src/sync.ts; sharing that code is open question F-13) and kept in memory only.
// A vendor file that fails a check makes that vendor's results unverified; an index, catalog, signals
// or safe-versions file that fails makes every result unverified (rule 2). Fetched data is parsed as
// JSON only and never inserted as markup (rule 5).
import { DATA_HOST } from "./config.ts";

// The public bucket on the data host (D-50, migration 0018).
export const DEFAULT_BASE_URL = `${DATA_HOST}/storage/v1/object/public/published/`;

// The CLI's limits (packages/cli/src/sync.ts).
export const MAX_INDEX_BYTES = 1024 * 1024;
export const MAX_DATA_BYTES = 10 * 1024 * 1024;
export const MAX_INDEX_FILES = 1000;
// The CLI allows 256 MiB in all, kept on disk. The page holds every parsed file in a tab's memory,
// and parsed JSON can be about 20 times its text, so its total is far lower. The fetched files must
// stay under it with room to grow; a bigger index fails the sync, so every result shows unverified.
export const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
export const SUPPORTED_RULES_FORMAT_MAJOR = 1;
export const FETCH_TIMEOUT_MS = 120_000;

export type SyncDeps = {
  fetch: typeof fetch;
  baseUrl: string; // ends with "/"; a path from index.json is appended to it
  now: () => Date;
  timeoutMs?: number;
};

export type IndexFileEntry = { kind: string; name: string; path: string; sha256: string; bytes: number };

export type PublishedIndex = {
  schema_version: string;
  generated_at: string;
  seq: number;
  rules_format: string;
  status: { last_ingest_at: string; ingest_lag_minutes: number };
  files: IndexFileEntry[];
  [key: string]: unknown;
};

// What U6.3 reads. ok: false means nothing loaded and every result is unverified, with the reason.
// Every string in a parsed file and in the index (attribution, names, notes) is fetched free text:
// render it as text only, never as markup. A file in `vendors` has passed only this sync's shape
// check; the matcher's own checks before matching still apply. A vendor in neither map is unverified.
export type SyncResult =
  | {
      ok: true;
      index: PublishedIndex;
      catalog: unknown;
      signals: unknown;
      safeVersions: unknown;
      vendors: Map<string, unknown>; // vendor slug -> parsed vendor file
      // vendor slug -> why it is unverified: its file failed, or the catalog names it and no file is published
      unverifiedVendors: Map<string, string>;
      allUnverified: string | null; // set when the data cannot be read by this page (rules_format)
      warnings: string[];
    }
  | { ok: false; reason: string };

const INDEX_PATH = "v1/index.json";
const STALE_MS = 24 * 3600_000;
const DATA_PATH = /^v1\/(vendors\/[a-z0-9-]+|catalog|signals|safe-versions)\.[0-9a-f]{16}\.json$/;
const LIST_OF: Record<string, string> = { catalog: "vendors", vendor: "cves", signals: "cves", "safe-versions": "rows" };
const SINGLE_KINDS = ["catalog", "signals", "safe-versions"];
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const VENDOR_SLUG = /^[a-z0-9-]+$/;
// Site-only kinds (D-53, 2026-12-02): accepted, never fetched by this sync.
const SITE_KINDS = new Set(["texts", "model-text"]);
const isData = (kind: string) => Object.hasOwn(LIST_OF, kind);
const SCHEMA_1 = /^1\.(0|[1-9][0-9]*)$/;
const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function parseJson(bytes: Uint8Array): unknown {
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

type Got = { status: "ok"; bytes: Uint8Array } | { status: "not-found" } | { status: "error"; why: string };

// One whole-file GET with no query, no credentials and no referrer. A redirect is an error, never
// followed. index.json is revalidated (it is not content-addressed); data files are immutable, so the
// browser cache may serve them. The whole request, body included, has a time limit.
async function get(deps: SyncDeps, path: string, max: number, retry = false): Promise<Got> {
  const ms = deps.timeoutMs ?? FETCH_TIMEOUT_MS;
  const ac = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  // Raced against each step, so a fetch that ignores the abort signal cannot hang the sync either.
  const timedOut = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const e = new Error(`timed out after ${ms / 1000} s`);
      ac.abort(e);
      reject(e);
    }, ms);
  });
  timedOut.catch(() => {});
  const within = <T>(p: Promise<T>) => Promise.race([p, timedOut]);
  try {
    let res: Response;
    try {
      res = await within(
        deps.fetch(deps.baseUrl + path, {
          method: "GET",
          headers: { accept: "application/json" },
          credentials: "omit",
          referrerPolicy: "no-referrer",
          redirect: "error",
          // A retry bypasses the cache, so a bad cached copy cannot come back.
          cache: path === INDEX_PATH ? "no-cache" : retry ? "reload" : "default",
          signal: ac.signal,
        }),
      );
    } catch (e) {
      return { status: "error", why: `could not fetch (${errText(e)})` };
    }
    if (res.status !== 200) {
      await within(res.body?.cancel() ?? Promise.resolve()).catch(() => {});
      // Supabase Storage answers a missing object with 400 (NoSuchKey), not 404.
      if (res.status === 404 || res.status === 400) return { status: "not-found" };
      return { status: "error", why: `HTTP ${res.status}` };
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = res.body?.getReader();
    try {
      if (reader) {
        for (;;) {
          const { done, value } = await within(reader.read());
          if (done) break;
          total += value.byteLength;
          if (total > max) {
            reader.cancel().catch(() => {});
            return { status: "error", why: `response is larger than ${max} bytes` };
          }
          chunks.push(value);
        }
      }
    } catch (e) {
      reader?.cancel().catch(() => {});
      return { status: "error", why: `could not read the response (${errText(e)})` };
    }
    const bytes = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      bytes.set(c, at);
      at += c.byteLength;
    }
    return { status: "ok", bytes };
  } finally {
    clearTimeout(timer);
  }
}

// The index schema's required fields and types, the path allowlist and the kind/path/hash
// agreement, as the CLI checks them. Returns the index or an error line.
function checkIndex(bytes: Uint8Array, warn: (line: string) => void): PublishedIndex | string {
  let v: unknown;
  try {
    v = parseJson(bytes);
  } catch {
    return "index.json is not UTF-8 JSON";
  }
  if (!isObj(v)) return "index.json is not a JSON object";
  const sv = v.schema_version;
  const major = typeof sv === "string" ? /^(\d{1,9})\.\d{1,9}$/.exec(sv) : null;
  if (major && Number(major[1]) > 1) return `index.json schema_version ${sv} is newer than this page reads`;
  if (typeof sv !== "string" || !SCHEMA_1.test(sv)) return "index.json schema_version is not 1.x";
  if (typeof v.generated_at !== "string") return "index.json generated_at is not a string";
  if (!Number.isSafeInteger(v.seq) || (v.seq as number) < 0) return "index.json seq is not a whole number in range";
  if (typeof v.rules_format !== "string" || !/^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$/.test(v.rules_format)) {
    return "index.json rules_format is not semver";
  }
  if (typeof v.latest_cli_version !== "string") return "index.json latest_cli_version is not a string";
  const c = v.coverage;
  if (!isObj(c) || typeof c.since !== "string" || typeof c.plus_kev !== "boolean") return "index.json coverage is invalid";
  const s = v.status;
  if (!isObj(s) || typeof s.last_ingest_at !== "string" || !RFC3339.test(s.last_ingest_at) || Number.isNaN(Date.parse(s.last_ingest_at))) {
    return "index.json status.last_ingest_at is not a date";
  }
  if (typeof s.ingest_lag_minutes !== "number" || s.ingest_lag_minutes < 0) return "index.json status.ingest_lag_minutes is invalid";
  if (typeof v.attribution !== "string") return "index.json attribution is not a string";
  if (!Array.isArray(v.files)) return "index.json files is not a list";
  if (v.files.length > MAX_INDEX_FILES) return `index.json lists more than ${MAX_INDEX_FILES} files`;
  const seen = new Set<string>();
  let unknown = 0;
  let total = 0;
  for (const [i, e] of v.files.entries()) {
    const at = `index.json files[${i}]`;
    if (!isObj(e) || typeof e.kind !== "string" || typeof e.name !== "string" || typeof e.path !== "string") return `${at} is invalid`;
    const data = isData(e.kind);
    if (!data && !SITE_KINDS.has(e.kind)) {
      // D-47: a later 1.x may add a kind. Never fetched; its kind and name are fetched free text, never shown.
      unknown++;
      continue;
    }
    if (typeof e.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(e.sha256)) return `${at} sha256 is invalid`;
    if (!Number.isInteger(e.bytes) || (e.bytes as number) < 0) return `${at} bytes is invalid`;
    if ((e.bytes as number) > MAX_DATA_BYTES) return `${at} bytes is over the ${MAX_DATA_BYTES}-byte limit`;
    if (data) {
      total += e.bytes as number;
      if (total > MAX_TOTAL_BYTES) return `index.json data files add up to more than ${MAX_TOTAL_BYTES} bytes`;
    }
    if (e.kind === "vendor" && !VENDOR_SLUG.test(e.name)) return `${at} has an invalid vendor name`;
    const stem = e.kind === "vendor" ? `vendors/${e.name}` : e.kind;
    const want = `v1/${stem}.${e.sha256.slice(0, 16)}.json`;
    if (e.path !== want || (data && !DATA_PATH.test(e.path))) return `${at} path is not an allowed published path for its kind and hash`;
    if (seen.has(stem)) return `${at} repeats an earlier entry's kind and name`;
    seen.add(stem);
  }
  for (const k of SINGLE_KINDS) if (!seen.has(k)) return `index.json has no ${k} entry`;
  if (unknown > 0) warn(`index.json lists ${unknown} entries of an unknown kind; skipped, never fetched`);
  return v as PublishedIndex;
}

// How a data file is named in messages: only a vendor name is checked (a slug), so only it is shown.
const labelOf = (e: IndexFileEntry) => (e.kind === "vendor" ? `vendor ${e.name}` : e.kind);

// A data file's shape: a JSON object, schema_version 1.x and its top-level list. Returns the parsed
// file or an error line.
function checkData(e: IndexFileEntry, bytes: Uint8Array): Obj | string {
  const at = labelOf(e);
  let v: unknown;
  try {
    v = parseJson(bytes);
  } catch {
    return `${at}: not UTF-8 JSON`;
  }
  if (!isObj(v)) return `${at}: not a JSON object`;
  const sv = v.schema_version;
  if (typeof sv === "string" && /^[1-9][0-9]{0,8}\.[0-9]{1,9}$/.test(sv) && Number(sv.split(".")[0]) > 1) {
    return `${at}: schema_version ${sv} is newer than this page reads`;
  }
  if (typeof sv !== "string" || !SCHEMA_1.test(sv)) return `${at}: schema_version is not 1.x`;
  const list = v[LIST_OF[e.kind] as string];
  if (!Array.isArray(list)) return `${at}: no ${LIST_OF[e.kind]} list`;
  if (e.kind === "vendor") {
    if (v.vendor !== e.name) return `${at}: its vendor field does not match the index entry`;
    for (const cve of list) {
      if (!isObj(cve) || typeof cve.id !== "string" || !CVE_ID.test(cve.id)) return `${at}: a CVE id is missing or invalid`;
    }
  }
  return v;
}

// The rules_format and staleness checks the CLI runs after a sync.
function finish(idx: PublishedIndex, deps: SyncDeps, warnings: string[]): string | null {
  const last = idx.status.last_ingest_at;
  const age = deps.now().getTime() - Date.parse(last);
  if (age > STALE_MS) warnings.push(`data is stale: the last ingest was at ${last}, more than 24 hours ago`);
  else if (age < -STALE_MS) warnings.push(`the last ingest time ${last} is more than 24 hours in the future, so staleness cannot be checked`);
  if (Number(idx.rules_format.split(".")[0]) > SUPPORTED_RULES_FORMAT_MAJOR) {
    return `the data uses rules_format ${idx.rules_format}, newer than this page understands; every result is unverified`;
  }
  return null;
}

// One argument only: the inventory never reaches the sync (D-53).
export async function syncPublishedData(deps: SyncDeps): Promise<SyncResult> {
  // crypto.subtle exists only in a secure context (HTTPS or localhost).
  if (!globalThis.crypto?.subtle) return { ok: false, reason: "this page cannot check file hashes here (it needs HTTPS)" };
  const warnings: string[] = [];
  const warn = (line: string) => void (warnings.includes(line) || warnings.push(line));
  let refetched = false;
  let firstSeq = -1;
  for (;;) {
    const got = await get(deps, INDEX_PATH, MAX_INDEX_BYTES);
    if (got.status !== "ok") return { ok: false, reason: `index.json: ${got.status === "error" ? got.why : "not found"}` };
    const idx = checkIndex(got.bytes, warn);
    if (typeof idx === "string") return { ok: false, reason: idx };
    if (idx.seq < firstSeq) return { ok: false, reason: `index.json seq ${idx.seq} is older than the seq ${firstSeq} fetched just before` };
    firstSeq = idx.seq;

    const singles = new Map<string, Obj>();
    const vendors = new Map<string, unknown>();
    const unverifiedVendors = new Map<string, string>();
    let refetch = false;
    for (const e of idx.files) {
      if (!isData(e.kind)) continue;
      let shape: Obj | string | null = null;
      let why = "";
      for (let attempt = 0; shape === null && attempt < 2; attempt++) {
        const g = await get(deps, e.path, e.bytes, attempt > 0);
        if (g.status === "not-found") {
          if (!refetched) refetch = true;
          why = "not found";
          break;
        }
        if (g.status === "error") why = g.why;
        else if ((await sha256Hex(g.bytes)) !== e.sha256) why = "sha256 does not match the index";
        else shape = checkData(e, g.bytes);
      }
      if (refetch) break;
      if (shape === null) shape = `${labelOf(e)}: ${why}`;
      if (typeof shape === "string") {
        if (e.kind !== "vendor") return { ok: false, reason: shape };
        unverifiedVendors.set(e.name, shape);
        continue;
      }
      if (e.kind === "vendor") vendors.set(e.name, shape);
      else singles.set(e.kind, shape);
    }
    if (refetch) {
      // A 404 on a hashed file: the index may have moved on. Refetch it once (ARCHITECTURE 4.1).
      refetched = true;
      continue;
    }
    // A vendor the catalog names with no published file (not yet published, or only in a kind this
    // page does not read) is unverified, never "no CVEs".
    const cat = singles.get("catalog");
    for (const v of Array.isArray(cat?.vendors) ? cat.vendors : []) {
      const slug = isObj(v) ? v.slug : undefined;
      if (typeof slug === "string" && VENDOR_SLUG.test(slug) && !vendors.has(slug) && !unverifiedVendors.has(slug)) {
        unverifiedVendors.set(slug, `vendor ${slug}: no rules file is published for it`);
      }
    }
    const allUnverified = finish(idx, deps, warnings);
    return {
      ok: true,
      index: idx,
      catalog: singles.get("catalog"),
      signals: singles.get("signals"),
      safeVersions: singles.get("safe-versions"),
      vendors,
      unverifiedVendors,
      allUnverified,
      warnings,
    };
  }
}
