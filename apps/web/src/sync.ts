// U6.2: the page's sync (ARCHITECTURE 4.1, D-53, rule 3). It fetches v1/index.json, then every data
// file it lists, whole, one at a time, in index order, whatever the user runs: the sync takes no
// inventory, so nothing the user types can shape a request. Each file is checked as the CLI checks it
// (packages/cli/src/sync.ts; sharing that code is open question F-13) and kept in memory only.
// A vendor file, or any file of a vendor's part set (U3.12), that fails a check makes that vendor's
// results unverified; an index, catalog, signals
// or safe-versions file that fails makes every result unverified (rule 2). The texts file (U6.9b) is
// optional: if it fails, it is skipped with a warning and only the vendor text is missing. Fetched data is parsed as
// JSON only and never inserted as markup (rule 5).
import { DATA_BASE } from "./config.ts";

// Same-origin proxy path to the public bucket (D-50, 2026-12-19; netlify.toml).
export const DEFAULT_BASE_URL = DATA_BASE;

// The CLI's limits (packages/cli/src/sync.ts).
export const MAX_INDEX_BYTES = 1024 * 1024;
export const MAX_DATA_BYTES = 10 * 1024 * 1024;
export const MAX_INDEX_FILES = 1000;
// The CLI allows 256 MiB in all, kept on disk. The page holds every parsed file in a tab's memory, so
// its total is far lower. Measured on 2026-12-16 (index seq 277 and 285, about 18.8 MB of text): the
// parsed files took about 1.3 times their text in Node's heap and about 0.9 times in Chromium's. The
// fetched files must stay under the cap with room to grow; a bigger index fails the sync, so every
// result shows unverified.
export const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
export const SUPPORTED_RULES_FORMAT_MAJOR = 1;
export const FETCH_TIMEOUT_MS = 120_000;

export type SyncDeps = {
  fetch: typeof fetch;
  baseUrl: string; // ends with "/"; a path from index.json is appended to it
  now: () => Date;
  timeoutMs?: number;
};

// A `vendor-part` entry (U3.12, D-53) also carries its vendor slug, its part number and the set's part count.
export type IndexFileEntry = { kind: string; name: string; path: string; sha256: string; bytes: number; vendor?: string; part?: number; parts?: number };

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
      // U6.9b: the parsed texts file; absent when it is not published or failed a check (a warning says which)
      texts?: unknown;
      // vendor slug -> its parsed files in part order: one vendor file, or every file of its part set (U3.12)
      vendors: Map<string, unknown[]>;
      // vendor slug -> why it is unverified: its file failed, or the catalog names it and no file is published
      unverifiedVendors: Map<string, string>;
      allUnverified: string | null; // set when the data cannot be read by this page (rules_format)
      warnings: string[];
    }
  | { ok: false; reason: string };

const INDEX_PATH = "v1/index.json";
const STALE_MS = 24 * 3600_000;
const DATA_PATH = /^v1\/(vendors\/[a-z0-9-]+|vendor-parts\/[a-z0-9-]+\.p[1-9][0-9]?|catalog|signals|safe-versions|texts)\.[0-9a-f]{16}\.json$/;
const LIST_OF: Record<string, string> = { catalog: "vendors", vendor: "cves", "vendor-part": "cves", signals: "cves", "safe-versions": "rows", texts: "cves" };
// U3.12: a vendor is published as one `vendor` file or as one complete set of `vendor-part` files.
const PART_NAME = /^([a-z0-9-]+)\.p([1-9][0-9]?)$/;
const MAX_PARTS = 64;
const isVendorKind = (kind: string) => kind === "vendor" || kind === "vendor-part";
// The vendor slug of a vendor or vendor-part entry (checked by checkIndex before use).
const slugOf = (e: IndexFileEntry) => (e.kind === "vendor-part" ? (e.vendor as string) : e.name);
// A vendor-part entry's name is `<slug>.p<n>`, its vendor that slug, its part n, and parts 2 to 64 with n <= parts.
const isPartEntry = (e: Obj): boolean => {
  const m = typeof e.name === "string" ? PART_NAME.exec(e.name) : null;
  return (
    m !== null &&
    e.vendor === m[1] &&
    e.part === Number(m[2]) &&
    Number.isInteger(e.parts) &&
    (e.parts as number) >= 2 &&
    (e.parts as number) <= MAX_PARTS &&
    (e.part as number) <= (e.parts as number)
  );
};
const SINGLE_KINDS = ["catalog", "signals", "safe-versions"];
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const VENDOR_SLUG = /^[a-z0-9-]+$/;
// Site-only kind (D-53, 2026-12-02): accepted, never fetched by this sync. `texts` is fetched (U6.9b) and optional.
const SITE_KINDS = new Set(["model-text"]);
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
    if (e.kind === "vendor-part" && !isPartEntry(e)) return `${at} is not a valid vendor part entry (name, vendor, part or parts)`;
    const stem = e.kind === "vendor" ? `vendors/${e.name}` : e.kind === "vendor-part" ? `vendor-parts/${e.name}` : e.kind;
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
// A vendor-part's slug and part number are checked too.
const labelOf = (e: IndexFileEntry) => (e.kind === "vendor" ? `vendor ${e.name}` : e.kind === "vendor-part" ? `vendor ${e.vendor} part ${e.part}` : e.kind);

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
  if (isVendorKind(e.kind)) {
    if (v.vendor !== slugOf(e)) return `${at}: its vendor field does not match the index entry`;
    if (e.kind === "vendor-part" && !(isObj(v.part) && v.part.n === e.part && v.part.of === e.parts)) {
      return `${at}: its part field does not match the index entry`;
    }
  }
  if (isVendorKind(e.kind) || e.kind === "texts") {
    for (const cve of list) {
      if (!isObj(cve) || typeof cve.id !== "string" || !CVE_ID.test(cve.id)) return `${at}: a CVE id is missing or invalid`;
    }
  }
  return v;
}

// What makes a vendor's listed files not one usable set, or null: one vendor file, or every part 1..parts
// listed once with one parts value (names are unique, so the count settles it), never both kinds.
function setProblem(es: IndexFileEntry[]): string | null {
  if (es.some((e) => e.kind === "vendor") && es.some((e) => e.kind === "vendor-part")) return "listed both as one file and as a part set";
  if (es[0]?.kind === "vendor") return null;
  const of = es[0]?.parts;
  if (es.some((e) => e.parts !== of)) return "its part files disagree on the number of parts";
  if (es.length !== of) return `${es.length} of its ${of} part files are listed`;
  return null;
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

// U6.12: the coverage page's build step reads only index.json and the catalog it lists, with the same
// fetch and checks as the sync. Any failure is the reason; the caller fails the build.
export async function fetchIndexAndCatalog(deps: SyncDeps): Promise<{ ok: true; index: PublishedIndex; catalog: unknown } | { ok: false; reason: string }> {
  if (!globalThis.crypto?.subtle) return { ok: false, reason: "crypto.subtle is not available, so file hashes cannot be checked" };
  const got = await get(deps, INDEX_PATH, MAX_INDEX_BYTES);
  if (got.status !== "ok") return { ok: false, reason: `index.json: ${got.status === "error" ? got.why : "not found"}` };
  const index = checkIndex(got.bytes, () => {});
  if (typeof index === "string") return { ok: false, reason: index };
  const e = index.files.find((f) => f.kind === "catalog") as IndexFileEntry; // checkIndex requires one
  const g = await get(deps, e.path, e.bytes);
  if (g.status !== "ok") return { ok: false, reason: `catalog: ${g.status === "error" ? g.why : "not found"}` };
  if ((await sha256Hex(g.bytes)) !== e.sha256) return { ok: false, reason: "catalog: sha256 does not match the index" };
  const catalog = checkData(e, g.bytes);
  if (typeof catalog === "string") return { ok: false, reason: catalog };
  return { ok: true, index, catalog };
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
    const parsed = new Map<IndexFileEntry, Obj>(); // each vendor or vendor-part entry that passed its checks
    const vendors = new Map<string, unknown[]>();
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
        if (e.kind === "texts") {
          // Optional: a failed texts file leaves the page without vendor text; it never fails the sync or marks a vendor.
          warn(`${shape}; vendor text is not available`);
          continue;
        }
        if (!isVendorKind(e.kind)) return { ok: false, reason: shape };
        if (!unverifiedVendors.has(slugOf(e))) unverifiedVendors.set(slugOf(e), shape);
        continue;
      }
      if (isVendorKind(e.kind)) parsed.set(e, shape);
      else singles.set(e.kind, shape);
    }
    if (refetch) {
      // A 404 on a hashed file: the index may have moved on. Refetch it once (ARCHITECTURE 4.1).
      refetched = true;
      continue;
    }
    // U3.12: a vendor's files are used only as one whole set: its one vendor file, or every part,
    // each verified, with no CVE in two parts. Anything else makes the vendor unverified.
    const bySlug = new Map<string, IndexFileEntry[]>();
    for (const e of idx.files) if (isVendorKind(e.kind)) bySlug.set(slugOf(e), [...(bySlug.get(slugOf(e)) ?? []), e]);
    for (const [slug, es] of bySlug) {
      if (unverifiedVendors.has(slug)) continue;
      const problem = setProblem(es);
      if (problem) {
        unverifiedVendors.set(slug, `vendor ${slug}: ${problem}`);
        continue;
      }
      const ordered = [...es].sort((a, b) => (a.part ?? 0) - (b.part ?? 0)).map((e) => parsed.get(e) as Obj);
      const ids = new Set<string>();
      let twice = false;
      for (const f of ordered) {
        // As the CLI: only a CVE in two files of the set counts, not a repeat within one file.
        const own = new Set((f.cves as Obj[]).map((c) => c.id as string));
        for (const id of own) {
          if (ids.has(id)) twice = true;
          ids.add(id);
        }
      }
      if (twice) unverifiedVendors.set(slug, `vendor ${slug}: a CVE is in more than one of its part files`);
      else vendors.set(slug, ordered);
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
      texts: singles.get("texts"),
      vendors,
      unverifiedVendors,
      allUnverified,
      warnings,
    };
  }
}

// The page's own dependencies: the browser's fetch, the public bucket and the clock.
export const pageSyncDeps = (): SyncDeps => ({ fetch: globalThis.fetch.bind(globalThis), baseUrl: DEFAULT_BASE_URL, now: () => new Date() });

// U6.3: the page's sync as a whole has a deadline, and the user can cancel it. Either one aborts the
// request in flight and ends in ok: false with the reason, so every result is unverified.
export async function syncWithDeadline(deps: SyncDeps, opts: { deadlineMs: number; signal?: AbortSignal }): Promise<SyncResult> {
  const ac = new AbortController();
  let why = "";
  const stop = (reason: string) => {
    if (ac.signal.aborted) return;
    why = reason;
    ac.abort();
  };
  const ended = new Promise<SyncResult>((resolve) => ac.signal.addEventListener("abort", () => resolve({ ok: false, reason: why }), { once: true }));
  const timer = setTimeout(() => stop(`the data download passed its deadline of ${Math.round(opts.deadlineMs / 1000)} s and was stopped`), opts.deadlineMs);
  const onCancel = () => stop("the data download was cancelled");
  if (opts.signal?.aborted) onCancel();
  else opts.signal?.addEventListener("abort", onCancel, { once: true });
  // Each request ends when its own signal or this run's fires. Joined by hand: AbortSignal.any is too new
  // for the browsers Vite's default build targets.
  const fetchUntil: typeof fetch = (input, init) => {
    const own = init?.signal;
    if (!own) return deps.fetch(input, { ...init, signal: ac.signal });
    const both = new AbortController();
    const end = () => both.abort();
    if (own.aborted || ac.signal.aborted) end();
    // Kept until the run ends, not until fetch resolves: the body is still read after that. A run makes a few dozen requests.
    own.addEventListener("abort", end, { once: true });
    ac.signal.addEventListener("abort", end, { once: true });
    return deps.fetch(input, { ...init, signal: both.signal });
  };
  try {
    return await Promise.race([syncPublishedData({ ...deps, fetch: fetchUntil }), ended]);
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", onCancel);
  }
}
