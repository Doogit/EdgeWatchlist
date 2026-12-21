// U4.3: `edge-watchlist sync` (ARCHITECTURE 4.1, D-53, D-59). Fetches v1/index.json, then every data
// file it lists, whole, one at a time, in index order, checks each against its SHA-256 and keeps a
// verified local copy. Nothing is written unless the sync gets far enough to keep a consistent set:
// the data files first, then missing-records.json, then the local index last.
//
// Exit codes (ARCHITECTURE 4.3): 0 synced (a vendor out of sync still exits 0; its devices are
// unverified); 2 could not sync: index.json unreachable or invalid, a seq rollback, a schema_version
// this CLI cannot read, a catalog, signals or safe-versions file that fails its check, or stale data
// or a last ingest over 24 hours in the future (the verified files are still kept in both cases).
import { ensureDir, writePrivateFile } from "./dirs.ts";
import {
  CVE_ID,
  checkData,
  checkIndex,
  DATA_PATH,
  type IndexFileEntry,
  isData,
  isObj,
  isPartEntry,
  isVendorKind,
  labelOf,
  type LocalIndex,
  MAX_DATA_BYTES,
  MAX_INDEX_FILES,
  MAX_TOTAL_BYTES,
  parseJson,
  type RemoteIndex,
  RFC3339,
  setProblem,
  sha256Hex,
  slugOf,
  VENDOR_SLUG,
} from "./published-checks.ts";

// The project-owned public data URL (D-50, 2026-12-19): Netlify proxy rewrite to the public bucket.
export const DEFAULT_BASE_URL = "https://edgewatchlist.com/data/";

// Largest index.json the CLI reads; a bigger response fails the sync (exit 2).
export const MAX_INDEX_BYTES = 1024 * 1024;

export { MAX_DATA_BYTES, MAX_INDEX_FILES, MAX_TOTAL_BYTES, sha256Hex };

// The rules_format major this CLI understands (ARCHITECTURE 4.1).
export const SUPPORTED_RULES_FORMAT_MAJOR = 1;

// The reason recorded for a CVE that vanished from a newer vendor file (D-59).
export const MISSING_REASON = "record missing from published data";

// Where sync keeps its files. Names are "/"-separated and relative: a data file is kept under its
// published path (e.g. "v1/vendors/fortinet.<sha16>.json"); LOCAL_INDEX and MISSING_RECORDS are
// sync's own files. read returns null when the file is not there; remove ignores a missing file.
export interface Store {
  read(name: string): Uint8Array | null;
  write(name: string, data: Uint8Array): void;
  remove(name: string): void;
}

export const LOCAL_INDEX = "index.json";
export const MISSING_RECORDS = "missing-records.json";

export type SyncDeps = {
  fetch: typeof fetch;
  baseUrl: string; // ends with "/"; a path from index.json is appended to it
  now: () => Date;
  cliVersion: string; // plain semver; the User-Agent is exactly edge-watchlist-cli/<cliVersion>
  timeoutMs?: number; // time limit per request, body included; FETCH_TIMEOUT_MS when not given
};

// A request, body included, that takes longer than this is an error, so a host that stalls cannot
// hang a scheduled sync. Room for a 10 MiB file at about 100 KB/s.
export const FETCH_TIMEOUT_MS = 120_000;

export type MissingRecord = { vendor: string; cve: string; reason: string };

export type SyncResult = {
  exitCode: 0 | 2;
  messages: string[]; // notices, warnings and errors, one line each, for stderr
  outOfSync: string[]; // vendor names whose file failed its check; their devices are unverified
  missing: MissingRecord[];
};

export type { IndexFileEntry, LocalIndex };

const INDEX_PATH = "v1/index.json";
const STALE_MS = 24 * 3600_000;
// Each number up to 9 digits; a pre-release tag is compared but never printed (it is free text).
const SEMVER = /^(\d{1,9})\.(\d{1,9})\.(\d{1,9})(-[0-9A-Za-z.-]+)?$/;

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

// Files go under dir via ensureDir/writePrivateFile (D-56: dirs 0700, files 0600 on Unix).
export function diskStore(dir: string): Store {
  return {
    read(name) {
      try {
        return Deno.readFileSync(`${dir}/${name}`);
      } catch (e) {
        if (e instanceof Deno.errors.NotFound) return null;
        throw e;
      }
    },
    write(name, data) {
      const parts = name.split("/");
      let d = dir;
      ensureDir(d);
      for (const p of parts.slice(0, -1)) {
        d = `${d}/${p}`;
        ensureDir(d);
      }
      writePrivateFile(`${dir}/${name}`, data);
    },
    remove(name) {
      try {
        Deno.removeSync(`${dir}/${name}`);
      } catch (e) {
        if (!(e instanceof Deno.errors.NotFound)) throw e;
      }
    },
  };
}

export function memoryStore(): Store & { files: Map<string, Uint8Array> } {
  const files = new Map<string, Uint8Array>();
  return {
    files,
    read: (name) => files.get(name) ?? null,
    write: (name, data) => void files.set(name, data),
    remove: (name) => void files.delete(name),
  };
}

function readJson(store: Store, name: string): unknown {
  const b = store.read(name);
  if (b === null) return null;
  try {
    return parseJson(b);
  } catch {
    // A fixed reason: the parse error quotes the file, which holds fetched free text.
    throw new Error(`${name} is not UTF-8 JSON`);
  }
}

// Throws when the file is there but unreadable.
export function readLocalIndex(store: Store): LocalIndex | null {
  const v = readJson(store, LOCAL_INDEX);
  if (v === null) return null;
  // The fields the not-modified path and the missing-record and removal steps read.
  const s = isObj(v) ? v.status : null;
  if (
    !isObj(v) ||
    !Number.isSafeInteger(v.seq) ||
    typeof v.rules_format !== "string" ||
    typeof v.latest_cli_version !== "string" ||
    !isObj(s) ||
    typeof s.last_ingest_at !== "string" ||
    !RFC3339.test(s.last_ingest_at) ||
    Number.isNaN(Date.parse(s.last_ingest_at)) ||
    !Array.isArray(v.files) ||
    !v.files.every(isLocalEntry) ||
    !Array.isArray(v.out_of_sync) ||
    !v.out_of_sync.every((n) => typeof n === "string" && VENDOR_SLUG.test(n))
  ) {
    throw new Error(`${LOCAL_INDEX} is not a local index`);
  }
  return v as LocalIndex;
}

const isLocalEntry = (f: unknown): boolean =>
  isObj(f) &&
  typeof f.kind === "string" &&
  typeof f.name === "string" &&
  // A vendor name is printed, so it must be a slug; other names are never printed.
  (f.kind !== "vendor" || VENDOR_SLUG.test(f.name)) &&
  (f.kind !== "vendor-part" || isPartEntry(f)) &&
  typeof f.path === "string" &&
  DATA_PATH.test(f.path) &&
  typeof f.sha256 === "string" &&
  /^[0-9a-f]{64}$/.test(f.sha256) &&
  Number.isInteger(f.bytes);

// Throws when the file is there but unreadable.
export function readMissingRecords(store: Store): MissingRecord[] {
  const v = readJson(store, MISSING_RECORDS);
  if (v === null) return [];
  if (!Array.isArray(v)) throw new Error(`${MISSING_RECORDS} is not a list`);
  // Each entry is printed, so it must have the shape sync writes.
  for (const r of v) {
    if (
      !isObj(r) ||
      typeof r.vendor !== "string" ||
      !VENDOR_SLUG.test(r.vendor) ||
      typeof r.cve !== "string" ||
      !CVE_ID.test(r.cve) ||
      typeof r.reason !== "string" ||
      !/^[\x20-\x7e]*$/.test(r.reason)
    ) {
      throw new Error(`${MISSING_RECORDS} has an entry that is not a missing record`);
    }
  }
  return v as MissingRecord[];
}

type Got =
  | { status: "ok"; bytes: Uint8Array; etag: string | null }
  | { status: "not-modified" }
  | { status: "not-found" }
  | { status: "error"; why: string };

// One whole-file GET: no query, only the User-Agent, Accept and (index.json only) If-None-Match.
// A body over max bytes is refused. The whole request, body included, has a time limit.
async function get(deps: SyncDeps, path: string, max: number, ifNoneMatch?: string): Promise<Got> {
  const ms = deps.timeoutMs ?? FETCH_TIMEOUT_MS;
  const ac = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  // Raced against each step, so a fetch that ignores the abort signal cannot hang the sync either.
  const timedOut = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const e = new Error(`timed out after ${ms / 1000} s`);
      ac.abort(e); // a fetch that honours the signal rejects with this same error
      reject(e);
    }, ms);
  });
  timedOut.catch(() => {});
  const within = <T>(p: Promise<T>) => Promise.race([p, timedOut]);
  try {
    return await getWithin(deps, path, max, ac.signal, within, ifNoneMatch);
  } finally {
    clearTimeout(timer);
  }
}

async function getWithin(
  deps: SyncDeps,
  path: string,
  max: number,
  signal: AbortSignal,
  within: <T>(p: Promise<T>) => Promise<T>,
  ifNoneMatch?: string,
): Promise<Got> {
  const headers: Record<string, string> = { "user-agent": `edge-watchlist-cli/${deps.cliVersion}`, accept: "application/json" };
  if (ifNoneMatch !== undefined) headers["if-none-match"] = ifNoneMatch;
  let res: Response;
  try {
    // A redirect could send the request to another host: it is an error, never followed.
    res = await within(deps.fetch(deps.baseUrl + path, { headers, redirect: "error", signal }));
  } catch (e) {
    return { status: "error", why: `could not fetch (${errText(e)})` };
  }
  if (res.status !== 200) {
    await within(res.body?.cancel() ?? Promise.resolve()).catch(() => {});
    if (res.status === 304 && ifNoneMatch !== undefined) return { status: "not-modified" };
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
  return { status: "ok", bytes, etag: res.headers.get("etag") };
}

// Every file the local index names is still held with its sha256.
async function allHeld(store: Store, files: IndexFileEntry[]): Promise<boolean> {
  for (const f of files) {
    if (!isObj(f) || typeof f.path !== "string" || !DATA_PATH.test(f.path)) return false;
    const b = store.read(f.path);
    if (!b || b.byteLength !== f.bytes || (await sha256Hex(b)) !== f.sha256) return false;
  }
  return true;
}

function semver(v: string): [number, number, number, boolean] | null {
  const m = SEMVER.exec(v);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3]), m[4] !== undefined] : null;
}

function isNewer(latest: string, current: string): boolean {
  const a = semver(latest);
  const b = semver(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return (a[i] as number) > (b[i] as number);
  return !a[3] && b[3]; // 1.0.0 is newer than 1.0.0-rc.1
}

// The update notices and the stale check, for a fresh or a not-modified index.
function finish(idx: RemoteIndex, deps: SyncDeps, messages: string[]): 0 | 2 {
  const latest = semver(idx.latest_cli_version);
  if (latest === null) {
    // The value is fetched free text, so it is never printed.
    messages.push("index.json latest_cli_version is not a version; the update check was skipped");
  } else if (isNewer(idx.latest_cli_version, deps.cliVersion)) {
    // Only the three numbers are printed; a pre-release tag is fetched free text.
    const shown = `${latest[0]}.${latest[1]}.${latest[2]}${latest[3] ? " (a pre-release)" : ""}`;
    messages.push(`a newer CLI is out: ${shown} (this is ${deps.cliVersion}); please update`);
  }
  const rf = Number(idx.rules_format.split(".")[0]);
  if (rf > SUPPORTED_RULES_FORMAT_MAJOR) {
    messages.push(
      `the data uses rules_format ${idx.rules_format}, newer than this CLI understands; update the CLI (until then every device is unverified)`,
    );
  }
  const last = idx.status.last_ingest_at;
  const age = deps.now().getTime() - Date.parse(last);
  if (age > STALE_MS) {
    messages.push(`data is stale: the last ingest was at ${last}, more than 24 hours ago`);
    return 2;
  }
  // A date this far ahead is not clock skew; left alone it would never turn stale.
  if (age < -STALE_MS) {
    messages.push(`the last ingest time ${last} is more than 24 hours in the future, so staleness cannot be checked`);
    return 2;
  }
  return 0;
}

const entryOf = (e: IndexFileEntry): IndexFileEntry => ({
  kind: e.kind,
  name: e.name,
  path: e.path,
  sha256: e.sha256,
  bytes: e.bytes,
  ...(e.kind === "vendor-part" ? { vendor: e.vendor, part: e.part, parts: e.parts } : {}),
});

export async function sync(store: Store, deps: SyncDeps): Promise<SyncResult> {
  const messages: string[] = [];
  let local: LocalIndex | null = null;
  let records: MissingRecord[] = [];
  try {
    local = readLocalIndex(store);
  } catch (e) {
    messages.push(
      `the local index could not be read (${errText(e)}); syncing from scratch: CVEs that vanished since the last sync are not recorded missing this run, and old data files are left in place`,
    );
  }
  let unreadableRecords: Uint8Array | null = null; // kept aside before the file is rewritten
  try {
    records = readMissingRecords(store);
  } catch (e) {
    unreadableRecords = store.read(MISSING_RECORDS);
    messages.push(`${MISSING_RECORDS} could not be read (${errText(e)})`);
  }
  const fail = (line: string): SyncResult => ({
    exitCode: 2,
    messages: [...messages, line],
    outOfSync: local?.out_of_sync ?? [],
    missing: records,
  });

  // Conditional GET only when the local copy is complete, so an out-of-sync vendor is retried.
  const etag = local && local.out_of_sync.length === 0 && typeof local.etag === "string" ? local.etag : undefined;
  let got = await get(deps, INDEX_PATH, MAX_INDEX_BYTES, etag);
  if (got.status === "not-modified" && local) {
    if (await allHeld(store, local.files)) {
      const code = finish(local, deps, messages);
      for (const r of records) messages.push(`${r.vendor} ${r.cve}: ${r.reason}; reported unverified`);
      return { exitCode: code, messages, outOfSync: local.out_of_sync, missing: records };
    }
    // A held file was deleted or changed: sync in full so it is fetched again.
    got = await get(deps, INDEX_PATH, MAX_INDEX_BYTES);
  }

  // path -> bytes and the full sha256 they matched this run. A path holds only 16 hex of the hash, so
  // an entry reuses the bytes only when its full sha256 is the one they matched.
  const verified = new Map<string, { sha256: string; bytes: Uint8Array }>();
  const verifiedAs = (e: IndexFileEntry) => {
    const v = verified.get(e.path);
    return v && v.sha256 === e.sha256 ? v.bytes : undefined;
  };
  const fetched = new Set<string>(); // paths fetched this run, to write
  let refetched = false;
  let firstSeq = -1; // the seq of the index fetched before a refetch
  // An index refetched after a 404 or 400 repeats its warnings; each is given once.
  const warn = (line: string) => void (messages.includes(line) || messages.push(line));
  for (;;) {
    if (got.status !== "ok") return fail(`index.json: ${got.status === "error" ? got.why : got.status}`);
    const idx = checkIndex(got.bytes, warn);
    if (typeof idx === "string") return fail(idx);
    if (local && idx.seq < local.seq) {
      return fail(
        `index.json seq ${idx.seq} is older than the local copy's seq ${local.seq}: refused as a possible rollback, local data kept`,
      );
    }
    if (idx.seq < firstSeq) {
      return fail(`index.json seq ${idx.seq} is older than the seq ${firstSeq} fetched just before: refused, local data kept`);
    }
    firstSeq = idx.seq;

    const failed = new Map<string, string>(); // vendor name -> why
    const newIds = new Map<string, Set<string>>(); // vendor name -> CVE ids in its verified file or part set
    const idsOf = new Map<IndexFileEntry, Set<string>>(); // each verified vendor or vendor-part entry -> its CVE ids
    let refetch = false;
    for (const e of idx.files as IndexFileEntry[]) {
      if (!isData(e.kind)) continue;
      let bytes = verifiedAs(e);
      if (!bytes) {
        const held = store.read(e.path);
        if (held && held.byteLength === e.bytes && (await sha256Hex(held)) === e.sha256) bytes = held;
      }
      let why = "";
      for (let attempt = 0; !bytes && attempt < 2; attempt++) {
        const g = await get(deps, e.path, e.bytes);
        if (g.status === "not-found") {
          if (!refetched) refetch = true;
          why = "not found (HTTP 404 or 400)";
          break;
        }
        if (g.status === "error") why = g.why;
        else if (g.status === "ok" && (await sha256Hex(g.bytes)) === e.sha256) {
          bytes = g.bytes;
          fetched.add(e.path);
        } else why = "sha256 does not match the index";
      }
      if (refetch) break;
      const shape = bytes ? checkData(e, bytes) : `${labelOf(e)}: ${why}`;
      if (typeof shape === "string" || !bytes) {
        fetched.delete(e.path);
        if (!isVendorKind(e.kind)) return fail(`${shape}; exit without changing the local data`);
        if (!failed.has(slugOf(e))) failed.set(slugOf(e), shape as string);
        continue;
      }
      verified.set(e.path, { sha256: e.sha256, bytes });
      if (isVendorKind(e.kind)) idsOf.set(e, shape);
    }
    if (refetch) {
      // A 404 or 400 on a hashed file: the index may have moved on. Refetch it once (ARCHITECTURE 4.1).
      refetched = true;
      got = await get(deps, INDEX_PATH, MAX_INDEX_BYTES);
      continue;
    }

    // U3.12: a vendor's files are used only as one whole set: its one vendor file, or every part,
    // each verified, with no CVE in two parts. Anything else puts the vendor out of sync.
    const bySlug = new Map<string, IndexFileEntry[]>();
    for (const e of idx.files as IndexFileEntry[]) {
      if (isVendorKind(e.kind)) bySlug.set(slugOf(e), [...(bySlug.get(slugOf(e)) ?? []), e]);
    }
    for (const [vendor, es] of bySlug) {
      if (failed.has(vendor)) continue;
      const why = setProblem(es);
      if (why) {
        failed.set(vendor, why);
        continue;
      }
      const ids = new Set<string>();
      let twice = false;
      for (const e of [...es].sort((a, b) => (a.part ?? 0) - (b.part ?? 0))) {
        for (const id of idsOf.get(e) ?? []) {
          if (ids.has(id)) twice = true;
          ids.add(id);
        }
      }
      if (twice) failed.set(vendor, "a CVE is in more than one of its part files");
      else newIds.set(vendor, ids);
    }

    // The CVE ids of a held set (a vendor file or a part set), or null when one of its files cannot be read.
    const setIds = (es: IndexFileEntry[]): Set<string> | null => {
      const out = new Set<string>();
      for (const e of es) {
        const b = verifiedAs(e) ?? store.read(e.path);
        const r = b === null ? null : checkData(e, b);
        if (r === null || typeof r === "string") return null;
        for (const id of r) out.add(id);
      }
      return out;
    };

    // D-59: a CVE in the previous vendor file or part set that the newer set lacks stays, as unverified,
    // until it reappears. Compared over the union of each set's CVE ids, whatever kind each side is.
    // Withdrawn CVEs stay in their file, so they are never missing.
    const prev = new Map<string, IndexFileEntry[]>();
    for (const f of local?.files ?? []) {
      if (isVendorKind(f.kind)) prev.set(slugOf(f), [...(prev.get(slugOf(f)) ?? []), f]);
    }
    for (const [vendor, ids] of newIds) {
      const old = prev.get(vendor);
      if (!old) {
        // Out of sync last run with no copy held: the CVEs its earlier file named are not known.
        if (local?.out_of_sync.includes(vendor)) {
          messages.push(
            `${vendor}: it was out of sync last run and no copy was held, so CVEs that vanished from its earlier file cannot be listed`,
          );
        }
        continue;
      }
      const oldIds = setIds(old);
      if (!oldIds) {
        messages.push(`${vendor}: its previous copy could not be read, so CVEs that vanished from it cannot be listed`);
        continue;
      }
      for (const cve of oldIds) {
        if (!ids.has(cve) && !records.some((r) => r.vendor === vendor && r.cve === cve)) {
          records.push({ vendor, cve, reason: MISSING_REASON });
        }
      }
    }
    // A vendor the newer index no longer lists: every CVE its held copy named is missing too.
    const listed = new Set(bySlug.keys());
    for (const [vendor, old] of prev) {
      if (listed.has(vendor)) continue;
      const oldIds = setIds(old);
      const held = oldIds ? "its CVEs are recorded missing" : "its previous copy could not be read, so its CVEs cannot be listed";
      messages.push(`${vendor}: no longer in the published index; ${held} and its devices are unverified`);
      for (const cve of oldIds ?? []) {
        if (!records.some((r) => r.vendor === vendor && r.cve === cve)) records.push({ vendor, cve, reason: MISSING_REASON });
      }
    }
    // Out of sync last run with no copy held, and now not listed either.
    for (const vendor of local?.out_of_sync ?? []) {
      if (listed.has(vendor) || prev.has(vendor)) continue;
      messages.push(
        `${vendor}: no longer in the published index; no copy was held, so its CVEs cannot be listed and its devices are unverified`,
      );
    }
    records = records.filter((r) => !newIds.get(r.vendor)?.has(r.cve));

    // The local index names only files held and verified: a vendor that failed keeps its old copy (a
    // vendor file or a whole part set). The old copy is named only while every file of it is still held
    // with its sha256.
    const files: IndexFileEntry[] = [];
    const keptOld = new Set<string>();
    const done = new Set<string>(); // failed vendors already handled
    for (const e of idx.files as IndexFileEntry[]) {
      if (!isData(e.kind)) continue;
      if (!isVendorKind(e.kind)) {
        if (verifiedAs(e) !== undefined) files.push(entryOf(e));
        continue;
      }
      const vendor = slugOf(e);
      if (!failed.has(vendor)) files.push(entryOf(e));
      else if (!done.has(vendor)) {
        done.add(vendor);
        const old = prev.get(vendor);
        if (old && (await allHeld(store, old))) {
          files.push(...old.map(entryOf));
          keptOld.add(vendor);
        }
      }
    }
    for (const [vendor, why] of failed) {
      const kept = keptOld.has(vendor) ? "the previous copy is kept" : "no copy is held";
      messages.push(`${vendor}: data out of sync (${why}); ${kept} and its devices are unverified`);
    }
    for (const r of records) messages.push(`${r.vendor} ${r.cve}: ${r.reason}; reported unverified`);

    // Only files the new local index names: one verified from an index replaced after a 404 is not.
    const keep = new Set(files.map((f) => f.path));
    for (const p of fetched) if (keep.has(p)) store.write(p, verified.get(p)?.bytes as Uint8Array);
    if (unreadableRecords) {
      const aside = `missing-records.unreadable-${deps.now().getTime()}.json`;
      store.write(aside, unreadableRecords);
      messages.push(
        `the unreadable ${MISSING_RECORDS} was kept as ${aside}; the records it held are no longer reported unverified`,
      );
    }
    store.write(MISSING_RECORDS, new TextEncoder().encode(`${JSON.stringify(records, null, 2)}\n`));
    const out: LocalIndex = { ...idx, files, out_of_sync: [...failed.keys()], etag: got.etag };
    store.write(LOCAL_INDEX, new TextEncoder().encode(`${JSON.stringify(out, null, 2)}\n`));
    // Data files the new local index no longer names are superseded. Only published data paths are
    // removed, so a damaged local index cannot point this at any other file.
    // The sync has succeeded by now, so a file that cannot be removed (in use, say) is only a warning.
    for (const f of local?.files ?? []) {
      if (typeof f?.path === "string" && DATA_PATH.test(f.path) && !keep.has(f.path)) {
        try {
          store.remove(f.path);
        } catch {
          messages.push(`an old data file could not be removed (${f.path}); it is no longer used and can be deleted`);
        }
      }
    }

    const code = finish(idx, deps, messages);
    return { exitCode: code, messages, outOfSync: [...failed.keys()], missing: records };
  }
}
