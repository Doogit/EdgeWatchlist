// U4.6: local history (D-35, D-56, ARCHITECTURE 4.3 and 7.2). One JSON file per client in the state
// folder, named by a slug of the client name with a collision check (the real name is kept inside).
// Keyed by device and CVE: first seen, each verdict and priority change with its date, withdrawn date,
// acknowledged date and note (cleared, and kept as an `ack_cleared` event, when the item gets worse). Writes are atomic (temp file in the same folder, fsync, rename) and keep one
// `.bak` of the previous good file. A file that cannot be read is never replaced by an empty history: the
// `.bak` is used with a warning, or the run stops (rule 2). Nothing here touches the network (rule 3), and
// no message names a client or device the user did not type: `check` messages name a CSV line instead.
import type { CheckDevice, CheckItem, CheckResult, StateStep, StateWriter } from "./check.ts";
import { keyOf, type ValidRow } from "./csv.ts";
import { loadSignals, prioritise, type SignalsTable } from "./priority/adapter.ts";
import { checkPerms } from "./dirs.ts";
import { loadVendorData } from "./local-data.ts";
import { readLocalIndex, sha256Hex, type Store } from "./sync.ts";

export const STATE_SCHEMA_VERSION = "1.0";

/** A state problem whose message is safe to print: it names a CSV line or what the user typed, never a file name. */
export class StateError extends Error {}

export type Change = "new" | "verdict_changed" | "priority_changed" | "record_updated" | "withdrawn";

/** What the output (U4.7) prints per row, ARCHITECTURE 4.3. `cve` null is the device-level row. */
export type HistoryRow = {
  line: number;
  cve: string | null;
  verdict: string;
  change: Change | null;
  first_seen: string;
  acknowledged_at: string | null;
  note: string | null;
  withdrawn_at: string | null;
};

/**
 * One row per device of this run and: CVE item that is affected or unverified, item whose verdict changed
 * (also to not_affected or not_listed), CVE that moved to withdrawn this run, and device-level unverified row.
 */
export type HistoryView = { rows: HistoryRow[]; get(line: number, cve: string | null): HistoryRow | undefined };

/**
 * A dated event. `acknowledged` (from `ack`) carries the note, verdict and priority it covered; `ack_cleared`
 * carries the cleared `acknowledged_at` and `note` and the change that cleared it. Unknown fields are kept.
 */
export type Event = {
  at: string;
  change: Change | "acknowledged" | "ack_cleared";
  verdict?: string;
  priority?: string | null;
  note?: string | null;
  acknowledged_at?: string | null;
  reason?: Change;
};
export type Entry = {
  cve: string | null;
  /** Device-level rows only: the reason code that made the whole device unverified. */
  code?: string | null;
  /** The vendor slugs of the vendor files the entry was last seen against; the vanished check reads these files. Optional (older files). */
  vendors?: string[];
  /** The catalog products (`vendor/product`) the entry was last seen for; the vanished check looks for these; empty for an unmapped_product item (any product). Optional (older files). */
  products?: string[];
  verdict: string;
  priority: string | null;
  record_updated_at: string | null;
  first_seen: string;
  last_seen: string;
  withdrawn_at: string | null;
  acknowledged_at: string | null;
  note: string | null;
  events: Event[];
};
export type DeviceState = { device: string; key: string; entries: Entry[] };
export type StateFile = {
  schema_version: string;
  client: string;
  client_key: string;
  updated_at: string;
  /** The last `check` run that wrote this file (an `ack` does not move it). */
  last_run_at: string | null;
  devices: DeviceState[];
};

const isWindows = () => Deno.build.os === "windows";
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === "string";
const isStrOrNull = (v: unknown): boolean => v === null || typeof v === "string";
const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,}$/;
const MAX_COLLISIONS = 100;

// ---------------------------------------------------------------- file names

const RESERVED = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/;

/** D-56: a slug of the client name (ASCII letters, digits and `-`, at most 40), never a Windows device name. */
export function slugOf(client: string): string {
  const stripped = keyOf(client).normalize("NFKD").replace(/[̀-ͯ]/g, "");
  let s = stripped
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40)
    .replace(/-+$/, "");
  // A name with characters outside ASCII, or with none that can be used, loses them in the slug: add a short hash
  // of the key so such clients do not all share one file name (and run into the collision limit).
  if (s === "" || /[^ -~]/.test(stripped)) {
    s = `${s === "" ? "client" : s.slice(0, 31).replace(/-+$/, "")}-${fnv1a(keyOf(client))}`;
  }
  if (RESERVED.test(s)) s = `client-${s}`;
  return s;
}

/** FNV-1a (32 bit) of the UTF-8 bytes, as 8 hex digits: a file-name tag, not a security measure. */
function fnv1a(text: string): string {
  let h = 0x811c9dc5;
  for (const b of new TextEncoder().encode(text)) h = Math.imul(h ^ b, 0x01000193) >>> 0;
  return h.toString(16).padStart(8, "0");
}

// ---------------------------------------------------------------- atomic write

export type FsOps = { rename?: (from: string, to: string) => void };

/** D-56: Windows may refuse a rename for a moment while another program (an indexer, antivirus) holds the file. */
async function renameWithRetry(from: string, to: string, rename: (from: string, to: string) => void): Promise<void> {
  for (let i = 0; ; i++) {
    try {
      rename(from, to);
      return;
    } catch (e) {
      const busy = isWindows() && (e instanceof Deno.errors.PermissionDenied || e instanceof Deno.errors.Busy);
      if (!busy || i >= 5) throw e;
      await new Promise((r) => setTimeout(r, 50 * (i + 1)));
    }
  }
}

/**
 * D-56: write to a new 0600 temp file in the same folder, fsync it, then rename it over `path`. A crash at any
 * point leaves either the old file or the new one; a failed write removes its temp file.
 */
export async function writeFileAtomic(path: string, data: Uint8Array, ops: FsOps = {}): Promise<void> {
  const tmp = `${path}.${crypto.randomUUID()}.tmp`;
  try {
    const f = Deno.openSync(tmp, { write: true, createNew: true, mode: 0o600 });
    try {
      let n = 0;
      while (n < data.length) n += f.writeSync(data.subarray(n));
      f.syncSync();
    } finally {
      f.close();
    }
    if (!isWindows()) Deno.chmodSync(tmp, 0o600);
    await renameWithRetry(tmp, path, ops.rename ?? Deno.renameSync);
  } catch (e) {
    try {
      Deno.removeSync(tmp);
    } catch {
      // never created, or already renamed
    }
    throw e;
  }
}

// ---------------------------------------------------------------- reading

type Parsed = { ok: true; file: StateFile } | { ok: false; newer: string | null };

function validEntry(e: unknown): boolean {
  if (!isObj(e)) return false;
  if (!(e.cve === null || (isStr(e.cve) && CVE_ID.test(e.cve)))) return false;
  if (e.code !== undefined && !isStrOrNull(e.code)) return false;
  if (e.vendors !== undefined && !(Array.isArray(e.vendors) && e.vendors.every(isStr))) return false;
  if (e.products !== undefined && !(Array.isArray(e.products) && e.products.every(isStr))) return false;
  if (!isStr(e.verdict) || !isStr(e.first_seen) || !isStr(e.last_seen)) return false;
  for (const k of ["priority", "record_updated_at", "withdrawn_at", "acknowledged_at", "note"]) if (!isStrOrNull(e[k])) return false;
  return Array.isArray(e.events) && e.events.every((x) => isObj(x) && isStr(x.at) && isStr(x.change));
}

/** Strict for the fields this CLI reads; unknown fields are kept as they are (D-47). */
function parseState(bytes: Uint8Array): Parsed {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return { ok: false, newer: null };
  }
  if (!isObj(v) || !isStr(v.schema_version)) return { ok: false, newer: null };
  const m = /^([1-9][0-9]*)\.(0|[1-9][0-9]*)$/.exec(v.schema_version);
  if (m === null) return { ok: false, newer: null };
  if (m[1] !== "1") return { ok: false, newer: v.schema_version };
  // A later 1.x minor may hold a shape this CLI does not know: refuse it like a newer version rather than read it
  // as corrupt (the run would fall back to the .bak and write older content over the newer file).
  const bad: Parsed = { ok: false, newer: m[2] === "0" ? null : v.schema_version };
  if (!isStr(v.client) || !isStr(v.client_key) || !isStr(v.updated_at) || !isStrOrNull(v.last_run_at ?? null)) return bad;
  if (!Array.isArray(v.devices)) return bad;
  for (const d of v.devices) {
    if (!isObj(d) || !isStr(d.device) || !isStr(d.key) || !Array.isArray(d.entries) || !d.entries.every(validEntry)) return bad;
  }
  if (v.last_run_at === undefined) v.last_run_at = null;
  return { ok: true, file: v as unknown as StateFile };
}

type Seen = Uint8Array | "missing" | "unreadable";

function readSeen(path: string): Seen {
  try {
    return Deno.readFileSync(path);
  } catch (e) {
    return e instanceof Deno.errors.NotFound ? "missing" : "unreadable";
  }
}

const sameSeen = (a: Seen, b: Seen): boolean =>
  typeof a === "string" || typeof b === "string" ? a === b : a.length === b.length && a.every((x, i) => x === b[i]);

/** One client's file as read at the start of the run. */
export type Loaded = { dir: string; path: string; label: string; seen: Seen; file: StateFile | null };

function fileModeWarning(path: string, label: string): string | null {
  if (isWindows()) return null;
  try {
    const mode = (Deno.statSync(path).mode ?? 0) & 0o777;
    if ((mode & 0o077) === 0) return null;
    return `warning: the history file for ${label} has permissions ${mode.toString(8)}, expected 600 (owner only)`;
  } catch {
    return null;
  }
}

function loadAt(dir: string, path: string, label: string, warn: (m: string) => void): Loaded {
  const seen = readSeen(path);
  const where = `nothing was changed; repair it or move it aside (state folder: ${dir})`;
  if (seen instanceof Uint8Array) {
    const p = parseState(seen);
    if (p.ok) {
      const w = fileModeWarning(path, label);
      if (w) warn(w);
      return { dir, path, label, seen, file: p.file };
    }
    if (p.newer !== null) {
      throw new StateError(`history: the file for ${label} is from a newer version of the CLI (schema ${p.newer.slice(0, 20)}); update the CLI. Nothing was changed`);
    }
  }
  // A file that exists but cannot be read (I/O or permission error) may be newer than the .bak: stop, never replace it.
  if (seen === "unreadable") throw new StateError(`history: the file for ${label} cannot be read; ${where}`);
  const bak = readSeen(`${path}.bak`);
  if (bak instanceof Uint8Array) {
    const p = parseState(bak);
    if (p.ok) {
      warn(
        seen === "missing"
          ? `warning: the history file for ${label} is missing; using its .bak (the last good copy)`
          : `warning: the history file for ${label} could not be read; using its .bak (the last good copy); changes made after that copy may be lost; the unreadable file is replaced when this run saves`,
      );
      const w = fileModeWarning(`${path}.bak`, label);
      if (w) warn(w);
      return { dir, path, label, seen, file: p.file };
    }
    if (p.newer !== null) {
      throw new StateError(`history: the .bak for ${label} is from a newer version of the CLI (schema ${p.newer.slice(0, 20)}); update the CLI. Nothing was changed`);
    }
  }
  if (seen === "missing" && bak === "missing") return { dir, path, label, seen, file: null };
  throw new StateError(`history: the file for ${label} cannot be read, and neither can its .bak; ${where}`);
}

const exists = (path: string): boolean => {
  try {
    Deno.statSync(path);
    return true;
  } catch (e) {
    if (e instanceof Deno.errors.NotFound) return false;
    throw e;
  }
};

/**
 * Finds the client's file by its slug and the key kept inside (D-56 collision check): `<slug>.json`, then
 * `<slug>-2.json` and on. With no file yet, `file` is null and `path` is the first free name that is not in
 * `taken` (names another new client of the same run already holds, since nothing is on disk before commit).
 */
export function loadClient(dir: string, client: string, label: string, warn: (m: string) => void, taken: ReadonlySet<string> = new Set()): Loaded {
  const key = keyOf(client);
  const slug = slugOf(client);
  let free: Loaded | null = null;
  for (let i = 1; i <= MAX_COLLISIONS; i++) {
    const path = `${dir}/${i === 1 ? slug : `${slug}-${i}`}.json`;
    if (!exists(path) && !exists(`${path}.bak`)) {
      if (!taken.has(path)) free ??= { dir, path, label, seen: "missing", file: null };
      continue;
    }
    // With more than one file on this name the file read may belong to another client: name the shared name,
    // not this run's client, until its key is known.
    const shared = i > 1 || exists(`${dir}/${slug}-2.json`) || exists(`${dir}/${slug}-2.json.bak`);
    // A file that cannot be read has no key to check, so even a lone file may belong to another client whose name
    // gives the same slug ('ACME!' next to acme.json): the message does not claim it is this client's.
    // A missing file whose .bak belongs to another client says nothing about this client: its warning is dropped.
    // A file that exists but cannot be read may still be this client's, so its warnings stay.
    const held: string[] = [];
    const l = loadAt(dir, path, shared ? `a client sharing the file name of ${label}` : `${label} or a client sharing its file name`, (m) => held.push(m));
    const mine = l.file?.client_key === key;
    if (mine || l.seen !== "missing") for (const m of held) warn(m);
    if (mine) return { ...l, label };
  }
  if (free) return free;
  throw new StateError(`history: more than ${MAX_COLLISIONS} clients share the file name of ${label}; nothing was changed`);
}

/** True if the state folder exists; throws if the path is something other than a folder. */
function checkStateDir(dir: string): boolean {
  if (!exists(dir)) return false;
  if (!Deno.statSync(dir).isDirectory) throw new StateError(`history: the state folder is not a folder: ${dir}`);
  return true;
}

/** D-56: a missing state folder is made 0700; an existing one (perhaps the user's own `--state-dir`) is never chmodded. */
function ensureStateDir(dir: string): void {
  if (checkStateDir(dir)) return;
  Deno.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!isWindows()) Deno.chmodSync(dir, 0o700);
}

const STALE_LOCK_MS = 3600 * 1000;

/**
 * One `check` at a time per state folder (ARCHITECTURE 7.2): `check.lock` is made with an exclusive create and
 * removed by the caller when the run ends. A lock older than an hour is left by a run that was killed, and is
 * taken over. Returns the lock's path; throws a StateError naming it when another run holds it.
 */
export function takeCheckLock(dir: string): string {
  ensureStateDir(dir);
  const path = `${dir}/check.lock`;
  for (let i = 0; i < 2; i++) {
    try {
      Deno.writeTextFileSync(path, `${new Date().toISOString()}\n`, { createNew: true, mode: 0o600 });
      return path;
    } catch (e) {
      if (!(e instanceof Deno.errors.AlreadyExists)) throw e;
    }
    let age: number;
    try {
      age = Date.now() - (Deno.statSync(path).mtime?.getTime() ?? Date.now());
    } catch {
      continue; // removed in between: try once more
    }
    if (age <= STALE_LOCK_MS) break;
    try {
      Deno.removeSync(path);
    } catch {
      // another run took it over first: the next try reports it
    }
  }
  throw new StateError(`another check is running: the lock file ${path} exists; if no check is running, delete it and run again`);
}

/** Warnings for a state folder readable by others (Unix; Windows relies on the profile's ACLs). */
export function stateDirWarnings(dir: string): string[] {
  try {
    return checkPerms(dir).map((m) => `warning: state folder ${m}`);
  } catch {
    return [];
  }
}

const STALE_TEMP_MS = 3600 * 1000;

/** A run killed between the temp write and the rename leaves `<file>[.bak].<uuid>.tmp` (the whole history): remove such files older than an hour. */
function sweepStaleTemp(dir: string, path: string): void {
  const base = path.slice(path.lastIndexOf("/") + 1);
  try {
    for (const f of Deno.readDirSync(dir)) {
      if (!f.isFile || !f.name.startsWith(`${base}.`) || !/\.[0-9a-f-]{36}\.tmp$/.test(f.name)) continue;
      const p = `${dir}/${f.name}`;
      try {
        if (Date.now() - (Deno.statSync(p).mtime?.getTime() ?? Date.now()) > STALE_TEMP_MS) Deno.removeSync(p);
      } catch {
        // gone already, or not removable: it is only a leftover
      }
    }
  } catch {
    // an unreadable folder fails the save itself with a clearer message
  }
}

/**
 * Saves `file` over what `loadClient` read: refuses if another run changed the file since (nothing is lost),
 * copies the current file to `.bak` only if it is a good one, then writes the new file. Both writes are atomic.
 */
export async function saveClient(loaded: Loaded, file: StateFile, ops: FsOps = {}): Promise<void> {
  ensureStateDir(loaded.dir);
  sweepStaleTemp(loaded.dir, loaded.path);
  const now = readSeen(loaded.path);
  if (!sameSeen(now, loaded.seen)) {
    throw new StateError(`history: the file for ${loaded.label} changed during this run (another check or ack?); it was not saved; run again`);
  }
  if (now instanceof Uint8Array && parseState(now).ok) await writeFileAtomic(`${loaded.path}.bak`, now, ops);
  await writeFileAtomic(loaded.path, new TextEncoder().encode(`${JSON.stringify(file, null, 1)}\n`), ops);
}

// ---------------------------------------------------------------- the check's state writer

/** The same form check the `check` makes on a vendor file (loadVendor in check.ts); keep the two in step. */
function vendorFileValid(data: unknown, slug: unknown): boolean {
  if (!isObj(data) || typeof data.schema_version !== "string") return false;
  const major = /^([1-9][0-9]*)\.(0|[1-9][0-9]*)$/.exec(data.schema_version)?.[1];
  if (major !== "1" || data.vendor !== slug) return false;
  if (!Array.isArray(data.cves) || !data.cves.every(isObj) || !Array.isArray(data.unmapped_products)) return false;
  const ids = new Set<string>();
  for (const cve of data.cves as Record<string, unknown>[]) {
    if (typeof cve.id !== "string" || !CVE_ID.test(cve.id) || ids.has(cve.id)) return false;
    ids.add(cve.id);
    if (cve.state !== "withdrawn" && (!Array.isArray(cve.entries) || !cve.entries.every((e) => isObj(e) && typeof e.product === "string"))) return false;
  }
  for (const u of data.unmapped_products) {
    if (!isObj(u) || typeof u.product_raw !== "string") return false;
    if (u.cves !== undefined && !(Array.isArray(u.cves) && u.cves.every((c) => typeof c === "string" && CVE_ID.test(c)))) return false;
  }
  return true;
}

/** A catalog vendor as the check reads it: the keys a CSV vendor string can match, and the product slugs by product key. */
type CatalogVendor = { slug: string; names: Set<string>; products: Map<string, string[]> };

/** The catalog's vendors (same name keys as resolve), or null when the catalog cannot be read. */
async function readCatalogVendors(store: Store, index: NonNullable<ReturnType<typeof readLocalIndex>>): Promise<CatalogVendor[] | null> {
  try {
    const f = index.files.find((x) => x.kind === "catalog");
    if (!f) return null;
    const bytes = store.read(f.path);
    if (bytes === null || bytes.byteLength !== f.bytes || (await sha256Hex(bytes)) !== f.sha256) return null;
    const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!isObj(data) || !Array.isArray(data.vendors)) return null;
    const out: CatalogVendor[] = [];
    for (const v of data.vendors) {
      if (!isObj(v) || !isStr(v.slug)) continue;
      const products = (Array.isArray(v.products) ? v.products : []).filter(isObj);
      const aliases = products.flatMap((p) => (Array.isArray(p.aliases) ? p.aliases : []).filter(isObj));
      const names = [v.slug, v.name, ...aliases.map((a) => a.vendor), ...(Array.isArray(v.out_of_scope) ? v.out_of_scope : []).map((o) => (isObj(o) ? o.vendor : null))];
      const byKey = new Map<string, string[]>();
      for (const p of products) {
        if (!isStr(p.slug)) continue;
        const pnames = [p.slug, p.name, ...(Array.isArray(p.aliases) ? p.aliases : []).filter(isObj).map((a) => a.product)];
        for (const k of new Set(pnames.filter(isStr).map(keyOf))) byKey.set(k, [...(byKey.get(k) ?? []), p.slug]);
      }
      out.push({ slug: v.slug, names: new Set(names.filter(isStr).map(keyOf)), products: byKey });
    }
    return out;
  } catch {
    return null;
  }
}

/** Per vendor file: CVE id to the product slugs its entries name, or null when it holds for any product. */
type VendorPresence = Map<string, Map<string, Set<string> | null>>;

/**
 * What the local copy's vendor files say (also vendors no device was matched against): `withdrawn` ids, and
 * `byVendor`, the CVEs of each vendor file that was read and is valid. A vendor whose file is missing, out
 * of sync or rejected has no entry, so a CVE is never called vanished because its file could not be used
 * (D-59: only a valid file can lose a CVE). `byVendor` is null when the index or the catalog cannot be read.
 */
async function readVendorIds(
  store: Store,
): Promise<{ withdrawn: string[]; byVendor: VendorPresence | null; catalog: CatalogVendor[] | null; published: Set<string> }> {
  const withdrawn: string[] = [];
  const byVendor: VendorPresence = new Map();
  // The vendor files the index lists: a vendor in the catalog with no file here will not be read until a sync
  // brings one, so an entry stored against it is checked against the device's current vendor instead.
  const published = new Set<string>();
  let index: ReturnType<typeof readLocalIndex>;
  try {
    index = readLocalIndex(store);
  } catch {
    return { withdrawn, byVendor: null, catalog: null, published };
  }
  if (!index) return { withdrawn, byVendor: null, catalog: null, published };
  // A vendor is published as one vendor file or as a part set (U3.12).
  for (const f of index.files ?? []) {
    if (f.kind === "vendor") published.add(f.name);
    else if (f.kind === "vendor-part" && isStr(f.vendor)) published.add(f.vendor);
  }
  const catalog = await readCatalogVendors(store, index);
  // A vendor out of sync is not read (D-59); the devices of a vendor whose file cannot be used are unverified in
  // the check itself and are skipped by the vanished sweep (`noVanishSweep`), so it does not blind other vendors.
  const outOfSync = new Set(Array.isArray(index.out_of_sync) ? index.out_of_sync : []);
  for (const slug of published) {
    if (outOfSync.has(slug)) continue;
    try {
      const loaded = await loadVendorData(store, index, slug);
      if (!loaded.ok) continue;
      const data = loaded.data;
      // A file the check rejects (vendor_file_invalid) is trusted for nothing here: no withdrawn mark, no presence.
      if (!vendorFileValid(data, slug)) continue;
      // Per CVE, the products its entries name; null (any product) for a withdrawn CVE and for a CVE listed under
      // an unmapped product string, which `check` applies to every device of the vendor (D-13).
      const present = new Map<string, Set<string> | null>();
      for (const c of data.cves as unknown[]) {
        if (!isObj(c) || !isStr(c.id) || !CVE_ID.test(c.id)) continue;
        if (c.state === "withdrawn") {
          withdrawn.push(c.id);
          present.set(c.id, null);
        } else present.set(c.id, new Set((c.entries as Record<string, unknown>[]).map((e) => e.product as string)));
      }
      for (const u of data.unmapped_products as Record<string, unknown>[]) {
        for (const id of Array.isArray(u.cves) ? (u.cves as string[]) : []) if (present.has(id)) present.set(id, null);
      }
      byVendor.set(slug, present);
    } catch {
      // An unreadable file makes its devices unverified in the check itself; the mark waits for a good copy.
    }
  }
  return { withdrawn, byVendor, catalog, published };
}

/**
 * The vendor slugs a device's row is matched against (ARCHITECTURE 4.1: a CVE vanishes from the vendor file it
 * was seen in, not from every file): empty when the vendor is not in the catalog, null when the catalog cannot be
 * read. Several vendors that share the CSV vendor string: those that know the product, as `check` does; all of
 * them if none does. An entry stores these slugs, so a later vendor change of the device does not move it.
 */
function vendorSlugsFor(row: ValidRow, catalog: CatalogVendor[] | null): string[] | null {
  if (catalog === null) return null;
  const key = keyOf(row.vendor);
  const cands = catalog.filter((v) => v.names.has(key));
  const pkey = keyOf(row.product);
  const own = cands.filter((v) => v.products.has(pkey));
  return (own.length > 0 ? own : cands).map((v) => v.slug).sort();
}

/** The catalog products (`vendor/product`) of the given vendors whose keys match the row's product string. */
function productsFor(row: ValidRow, catalog: CatalogVendor[] | null, slugs: readonly string[] | null): string[] {
  if (catalog === null || slugs === null) return [];
  const pkey = keyOf(row.product);
  return catalog.filter((v) => slugs.includes(v.slug)).flatMap((v) => (v.products.get(pkey) ?? []).map((p) => `${v.slug}/${p}`)).sort();
}

/**
 * The CVE ids in the given vendors' files whose entries name one of `products` (`vendor/product`), or any product
 * of a vendor none of `products` belongs to; null when one of those files was not read or is invalid.
 */
function presenceOf(
  slugs: readonly string[],
  products: readonly string[],
  byVendor: VendorPresence | null,
  cache: Map<string, Set<string> | null>,
): Set<string> | null {
  if (byVendor === null) return null;
  const id = `${slugs.join("\u0000")}\u0001${products.join("\u0000")}`;
  const hit = cache.get(id);
  if (hit !== undefined) return hit;
  let union: Set<string> | null = new Set<string>();
  for (const slug of slugs) {
    const s = byVendor.get(slug);
    if (!s) {
      union = null;
      break;
    }
    const own = new Set(products.filter((p) => p.startsWith(`${slug}/`)).map((p) => p.slice(slug.length + 1)));
    for (const [c, named] of s) if (own.size === 0 || named === null || [...named].some((p) => own.has(p))) union.add(c);
  }
  cache.set(id, union);
  return union;
}

/** Device codes that say the vendor data could not be used for this device: it cannot lose a CVE to a file it could not read. */
const NO_SWEEP_CODES = new Set(["data_out_of_sync", "data_unavailable", "data_unreadable", "rules_format_newer"]);
const noVanishSweep = (d: CheckDevice): boolean => d.code !== null && d.code !== undefined && (d.code.startsWith("vendor_file_") || NO_SWEEP_CODES.has(d.code));

const newEntry = (cve: string | null, verdict: string, priority: string | null, at: string): Entry => ({
  cve,
  verdict,
  priority,
  record_updated_at: null,
  first_seen: at,
  last_seen: at,
  withdrawn_at: null,
  acknowledged_at: null,
  note: null,
  events: [],
});

const rowOf = (line: number, e: Entry, change: Change | null): HistoryRow => ({
  line,
  cve: e.cve,
  verdict: e.verdict,
  change,
  first_seen: e.first_seen,
  acknowledged_at: e.acknowledged_at,
  note: e.note,
  withdrawn_at: e.withdrawn_at,
});

const VANISHED_REASON = "this CVE was reported for this device before and is no longer listed for this device's product in the local data; check the vendor's advisory";

const RANK = new Map([["act", 3], ["schedule", 2], ["track", 1]]);

/**
 * Panel 2026-12-14: an item gets worse when its verdict moves to affected or unverified (a withdrawn CVE
 * published again counts), or its priority level moves in any way not provably lower. Only two table levels
 * can be compared; a move into or out of `check`, `unknown`, null or an unknown string counts as worse.
 */
function escalated(change: Change | null, verdict: string, prevLevel: string | null, level: string | null): boolean {
  if (change === "verdict_changed") return verdict === "affected" || verdict === "unverified";
  if (change !== "priority_changed") return false;
  const from = prevLevel === null ? undefined : RANK.get(prevLevel);
  const to = level === null ? undefined : RANK.get(level);
  return from === undefined || to === undefined || to > from;
}

/** D-47: a stored verdict this CLI does not know (a later 1.x wrote it) counts as unverified, so it can vanish too. */
function canVanish(verdict: string): boolean {
  return verdict !== "not_affected" && verdict !== "not_listed";
}

function applyDevice(
  file: StateFile,
  d: CheckDevice & { row: NonNullable<CheckDevice["row"]> },
  at: string,
  prevRun: string | null,
  rows: HistoryRow[],
  withdrawn: ReadonlySet<string>,
  slugs: readonly string[] | null,
  products: readonly string[],
  presenceOfSlugs: (slugs: readonly string[], products: readonly string[]) => ReadonlySet<string> | null,
  vanished: (cve: string, row: ValidRow) => CheckItem,
  skipped: { n: number },
  known: ReadonlySet<string>,
): number {
  let added = 0;
  const key = keyOf(d.row.device);
  let ds = file.devices.find((x) => x.key === key);
  if (!ds) {
    if (d.status === "out_of_scope") return added; // nothing to remember about a device the tool does not cover
    ds = { device: d.row.device, key, entries: [] };
    file.devices.push(ds);
  }
  if (d.status === "unverified") {
    const code = d.code ?? "unverified";
    let e = ds.entries.find((x) => x.cve === null && x.code === code);
    let change: Change | null = null;
    if (!e) {
      e = { ...newEntry(null, "unverified", null, at), code };
      ds.entries.push(e);
      change = "new";
    } else if (e.last_seen !== prevRun) {
      change = "new"; // it cleared in between, or the device was not in the last run
    }
    if (change) e.events.push({ at, change, verdict: "unverified" });
    e.last_seen = at;
    rows.push(rowOf(d.line, e, change));
  }
  for (const it of d.items) {
    const level = it.priority?.level ?? null;
    const listed = it.verdict === "affected" || it.verdict === "unverified";
    let e = ds.entries.find((x) => x.cve === it.cve);
    let change: Change | null = null;
    if (!e) {
      if (!listed) continue;
      e = newEntry(it.cve, it.verdict, level, at);
      ds.entries.push(e);
      change = "new";
    } else if (e.withdrawn_at !== null && !withdrawn.has(it.cve)) {
      // Published again after a withdrawal. While another local vendor file still withdraws it, it is compared
      // like any other entry (no flip each run, and an escalation is still seen).
      e.withdrawn_at = null;
      change = "verdict_changed";
    } else if (e.verdict !== it.verdict) change = "verdict_changed";
    else if (e.priority !== level) change = "priority_changed";
    else if (it.updated_at !== null && e.record_updated_at !== null && it.updated_at !== e.record_updated_at) change = "record_updated";
    const prevLevel = e.priority;
    if (slugs !== null && slugs.length > 0) e.vendors = [...slugs];
    // An unmapped_product item (D-13) is not tied to the device's product: an entry first seen as one stores an empty
    // list (any product), so a later mapping of the string to another product does not make it vanish while the CVE
    // is in the file. An entry that already has products (or an older one with none stored: the device's current
    // product) keeps them, so it still vanishes once they no longer list it.
    if (it.code === "unmapped_product") {
      if (change === "new") e.products = [];
    } else if (products.length > 0) e.products = [...products];
    e.verdict = it.verdict;
    e.priority = level;
    if (it.updated_at !== null) e.record_updated_at = it.updated_at;
    e.last_seen = at;
    if (change) e.events.push({ at, change, verdict: it.verdict, priority: level });
    // An entry that the sweep below marks withdrawn in this very run keeps its ack (a withdrawn item does).
    const withdrawnNow = e.withdrawn_at === null && withdrawn.has(it.cve);
    if (e.acknowledged_at !== null && !withdrawnNow && escalated(change, it.verdict, prevLevel, level)) {
      // One event per run; `change` is already verdict_changed when the verdict and the priority both moved.
      e.events.push({ at, change: "ack_cleared", acknowledged_at: e.acknowledged_at, note: e.note, reason: change as Change });
      e.acknowledged_at = null;
      e.note = null;
    }
    if (listed || change === "verdict_changed") rows.push(rowOf(d.line, e, change));
  }
  if (d.status === "out_of_scope") return added;
  const inItems = new Set(d.items.map((i) => i.cve));
  const canLose = (e: Entry): boolean =>
    e.cve !== null && !inItems.has(e.cve) && !withdrawn.has(e.cve) && e.withdrawn_at === null && canVanish(e.verdict);
  // A vendor not in the catalog leaves the device unverified in the check itself; the sync cannot change that, so
  // it is not a skipped check and gets no warning.
  if (slugs !== null && slugs.length === 0) return added;
  if (slugs === null || noVanishSweep(d)) {
    if (ds.entries.some(canLose)) skipped.n++;
    return added;
  }
  let unchecked = false;
  // D-59: a CVE this device's history holds as affected or unverified that is in none of its vendor's files any
  // more (and not withdrawn) is unverified, never silently clean. The entry stays unverified, with a row each run,
  // until the CVE returns or is withdrawn. An ack is cleared like any other move to unverified.
  // A device unverified as a whole counts once, by its own mark, when no item is unverified; the first vanished
  // item takes that place (check.ts add(), csv-spec section 10), so the count does not double.
  let ownMark = d.status === "unverified" && !d.items.some((i) => i.verdict === "unverified");
  for (const e of ds.entries) {
    if (e.cve === null || inItems.has(e.cve) || withdrawn.has(e.cve) || e.withdrawn_at !== null) continue;
    if (!canVanish(e.verdict)) continue;
    // The files the entry was seen in (an older entry has none stored: the device's current vendor).
    // A stored vendor that has left the catalog, or that the index no longer lists a file for, cannot be read
    // (sync cannot bring it back): drop it, and
    // when none is left use the device's current vendor.
    const seenIn = (e.vendors ?? []).filter((s) => known.has(s));
    const vendorsOf = seenIn.length > 0 ? seenIn : slugs;
    // The products the entry was seen for in those files (an older entry has none stored: the device's current
    // product; an empty list, stored for an unmapped_product item, is any product). A CVE whose entries no longer
    // name them has left the device's items: it counts as vanished.
    const seenFor = (e.products ?? []).filter((p) => vendorsOf.some((v) => p.startsWith(`${v}/`)));
    const present = presenceOfSlugs(vendorsOf, e.products?.length === 0 ? [] : seenFor.length > 0 ? seenFor : products);
    if (present === null) {
      unchecked = true;
      continue;
    }
    if (present.has(e.cve)) continue;
    let change: Change | null = null;
    // The entry takes the vanished item's own level, so a CVE that returns at that level is no priority change.
    const item = vanished(e.cve, d.row);
    e.priority = item.priority?.level ?? null;
    if (e.verdict !== "unverified") {
      change = "verdict_changed";
      e.verdict = "unverified";
      e.events.push({ at, change, verdict: "unverified", priority: e.priority });
      if (e.acknowledged_at !== null) {
        e.events.push({ at, change: "ack_cleared", acknowledged_at: e.acknowledged_at, note: e.note, reason: change });
        e.acknowledged_at = null;
        e.note = null;
      }
    }
    e.last_seen = at;
    rows.push(rowOf(d.line, e, change));
    // Rule 2: the vanished CVE is also an item of this run, so the counts, the summary and the output show it.
    d.items.push(item);
    if (ownMark) ownMark = false;
    else {
      d.counts.unverified++;
      added++;
    }
  }
  if (unchecked) skipped.n++;
  return added;
}

export type StateWriterOptions = {
  dir: string;
  now: () => Date;
  /** The local data copy: withdrawn ids are read from every vendor file in it, not only the matched ones. */
  store?: Store;
  warn?: (message: string) => void;
  /** Tests only: replaces the rename of the atomic write. */
  rename?: (from: string, to: string) => void;
};

/**
 * The state writer `check` calls once per run. `write` reads every client's file and computes the rows;
 * nothing is written until `commit`, which `check` calls after the output was written.
 */
export function fileStateWriter(opts: StateWriterOptions): StateWriter {
  const warn = opts.warn ?? ((m: string) => console.error(m));
  return {
    async write(result: CheckResult): Promise<StateStep> {
      const at = opts.now().toISOString();
      if (checkStateDir(opts.dir)) for (const w of stateDirWarnings(opts.dir)) warn(w);
      const withdrawn = new Set(result.withdrawn);
      let ids: Awaited<ReturnType<typeof readVendorIds>> = { withdrawn: [], byVendor: null, catalog: null, published: new Set() };
      let signals: SignalsTable = { ok: false };
      if (opts.store) {
        ids = await readVendorIds(opts.store);
        for (const id of ids.withdrawn) withdrawn.add(id);
        if (ids.byVendor !== null) signals = await loadSignals(opts.store, opts.now);
      }
      const presenceCache = new Map<string, Set<string> | null>();
      const presenceOfSlugs = (slugs: readonly string[], products: readonly string[]) => presenceOf(slugs, products, ids.byVendor, presenceCache);
      const knownSlugs = new Set((ids.catalog ?? []).map((v) => v.slug).filter((s) => ids.published.has(s)));
      const skipped = { n: 0 };
      const vanished = (cve: string, row: ValidRow): CheckItem => ({
        cve,
        verdict: "unverified",
        reason: VANISHED_REASON,
        note: null,
        code: "record_vanished",
        fix: null,
        updated_at: null,
        priority: prioritise({ verdict: "unverified", cve: { id: cve } }, row, signals),
      });
      let vanishedCount = 0;

      const clients = new Map<string, Array<CheckDevice & { row: NonNullable<CheckDevice["row"]> }>>();
      for (const d of result.devices) {
        if (d.row === null) continue;
        const k = keyOf(d.row.client);
        const list = clients.get(k) ?? [];
        list.push(d as CheckDevice & { row: NonNullable<CheckDevice["row"]> });
        clients.set(k, list);
      }

      const rows: HistoryRow[] = [];
      const pending: Array<{ loaded: Loaded; file: StateFile }> = [];
      const taken = new Set<string>();
      for (const devices of clients.values()) {
        const first = devices[0];
        const loaded = loadClient(opts.dir, first.row.client, `the client on line ${first.line}`, warn, taken);
        taken.add(loaded.path);
        const file: StateFile = loaded.file ?? {
          schema_version: STATE_SCHEMA_VERSION,
          client: first.row.client,
          client_key: keyOf(first.row.client),
          updated_at: at,
          last_run_at: null,
          devices: [],
        };
        const prevRun = file.last_run_at;
        const lineOf = new Map<string, number>();
        for (const d of devices) {
          lineOf.set(keyOf(d.row.device), d.line);
          // Without a local data copy (no store) nothing can vanish: the slugs stay null, as before.
          const slugs = ids.byVendor === null ? null : vendorSlugsFor(d.row, ids.catalog);
          const products = productsFor(d.row, ids.catalog, slugs);
          vanishedCount += applyDevice(file, d, at, prevRun, rows, withdrawn, slugs, products, presenceOfSlugs, vanished, skipped, knownSlugs);
        }
        // D-47: a withdrawn CVE moves to withdrawn and is kept, on every device of the client.
        for (const ds of file.devices) {
          for (const e of ds.entries) {
            if (e.cve === null || e.withdrawn_at !== null || !withdrawn.has(e.cve)) continue;
            e.withdrawn_at = at;
            e.events.push({ at, change: "withdrawn" });
            const line = lineOf.get(ds.key);
            if (line === undefined) continue;
            const had = rows.findIndex((r) => r.line === line && r.cve === e.cve);
            if (had >= 0) rows[had] = rowOf(line, e, "withdrawn"); // listed this run too: one row per item
            else rows.push(rowOf(line, e, "withdrawn"));
          }
        }
        file.last_run_at = at;
        file.updated_at = at;
        pending.push({ loaded, file });
      }

      if (opts.store && skipped.n > 0) {
        warn(`warning: for ${skipped.n} device${skipped.n === 1 ? "" : "s"} with history the vendor data could not be used, so CVEs that vanished from it cannot be listed this run; run \`edge-watchlist sync\``);
      }
      result.counts.unverified += vanishedCount;
      const byKey = new Map(rows.map((r) => [`${r.line}\u0000${r.cve ?? ""}`, r] as const));
      const history: HistoryView = { rows, get: (line, cve) => byKey.get(`${line}\u0000${cve ?? ""}`) };
      return {
        history,
        commit: async () => {
          for (const p of pending) await saveClient(p.loaded, p.file, { rename: opts.rename });
        },
      };
    },
  };
}
