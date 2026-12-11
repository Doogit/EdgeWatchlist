// U4.3: `edge-watchlist sync` (ARCHITECTURE 4.1, D-53, D-59). Fetches v1/index.json, then every data
// file it lists, whole, one at a time, in index order, checks each against its SHA-256 and keeps a
// verified local copy. Signatures only; the body comes after the tests (test/sync.test.ts).

// The public data host (D-50) and bucket (migration 0018): <host>/storage/v1/object/public/published/.
export const DEFAULT_BASE_URL = "https://ujrvslhtxmigiztsiwdo.supabase.co/storage/v1/object/public/published/";

// Largest index.json the CLI reads; a bigger response fails the sync (exit 2).
export const MAX_INDEX_BYTES = 1024 * 1024;

// The rules_format major this CLI understands (ARCHITECTURE 4.1).
export const SUPPORTED_RULES_FORMAT_MAJOR = 1;

// The reason recorded for a CVE that vanished from a newer vendor file (D-59).
export const MISSING_REASON = "record missing from published data";

// Where sync keeps its files. Names are "/"-separated and relative: a data file is kept under its
// published path (e.g. "v1/vendors/fortinet.<sha16>.json"); LOCAL_INDEX and MISSING_RECORDS are
// sync's own files. read returns null when the file is not there.
export interface Store {
  read(name: string): Uint8Array | null;
  write(name: string, data: Uint8Array): void;
}

export const LOCAL_INDEX = "index.json";
export const MISSING_RECORDS = "missing-records.json";

export type SyncDeps = {
  fetch: typeof fetch;
  baseUrl: string; // ends with "/"; a path from index.json is appended to it
  now: () => Date;
  cliVersion: string; // plain semver; the User-Agent is exactly edge-watchlist-cli/<cliVersion>
};

export type MissingRecord = { vendor: string; cve: string; reason: string };

export type SyncResult = {
  exitCode: 0 | 2;
  messages: string[]; // notices, warnings and errors, one line each, for stderr
  outOfSync: string[]; // vendor names whose file failed its check; their devices are unverified
  missing: MissingRecord[];
};

export type IndexFileEntry = { kind: string; name: string; path: string; sha256: string; bytes: number };

// The local index: the remote index as verified, with files[] naming only files held and verified,
// and out_of_sync naming the vendors whose newer file could not be verified.
export type LocalIndex = {
  schema_version: string;
  seq: number;
  rules_format: string;
  latest_cli_version: string;
  status: { last_ingest_at: string; ingest_lag_minutes: number };
  files: IndexFileEntry[];
  out_of_sync: string[];
  [key: string]: unknown;
};

// Files go under dir via ensureDir/writePrivateFile (D-56: dirs 0700, files 0600 on Unix).
export function diskStore(_dir: string): Store {
  throw new Error("not implemented");
}

export function memoryStore(): Store & { files: Map<string, Uint8Array> } {
  throw new Error("not implemented");
}

export function readLocalIndex(_store: Store): LocalIndex | null {
  throw new Error("not implemented");
}

export function readMissingRecords(_store: Store): MissingRecord[] {
  throw new Error("not implemented");
}

export function sync(_store: Store, _deps: SyncDeps): Promise<SyncResult> {
  throw new Error("not implemented");
}
