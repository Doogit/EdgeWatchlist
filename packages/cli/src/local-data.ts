// U4.8: the shared loader for commands that read the synced local copy (safe-versions now, the
// catalog for U4.4b next). It returns one parsed data file of a single-entry kind ("catalog",
// "signals", "safe-versions"), but only when the copy is usable: a local index exists, the data is
// not stale (ARCHITECTURE 4.3: older than 24 hours is refused, not used), the kind is held, the file is still there and still matches its sha256 and size, and it is JSON
// with a schema_version this CLI reads. Anything else is a refusal with a fixed reason: the files hold
// fetched free text, so no reason ever quotes them. The caller validates the file's own shape.
import { type LocalIndex, readLocalIndex, sha256Hex, type Store } from "./sync.ts";

const STALE_MS = 24 * 3600_000;
const RUN_SYNC = "run `edge-watchlist sync`";

export type LoadResult = { ok: true; index: LocalIndex; data: Record<string, unknown> } | { ok: false; reason: string };

const refuse = (reason: string): LoadResult => ({ ok: false, reason });

export async function loadLocalFile(store: Store, kind: string, now: () => Date): Promise<LoadResult> {
  let index: LocalIndex | null;
  try {
    index = readLocalIndex(store);
  } catch {
    return refuse(`the local data could not be read; ${RUN_SYNC}`);
  }
  if (index === null) return refuse(`there is no synced data; ${RUN_SYNC}`);

  const last = index.status.last_ingest_at;
  const age = now().getTime() - Date.parse(last);
  if (age > STALE_MS) return refuse(`the local data is stale: the last ingest was at ${last}, more than 24 hours ago; ${RUN_SYNC}`);
  if (age < -STALE_MS) return refuse(`the last ingest time ${last} is more than 24 hours in the future, so staleness cannot be checked; ${RUN_SYNC}`);

  // out_of_sync holds vendor slugs only, so it is not checked for these kinds. Sync keeps one entry
  // per single kind and does not constrain its name, so the entry is found by kind alone.
  const entry = index.files.find((f) => f.kind === kind);
  if (!entry) return refuse(`the ${kind} data is not in the local data; ${RUN_SYNC}`);

  const bytes = store.read(entry.path);
  if (bytes === null || bytes.byteLength !== entry.bytes || (await sha256Hex(bytes)) !== entry.sha256) {
    return refuse(`the local ${kind} file is missing or does not match the local index; ${RUN_SYNC}`);
  }
  let data: unknown;
  try {
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return refuse(`the local ${kind} file is not UTF-8 JSON; ${RUN_SYNC}`);
  }
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    return refuse(`the local ${kind} file is not a JSON object; ${RUN_SYNC}`);
  }
  const sv = (data as Record<string, unknown>).schema_version;
  if (typeof sv === "string" && /^[1-9][0-9]{0,8}\.[0-9]{1,9}$/.test(sv) && Number(sv.split(".")[0]) > 1) {
    return refuse(`the local ${kind} file uses a newer schema_version than this CLI reads; update the CLI`);
  }
  if (typeof sv !== "string" || !/^1\.(0|[1-9][0-9]*)$/.test(sv)) {
    return refuse(`the local ${kind} file's schema_version is not 1.x; ${RUN_SYNC}`);
  }
  return { ok: true, index, data: data as Record<string, unknown> };
}
