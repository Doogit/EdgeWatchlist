// U3.5 Storage client for the publisher (D-50). Raw HTTP to the Storage REST API, not supabase-js: an upload must
// carry the raw Cache-Control request header (the multipart cacheControl field is mangled on hosted to
// "public, max-age=<value>") and exactly application/json (supabase-js defaults to text/plain, which the bucket
// refuses). docs/research/phase-3-verify.md sections 4 and 7. Runtime-neutral: fetch is injected or global.
// No error message carries the key: only the status and Storage's error code are reported.
import type { PublishStorage, StoredObject } from "./publish.ts";
import { CALL_TIMEOUT_MS, withTimeout } from "./timeout.ts";

export interface StorageOptions {
  url: string;
  key: string;
  bucket: string;
  fetch?: typeof fetch;
  timeoutMs?: number; // bound on each request (U7.11); default CALL_TIMEOUT_MS
}

const LIST_PAGE = 1000;
const MAX_LIST_DEPTH = 4; // v1/vendors/<file> is depth 2; deeper is not ours
const REMOVE_BATCH = 100;

export function makeStorage(o: StorageOptions): PublishStorage {
  const base = o.url.replace(/\/+$/, "");
  const doFetch = withTimeout(o.fetch ?? fetch, o.timeoutMs ?? CALL_TIMEOUT_MS);
  const auth: Record<string, string> = { apikey: o.key };
  // A legacy service_role JWT also goes in Authorization; a new sb_secret_ key must not (as backfill.ts).
  if (o.key.split(".").length === 3) auth.Authorization = `Bearer ${o.key}`;
  const objectPath = (path: string) => path.split("/").map(encodeURIComponent).join("/");

  // Storage's error code from the body, if it has one of the expected shape; never the body text itself.
  async function codeOf(res: Response): Promise<string> {
    try {
      const b = (await res.json()) as { code?: unknown; error?: unknown };
      const c = typeof b.code === "string" ? b.code : typeof b.error === "string" ? b.error : "";
      return /^[A-Za-z][A-Za-z0-9 _-]{0,60}$/.test(c) && !c.includes(o.key) ? c : "";
    } catch {
      return "";
    }
  }
  async function fail(what: string, res: Response): Promise<never> {
    const code = await codeOf(res);
    throw new Error(`storage ${what} failed: HTTP ${res.status}${code ? ` ${code}` : ""}`);
  }

  return {
    async put(path, body, opts) {
      const res = await doFetch(`${base}/storage/v1/object/${o.bucket}/${objectPath(path)}`, {
        method: "POST",
        headers: {
          ...auth,
          "Content-Type": opts.contentType,
          "Cache-Control": opts.cacheControl,
          "x-upsert": opts.upsert ? "true" : "false",
        },
        body,
      });
      if (res.ok) {
        await res.body?.cancel();
        return;
      }
      // Write-once repeat: the path is content-addressed, so the object already holds these bytes. No GET-and-compare
      // (phase-3-verify section 4 advises one): a clash needs two bodies sharing a 64-bit sha256 prefix in one name,
      // and the index carries the full sha256, which the CLI checks on every fetch (D-59), so a clash fails loudly.
      if (!opts.upsert && res.status === 400 && (await codeOf(res.clone())) === "KeyAlreadyExists") {
        await res.body?.cancel();
        return;
      }
      return fail(`upload of ${path}`, res);
    },

    // Storage lists one folder level per call (a folder has id null), so walk the folders.
    async list(prefix) {
      const out: StoredObject[] = [];
      const walk = async (folder: string, depth: number): Promise<void> => {
        for (let offset = 0; ; offset += LIST_PAGE) {
          const res = await doFetch(`${base}/storage/v1/object/list/${o.bucket}`, {
            method: "POST",
            headers: { ...auth, "Content-Type": "application/json" },
            body: JSON.stringify({ prefix: folder, limit: LIST_PAGE, offset, sortBy: { column: "name", order: "asc" } }),
          });
          if (!res.ok) return fail(`list of ${folder}`, res);
          const items = (await res.json()) as { name?: unknown; id?: unknown; created_at?: unknown }[];
          if (!Array.isArray(items)) throw new Error(`storage list of ${folder} returned no array`);
          for (const it of items) {
            if (typeof it?.name !== "string" || it.name === "") continue;
            const full = `${folder.replace(/\/+$/, "")}/${it.name}`;
            if (it.id === null || it.id === undefined) {
              if (depth < MAX_LIST_DEPTH) await walk(full, depth + 1);
            } else if (typeof it.created_at === "string") {
              out.push({ path: full, created_at: it.created_at });
            } else {
              throw new Error(`storage list: ${full} has no created_at`);
            }
          }
          if (items.length < LIST_PAGE) return;
        }
      };
      await walk(prefix.replace(/\/+$/, ""), 1);
      return out;
    },

    async remove(paths) {
      for (let i = 0; i < paths.length; i += REMOVE_BATCH) {
        const res = await doFetch(`${base}/storage/v1/object/${o.bucket}`, {
          method: "DELETE",
          headers: { ...auth, "Content-Type": "application/json" },
          body: JSON.stringify({ prefixes: paths.slice(i, i + REMOVE_BATCH) }),
        });
        if (!res.ok) return fail("remove", res);
        await res.body?.cancel();
      }
    },
  };
}
