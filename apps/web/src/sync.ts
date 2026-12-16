// U6.2: the page's sync. Stub for the tests-first commit; the implementation follows.
export const MAX_INDEX_BYTES = 1024 * 1024;
export const MAX_DATA_BYTES = 10 * 1024 * 1024;
export const MAX_INDEX_FILES = 1000;

export type SyncDeps = { fetch: typeof fetch; baseUrl: string; now: () => Date; timeoutMs?: number };

export type SyncResult =
  | {
      ok: true;
      index: { seq: number; [key: string]: unknown };
      catalog: unknown;
      signals: unknown;
      safeVersions: unknown;
      vendors: Map<string, unknown>;
      unverifiedVendors: Map<string, string>;
      allUnverified: string | null;
      warnings: string[];
    }
  | { ok: false; reason: string };

export async function syncPublishedData(_deps: SyncDeps): Promise<SyncResult> {
  throw new Error("not implemented");
}
