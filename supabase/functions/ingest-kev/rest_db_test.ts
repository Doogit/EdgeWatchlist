// Review r4 tests S1: as ingest-cves/rest_db_test.ts, for ingest-kev's pull-ins. Expected behaviour, written before
// the build (restDb moves out of index.ts, which calls Deno.serve at load).
import type { KevApplyArgs } from "./handler.ts";
import { restDb } from "./rest_db.ts";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}

function fakeCall(revs: string[]) {
  const sent: { path: string; body: Record<string, unknown> }[] = [];
  let reads = 0;
  const call = (path: string, init: RequestInit = {}): Promise<unknown> => {
    const body = init.body === undefined ? {} : JSON.parse(init.body as string);
    sent.push({ path, body });
    if (path === "/rpc/catalog_kev") return Promise.resolve({ kev_ids: [], attributions: [], overrides: [], rev: revs[reads++] });
    if (path.startsWith("/rpc/")) return Promise.resolve({});
    return Promise.resolve([]);
  };
  return { call, sent };
}

const ARGS = {
  runId: 7,
  cursorFrom: null,
  cursorTo: "c1",
  entries: [],
  keep: [],
  pulled: [],
  issues: [],
  stats: { duration_ms: 5 },
} as unknown as KevApplyArgs;

const applied = (sent: { path: string; body: Record<string, unknown> }[]) =>
  sent.filter((s) => s.path === "/rpc/ingest_kev_apply").map((s) => s.body.p_stats);

Deno.test("Q2-RD3 ingest-kev restDb puts the last catalog read's rev in p_stats as kev_rev", async () => {
  const { call, sent } = fakeCall(["rev-1", "rev-2"]);
  const db = restDb(call);
  await db.catalog();
  await db.apply(ARGS);
  await db.catalog();
  await db.apply(ARGS);
  eq(applied(sent), [{ duration_ms: 5, kev_rev: "rev-1" }, { duration_ms: 5, kev_rev: "rev-2" }], "p_stats");
});

Deno.test("Q2-RD4 ingest-kev restDb sends no kev_rev for a batch that read no catalog", async () => {
  const { call, sent } = fakeCall([]);
  await restDb(call).apply(ARGS);
  eq(applied(sent), [{ duration_ms: 5 }], "p_stats");
});
