// Review r4 tests S1: the database checks an ingest batch against the attribution rows only when its stats carry
// kev_rev (0024's trigger), so a restDb that stops capturing catalog_kev()'s rev, or stops spreading it into
// p_stats, turns the check off with no error. This pins the RPC bodies restDb sends. Expected behaviour, written
// before the build (restDb moves out of index.ts, which calls Deno.serve at load).
import type { ApplyArgs } from "./handler.ts";
import { restDb } from "./rest_db.ts";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}

// A PostgREST stand-in: answers the catalog reads and records every RPC body.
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
  records: [],
  issues: [],
  changes: [],
  descoped: [],
  stats: { duration_ms: 5 },
} as unknown as ApplyArgs;

const applied = (sent: { path: string; body: Record<string, unknown> }[]) =>
  sent.filter((s) => s.path === "/rpc/ingest_cvelist_apply").map((s) => s.body.p_stats);

Deno.test("Q2-RD1 ingest-cves restDb puts the last catalog read's rev in p_stats as kev_rev", async () => {
  const { call, sent } = fakeCall(["rev-1", "rev-2"]);
  const db = restDb(call);
  await db.catalog();
  await db.apply(ARGS);
  await db.catalog();
  await db.apply(ARGS);
  eq(applied(sent), [{ duration_ms: 5, kev_rev: "rev-1" }, { duration_ms: 5, kev_rev: "rev-2" }], "p_stats");
});

Deno.test("Q2-RD2 ingest-cves restDb sends no kev_rev for a batch that read no catalog", async () => {
  const { call, sent } = fakeCall([]);
  await restDb(call).apply(ARGS);
  eq(applied(sent), [{ duration_ms: 5 }], "p_stats");
});
