// Q2 round 2 (2026-12-14): an ingest-cves update of a pulled-in KEV record keeps it in scope with the same
// entries, because db.catalog() carries the KEV id set and the attribution rows. Expected behaviour, written
// before the build.
import { SECRET_HEADER } from "../_shared/auth.ts";
import { kevCatalog, PID, recordOf } from "./fixtures/kev-na-groups.ts";
import { type ApplyArgs, type Db, type Deps, handle } from "./handler.ts";
import { type Catalog, DELTALOG_URL, recordUrl } from "./parse.ts";

const SECRET = "test-only-not-a-secret-q2-cves";
const OLD = "2026-12-14T09:00:00.000Z";
const NEW = "2026-12-14T09:05:00.000Z";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}

async function update(ids: string[]): Promise<ApplyArgs> {
  const recs = ids.map(recordOf);
  const item = (r: { cveMetadata: { cveId: string; dateUpdated: string } }) => ({
    cveId: r.cveMetadata.cveId,
    cveOrgLink: `https://www.cve.org/CVERecord?id=${r.cveMetadata.cveId}`,
    githubLink: recordUrl(r.cveMetadata.cveId),
    dateUpdated: r.cveMetadata.dateUpdated,
  });
  const log = [
    { fetchTime: NEW, numberOfChanges: recs.length, new: [], updated: recs.map(item), error: [] },
    { fetchTime: OLD, numberOfChanges: 0, new: [], updated: [], error: [] },
  ];
  const texts = new Map(recs.map((r) => [recordUrl(r.cveMetadata.cveId), JSON.stringify(r)]));
  const applied: ApplyArgs[] = [];
  let started = 0;
  const db: Db = {
    start: () => Promise.resolve(started++ === 0 ? { runId: 3, cursor: OLD } : null),
    catalog: () => Promise.resolve(kevCatalog() as unknown as Catalog),
    apply: (a) => {
      applied.push(a);
      return Promise.resolve({});
    },
    fail: (_id, error) => Promise.reject(new Error(`run failed: ${error}`)),
  };
  const deps: Deps = {
    secret: SECRET,
    db,
    fetchText: (url) => {
      if (url === DELTALOG_URL) return Promise.resolve({ status: 200, text: JSON.stringify(log) });
      const t = texts.get(url);
      return Promise.resolve(t === undefined ? { status: 404, text: "" } : { status: 200, text: t });
    },
    log: () => {},
    maxItems: 100,
    batchStartMs: 60_000,
    cpuBudgetMs: 60_000,
    maxFetched: 1000,
    batchTextChars: 8 * 1024 * 1024,
    now: () => performance.now(),
    wallNow: () => Date.parse(NEW),
    sleep: () => Promise.resolve(),
  };
  const headers = new Headers({ "Content-Type": "application/json", [SECRET_HEADER]: SECRET });
  await handle(new Request("http://127.0.0.1/functions/v1/ingest-cves", { method: "POST", headers, body: "{}" }), deps);
  eq(applied.length, 1, "one apply");
  return applied[0];
}

Deno.test("Q2-C1 an ingest-cves update keeps pulled-in KEV records in scope (gate, attribution, MITRE) with their products", async () => {
  const a = await update(["CVE-2017-12231", "CVE-2018-0167", "CVE-2022-26318"]);
  eq(a.descoped, [], "nothing descoped");
  const by = new Map(a.records.map((r) => [r.cve_id, r.entries.map((e) => e.product_id)]));
  eq(by.get("CVE-2017-12231"), [PID.get("cisco/cisco-ios-software")], "12231");
  eq(by.get("CVE-2018-0167"), ["ios", "ios-xe", "ios-xr"].map((s) => PID.get(`cisco/cisco-${s}-software`)), "0167");
  eq(by.get("CVE-2022-26318"), [PID.get("watchguard/fireware-os")], "26318");
});
