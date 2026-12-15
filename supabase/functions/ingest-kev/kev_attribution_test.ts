// Q2 round 2 (2026-12-14): the ingest-kev pull-in passes the feed's KEV ids into the Catalog (kevIds), so an
// own-filer record with CNA vendor "n/a" and a MITRE record with an attribution row are pulled in. Expected
// behaviour, written before the build. The database catalog carries no KEV set: the handler adds the feed's ids.
import kevSample from "./fixtures/kev-sample.json" with { type: "json" };
import { SECRET_HEADER } from "../_shared/auth.ts";
import { type Catalog, recordUrl } from "../ingest-cves/parse.ts";
import { attributionRows, type Json, kevCatalog, PID, recordOf } from "../ingest-cves/fixtures/kev-na-groups.ts";
import { type Db, type Deps, handle, type KevApplyArgs, PULL_TEXT_CHARS } from "./handler.ts";
import { KEV_URL } from "./parse.ts";

const SECRET = "test-only-not-a-secret-q2-kev";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}
function ok(cond: unknown, what: string): void {
  if (!cond) throw new Error(what);
}

// A feed of two KEV rows, copied from the sample row with the ids and KEV vendor text of two of the 48.
function feed(): string {
  const f: Json = structuredClone(kevSample);
  const base = f.vulnerabilities[0];
  f.vulnerabilities = [
    { ...base, cveID: "CVE-2017-12231", vendorProject: "Cisco", product: "IOS software" },
    { ...base, cveID: "CVE-2010-5330", vendorProject: "Ubiquiti", product: "AirOS" },
  ];
  f.count = f.vulnerabilities.length;
  return JSON.stringify(f);
}

async function run(catalog: unknown): Promise<KevApplyArgs> {
  const applied: KevApplyArgs[] = [];
  const texts = new Map(["CVE-2017-12231", "CVE-2010-5330"].map((id) => [recordUrl(id), JSON.stringify(recordOf(id))]));
  const db: Db = {
    start: () => Promise.resolve({ runId: 7, cursor: null }),
    catalog: () => Promise.resolve(catalog as Catalog),
    held: () => Promise.resolve([]),
    apply: (a) => {
      applied.push(a);
      return Promise.resolve({ replay: false });
    },
    fail: (_id, error) => Promise.reject(new Error(`run failed: ${error}`)),
  };
  const deps: Deps = {
    secret: SECRET,
    db,
    fetchText: (url) => {
      if (url === KEV_URL) return Promise.resolve({ status: 200, text: feed(), contentType: "application/json" });
      const text = texts.get(url);
      return Promise.resolve(text === undefined ? { status: 404, text: "", contentType: "text/plain" } : { status: 200, text, contentType: "text/plain" });
    },
    log: () => {},
    maxPullIns: 20,
    pullTextChars: PULL_TEXT_CHARS,
    now: () => performance.now(),
    sleep: () => Promise.resolve(),
  };
  const headers = new Headers({ "Content-Type": "application/json", [SECRET_HEADER]: SECRET });
  const res = await handle(new Request("http://127.0.0.1/functions/v1/ingest-kev", { method: "POST", headers, body: "{}" }), deps);
  eq(res.status, 200, "status");
  eq(applied.length, 1, "one apply");
  return applied[0];
}

Deno.test("Q2-K1 ingest-kev pull-in: the feed's ids reach the Catalog, so a Cisco-filed n/a record (gate) and a MITRE record (attribution row) are pulled in", async () => {
  const a = await run(kevCatalog({ kevIds: null }));
  const byId = new Map(a.pulled.map((r) => [r.cve_id, r]));
  eq([...byId.keys()].sort(), ["CVE-2010-5330", "CVE-2017-12231"], "pulled records");
  eq(byId.get("CVE-2017-12231")?.entries.map((e) => e.product_id), [PID.get("cisco/cisco-ios-software")], "12231 on IOS");
  eq(byId.get("CVE-2010-5330")?.entries.map((e) => e.product_id), [PID.get("ubiquiti/airmax-m"), PID.get("ubiquiti/airmax-ac")], "5330 on airMAX M and AC");
  ok(!a.issues.some((x) => /not pulled in/.test(x.raw_value)), "no not-pulled-in issue");
});

Deno.test("Q2-K2 ingest-kev pull-in: a MITRE n/a record with no attribution row is not pulled in and keeps its not-pulled-in issue", async () => {
  const a = await run(kevCatalog({ kevIds: null, attributions: attributionRows().filter((r) => r.cveId !== "CVE-2010-5330") }));
  eq(a.pulled.map((r) => r.cve_id), ["CVE-2017-12231"], "only the gate record is pulled in");
  ok(a.issues.some((x) => x.cve_id === "CVE-2010-5330" && /names no catalog vendor .*not pulled in/.test(x.raw_value)), "5330 not-pulled-in issue");
});
