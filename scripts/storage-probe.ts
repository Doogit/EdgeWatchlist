// U3.1 hosted storage probe: runs the "Hosted probe plan for Lane B" in
// docs/research/phase-3-verify.md against the hosted project from the
// supabase-prod environment (storage-probe.yml), so the service role key never
// leaves GitHub (D-58). It creates a public probe bucket, uploads four dummy
// objects, records the anonymous response headers (CORS, Cache-Control, Age,
// cache status), polls a replaced object, then deletes everything and reads the
// deletion back. Cleanup runs on every path once the create was sent, unless the
// bucket already existed (409) (K-GO 2026-12-05 covers the bucket's creation and
// deletion).
//
// Usage (env SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY):
//   npx tsx storage-probe.ts [--bucket probe-cors-cache-YYYYMMDD] [--poll-seconds 120]
// The key is sent only as a request header, and is masked in every logged line; set-cookie is dropped.

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ORIGIN = "https://example.invalid";
const D50_DATA = "public, max-age=31536000, immutable";
const OBJECTS = ["with-cc.json", "data-cc.json", "data-cc-raw.json", "no-cc.json"];
const REQUEST_TIMEOUT_MS = 20_000;
const READBACK_TRIES = 8; // a deleted object may still be served from the CDN cache (max-age 60)

type Fetch = (input: string, init?: RequestInit) => Promise<Response>;
type Headers_ = Record<string, string>;
type Seen = { status: number; headers: Headers_; body?: string };

export type ProbeOptions = {
  url: string;
  key: string;
  bucket: string;
  fetch: Fetch;
  log: (line: string) => void;
  sleep: (ms: number) => Promise<void>;
  pollSeconds: number;
};

export type Cleanup = { bucketGone: boolean; objectGone: boolean; bucketStatus: number; objectStatus: number };

export type ProbeReport = {
  date: string;
  bucket: string;
  steps: Record<string, Seen> & { reupload: Seen };
  poll: { second: number; changed: boolean; status: number; headers: Headers_ }[];
  cleanup: Cleanup;
};

function keep(h: Headers): Headers_ {
  const out: Headers_ = {};
  for (const [k, v] of h.entries()) if (k !== "set-cookie") out[k] = v;
  return out;
}

async function seen(res: Response, body = true): Promise<Seen> {
  const text = body ? await res.text() : "";
  return { status: res.status, headers: keep(res.headers), ...(body && text ? { body: text.slice(0, 500) } : {}) };
}

// Hosted Storage answers not found as 404, or as 400 with statusCode "404" in the body.
// Any other 400 (a bad key, a signature error) is not "gone".
async function notFound(res: Response): Promise<boolean> {
  const text = await res.text();
  if (res.status === 404) return true;
  if (res.status !== 400) return false;
  try {
    const b = JSON.parse(text);
    return String(b.statusCode) === "404" || /not.?found/i.test(String(b.error ?? ""));
  } catch {
    return false;
  }
}

export async function runProbe(o: ProbeOptions): Promise<ProbeReport> {
  if (!/^probe-[a-z0-9-]{1,50}$/.test(o.bucket)) throw new Error(`storage-probe: bucket must match probe-*, got ${o.bucket}`);
  const base = o.url.replace(/\/+$/, "");
  const log = (line: string) => o.log(line.replaceAll(o.key, "***"));
  const call = (input: string, init: RequestInit = {}) =>
    o.fetch(input, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  const admin: Headers_ = { apikey: o.key };
  // A legacy service_role JWT also goes in Authorization; a new sb_secret_ key must not (as backfill.ts).
  if (o.key.split(".").length === 3) admin.Authorization = `Bearer ${o.key}`;
  const pub = (name: string) => `${base}/storage/v1/object/public/${o.bucket}/${name}`;
  const objUrl = (name: string) => `${base}/storage/v1/object/${o.bucket}/${name}`;
  const bucketUrl = `${base}/storage/v1/bucket/${o.bucket}`;
  const anon = { Origin: ORIGIN };
  const steps: Record<string, Seen> = {};
  const poll: ProbeReport["poll"] = [];
  const rec = (name: string, s: Seen) => {
    steps[name] = s;
    log(`${name}: ${JSON.stringify(s)}`);
  };

  const multipart = (content: string, cacheControl?: string) => {
    const form = new FormData();
    if (cacheControl !== undefined) form.append("cacheControl", cacheControl);
    form.append("", new Blob([content], { type: "application/json" }), "probe.json");
    return form;
  };
  const upload = (name: string, body: BodyInit, upsert: boolean, extra: Headers_ = {}) =>
    call(objUrl(name), { method: "POST", headers: { ...admin, "x-upsert": String(upsert), ...extra }, body });

  let ours = false; // the create was sent and did not answer 409, so the bucket is ours to delete
  let failure: unknown;
  try {
    // 1. Create the public bucket and read it back.
    ours = true;
    const mk = await call(`${base}/storage/v1/bucket`, {
      method: "POST",
      headers: { ...admin, "Content-Type": "application/json" },
      body: JSON.stringify({ id: o.bucket, name: o.bucket, public: true }),
    });
    if (mk.status === 409) ours = false;
    rec("1-create", await seen(mk));
    if (mk.status === 409) throw new Error(`storage-probe: bucket ${o.bucket} already exists; not touching it`);
    if (!mk.ok) throw new Error(`storage-probe: bucket create failed (${mk.status})`);
    const rb = await call(bucketUrl, { headers: admin });
    const rbSeen = await seen(rb);
    rec("1-readback", rbSeen);
    let isPublic = false;
    try {
      isPublic = JSON.parse(rbSeen.body ?? "{}").public === true;
    } catch {}
    if (!isPublic) throw new Error("storage-probe: the probe bucket is not public");

    // 2. Uploads with upsert=false.
    rec("2-with-cc", await seen(await upload("with-cc.json", multipart("{}", "60"), false)));
    rec("2-data-cc", await seen(await upload("data-cc.json", multipart("{}", D50_DATA), false)));
    rec(
      "2-data-cc-raw",
      await seen(await upload("data-cc-raw.json", "{}", false, { "Content-Type": "application/json", "Cache-Control": D50_DATA })),
    );
    rec("2-no-cc", await seen(await upload("no-cc.json", multipart("{}"), false)));

    // 3. Repeat upload with upsert=false.
    rec("reupload", await seen(await upload("with-cc.json", multipart("{}", "60"), false)));

    // 4. Fresh-object headers, anonymous, with a placeholder Origin.
    for (const name of OBJECTS) rec(`4-head-${name}`, await seen(await call(pub(name), { method: "HEAD", headers: anon }), false));

    // 5. Preflight.
    rec(
      "5-options",
      await seen(await call(pub("with-cc.json"), { method: "OPTIONS", headers: { ...anon, "Access-Control-Request-Method": "GET" } })),
    );

    // 6. Second HEAD on with-cc.json (Age, cache status).
    rec("6-head-again", await seen(await call(pub("with-cc.json"), { method: "HEAD", headers: anon }), false));

    // 7. Replace with upsert (POST + x-upsert: true, as supabase-js upload({ upsert: true })), then poll every 10 seconds.
    const fresh = JSON.stringify({ replaced: new Date().toISOString() });
    rec("7-replace", await seen(await upload("with-cc.json", multipart(fresh, "60"), true)));
    for (let second = 0; second <= o.pollSeconds; second += 10) {
      if (second > 0) await o.sleep(10_000);
      const res = await call(pub("with-cc.json"), { headers: anon });
      const text = await res.text();
      const row = { second, changed: text === fresh, status: res.status, headers: keep(res.headers) };
      poll.push(row);
      log(`7-poll: ${JSON.stringify(row)}`);
    }
  } catch (e) {
    failure = e;
  }

  // 8. Delete every object and the bucket; each step is guarded so one failure cannot skip the next.
  let cleanup: Cleanup = { bucketGone: false, objectGone: false, bucketStatus: 0, objectStatus: 0 };
  if (ours) {
    try {
      const del = await call(`${base}/storage/v1/object/${o.bucket}`, {
        method: "DELETE",
        headers: { ...admin, "Content-Type": "application/json" },
        body: JSON.stringify({ prefixes: OBJECTS }),
      });
      log(`8-delete-objects: ${del.status}`);
    } catch (e) {
      failure ??= e;
      log(`8-delete-objects: error ${e instanceof Error ? e.message : String(e)}`);
    }
    try {
      const delB = await call(bucketUrl, { method: "DELETE", headers: admin });
      log(`8-delete-bucket: ${delB.status}`);
    } catch (e) {
      failure ??= e;
      log(`8-delete-bucket: error ${e instanceof Error ? e.message : String(e)}`);
    }
    // 8. Read the deletion back on every path. The object may linger in the CDN cache: retry.
    try {
      let objRes = await call(pub("with-cc.json"), { headers: anon });
      let objectGone = await notFound(objRes.clone());
      for (let i = 1; !objectGone && i < READBACK_TRIES; i++) {
        log(`8-readback-object: still ${objRes.status} (${objRes.headers.get("cf-cache-status") ?? "no cache status"}), retrying`);
        await o.sleep(10_000);
        objRes = await call(pub("with-cc.json"), { headers: anon });
        objectGone = await notFound(objRes.clone());
      }
      const bucketRes = await call(bucketUrl, { headers: admin });
      cleanup = {
        objectGone,
        bucketGone: await notFound(bucketRes.clone()),
        objectStatus: objRes.status,
        bucketStatus: bucketRes.status,
      };
    } catch (e) {
      log(`8-readback: error ${e instanceof Error ? e.message : String(e)}`);
    }
    log(`8-readback: ${JSON.stringify(cleanup)}`);
  }
  if (failure !== undefined) throw failure;
  return { date: new Date().toISOString(), bucket: o.bucket, steps: steps as ProbeReport["steps"], poll, cleanup };
}

async function main(): Promise<void> {
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error("storage-probe: SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required");
  const args = process.argv.slice(2);
  const arg = (name: string) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const day = new Date().toISOString().slice(0, 10).replaceAll("-", "");
  const report = await runProbe({
    url,
    key,
    bucket: arg("--bucket") ?? `probe-cors-cache-${day}`,
    fetch: (input, init) => fetch(input, init),
    log: (l) => console.log(l),
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    pollSeconds: Number(arg("--poll-seconds") ?? 120),
  });
  console.log(`storage-probe: REPORT ${JSON.stringify(report).replaceAll(key, "***")}`);
  if (!report.cleanup.bucketGone || !report.cleanup.objectGone) {
    throw new Error("storage-probe: cleanup read-back failed; delete the probe bucket by hand");
  }
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  main().catch((e) => {
    console.error(e instanceof Error ? e.message : String(e));
    process.exit(1);
  });
}
