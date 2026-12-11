// U3.1 hosted storage probe: runs the "Hosted probe plan for Lane B" in
// docs/research/phase-3-verify.md against the hosted project from the
// supabase-prod environment (storage-probe.yml), so the service role key never
// leaves GitHub (D-58). It creates a public probe bucket, uploads four dummy
// objects, records the anonymous response headers (CORS, Cache-Control, Age,
// cache status) on HEAD and, from U3.2, on GET (HEAD does not show the Cache-Control
// the object was stored with, so only the GET one is the object's own), polls a replaced object, then deletes everything and reads the
// deletion back. Cleanup runs on every path once the create was sent, unless the
// bucket already existed (409) (K-GO 2026-12-05 covers the bucket's creation and
// deletion). SIGINT/SIGTERM (a cancelled job) and a 5 minute budget for steps 1-7
// stop the probe and start the cleanup, but the runner signals only the bash step,
// which does not forward the signal to npx/tsx/node, and SIGKILLs the pipeline about
// 10 s later; so that path can leave the bucket behind. After a 2xx create the probe
// therefore writes a marker file (the bucket name only), removes it once its own
// cleanup proves the bucket gone, and the workflow's last step (if: always()) runs
// `--cleanup-only <marker>` to delete the bucket if the marker is still there.
// A cancel can also orphan the node process instead of killing it; the marker step above is what
// covers that, not the process. Still not covered: a runner that dies, or the job timeout
// (25 minutes: 5 for steps 1-7, then up to two worst-case cleanups of about 5 each).
//
// Usage (env SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY):
//   npx tsx storage-probe.ts [--bucket probe-cors-cache-YYYYMMDD] [--poll-seconds 120] [--marker storage-probe.created]
//   npx tsx storage-probe.ts --cleanup-only storage-probe.created
// The key is sent only as a request header, and is masked in every logged line; set-cookie is dropped.

import { existsSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ORIGIN = "https://example.invalid";
const D50_DATA = "public, max-age=31536000, immutable";
const OBJECTS = ["with-cc.json", "data-cc.json", "data-cc-raw.json", "no-cc.json"];
const DATA_OBJECTS = ["data-cc.json", "data-cc-raw.json"]; // uploaded with D50_DATA (multipart, raw header)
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
  signal?: AbortSignal; // SIGINT/SIGTERM: stops steps 1-7 and starts cleanup (cleanup requests ignore it)
  deadlineMs?: number; // overall budget for steps 1-7, so cleanup starts inside the job timeout
  markerPath?: string; // written (bucket name only) after a 2xx create, removed once cleanup is proven
};

const DEADLINE_MS = 300_000;

// U3.2: what an anonymous GET returns for the objects uploaded with the D-50 data-file cacheControl.
export type DataGet = { object: string; status: number; cacheControl: string | null; matchesD50: boolean };

export type Cleanup ={ bucketGone: boolean; objectGone: boolean; bucketStatus: number; objectStatus: number };

export type ProbeReport = {
  date: string;
  bucket: string;
  steps: Record<string, Seen> & { reupload: Seen };
  dataGet: DataGet[];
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

// Hosted Storage reports a duplicate bucket as 409, or as 400 with statusCode "409" or an "already exists" error.
async function alreadyExists(res: Response): Promise<boolean> {
  if (res.status === 409) return true;
  if (res.status !== 400) return false;
  try {
    const b = JSON.parse(await res.text());
    return String(b.statusCode) === "409" || /duplicate|already exists/i.test(`${b.error ?? ""} ${b.message ?? ""}`);
  } catch {
    return false;
  }
}

const BUCKET_RE = /^probe-[a-z0-9-]{1,50}$/;

type Teardown = Pick<ProbeOptions, "url" | "key" | "bucket" | "fetch" | "sleep">;

// Step 8: delete every object and the bucket (each guarded so one failure cannot skip the next),
// then read the deletion back. Uses only the per-request timeout, never the abort signal.
async function teardown(o: Teardown, log: (line: string) => void): Promise<{ cleanup: Cleanup; failure?: unknown }> {
  const base = o.url.replace(/\/+$/, "");
  const admin: Headers_ = { apikey: o.key };
  if (o.key.split(".").length === 3) admin.Authorization = `Bearer ${o.key}`;
  const anon = { Origin: ORIGIN };
  const bucketUrl = `${base}/storage/v1/bucket/${o.bucket}`;
  const pubUrl = `${base}/storage/v1/object/public/${o.bucket}/with-cc.json`;
  const cleanupCall = (input: string, init: RequestInit = {}) => o.fetch(input, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  let failure: unknown;
  let cleanup: Cleanup = { bucketGone: false, objectGone: false, bucketStatus: 0, objectStatus: 0 };
  try {
    const del = await cleanupCall(`${base}/storage/v1/object/${o.bucket}`, {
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
    const delB = await cleanupCall(bucketUrl, { method: "DELETE", headers: admin });
    log(`8-delete-bucket: ${delB.status}`);
  } catch (e) {
    failure ??= e;
    log(`8-delete-bucket: error ${e instanceof Error ? e.message : String(e)}`);
  }
  // Read the deletion back on every path. The object may linger in the CDN cache: retry.
  try {
    let objRes = await cleanupCall(pubUrl, { headers: anon });
    let objectGone = await notFound(objRes.clone());
    for (let i = 1; !objectGone && i < READBACK_TRIES; i++) {
      log(`8-readback-object: still ${objRes.status} (${objRes.headers.get("cf-cache-status") ?? "no cache status"}), retrying`);
      await o.sleep(10_000);
      objRes = await cleanupCall(pubUrl, { headers: anon });
      objectGone = await notFound(objRes.clone());
    }
    const bucketRes = await cleanupCall(bucketUrl, { headers: admin });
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
  return { cleanup, failure };
}

// `--cleanup-only <marker>`: the always() workflow step. Reads the bucket name the probe left,
// deletes that bucket and proves it gone. No marker means nothing to do.
export async function cleanupOnly(o: Omit<Teardown, "bucket"> & { markerPath: string; log: (line: string) => void }): Promise<void> {
  const log = (line: string) => o.log(line.replaceAll(o.key, "***"));
  if (!existsSync(o.markerPath)) {
    log("storage-probe: no marker, nothing to clean up");
    return;
  }
  const bucket = readFileSync(o.markerPath, "utf8").trim();
  if (!BUCKET_RE.test(bucket)) throw new Error("storage-probe: marker does not hold a probe-* bucket name; not touching it");
  const t = await teardown({ ...o, bucket }, log);
  if (t.cleanup.bucketGone && t.cleanup.objectGone) {
    rmSync(o.markerPath, { force: true });
    return;
  }
  throw new Error(`storage-probe: cleanup-only could not prove ${bucket} gone; delete the probe bucket by hand`);
}

export async function runProbe(o: ProbeOptions): Promise<ProbeReport> {
  if (!BUCKET_RE.test(o.bucket)) throw new Error(`storage-probe: bucket must match probe-*, got ${o.bucket}`);
  const base = o.url.replace(/\/+$/, "");
  const log = (line: string) => o.log(line.replaceAll(o.key, "***"));
  const stop = AbortSignal.any([AbortSignal.timeout(o.deadlineMs ?? DEADLINE_MS), ...(o.signal ? [o.signal] : [])]);
  // Steps 1-7 stop on the signal or the deadline; the cleanup (step 8) uses only the per-request timeout.
  const rawCall = (input: string, init: RequestInit, signal: AbortSignal) => o.fetch(input, { ...init, signal });
  const call = (input: string, init: RequestInit = {}) => {
    stop.throwIfAborted();
    return rawCall(input, init, AbortSignal.any([AbortSignal.timeout(REQUEST_TIMEOUT_MS), stop]));
  };
  const pollSleep = (ms: number) =>
    Promise.race([
      o.sleep(ms),
      new Promise<never>((_, rej) => {
        if (stop.aborted) rej(stop.reason);
        stop.addEventListener("abort", () => rej(stop.reason), { once: true });
      }),
    ]);
  const admin: Headers_ = { apikey: o.key };
  // A legacy service_role JWT also goes in Authorization; a new sb_secret_ key must not (as backfill.ts).
  if (o.key.split(".").length === 3) admin.Authorization = `Bearer ${o.key}`;
  const pub = (name: string) => `${base}/storage/v1/object/public/${o.bucket}/${name}`;
  const objUrl = (name: string) => `${base}/storage/v1/object/${o.bucket}/${name}`;
  const bucketUrl = `${base}/storage/v1/bucket/${o.bucket}`;
  const anon = { Origin: ORIGIN };
  const steps: Record<string, Seen> = {};
  const poll: ProbeReport["poll"] = [];
  const dataGet: DataGet[] = [];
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
    const exists = await alreadyExists(mk.clone());
    if (exists) ours = false;
    rec("1-create", await seen(mk));
    if (exists) throw new Error(`storage-probe: bucket ${o.bucket} already exists; not touching it`);
    if (!mk.ok) throw new Error(`storage-probe: bucket create failed (${mk.status})`);
    // A 2xx create: leave the bucket name for the always() cleanup step, in case this process is killed.
    if (o.markerPath) writeFileSync(o.markerPath, o.bucket);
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
    // 4 (U3.2). The same on GET: the evidence is that HEAD does not reflect the stored cacheControl,
    // so the HEAD headers above are not the object's own; U3.5 needs the Cache-Control a GET returns.
    // This GET primes the CDN, so the cache state seen in steps 6 and 7 is not comparable to the
    // U3.1 run (HEAD only), which left each object uncached until step 6.
    for (const name of OBJECTS) rec(`4-get-${name}`, await seen(await call(pub(name), { headers: anon })));
    for (const object of DATA_OBJECTS) {
      const s = steps[`4-get-${object}`];
      const cacheControl = s.headers["cache-control"] ?? null;
      dataGet.push({ object, status: s.status, cacheControl, matchesD50: cacheControl === D50_DATA });
    }
    log(`4-get-summary: ${JSON.stringify(dataGet)}`);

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
      if (second > 0) await pollSleep(10_000);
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
    const t = await teardown(o, log);
    cleanup = t.cleanup;
    failure ??= t.failure;
    // The marker goes only once the cleanup has proven the bucket gone.
    if (o.markerPath && cleanup.bucketGone && cleanup.objectGone) rmSync(o.markerPath, { force: true });
  }
  if (ours && !(cleanup.bucketGone && cleanup.objectGone)) {
    log(`storage-probe: could not prove bucket ${o.bucket} deleted; it is public and may still exist: delete it by hand`);
  }
  if (failure !== undefined) throw failure;
  return { date: new Date().toISOString(), bucket: o.bucket, steps: steps as ProbeReport["steps"], dataGet, poll, cleanup };
}

export type MainOptions = {
  env: Record<string, string | undefined>;
  argv: string[]; // the arguments after the script name
  fetch: Fetch;
  log: (line: string) => void;
  sleep: (ms: number) => Promise<void>;
  signal?: AbortSignal; // SIGINT/SIGTERM from the process entry point
};

export async function main(o: MainOptions): Promise<void> {
  const url = o.env.SUPABASE_URL;
  const key = o.env.SUPABASE_SERVICE_ROLE_KEY?.trim();
  if (!url || !key) throw new Error("storage-probe: SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required");
  const args = o.argv;
  const arg = (name: string) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const cleanupMarker = arg("--cleanup-only");
  if (cleanupMarker) {
    await cleanupOnly({ url, key, markerPath: cleanupMarker, fetch: o.fetch, log: o.log, sleep: o.sleep });
    return;
  }
  const day = new Date().toISOString().slice(0, 10).replaceAll("-", "");
  const report = await runProbe({
    ...(o.signal ? { signal: o.signal } : {}),
    markerPath: arg("--marker") ?? "storage-probe.created",
    url,
    key,
    bucket: arg("--bucket") ?? `probe-cors-cache-${day}`,
    fetch: o.fetch,
    log: o.log,
    sleep: o.sleep,
    pollSeconds: Number(arg("--poll-seconds") ?? 120),
  });
  o.log(`storage-probe: REPORT ${JSON.stringify(report).replaceAll(key, "***")}`);
  if (!report.cleanup.bucketGone || !report.cleanup.objectGone) {
    throw new Error("storage-probe: cleanup read-back failed; delete the probe bucket by hand");
  }
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  // A cancelled job sends SIGINT then SIGTERM: stop steps 1-7, run the cleanup, then exit.
  const ctl = new AbortController();
  const onSignal = (s: string) => ctl.abort(new Error(`storage-probe: ${s} received`));
  process.once("SIGINT", () => onSignal("SIGINT"));
  process.once("SIGTERM", () => onSignal("SIGTERM"));
  main({
    env: process.env,
    argv: process.argv.slice(2),
    fetch: (input, init) => fetch(input, init),
    log: (l) => console.log(l),
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    signal: ctl.signal,
  }).catch((e) => {
    const msg = e instanceof Error ? e.message : String(e);
    const key = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim();
    console.error(key ? msg.replaceAll(key, "***") : msg);
    process.exit(1);
  });
}
