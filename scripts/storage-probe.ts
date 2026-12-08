// U3.1 hosted storage probe: runs the "Hosted probe plan for Lane B" in
// docs/research/phase-3-verify.md against the hosted project from the
// supabase-prod environment (storage-probe.yml), so the service role key never
// leaves GitHub (D-58). It creates a public probe bucket, uploads four dummy
// objects, records the anonymous response headers (CORS, Cache-Control, Age,
// cache status), polls a replaced object, then deletes everything and reads the
// deletion back. Cleanup runs even when a step fails (K-GO 2026-12-05 covers the
// bucket's creation and deletion).
//
// Usage (env SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY):
//   npx tsx storage-probe.ts [--bucket probe-cors-cache-YYYYMMDD] [--poll-seconds 120]
// The key is sent only as a request header and never printed; set-cookie is dropped.

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ORIGIN = "https://example.invalid";
const D50_DATA = "public, max-age=31536000, immutable";
const OBJECTS = ["with-cc.json", "data-cc.json", "data-cc-raw.json", "no-cc.json"];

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

export type ProbeReport = {
  date: string;
  bucket: string;
  steps: Record<string, Seen> & { reupload: Seen };
  poll: { second: number; changed: boolean; status: number; headers: Headers_ }[];
  cleanup: { bucketGone: boolean; objectGone: boolean; bucketStatus: number; objectStatus: number };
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

export async function runProbe(o: ProbeOptions): Promise<ProbeReport> {
  if (!/^probe-[a-z0-9-]{1,50}$/.test(o.bucket)) throw new Error(`storage-probe: bucket must match probe-*, got ${o.bucket}`);
  const base = o.url.replace(/\/+$/, "");
  const admin: Headers_ = { apikey: o.key };
  // A legacy service_role JWT also goes in Authorization; a new sb_secret_ key must not (as backfill.ts).
  if (o.key.split(".").length === 3) admin.Authorization = `Bearer ${o.key}`;
  const pub = (name: string) => `${base}/storage/v1/object/public/${o.bucket}/${name}`;
  const objUrl = (name: string) => `${base}/storage/v1/object/${o.bucket}/${name}`;
  const anon = { Origin: ORIGIN };
  const steps: Record<string, Seen> = {};
  const poll: ProbeReport["poll"] = [];
  const rec = (name: string, s: Seen) => {
    steps[name] = s;
    o.log(`${name}: ${JSON.stringify(s)}`);
  };

  const multipart = (content: string, cacheControl?: string) => {
    const form = new FormData();
    if (cacheControl !== undefined) form.append("cacheControl", cacheControl);
    form.append("", new Blob([content], { type: "application/json" }), "probe.json");
    return form;
  };
  const upload = (name: string, body: BodyInit, upsert: boolean, extra: Headers_ = {}, method = "POST") =>
    o.fetch(objUrl(name), { method, headers: { ...admin, "x-upsert": String(upsert), ...extra }, body });

  let created = false;
  try {
    // 1. Create the public bucket and read it back.
    const mk = await o.fetch(`${base}/storage/v1/bucket`, {
      method: "POST",
      headers: { ...admin, "Content-Type": "application/json" },
      body: JSON.stringify({ id: o.bucket, name: o.bucket, public: true }),
    });
    created = mk.ok;
    rec("1-create", await seen(mk));
    if (!mk.ok) throw new Error(`storage-probe: bucket create failed (${mk.status})`);
    rec("1-readback", await seen(await o.fetch(`${base}/storage/v1/bucket/${o.bucket}`, { headers: admin })));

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
    for (const name of OBJECTS) rec(`4-head-${name}`, await seen(await o.fetch(pub(name), { method: "HEAD", headers: anon }), false));

    // 5. Preflight.
    rec(
      "5-options",
      await seen(
        await o.fetch(pub("with-cc.json"), {
          method: "OPTIONS",
          headers: { ...anon, "Access-Control-Request-Method": "GET" },
        }),
      ),
    );

    // 6. Second HEAD on with-cc.json (Age, cache status).
    rec("6-head-again", await seen(await o.fetch(pub("with-cc.json"), { method: "HEAD", headers: anon }), false));

    // 7. Replace with upsert, then poll every 10 seconds.
    const fresh = JSON.stringify({ replaced: new Date().toISOString() });
    rec("7-replace", await seen(await upload("with-cc.json", multipart(fresh, "60"), true, {}, "PUT")));
    for (let second = 0; second <= o.pollSeconds; second += 10) {
      if (second > 0) await o.sleep(10_000);
      const res = await o.fetch(pub("with-cc.json"), { headers: anon });
      const text = await res.text();
      const row = { second, changed: text === fresh, status: res.status, headers: keep(res.headers) };
      poll.push(row);
      o.log(`7-poll: ${JSON.stringify(row)}`);
    }
  } finally {
    // 8. Delete every object and the bucket, whatever happened above.
    if (created) {
      const del = await o.fetch(`${base}/storage/v1/object/${o.bucket}`, {
        method: "DELETE",
        headers: { ...admin, "Content-Type": "application/json" },
        body: JSON.stringify({ prefixes: OBJECTS }),
      });
      o.log(`8-delete-objects: ${del.status}`);
      const delB = await o.fetch(`${base}/storage/v1/bucket/${o.bucket}`, { method: "DELETE", headers: admin });
      o.log(`8-delete-bucket: ${delB.status}`);
    }
  }

  // 8. Read the deletion back.
  const objRes = await o.fetch(pub("with-cc.json"), { headers: anon });
  await objRes.text();
  const bucketRes = await o.fetch(`${base}/storage/v1/bucket/${o.bucket}`, { headers: admin });
  await bucketRes.text();
  const gone = (s: number) => s === 400 || s === 404;
  const cleanup = {
    objectGone: gone(objRes.status),
    bucketGone: gone(bucketRes.status),
    objectStatus: objRes.status,
    bucketStatus: bucketRes.status,
  };
  o.log(`8-readback: ${JSON.stringify(cleanup)}`);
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
  console.log(`storage-probe: REPORT ${JSON.stringify(report)}`);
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
