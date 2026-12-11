// U3.1 hosted storage probe (docs/research/phase-3-verify.md, "Hosted probe plan for Lane B").
// Offline: the probe runs against a fake fetch; the workflow test reads the YAML only.
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { checkFile } from "../check-workflows.ts";
import * as probeModule from "../storage-probe.ts";

const { cleanupOnly, runProbe } = probeModule;
type MainOpts = {
  env: Record<string, string | undefined>;
  argv: string[];
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  log: (line: string) => void;
  sleep: (ms: number) => Promise<void>;
};
// Namespace import: before main is exported each main test fails on its typeof assertion, not on loading.
const main = (probeModule as unknown as { main: (o: MainOpts) => Promise<void> }).main;

// biome-ignore lint/suspicious/noExplicitAny: test reads arbitrary YAML shapes
type Json = any;

const URL_ = "https://example.supabase.co";
const KEY = "sb_secret_test-key-must-never-be-printed";
const BUCKET = "probe-cors-cache-20261207";

type Call = { method: string; url: string; headers: Record<string, string>; body: unknown; signal?: AbortSignal | null };

// A fake Storage API. Objects hold their body; a public GET returns it.
type FakeOpts = {
  failOn?: (method: string, path: string) => boolean; // throw a network error on this request
  createStatus?: number; // reply to the create with this status (the bucket is still made unless 409)
  isPublic?: boolean;
  badReadback?: boolean; // the bucket lookup after deletion answers 400 with a non-not-found error
  staleObjectReads?: number; // public GETs that still answer 200 after the object is deleted (CDN cache)
};

function fakeStorage(opts: FakeOpts = {}) {
  const calls: Call[] = [];
  const objects = new Map<string, string>();
  const cacheControl = new Map<string, string>();
  let bucket = false;
  let deleted = false;
  let stale = opts.staleObjectReads ?? 0;
  const fetch = async (input: string, init: RequestInit = {}): Promise<Response> => {
    const method = init.method ?? "GET";
    const headers = Object.fromEntries(new Headers(init.headers).entries());
    calls.push({ method, url: input, headers, body: init.body, signal: init.signal } as Call);
    const path = input.slice(URL_.length);
    if (opts.failOn?.(method, path)) {
      if (path === "/storage/v1/bucket" && method === "POST") bucket = true; // made on the server, reply lost
      throw new Error("network down");
    }
    const json = (status: number, b: unknown, h: Record<string, string> = {}) =>
      new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json", ...h } });
    if (path === "/storage/v1/bucket" && method === "POST") {
      if (opts.createStatus === 409) return json(409, { error: "Duplicate" });
      if (opts.createStatus === 400)
        return json(400, { statusCode: "409", error: "Duplicate", message: "The resource already exists" });
      bucket = true;
      return json(opts.createStatus ?? 200, { name: BUCKET });
    }
    if (path === `/storage/v1/bucket/${BUCKET}` && method === "GET") {
      if (bucket) return json(200, { id: BUCKET, public: opts.isPublic ?? true });
      if (opts.badReadback) return json(400, { statusCode: "403", error: "Unauthorized", message: "invalid signature" });
      return json(400, { statusCode: "404", error: "Bucket not found", message: "Bucket not found" });
    }
    if (path === `/storage/v1/bucket/${BUCKET}` && method === "DELETE") {
      bucket = false;
      return json(200, { message: "Successfully deleted" });
    }
    if (path === `/storage/v1/object/${BUCKET}` && method === "DELETE") {
      for (const p of JSON.parse(String(init.body)).prefixes) objects.delete(p);
      deleted = true;
      return json(200, []);
    }
    const up = path.match(new RegExp(`^/storage/v1/object/${BUCKET}/(.+)$`));
    if (up && (method === "POST" || method === "PUT")) {
      if (objects.has(up[1]) && headers["x-upsert"] !== "true") return json(400, { error: "Duplicate" });
      objects.set(up[1], init.body instanceof FormData ? String(init.body.get("") ?? "{}") : String(init.body));
      // Kept per object and served on GET: a number becomes max-age=<n>, as Storage does. A
      // non-numeric string is passed through unchanged: that is an assumption of this fake, and
      // exactly what the hosted probe (step 4 GET) checks against the real service.
      const cc = init.body instanceof FormData ? init.body.get("cacheControl") : headers["cache-control"];
      cacheControl.set(up[1], cc == null ? "no-cache" : /^\d+$/.test(String(cc)) ? `max-age=${cc}` : String(cc));
      return json(200, { Key: `${BUCKET}/${up[1]}` });
    }
    const pub = path.match(new RegExp(`^/storage/v1/object/public/${BUCKET}/(.+)$`));
    if (pub) {
      const h = { "access-control-allow-origin": "*", "cache-control": "max-age=60", "set-cookie": "secret=1" };
      if (method === "OPTIONS") return new Response(null, { status: 200, headers: h });
      if (!objects.has(pub[1]) && deleted && stale > 0 && method === "GET") {
        stale--;
        return new Response("{}", { status: 200, headers: { ...h, "cf-cache-status": "HIT" } });
      }
      if (!objects.has(pub[1])) return json(400, { statusCode: "404", error: "not_found", message: "Object not found" });
      // The storage server has no HEAD route on the public path, so HEAD does not show the object's header.
      if (method === "HEAD") return new Response(null, { status: 200, headers: { ...h, "cache-control": "private, no-cache" } });
      return new Response(objects.get(pub[1]), { status: 200, headers: { ...h, "cache-control": cacheControl.get(pub[1]) ?? "" } });
    }
    return json(500, { error: `unexpected ${method} ${path}` });
  };
  return { fetch, calls, objects, isBucket: () => bucket };
}

const run = (s: ReturnType<typeof fakeStorage>, out: string[]) =>
  runProbe({ url: URL_, key: KEY, bucket: BUCKET, fetch: s.fetch, log: (l) => out.push(l), sleep: async () => {}, pollSeconds: 30 });

test("probe: runs plan steps 1 to 8 in order and cleans up with a read-back", async () => {
  const s = fakeStorage();
  const out: string[] = [];
  const report = await run(s, out);
  const seq = s.calls.map((c) => `${c.method} ${c.url.slice(URL_.length)}`);
  assert.equal(seq[0], "POST /storage/v1/bucket", "step 1 creates the bucket first");
  assert.equal(seq[1], `GET /storage/v1/bucket/${BUCKET}`, "step 1 reads it back");
  const uploads = s.calls.filter((c) => /\/object\/probe-[^/]+\/.+/.test(c.url) && c.method === "POST");
  assert.deepEqual(
    uploads.map((c) => c.url.split("/").pop()),
    ["with-cc.json", "data-cc.json", "data-cc-raw.json", "no-cc.json", "with-cc.json", "with-cc.json"],
    "step 2 uploads four objects, step 3 re-uploads with-cc.json, step 7 replaces it",
  );
  assert.deepEqual(
    uploads.map((c) => c.headers["x-upsert"]),
    ["false", "false", "false", "false", "false", "true"],
    "steps 2 and 3 use upsert=false; step 7 is a POST with upsert=true, as supabase-js upload({ upsert: true })",
  );
  assert.ok(!s.calls.some((c) => c.method === "PUT"), "no PUT (update route)");
  assert.ok(seq.some((x) => x.startsWith("OPTIONS /storage/v1/object/public/")), "step 5 preflight");
  const del = s.calls.find((c) => c.method === "DELETE" && c.url.endsWith(`/object/${BUCKET}`)) as Call;
  assert.deepEqual(JSON.parse(String(del.body)), {
    prefixes: ["with-cc.json", "data-cc.json", "data-cc-raw.json", "no-cc.json"],
  });
  for (const c of s.calls) assert.ok(c.signal instanceof AbortSignal, `${c.method} ${c.url} has a timeout signal`);
  assert.equal(s.objects.size, 0, "step 8 deletes every object");
  assert.equal(s.isBucket(), false, "step 8 deletes the bucket");
  assert.equal(report.cleanup.bucketGone, true, "read-back: bucket lookup is not found");
  assert.equal(report.cleanup.objectGone, true, "read-back: public object URL is not found");
  assert.equal(report.steps.reupload.status, 400, "step 3 records the duplicate status");
});

test("probe: data-cc.json goes multipart with the D-50 string, data-cc-raw.json as a raw body with the header, no-cc.json with neither", async () => {
  const s = fakeStorage();
  await run(s, []);
  const up = (name: string) => s.calls.find((c) => c.method === "POST" && c.url.endsWith(`/${BUCKET}/${name}`)) as Call;
  const d50 = "public, max-age=31536000, immutable";
  assert.ok(up("data-cc.json").body instanceof FormData);
  assert.equal((up("data-cc.json").body as FormData).get("cacheControl"), d50);
  assert.equal((up("with-cc.json").body as FormData).get("cacheControl"), "60");
  assert.equal(typeof up("data-cc-raw.json").body, "string");
  assert.equal(up("data-cc-raw.json").headers["cache-control"], d50);
  assert.ok(up("no-cc.json").body instanceof FormData);
  assert.equal((up("no-cc.json").body as FormData).get("cacheControl"), null);
  assert.equal(up("no-cc.json").headers["cache-control"], undefined);
});

test("probe: public requests are anonymous and carry the placeholder Origin", async () => {
  const s = fakeStorage();
  await run(s, []);
  const pub = s.calls.filter((c) => c.url.includes("/object/public/"));
  assert.ok(pub.length > 0);
  for (const c of pub) {
    assert.equal(c.headers.apikey, undefined, `${c.method} ${c.url}: no apikey`);
    assert.equal(c.headers.authorization, undefined, `${c.method} ${c.url}: no Authorization`);
    assert.equal(c.headers.origin, "https://example.invalid");
  }
});

// U3.2: the U3.1 run read Cache-Control only on HEAD, which the public route does not serve,
// so U3.5 still needs the long-cache header as a GET returns it.
test("probe: step 4 also GETs (not HEADs) each fresh object, anonymously, before the replace", async () => {
  const s = fakeStorage();
  await run(s, []);
  const replace = s.calls.findIndex((c) => c.method === "POST" && c.url.endsWith("/with-cc.json") && c.headers["x-upsert"] === "true");
  assert.ok(replace > 0, "step 7 replace was sent");
  const gets = s.calls.slice(0, replace).filter((c) => c.method === "GET" && c.url.includes("/object/public/"));
  assert.deepEqual(
    gets.map((c) => c.url.split("/").pop()),
    ["with-cc.json", "data-cc.json", "data-cc-raw.json", "no-cc.json"],
    "one GET per fresh object before the replace",
  );
  for (const c of gets) {
    assert.equal(c.headers.apikey, undefined);
    assert.equal(c.headers.authorization, undefined);
    assert.equal(c.headers.origin, "https://example.invalid");
  }
});

test("probe: the report states the Cache-Control a GET returns for the two D-50 data objects", async () => {
  const s = fakeStorage();
  const out: string[] = [];
  const report = await run(s, out);
  const d50 = "public, max-age=31536000, immutable";
  assert.deepEqual(report.dataGet, [
    { object: "data-cc.json", status: 200, cacheControl: d50, matchesD50: true },
    { object: "data-cc-raw.json", status: 200, cacheControl: d50, matchesD50: true },
  ]);
  assert.equal(report.steps["4-get-data-cc.json"]?.headers["cache-control"], d50, "the full GET headers are kept as a step");
  assert.ok(out.some((l) => l.startsWith("4-get-data-cc.json: ")), "the GET headers are logged");
});

test("probe: a GET that does not return the D-50 header is recorded as not matching, not as a failure", async () => {
  const s = fakeStorage();
  const fetch = async (input: string, init: RequestInit = {}) => {
    const res = await s.fetch(input, init);
    if ((init.method ?? "GET") !== "GET" || !input.endsWith("/data-cc-raw.json")) return res;
    return new Response(await res.text(), { status: res.status, headers: { "cache-control": "max-age=3600" } });
  };
  const report = await runProbe({ url: URL_, key: KEY, bucket: BUCKET, fetch, log: () => {}, sleep: async () => {}, pollSeconds: 10 });
  assert.deepEqual(report.dataGet?.[1], { object: "data-cc-raw.json", status: 200, cacheControl: "max-age=3600", matchesD50: false });
  assert.equal(report.cleanup.bucketGone, true);
});

test("probe: an sb_secret_ key goes only in apikey; a legacy JWT also in Authorization", async () => {
  const s = fakeStorage();
  await run(s, []);
  const admin = s.calls.find((c) => c.method === "POST" && c.url.endsWith("/storage/v1/bucket")) as Call;
  assert.equal(admin.headers.apikey, KEY);
  assert.equal(admin.headers.authorization, undefined);
  const jwt = "aaa.bbb.ccc";
  const s2 = fakeStorage();
  await runProbe({ url: URL_, key: jwt, bucket: BUCKET, fetch: s2.fetch, log: () => {}, sleep: async () => {}, pollSeconds: 10 });
  const admin2 = s2.calls.find((c) => c.method === "POST" && c.url.endsWith("/storage/v1/bucket")) as Call;
  assert.equal(admin2.headers.authorization, `Bearer ${jwt}`);
});

test("probe: the key and set-cookie never reach the output", async () => {
  const s = fakeStorage();
  const out: string[] = [];
  const report = await run(s, out);
  const all = out.join("\n") + JSON.stringify(report);
  assert.ok(!all.includes(KEY), "the key is not printed");
  assert.ok(!/set-cookie/i.test(all), "set-cookie is dropped");
  assert.match(all, /access-control-allow-origin/i, "other headers are recorded");
});

test("probe: a failure mid-run still deletes the objects and the bucket, then rethrows", async () => {
  const s = fakeStorage({ failOn: (m) => m === "OPTIONS" });
  const out: string[] = [];
  await assert.rejects(run(s, out), /network down/);
  assert.equal(s.objects.size, 0);
  assert.equal(s.isBucket(), false);
  assert.ok(out.some((l) => l.startsWith("8-readback:")), "the read-back is logged on the failure path too");
});

test("probe: a failed run whose read-back also fails says a public bucket may be left and to delete it by hand", async () => {
  const s = fakeStorage({ failOn: (m) => m === "OPTIONS", badReadback: true });
  s.fetch = ((orig) => async (input: string, init: RequestInit = {}) => {
    // keep the bucket after the delete so the read-back cannot prove it gone
    if (init.method === "DELETE" && input.endsWith(`/bucket/${BUCKET}`)) return new Response("{}", { status: 500 });
    return orig(input, init);
  })(s.fetch);
  const out: string[] = [];
  await assert.rejects(run(s, out), /network down/);
  const line = out.find((l) => /delete .*by hand/.test(l)) ?? "";
  assert.match(line, new RegExp(BUCKET), out.join("\n"));
  assert.match(line, /public/, "says the bucket is public");
});

test("probe: create made the bucket but the reply was lost: cleanup still deletes it", async () => {
  const s = fakeStorage({ failOn: (m, p) => m === "POST" && p === "/storage/v1/bucket" });
  await assert.rejects(run(s, []), /network down/);
  assert.equal(s.isBucket(), false);
});

test("probe: create answers non-2xx after making the bucket: cleanup still deletes it", async () => {
  const s = fakeStorage({ createStatus: 500 });
  await assert.rejects(run(s, []), /create failed/);
  assert.equal(s.isBucket(), false);
});

test("probe: create answers 409 (the bucket already existed): nothing is deleted", async () => {
  const s = fakeStorage({ createStatus: 409 });
  await assert.rejects(run(s, []), /already exists/);
  assert.ok(!s.calls.some((c) => c.method === "DELETE"), "no DELETE is sent");
});

test("probe: create answers 400 with statusCode 409 (hosted shape): nothing is deleted", async () => {
  const s = fakeStorage({ createStatus: 400 });
  await assert.rejects(run(s, []), /already exists/);
  assert.ok(!s.calls.some((c) => c.method === "DELETE"), "no DELETE is sent");
});

test("probe: the object delete throws: the bucket delete still runs and the first error is kept", async () => {
  const s = fakeStorage({ failOn: (m, p) => m === "DELETE" && p === `/storage/v1/object/${BUCKET}` });
  await assert.rejects(run(s, []), /network down/);
  assert.ok(s.calls.some((c) => c.method === "DELETE" && c.url.endsWith(`/bucket/${BUCKET}`)), "bucket delete sent");
});

test("probe: a bucket that reads back public: false fails the run, and is cleaned up", async () => {
  const s = fakeStorage({ isPublic: false });
  await assert.rejects(run(s, []), /not public/);
  assert.equal(s.isBucket(), false);
});

test("probe: a 400 that is not 'not found' on the bucket read-back is not counted as gone", async () => {
  const s = fakeStorage({ badReadback: true });
  const report = await run(s, []);
  assert.equal(report.cleanup.bucketGone, false);
});

test("probe: a CDN-cached 200 after deletion is retried until not found", async () => {
  const s = fakeStorage({ staleObjectReads: 3 });
  const report = await run(s, []);
  assert.equal(report.cleanup.objectGone, true);
});

test("probe: the key is masked in every logged line, even if a body echoed it", async () => {
  const s = fakeStorage();
  const echo = async (input: string, init: RequestInit = {}) =>
    (init.method ?? "GET") === "OPTIONS" ? new Response(`bad key ${KEY}`, { status: 401 }) : s.fetch(input, init);
  const out: string[] = [];
  await runProbe({ url: URL_, key: KEY, bucket: BUCKET, fetch: echo, log: (l) => out.push(l), sleep: async () => {}, pollSeconds: 10 });
  assert.ok(!out.join("\n").includes(KEY));
});

test("probe: refuses a bucket name that is not probe-*", async () => {
  const s = fakeStorage();
  await assert.rejects(
    runProbe({ url: URL_, key: KEY, bucket: "published", fetch: s.fetch, log: () => {}, sleep: async () => {}, pollSeconds: 10 }),
    /probe-/,
  );
  assert.equal(s.calls.length, 0, "nothing is sent");
});

// A fake whose OPTIONS request hangs until its signal aborts, as a stalled network would.
const hangOnOptions = (s: ReturnType<typeof fakeStorage>, onHang: () => void = () => {}) => (input: string, init: RequestInit = {}) => {
  if (init.method !== "OPTIONS") return s.fetch(input, init);
  onHang();
  return new Promise<Response>((_, rej) => {
    // A real stalled request holds a socket, which keeps the event loop alive. AbortSignal.timeout()
    // timers are unref'd in Node, so without this handle the loop can exit with the promise pending.
    const keepAlive = setTimeout(() => {}, 60_000);
    const fail = (e: unknown) => {
      clearTimeout(keepAlive);
      rej(e);
    };
    if (init.signal?.aborted) fail(init.signal.reason);
    init.signal?.addEventListener("abort", () => fail(init.signal?.reason ?? new Error("aborted")), { once: true });
  });
};

test("probe: an abort signal (SIGINT/SIGTERM) mid-run stops steps 1-7 and still deletes the bucket", async () => {
  const s = fakeStorage();
  const ctl = new AbortController();
  const out: string[] = [];
  await assert.rejects(
    runProbe({
      url: URL_, key: KEY, bucket: BUCKET, log: (l) => out.push(l), sleep: async () => {}, pollSeconds: 30,
      fetch: hangOnOptions(s, () => ctl.abort(new Error("storage-probe: SIGTERM received"))),
      signal: ctl.signal,
    }),
    /SIGTERM received/,
  );
  assert.equal(s.isBucket(), false, "the bucket is deleted");
  assert.equal(s.objects.size, 0);
  assert.ok(out.some((l) => l.startsWith("8-readback:")), "the read-back ran");
});

test("probe: passing the deadline for steps 1-7 starts the cleanup", async () => {
  const s = fakeStorage();
  let hung = false;
  await assert.rejects(
    runProbe({
      url: URL_, key: KEY, bucket: BUCKET, log: () => {}, sleep: async () => {}, pollSeconds: 30,
      fetch: hangOnOptions(s, () => {
        hung = true;
      }), deadlineMs: 50,
    }),
  );
  assert.ok(hung, "steps 1-7 ran up to the hanging preflight");
  assert.ok(s.calls.some((c) => c.method === "DELETE" && c.url.endsWith(`/bucket/${BUCKET}`)), "the bucket delete is sent");
  assert.equal(s.isBucket(), false, "the bucket is deleted");
  assert.equal(s.objects.size, 0);
});

const markerDir = () => mkdtempSync(join(tmpdir(), "probe-marker-"));

test("marker: written (bucket name only) after a 2xx create, gone after a proven cleanup", async () => {
  const markerPath = join(markerDir(), "storage-probe.created");
  const s = fakeStorage();
  let during: string | null = null;
  const spy = (input: string, init: RequestInit = {}) => {
    if (init.method === "OPTIONS") during = existsSync(markerPath) ? readFileSync(markerPath, "utf8") : null;
    return s.fetch(input, init);
  };
  await runProbe({ url: URL_, key: KEY, bucket: BUCKET, fetch: spy, log: () => {}, sleep: async () => {}, pollSeconds: 10, markerPath });
  assert.equal(during, BUCKET, "the marker holds only the bucket name while the probe runs");
  assert.equal(existsSync(markerPath), false, "removed after the cleanup proved the bucket gone");
});

test("marker: kept when the cleanup read-back cannot prove the bucket gone", async () => {
  const markerPath = join(markerDir(), "storage-probe.created");
  const s = fakeStorage({ badReadback: true });
  await runProbe({ url: URL_, key: KEY, bucket: BUCKET, fetch: s.fetch, log: () => {}, sleep: async () => {}, pollSeconds: 10, markerPath });
  assert.equal(readFileSync(markerPath, "utf8"), BUCKET);
});

test("marker: not written on the 409 path (the bucket is not ours)", async () => {
  const markerPath = join(markerDir(), "storage-probe.created");
  const s = fakeStorage({ createStatus: 409 });
  await assert.rejects(
    runProbe({ url: URL_, key: KEY, bucket: BUCKET, fetch: s.fetch, log: () => {}, sleep: async () => {}, pollSeconds: 10, markerPath }),
    /already exists/,
  );
  assert.equal(existsSync(markerPath), false);
});

test("cleanup-only: deletes the bucket named in the marker, proves it gone, removes the marker", async () => {
  const markerPath = join(markerDir(), "storage-probe.created");
  writeFileSync(markerPath, `${BUCKET}\n`);
  const s = fakeStorage();
  await s.fetch(`${URL_}/storage/v1/bucket`, { method: "POST" }); // the leftover bucket
  assert.equal(s.isBucket(), true);
  const out: string[] = [];
  await cleanupOnly({ url: URL_, key: KEY, markerPath, fetch: s.fetch, log: (l) => out.push(l), sleep: async () => {} });
  assert.equal(s.isBucket(), false);
  assert.equal(existsSync(markerPath), false);
  assert.ok(!out.join("\n").includes(KEY));
  const deletes = s.calls.filter((c) => c.method === "DELETE");
  assert.ok(deletes.length >= 2);
  for (const c of s.calls.slice(1)) assert.ok(c.signal instanceof AbortSignal, "fresh per-request timeout"); // [0] is the seeding create
});

test("cleanup-only: refuses a marker that is not a probe-* name and sends nothing", async () => {
  const markerPath = join(markerDir(), "storage-probe.created");
  writeFileSync(markerPath, "published");
  const s = fakeStorage();
  await assert.rejects(cleanupOnly({ url: URL_, key: KEY, markerPath, fetch: s.fetch, log: () => {}, sleep: async () => {} }), /probe-/);
  assert.equal(s.calls.length, 0);
});

test("cleanup-only: exits non-zero (throws) when the bucket is still there", async () => {
  const markerPath = join(markerDir(), "storage-probe.created");
  writeFileSync(markerPath, BUCKET);
  const s = fakeStorage({ badReadback: true });
  await assert.rejects(cleanupOnly({ url: URL_, key: KEY, markerPath, fetch: s.fetch, log: () => {}, sleep: async () => {} }), /could not prove/);
  assert.equal(existsSync(markerPath), true, "the marker stays");
});

test("cleanup-only: a missing marker logs and does nothing", async () => {
  const markerPath = join(markerDir(), "storage-probe.created");
  const s = fakeStorage();
  const out: string[] = [];
  await cleanupOnly({ url: URL_, key: KEY, markerPath, fetch: s.fetch, log: (l) => out.push(l), sleep: async () => {} });
  assert.equal(s.calls.length, 0);
  assert.match(out.join("\n"), /no marker/);
});

const mainOpts = (s: ReturnType<typeof fakeStorage>, out: string[], extra: string[] = []) => ({
  env: { SUPABASE_URL: URL_, SUPABASE_SERVICE_ROLE_KEY: KEY } as Record<string, string | undefined>,
  argv: ["--bucket", BUCKET, "--poll-seconds", "0", "--marker", join(markerDir(), "storage-probe.created"), ...extra],
  fetch: s.fetch,
  log: (l: string) => out.push(l),
  sleep: async () => {},
});

test("main: a clean run prints REPORT with the key masked even where a response echoed it", async () => {
  assert.equal(typeof main, "function");
  const s = fakeStorage();
  const echo = async (input: string, init: RequestInit = {}) => {
    const res = await s.fetch(input, init);
    if (!input.includes("/object/public/")) return res;
    const h = new Headers(res.headers);
    h.set("x-echo", KEY);
    return new Response(init.method === "HEAD" ? null : await res.text(), { status: res.status, headers: h });
  };
  const out: string[] = [];
  await main({ ...mainOpts(s, out), fetch: echo });
  const report = out.find((l) => l.startsWith("storage-probe: REPORT ")) ?? "";
  assert.ok(report, out.join("\n"));
  assert.ok(!out.join("\n").includes(KEY), "the key is nowhere in the output");
  assert.ok(report.includes("***"), "the echoed value was masked, not dropped");
});

test("main: a failed read-back after a completed run throws the delete-by-hand error", async () => {
  assert.equal(typeof main, "function");
  const s = fakeStorage({ badReadback: true });
  const out: string[] = [];
  await assert.rejects(main(mainOpts(s, out)), /delete the probe bucket by hand/);
  assert.ok(out.some((l) => l.startsWith("storage-probe: REPORT ")), "the report is still printed before the failure");
});

test("main: missing env is refused before anything is sent", async () => {
  assert.equal(typeof main, "function");
  const s = fakeStorage();
  const o = mainOpts(s, []);
  await assert.rejects(main({ ...o, env: {} }), /SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY/);
  assert.equal(s.calls.length, 0);
});

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const WF = join(REPO, ".github/workflows/storage-probe.yml");

test("storage-probe.yml: dispatch only, supabase-prod, contents: read, one job, key once in the probe step, passes check-workflows", () => {
  assert.ok(existsSync(WF), ".github/workflows/storage-probe.yml exists");
  const text = readFileSync(WF, "utf8");
  const wf: Json = parseYaml(text);
  assert.deepEqual(Object.keys(wf.on), ["workflow_dispatch"]);
  assert.deepEqual(wf.permissions, { contents: "read" });
  assert.ok(wf.concurrency, "a concurrency group");
  const jobs = Object.values(wf.jobs) as Json[];
  assert.equal(jobs.length, 1);
  assert.equal(jobs[0].environment, "supabase-prod");
  // Steps 1-7 (5 min) plus two worst-case cleanups (about 5 min each) must fit before the job is killed.
  const minutes = Number(jobs[0]["timeout-minutes"]);
  assert.ok(minutes >= 25 && minutes <= 30, `timeout-minutes ${minutes}`);
  // Two steps hold the key (the probe and the always() cleanup), once each.
  assert.equal((text.match(/secrets\.SUPABASE_SERVICE_ROLE_KEY/g) ?? []).length, 2);
  const steps = jobs[0].steps as Json[];
  const withKey = steps.filter((st) => JSON.stringify(st.env ?? {}).includes("SUPABASE_SERVICE_ROLE_KEY"));
  assert.equal(withKey.length, 2);
  assert.match(withKey[0].run ?? "", /storage-probe\.ts 2>&1 \| tee/);
  assert.equal(withKey[0].shell, "bash", "shell: bash, so GitHub runs it with -eo pipefail and a failed probe fails the job");
  for (const st of steps) assert.ok(!/\$\{\{/.test(st.run ?? ""), `run: has no expression: ${st.name ?? st.uses}`);
  assert.deepEqual(checkFile(WF, "workflow", ".github/workflows/storage-probe.yml", REPO), []);
});

test("storage-probe.yml: the last step is an if: always() cleanup that runs --cleanup-only, key once in it", () => {
  const wf: Json = parseYaml(readFileSync(WF, "utf8"));
  const steps = (Object.values(wf.jobs)[0] as Json).steps as Json[];
  const last = steps[steps.length - 1];
  assert.equal(last.if, "always()");
  assert.match(last.run ?? "", /storage-probe\.ts --cleanup-only storage-probe\.created/);
  assert.match(last.run ?? "", /-f storage-probe\.created/, "runs only when the marker exists");
  assert.equal(last.shell, "bash");
  assert.equal(JSON.stringify(last.env).match(/secrets\.SUPABASE_SERVICE_ROLE_KEY/g)?.length, 1);
  assert.equal(steps.filter((st) => st.if === "always()").length, 1);
});
