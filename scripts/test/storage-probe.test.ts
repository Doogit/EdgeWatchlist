// U3.1 hosted storage probe (docs/research/phase-3-verify.md, "Hosted probe plan for Lane B").
// Offline: the probe runs against a fake fetch; the workflow test reads the YAML only.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { checkFile } from "../check-workflows.ts";
import { runProbe } from "../storage-probe.ts";

// biome-ignore lint/suspicious/noExplicitAny: test reads arbitrary YAML shapes
type Json = any;

const URL_ = "https://example.supabase.co";
const KEY = "sb_secret_test-key-must-never-be-printed";
const BUCKET = "probe-cors-cache-20261207";

type Call = { method: string; url: string; headers: Record<string, string>; body: unknown };

// A fake Storage API. Objects hold their body; a public GET returns it.
function fakeStorage(opts: { failOn?: string } = {}) {
  const calls: Call[] = [];
  const objects = new Map<string, string>();
  let bucket = false;
  const fetch = async (input: string, init: RequestInit = {}): Promise<Response> => {
    const method = init.method ?? "GET";
    const headers = Object.fromEntries(new Headers(init.headers).entries());
    calls.push({ method, url: input, headers, body: init.body });
    if (opts.failOn && `${method} ${input}`.includes(opts.failOn)) throw new Error("network down");
    const path = input.slice(URL_.length);
    const json = (status: number, b: unknown, h: Record<string, string> = {}) =>
      new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json", ...h } });
    if (path === "/storage/v1/bucket" && method === "POST") {
      bucket = true;
      return json(200, { name: BUCKET });
    }
    if (path === `/storage/v1/bucket/${BUCKET}` && method === "GET") {
      return bucket ? json(200, { id: BUCKET, public: true }) : json(404, { error: "Bucket not found" });
    }
    if (path === `/storage/v1/bucket/${BUCKET}` && method === "DELETE") {
      bucket = false;
      return json(200, { message: "Successfully deleted" });
    }
    if (path === `/storage/v1/object/${BUCKET}` && method === "DELETE") {
      for (const p of JSON.parse(String(init.body)).prefixes) objects.delete(p);
      return json(200, []);
    }
    const up = path.match(new RegExp(`^/storage/v1/object/${BUCKET}/(.+)$`));
    if (up && (method === "POST" || method === "PUT")) {
      if (objects.has(up[1]) && headers["x-upsert"] !== "true") return json(400, { error: "Duplicate" });
      objects.set(up[1], init.body instanceof FormData ? String(init.body.get("") ?? "{}") : String(init.body));
      return json(200, { Key: `${BUCKET}/${up[1]}` });
    }
    const pub = path.match(new RegExp(`^/storage/v1/object/public/${BUCKET}/(.+)$`));
    if (pub) {
      const h = { "access-control-allow-origin": "*", "cache-control": "max-age=60", "set-cookie": "secret=1" };
      if (method === "OPTIONS") return new Response(null, { status: 200, headers: h });
      if (!objects.has(pub[1])) return json(400, { error: "not_found" });
      return new Response(method === "HEAD" ? null : objects.get(pub[1]), { status: 200, headers: h });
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
  const uploads = s.calls.filter((c) => /\/object\/probe-/.test(c.url) && c.method === "POST");
  assert.deepEqual(
    uploads.map((c) => c.url.split("/").pop()),
    ["with-cc.json", "data-cc.json", "data-cc-raw.json", "no-cc.json", "with-cc.json"],
    "step 2 uploads four objects, step 3 re-uploads with-cc.json",
  );
  for (const c of uploads) assert.equal(c.headers["x-upsert"], "false", "steps 2 and 3 use upsert=false");
  assert.ok(seq.some((x) => x.startsWith("OPTIONS /storage/v1/object/public/")), "step 5 preflight");
  assert.ok(s.calls.some((c) => c.method === "PUT" || c.headers["x-upsert"] === "true"), "step 7 replaces with upsert");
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
  const s = fakeStorage({ failOn: "OPTIONS" });
  await assert.rejects(run(s, []), /network down/);
  assert.equal(s.objects.size, 0);
  assert.equal(s.isBucket(), false);
});

test("probe: refuses a bucket name that is not probe-*", async () => {
  const s = fakeStorage();
  await assert.rejects(
    runProbe({ url: URL_, key: KEY, bucket: "published", fetch: s.fetch, log: () => {}, sleep: async () => {}, pollSeconds: 10 }),
    /probe-/,
  );
  assert.equal(s.calls.length, 0, "nothing is sent");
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
  assert.ok(Number(jobs[0]["timeout-minutes"]) <= 15);
  assert.equal((text.match(/secrets\.SUPABASE_SERVICE_ROLE_KEY/g) ?? []).length, 1);
  const steps = jobs[0].steps as Json[];
  const withKey = steps.filter((st) => JSON.stringify(st.env ?? {}).includes("SUPABASE_SERVICE_ROLE_KEY"));
  assert.equal(withKey.length, 1);
  assert.match(withKey[0].run ?? "", /storage-probe\.ts/);
  for (const st of steps) assert.ok(!/\$\{\{/.test(st.run ?? ""), `run: has no expression: ${st.name ?? st.uses}`);
  assert.deepEqual(checkFile(WF, "workflow", ".github/workflows/storage-probe.yml", REPO), []);
});
