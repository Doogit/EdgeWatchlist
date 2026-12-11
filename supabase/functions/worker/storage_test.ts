// U3.5 expected behaviour: the Storage client the publisher uploads through (D-50; docs/research/phase-3-verify.md
// sections 4 and 7). Offline: an injected fetch records the request; no network.
//
// CONTRACT: supabase/functions/worker/storage.ts
//   export function makeStorage(o: { url: string; key: string; bucket: string; fetch?: typeof fetch }): PublishStorage
//   put(path, body, opts) sends ONE request: POST <url>/storage/v1/object/<bucket>/<path>, the body as raw bytes
//   (never FormData: the multipart cacheControl field is mangled to "public, max-age=<value>"), and the request
//   headers apikey: <key>, Content-Type: opts.contentType, Cache-Control: opts.cacheControl, x-upsert: "true"|"false".
//   A 2xx resolves. With upsert false, HTTP 400 whose body code is KeyAlreadyExists resolves (the path is
//   content-addressed, so the object already holds these bytes). Anything else rejects with an Error naming the
//   status; no error message ever contains the key.
import { makeStorage } from "./storage.ts";

function eq(got: unknown, want: unknown, what: string): void {
  const g = JSON.stringify(got);
  const w = JSON.stringify(want);
  if (g !== w) throw new Error(`${what}: expected ${w}, got ${g}`);
}

const KEY = "sb_secret_test-key-never-logged";
const URL_BASE = "https://example.supabase.co";
const DATA = "public, max-age=31536000, immutable";
interface Seen {
  url: string;
  method: string;
  headers: Headers;
  body: unknown;
}

function fakeFetch(status: number, body: string, seen: Seen[]): typeof fetch {
  return ((input: string | URL | Request, init: RequestInit = {}) => {
    seen.push({ url: String(input), method: init.method ?? "GET", headers: new Headers(init.headers), body: init.body });
    return Promise.resolve(new Response(body, { status, headers: { "Content-Type": "application/json" } }));
  }) as typeof fetch;
}

async function bodyBytes(b: unknown): Promise<Uint8Array> {
  if (b instanceof FormData) throw new Error("body is FormData (multipart): the cacheControl field would be mangled");
  if (b instanceof Uint8Array) return b;
  if (b instanceof ArrayBuffer) return new Uint8Array(b);
  if (b instanceof Blob) return new Uint8Array(await b.arrayBuffer());
  if (typeof b === "string") return new TextEncoder().encode(b);
  throw new Error(`unexpected body type ${Object.prototype.toString.call(b)}`);
}

Deno.test("ST1 a data upload sends the raw Cache-Control header, exactly application/json and x-upsert false, as raw bytes", async () => {
  const seen: Seen[] = [];
  const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: fakeFetch(200, '{"Key":"x"}', seen) });
  const body = new TextEncoder().encode('{"schema_version":"1.0"}');
  await s.put("v1/vendors/fortinet.0123456789abcdef.json", body, { contentType: "application/json", cacheControl: DATA, upsert: false });
  eq(seen.length, 1, "one request");
  const r = seen[0];
  eq([r.method, r.url], ["POST", `${URL_BASE}/storage/v1/object/published/v1/vendors/fortinet.0123456789abcdef.json`], "method and URL");
  eq(r.headers.get("Cache-Control"), DATA, "raw Cache-Control request header");
  eq(r.headers.get("Content-Type"), "application/json", "Content-Type exactly application/json");
  eq(r.headers.get("x-upsert"), "false", "x-upsert");
  eq(r.headers.get("apikey"), KEY, "apikey header");
  eq([...(await bodyBytes(r.body))], [...body], "body is the exact bytes");
});

Deno.test("ST2 the index upload sends its own short Cache-Control and x-upsert true", async () => {
  const seen: Seen[] = [];
  const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: fakeFetch(200, "{}", seen) });
  await s.put("v1/index.json", new TextEncoder().encode("{}"), { contentType: "application/json", cacheControl: "public, max-age=60", upsert: true });
  eq(seen[0].headers.get("Cache-Control"), "public, max-age=60", "Cache-Control passed through untouched");
  eq(seen[0].headers.get("x-upsert"), "true", "x-upsert");
  eq(seen[0].url, `${URL_BASE}/storage/v1/object/published/v1/index.json`, "URL");
});

Deno.test("ST3 a write-once repeat (400 KeyAlreadyExists) resolves; it is the same content-addressed file", async () => {
  const seen: Seen[] = [];
  const dup = '{"statusCode":"409","error":"Duplicate","message":"The resource already exists","code":"KeyAlreadyExists"}';
  const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: fakeFetch(400, dup, seen) });
  await s.put("v1/signals.0123456789abcdef.json", new TextEncoder().encode("{}"), { contentType: "application/json", cacheControl: DATA, upsert: false });
  eq(seen.length, 1, "one request");
});

Deno.test("ST4 any other refusal rejects naming the status, and never echoes the key", async () => {
  for (const [status, body] of [[400, `{"error":"invalid mime type","key":"${KEY}"}`], [500, `oops ${KEY}`], [403, "{}"]] as const) {
    const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: fakeFetch(status, body, []) });
    let msg = "";
    try {
      await s.put("v1/catalog.0123456789abcdef.json", new TextEncoder().encode("{}"), { contentType: "application/json", cacheControl: DATA, upsert: false });
    } catch (e) {
      msg = e instanceof Error ? e.message : String(e);
    }
    if (msg === "") throw new Error(`HTTP ${status} did not reject`);
    if (!msg.includes(String(status))) throw new Error(`message does not name ${status}: ${msg}`);
    if (msg.includes(KEY)) throw new Error(`message leaks the key: ${msg}`);
  }
});

// list and remove (collect_old_files). Request shapes per the Storage REST API as supabase-js sends them:
//   list   POST <url>/storage/v1/object/list/<bucket>, JSON {prefix, limit, offset, sortBy}; one folder level per call,
//          a folder is an item with id null; names come back relative to the prefix.
//   remove DELETE <url>/storage/v1/object/<bucket>, JSON {prefixes: [path, ...]} (the call anon-check.sh cleanup makes).
// Which paths collect_old_files may remove (never one a live or recent index names) is pinned in publish_test.ts C1-C3.

// Answers each request in turn from `replies` (status, JSON body); records what was sent.
function scriptedFetch(replies: [number, unknown][], seen: Seen[]): typeof fetch {
  return ((input: string | URL | Request, init: RequestInit = {}) => {
    seen.push({ url: String(input), method: init.method ?? "GET", headers: new Headers(init.headers), body: init.body });
    const next = replies.shift();
    if (!next) throw new Error(`unexpected request ${init.method} ${String(input)}`);
    return Promise.resolve(new Response(JSON.stringify(next[1]), { status: next[0], headers: { "Content-Type": "application/json" } }));
  }) as typeof fetch;
}
const sent = (s: Seen) => JSON.parse(String(s.body)) as Record<string, unknown>;
const T = "2026-12-01T00:00:00.000Z";

Deno.test("ST5 list POSTs JSON {prefix, limit, offset, sortBy} to object/list/<bucket>, walks folders, returns full paths", async () => {
  const seen: Seen[] = [];
  const s = makeStorage({
    url: `${URL_BASE}/`,
    key: KEY,
    bucket: "published",
    fetch: scriptedFetch([
      [200, [{ name: "vendors", id: null }, { name: "index.json", id: "a", created_at: T }, { name: "signals.0123456789abcdef.json", id: "b", created_at: T }]],
      [200, [{ name: "cisco.0123456789abcdef.json", id: "c", created_at: T }]],
    ], seen),
  });
  const got = await s.list("v1/");
  eq(got, [
    { path: "v1/vendors/cisco.0123456789abcdef.json", created_at: T },
    { path: "v1/index.json", created_at: T },
    { path: "v1/signals.0123456789abcdef.json", created_at: T },
  ], "every object, at full path, folders walked");
  eq(seen.map((r) => [r.method, r.url]), [
    ["POST", `${URL_BASE}/storage/v1/object/list/published`],
    ["POST", `${URL_BASE}/storage/v1/object/list/published`],
  ], "method and URL (trailing slash on url trimmed)");
  eq(sent(seen[0]), { prefix: "v1", limit: 1000, offset: 0, sortBy: { column: "name", order: "asc" } }, "first body");
  eq(sent(seen[1]).prefix, "v1/vendors", "the folder is listed under its full prefix");
  for (const r of seen) {
    eq(r.headers.get("apikey"), KEY, "apikey header");
    eq(r.headers.get("Content-Type"), "application/json", "JSON body");
    eq(r.headers.get("Authorization"), null, "an sb_secret_ key is never sent as a Bearer token");
  }
});

Deno.test("ST6 list pages: a full page of 1000 asks again at offset 1000; a short page ends the folder", async () => {
  const seen: Seen[] = [];
  const page = Array.from({ length: 1000 }, (_, i) => ({ name: `f${i}.json`, id: `${i}`, created_at: T }));
  const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: scriptedFetch([[200, page], [200, [{ name: "last.json", id: "x", created_at: T }]]], seen) });
  const got = await s.list("v1");
  eq(seen.map((r) => sent(r).offset), [0, 1000], "offsets");
  eq(got.length, 1001, "both pages returned");
});

Deno.test("ST7 list refuses what it cannot trust: a non-2xx (status named, key never echoed), a non-array, a file with no created_at", async () => {
  const cases: [number, unknown][] = [
    [403, { statusCode: "403", error: "Unauthorized", message: `bad ${KEY}` }],
    [200, { message: "not a list" }],
    [200, [{ name: "x.json", id: "a" }]],
  ];
  for (const reply of cases) {
    const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: scriptedFetch([reply], []) });
    let msg = "";
    try {
      await s.list("v1");
    } catch (e) {
      msg = e instanceof Error ? e.message : String(e);
    }
    if (msg === "") throw new Error(`list did not reject ${JSON.stringify(reply)}`);
    if (reply[0] !== 200 && !msg.includes(String(reply[0]))) throw new Error(`message does not name ${reply[0]}: ${msg}`);
    if (msg.includes(KEY)) throw new Error(`message leaks the key: ${msg}`);
  }
});

Deno.test("ST8 remove DELETEs JSON {prefixes} to object/<bucket> in batches of at most 100, in order; none for an empty list", async () => {
  const seen: Seen[] = [];
  const paths = Array.from({ length: 250 }, (_, i) => `v1/vendors/v${i}.0123456789abcdef.json`);
  const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: scriptedFetch([[200, []], [200, []], [200, []]], seen) });
  await s.remove(paths);
  eq(seen.map((r) => [r.method, r.url]), Array(3).fill(["DELETE", `${URL_BASE}/storage/v1/object/published`]), "three DELETEs");
  eq(seen.map((r) => Object.keys(sent(r))), [["prefixes"], ["prefixes"], ["prefixes"]], "body holds only prefixes");
  eq(seen.flatMap((r) => sent(r).prefixes as string[]), paths, "every path once, in order");
  eq(seen.map((r) => (sent(r).prefixes as string[]).length), [100, 100, 50], "batch sizes");
  for (const r of seen) {
    eq(r.headers.get("apikey"), KEY, "apikey header");
    eq(r.headers.get("Content-Type"), "application/json", "JSON body");
  }
  const none: Seen[] = [];
  await makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: scriptedFetch([], none) }).remove([]);
  eq(none.length, 0, "an empty list sends nothing");
});

Deno.test("ST9 a refused remove rejects naming the status, sends no later batch, and never echoes the key", async () => {
  const seen: Seen[] = [];
  const paths = Array.from({ length: 150 }, (_, i) => `v1/catalog.${String(i).padStart(16, "0")}.json`);
  const s = makeStorage({ url: URL_BASE, key: KEY, bucket: "published", fetch: scriptedFetch([[500, { error: `boom ${KEY}` }]], seen) });
  let msg = "";
  try {
    await s.remove(paths);
  } catch (e) {
    msg = e instanceof Error ? e.message : String(e);
  }
  if (!msg.includes("500")) throw new Error(`did not reject naming 500: ${msg}`);
  if (msg.includes(KEY)) throw new Error(`message leaks the key: ${msg}`);
  eq(seen.length, 1, "no second batch after a refusal");
});

Deno.test("ST10 a legacy JWT key also goes in Authorization: Bearer, on every call", async () => {
  // A fake, unsigned JWT-shaped key, joined at run time so secret scanners do not flag a literal.
  const jwt = ["eyJhbGciOiJIUzI1NiJ9", "eyJyb2xlIjoic2VydmljZV9yb2xlIn0", "c2lnbmF0dXJl"].join(".");
  const seen: Seen[] = [];
  const s = makeStorage({ url: URL_BASE, key: jwt, bucket: "published", fetch: scriptedFetch([[200, {}], [200, []], [200, []]], seen) });
  await s.put("v1/index.json", new TextEncoder().encode("{}"), { contentType: "application/json", cacheControl: "public, max-age=60", upsert: true });
  await s.list("v1");
  await s.remove(["v1/catalog.0123456789abcdef.json"]);
  eq(seen.map((r) => [r.headers.get("apikey"), r.headers.get("Authorization")]), Array(3).fill([jwt, `Bearer ${jwt}`]), "apikey and Bearer");
});
