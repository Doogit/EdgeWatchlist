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
