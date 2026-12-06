// Self-tests for the whole-file-GET recorder (U4.11a). Run with --allow-net=127.0.0.1 only.
// Each leaking shape must be flagged; a clean whole-file GET must pass.
import { strict as assert } from "node:assert";
import { type Recorded, startRecorder, USER_AGENT, violations } from "./recorder.ts";

const VENDOR = "/v1/vendors/fortinet.0123456789abcdef.json";
const files = {
  "/v1/index.json": '{"schema_version":"1.0.0"}',
  [VENDOR]: '{"schema_version":"1.0.0","cves":[]}',
  "/v1/catalog.fedcba9876543210.json": '{"schema_version":"1.0.0"}',
};
const UA = "edge-watchlist-cli/0.1.0";

// Starts a recorder, runs the requests, then returns the recorder's verdict (null when clean).
async function verdict(send: (base: string, etag: (p: string) => string) => Promise<void>): Promise<string | null> {
  const rec = await startRecorder(files);
  try {
    await send(rec.baseUrl, rec.etag);
    rec.assertWholeFileGets(1);
    return null;
  } catch (e) {
    return (e as Error).message;
  } finally {
    await rec.close();
  }
}

async function get(url: string, init: RequestInit = {}): Promise<void> {
  const headers = new Headers(init.headers);
  if (!headers.has("user-agent")) headers.set("user-agent", UA);
  await (await fetch(url, { ...init, headers })).body?.cancel();
}

// A raw HTTP/1.1 request, for shapes fetch will not send (a GET with a body).
async function raw(base: string, text: string): Promise<void> {
  const { hostname, port } = new URL(base);
  const conn = await Deno.connect({ hostname, port: Number(port) });
  try {
    await conn.write(new TextEncoder().encode(text));
    await conn.read(new Uint8Array(4096));
  } finally {
    conn.close();
  }
}

Deno.test("clean: whole-file GETs of index.json and data files pass", async () => {
  const v = await verdict(async (base) => {
    await get(`${base}v1/index.json`);
    await get(`${base}${VENDOR.slice(1)}`);
    await get(`${base}v1/catalog.fedcba9876543210.json`);
  });
  assert.equal(v, null);
});

Deno.test("clean: a conditional GET with the issued ETag passes", async () => {
  const v = await verdict(async (base, etag) => {
    await get(`${base}v1/index.json`, { headers: { "if-none-match": etag("/v1/index.json") } });
  });
  assert.equal(v, null);
});

const leaks: [string, RegExp, (base: string) => Promise<void>][] = [
  ["POST", /method POST/, (b) => get(`${b}v1/index.json`, { method: "POST" })],
  ["HEAD", /method HEAD/, (b) => get(`${b}v1/index.json`, { method: "HEAD" })],
  ["query string", /query string/, (b) => get(`${b}v1/index.json?product=fortigate&version=7.2.4`)],
  ["empty query string", /query string/, (b) => get(`${b}v1/index.json?`)],
  ["unlisted path", /is not a published file/, (b) => get(`${b}v1/texts.0123456789abcdef.json`)],
  ["per-product path", /is not a published file/, (b) => get(`${b}v1/vendors/fortinet/fortigate-7.2.4.json`)],
  ["unhashed vendor file", /is not a published file/, (b) => get(`${b}v1/vendors/fortinet.json`)],
  ["UA with extra text", /not version-only/, (b) => get(`${b}v1/index.json`, { headers: { "user-agent": `${UA} (client=acme)` } })],
  ["default Deno UA", /not version-only/, (b) => get(`${b}v1/index.json`, { headers: { "user-agent": "Deno/2.8.1" } })],
  ["Range header", /header range not allowed/, (b) => get(`${b}v1/index.json`, { headers: { range: "bytes=0-10" } })],
  ["Cookie header", /header cookie not allowed/, (b) => get(`${b}v1/index.json`, { headers: { cookie: "c=acme" } })],
  ["custom header", /header x-client not allowed/, (b) => get(`${b}v1/index.json`, { headers: { "x-client": "acme" } })],
  [
    "If-None-Match the server never issued",
    /not an issued ETag/,
    (b) => get(`${b}v1/index.json`, { headers: { "if-none-match": '"fortigate-7.2.4"' } }),
  ],
  ["POST with a body", /request body/, (b) => get(`${b}v1/index.json`, { method: "POST", body: "fortigate 7.2.4" })],
  [
    "GET with a body",
    /request body header content-length/,
    (b) => raw(b, `GET /v1/index.json HTTP/1.1\r\nHost: ${new URL(b).host}\r\nUser-Agent: ${UA}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nacme`),
  ],
  [
    "absolute-form target to another host",
    /request target host/,
    (b) => raw(b, `GET http://data.example/v1/index.json HTTP/1.1\r\nHost: ${new URL(b).host}\r\nUser-Agent: ${UA}\r\nConnection: close\r\n\r\n`),
  ],
];

for (const [name, expected, send] of leaks) {
  Deno.test(`leak flagged: ${name}`, async () => {
    const v = await verdict(send);
    assert.ok(v !== null, `${name} was not flagged`);
    assert.match(v, expected);
  });
}

Deno.test("leak flagged: fewer requests than expected", async () => {
  const v = await verdict(() => Promise.resolve());
  assert.match(v ?? "", /0 requests, expected at least 1/);
});

// fetch never sends a fragment and Deno.serve drops one from the request line, so the fragment
// check is exercised on a recorded entry directly.
Deno.test("leak flagged: fragment (pure check)", () => {
  const r: Recorded = {
    method: "GET",
    url: "http://127.0.0.1:1/v1/index.json#fortigate",
    headers: [
      ["host", "127.0.0.1:1"],
      ["user-agent", UA],
    ],
    bodyBytes: 0,
  };
  assert.deepEqual(violations(r, { host: "127.0.0.1:1", etags: new Set() }), ["fragment in /v1/index.json#fortigate"]);
});

Deno.test("startRecorder refuses a fixture path off the allowlist", async () => {
  await assert.rejects(startRecorder({ "/v1/products/fortigate.json": "{}" }), /not a published file/);
});

Deno.test("USER_AGENT accepts a version only", () => {
  for (const ok of ["edge-watchlist-cli/0.1.0", "edge-watchlist-cli/1.12.3", "edge-watchlist-cli/1.0.0-rc.1"]) {
    assert.ok(USER_AGENT.test(ok), ok);
  }
  for (const bad of [
    "edge-watchlist-cli/1.0",
    "edge-watchlist-cli/1.0.0 linux",
    "edge-watchlist-cli/1.0.0+acme",
    "edge-watchlist-cli/1.0.0\n",
    "Deno/2.8.1",
  ]) {
    assert.ok(!USER_AGENT.test(bad), bad);
  }
});
