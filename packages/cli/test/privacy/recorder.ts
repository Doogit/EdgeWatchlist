// Whole-file-GET network recorder (U4.11a). A local server on 127.0.0.1 that serves fixture files
// for the published file layout (ARCHITECTURE 4.1), records every request and checks each one is a
// plain whole-file GET that says nothing about what the user runs (CLAUDE.md rule 3).
// Tests that use it are named *.net.test.ts and run with --allow-net=127.0.0.1 only (see README.md).

// The only paths the CLI may fetch, relative to the data base URL. One place; ARCHITECTURE 4.1.
// index.json is the one fixed name; every data file is content-addressed (16 hex of its SHA-256).
// Site-only kinds (texts, model-text) are never fetched by the CLI, so they are not listed.
export const ALLOWED_PATHS: readonly RegExp[] = [
  /^\/v1\/index\.json$/,
  /^\/v1\/(vendors\/[a-z0-9-]+|catalog|signals|safe-versions)\.[0-9a-f]{16}\.json$/,
];

// The User-Agent carries the CLI version and nothing else.
export const USER_AGENT = /^edge-watchlist-cli\/\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;

// Headers a request may carry, each with the only values allowed. Anything else (Range, Cookie,
// Authorization, Referer, X-*, Content-Type, Content-Length, If-Modified-Since, ...) is a violation.
// The defaults Deno's fetch sends are listed, so a plain fetch with only the User-Agent set passes.
const HEADER_VALUES: Record<string, RegExp> = {
  accept: /^(\*\/\*|application\/json)$/,
  "accept-encoding": /^(gzip|br|deflate|identity)( ?, ?(gzip|br|deflate|identity))*$/,
  "accept-language": /^\*$/,
  connection: /^(keep-alive|close)$/i,
};

export type Recorded = {
  method: string;
  url: string; // as the server saw it, absolute
  headers: [string, string][];
  bodyBytes: number;
};

export type Expect = { host: string; etags: ReadonlySet<string> };

// Every way one request breaks the whole-file-GET rule; empty when it is clean.
export function violations(r: Recorded, expect: Expect): string[] {
  const out: string[] = [];
  if (r.method !== "GET") out.push(`method ${r.method} (only GET)`);
  const rest = r.url.replace(/^[a-z]+:\/\/[^/?#]*/i, "");
  const authority = r.url.slice(0, r.url.length - rest.length).replace(/^[a-z]+:\/\//i, "");
  if (authority !== expect.host) out.push(`request target host ${authority} (expected ${expect.host})`);
  if (rest.includes("?")) out.push(`query string in ${rest}`);
  if (rest.includes("#")) out.push(`fragment in ${rest}`);
  const path = rest.split(/[?#]/)[0];
  if (!ALLOWED_PATHS.some((p) => p.test(path))) out.push(`path ${path} is not a published file`);
  if (r.bodyBytes > 0) out.push(`request body of ${r.bodyBytes} bytes`);
  let ua = false;
  for (const [name, value] of r.headers) {
    if (name === "host") {
      if (value !== expect.host) out.push(`host header ${value} (expected ${expect.host})`);
    } else if (name === "user-agent") {
      ua = true;
      if (!USER_AGENT.test(value)) out.push(`user-agent ${JSON.stringify(value)} is not version-only`);
    } else if (name === "if-none-match") {
      // Conditional GET of index.json (ARCHITECTURE 4.1): only an ETag this server issued.
      if (!expect.etags.has(value)) out.push(`if-none-match ${JSON.stringify(value)} is not an issued ETag`);
    } else if (Object.hasOwn(HEADER_VALUES, name)) {
      if (!HEADER_VALUES[name].test(value)) out.push(`header ${name}: ${JSON.stringify(value)} not allowed`);
    } else if (name === "content-length" || name === "transfer-encoding") {
      out.push(`request body header ${name}: ${value}`);
    } else {
      out.push(`header ${name} not allowed`);
    }
  }
  if (!ua) out.push("no user-agent");
  return out;
}

export type Recorder = {
  baseUrl: string; // ends with "/"; the CLI's data base URL in tests
  requests: Recorded[];
  etag(path: string): string;
  // Throws listing every violation; with minRequests, also when fewer requests were made.
  assertWholeFileGets(minRequests?: number): void;
  close(): Promise<void>;
};

const encoder = new TextEncoder();

type Bytes = Uint8Array<ArrayBuffer>;

async function sha256Hex(bytes: Bytes): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// files maps a path (e.g. "/v1/index.json") to its body. Every path must be on the allowlist.
export async function startRecorder(files: Record<string, string | Bytes>): Promise<Recorder> {
  const served = new Map<string, { body: Bytes; etag: string }>();
  for (const [path, content] of Object.entries(files)) {
    if (!ALLOWED_PATHS.some((p) => p.test(path))) throw new Error(`fixture path ${path} is not a published file`);
    const body = typeof content === "string" ? encoder.encode(content) : content;
    served.set(path, { body, etag: `"${await sha256Hex(body)}"` });
  }
  const etags = new Set([...served.values()].map((f) => f.etag));
  const requests: Recorded[] = [];
  const server = Deno.serve({ hostname: "127.0.0.1", port: 0, onListen() {} }, async (req) => {
    const bodyBytes = req.body ? (await req.arrayBuffer()).byteLength : 0;
    requests.push({ method: req.method, url: req.url, headers: [...req.headers], bodyBytes });
    const path = new URL(req.url).pathname;
    const file = req.method === "GET" ? served.get(path) : undefined;
    if (!file) return new Response("not found", { status: 404 });
    if (req.headers.get("if-none-match") === file.etag) return new Response(null, { status: 304 });
    return new Response(file.body, { headers: { "content-type": "application/json", etag: file.etag } });
  });
  const host = `127.0.0.1:${server.addr.port}`;
  return {
    baseUrl: `http://${host}/`,
    requests,
    etag(path) {
      const f = served.get(path);
      if (!f) throw new Error(`no fixture at ${path}`);
      return f.etag;
    },
    assertWholeFileGets(minRequests = 0) {
      const lines = requests.flatMap((r, i) => violations(r, { host, etags }).map((v) => `#${i} ${r.method} ${r.url}: ${v}`));
      if (requests.length < minRequests) lines.push(`${requests.length} requests, expected at least ${minRequests}`);
      if (lines.length > 0) throw new Error(`privacy recorder: ${lines.length} violation(s)\n${lines.join("\n")}`);
    },
    close: () => server.shutdown(),
  };
}
