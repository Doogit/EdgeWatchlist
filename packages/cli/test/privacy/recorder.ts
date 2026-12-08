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

// The User-Agent carries the CLI version and nothing else: a plain version, with at most an
// alpha, beta or rc number, so no free text fits. The recorder compares it to the CLI's own version.
const CLI_VERSION = /^\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?$/;
export const USER_AGENT = new RegExp(`^edge-watchlist-cli/${CLI_VERSION.source.slice(1)}`);

// Headers a request may carry, each with the only values allowed. Anything else (Range, Cookie,
// Authorization, Referer, X-*, Content-Type, Content-Length, If-Modified-Since, ...) is a violation.
// The defaults Deno's fetch sends are listed, so a plain fetch with only the User-Agent set passes.
const HEADER_VALUES: Record<string, RegExp> = {
  accept: /^(\*\/\*|application\/json)$/,
  // Review r4 S4: exactly what Deno's fetch sends, so the list cannot carry bits.
  "accept-encoding": /^gzip,br$/,
  "accept-language": /^\*$/,
  connection: /^(keep-alive|close)$/,
};

export type Recorded = {
  method: string;
  url: string; // as the server saw it, absolute
  headers: [string, string][];
  bodyBytes: number;
};

// served: the paths the recorder serves; userAgent: the exact User-Agent the CLI must send.
export type Expect = { host: string; etags: ReadonlySet<string>; served: ReadonlySet<string>; userAgent: string };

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
  // A name the pattern accepts can still carry data (a made-up hash, a product in the vendor slug).
  else if (!expect.served.has(path)) out.push(`path ${path} is not a served file`);
  if (r.bodyBytes > 0) out.push(`request body of ${r.bodyBytes} bytes`);
  let ua = false;
  for (const [name, value] of r.headers) {
    if (name === "host") {
      if (value !== expect.host) out.push(`host header ${value} (expected ${expect.host})`);
    } else if (name === "user-agent") {
      ua = true;
      if (value !== expect.userAgent) {
        out.push(`user-agent ${JSON.stringify(value)} is not version-only: expected exactly ${expect.userAgent}`);
      }
    } else if (name === "if-none-match") {
      // Conditional GET of index.json only (ARCHITECTURE 4.1), with an ETag this server issued. On a
      // data file it would tell the host which vendors the user keeps (review r3 S3).
      if (path !== "/v1/index.json") out.push("if-none-match is only allowed on /v1/index.json");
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

// Review r4 M1: Deno's permission audit log is the source of truth for outbound attempts. Deno writes
// one JSON line per permission check, granted or denied, whatever API made it (fetch, node:http,
// node:net, WebSocket, Deno.resolveDns, a fetch captured before the test). The net step and the
// test:net task set DENO_AUDIT_PERMISSIONS to this file and may read only it (README.md).
export const AUDIT_LOG = new URL("./.audit.jsonl", import.meta.url);

// Review r5 M1: the recorder marks its window in the audit log with a denied stat of a marker path
// (logged as a read of the path as given): open/<port> after it listens, checked/<port> before an
// assert reads the log. The whole-log scan (audit-scan.ts) uses them to find attempts no assert read.
const MARKER = /\/__privacy_recorder__\/(open|checked)\/(\d+)$/;
const slashes = (v: string) => v.replaceAll("\\", "/");

function mark(what: string): void {
  try {
    Deno.statSync(`/__privacy_recorder__/${what}`);
  } catch {
    // Denied or not found; the audit line is what counts.
  }
}

function marker(v: string): { kind: string; port: string } | null {
  const m = MARKER.exec(slashes(v));
  return m ? { kind: m[1], port: m[2] } : null;
}

// Review r6 N1: the audit log's resolved path, or a relative form of it (no ".."), not any path that
// ends the same way. Drive letters and Windows paths compare without case.
const AUDIT_ABS = decodeURIComponent(AUDIT_LOG.pathname).replace(/^\/([A-Za-z]:)/, "$1");
const IS_WIN = /^[A-Za-z]:/.test(AUDIT_ABS);
const fold = (v: string) => (IS_WIN ? slashes(v).toLowerCase() : v);
function isAuditFile(v: string): boolean {
  const p = fold(v);
  const abs = fold(AUDIT_ABS);
  if (p.startsWith("/") || /^[a-z]:/i.test(p)) return p === abs;
  return !p.split("/").includes("..") && abs.endsWith(`/${p}`);
}

type Entry = { permission?: unknown; value?: unknown };

// One audit entry's problem, or null. hosts: the recorder hosts (127.0.0.1:<port>) it may reach.
// Review r5 S1: a Unix-socket connect is logged as a read or write of the socket path, so any read or
// write but a marker or the audit log itself is a problem.
function entryProblem(e: Entry, hosts: ReadonlySet<string>): string | null {
  const perm = String(e.permission);
  const value = String(e.value);
  if (perm === "env" || perm === "sys") return null;
  if (perm === "net") {
    if (value === "127.0.0.1:0" || hosts.has(value)) return null;
    for (const h of hosts) if (value.startsWith(`http://${h}/`)) return null;
    return `net ${value}`;
  }
  if ((perm === "read" || perm === "write") && (marker(value) || isAuditFile(value))) return null;
  return `${perm} ${value}`;
}

function parseLine(line: string): Entry | string {
  try {
    const e = JSON.parse(line);
    if (e === null || typeof e !== "object") throw new Error();
    return e as Entry;
  } catch {
    return `unreadable audit entry ${JSON.stringify(line.slice(0, 200))}`;
  }
}

// Problems in the audit lines written while one recorder was open (host: the recorder's
// 127.0.0.1:<port>). The recorder's own open marker must be there, so a run without the audit log
// fails instead of passing.
export function auditViolations(text: string, host: string): string[] {
  const out: string[] = [];
  const port = host.slice(host.lastIndexOf(":") + 1);
  const hosts = new Set([host]);
  let live = false;
  for (const line of text.split("\n")) {
    if (line.trim() === "") continue;
    const e = parseLine(line);
    if (typeof e === "string") {
      out.push(e);
      continue;
    }
    const m = (e.permission === "read" || e.permission === "write") && marker(String(e.value));
    if (m && m.kind === "open" && m.port === port) live = true;
    const p = entryProblem(e, hosts);
    if (p !== null) out.push(e.permission === "net" ? `outbound attempt to ${String(e.value)}` : p);
  }
  if (!live) out.push("the permission audit log has no open marker by the recorder: run with DENO_AUDIT_PERMISSIONS set (README.md)");
  return out;
}

// Review r5 M1: the whole log of a net step, read after every test has run. An entry counts as judged
// only if it lies inside a recorder window that an assert then checked (open/<p> ... checked/<p>).
// Anything else (an attempt before the first recorder, between windows, or after the last assert,
// such as a ping the sync does not await) is a problem. Fails closed if no recorder ever opened.
// Review r6 S1: only the open window's recorder may be reached; a checked marker counts only for the
// open window's port, and each port opens one window (startRecorder never reuses a port), so a stray
// or repeated marker from the code under test is a problem. A forger that reads the log and replays
// a fresh open marker is not caught in-process (README.md).
export function scanWholeLog(text: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  let port: string | null = null;
  let pending: string[] = [];
  let opened = false;
  const flush = () => {
    for (const p of pending) out.push(`outside a checked recorder window: ${p}`);
    pending = [];
  };
  for (const line of text.split("\n")) {
    if (line.trim() === "") continue;
    const e = parseLine(line);
    if (typeof e === "string") {
      out.push(e);
      continue;
    }
    const m = (e.permission === "read" || e.permission === "write") && marker(String(e.value));
    if (m && m.kind === "open") {
      flush();
      opened = true;
      if (seen.has(m.port)) out.push(`second open marker for port ${m.port}`);
      seen.add(m.port);
      port = m.port;
    } else if (m && m.kind === "checked") {
      if (m.port === port) pending = [];
      else out.push(`stray checked marker for port ${m.port} (open window: ${port ?? "none"})`);
    } else {
      const p = entryProblem(e, new Set(port === null ? [] : [`127.0.0.1:${port}`]));
      if (p !== null) pending.push(p);
    }
  }
  flush();
  if (!opened) out.push("no recorder opened in the permission audit log: run with DENO_AUDIT_PERMISSIONS set (README.md)");
  return out;
}

function auditSize(): number {
  try {
    return Deno.statSync(AUDIT_LOG).size;
  } catch (e) {
    if (e instanceof Deno.errors.NotFound) return 0;
    throw e;
  }
}

export type Recorder = {
  baseUrl: string; // ends with "/"; the CLI's data base URL in tests
  requests: Recorded[];
  etag(path: string): string;
  // Throws listing every violation; with minRequests, also when fewer requests were made.
  assertWholeFileGets(minRequests?: number): void;
  // Throws on everything assertWholeFileGets(paths.length) does, and unless the GET requests fetched
  // exactly these paths, each once, in this order: a sync fetches every file, not only the vendors
  // the inventory needs (ARCHITECTURE 4.1). paths starts with /v1/index.json.
  assertFetchedExactly(paths: readonly string[]): void;
  close(): Promise<void>;
};

const encoder = new TextEncoder();
const usedPorts = new Set<number>();

type Bytes = Uint8Array<ArrayBuffer>;

async function sha256Hex(bytes: Bytes): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// files maps a path (e.g. "/v1/index.json") to its body. Every path must be on the allowlist.
// version is the CLI's own version; the User-Agent must be exactly edge-watchlist-cli/<version>.
export async function startRecorder(files: Record<string, string | Bytes>, version: string): Promise<Recorder> {
  if (!CLI_VERSION.test(version)) throw new Error(`${JSON.stringify(version)} is not a plain CLI version`);
  const userAgent = `edge-watchlist-cli/${version}`;
  const served = new Map<string, { body: Bytes; etag: string }>();
  for (const [path, content] of Object.entries(files)) {
    if (!ALLOWED_PATHS.some((p) => p.test(path))) throw new Error(`fixture path ${path} is not a published file`);
    const body = typeof content === "string" ? encoder.encode(content) : content;
    served.set(path, { body, etag: `"${await sha256Hex(body)}"` });
  }
  const etags = new Set([...served.values()].map((f) => f.etag));
  const requests: Recorded[] = [];
  // Audit lines from here on belong to this recorder (tests in a file run one at a time).
  const auditFrom = auditSize();
  const handler = async (req: Request) => {
    const bodyBytes = req.body ? (await req.arrayBuffer()).byteLength : 0;
    requests.push({ method: req.method, url: req.url, headers: [...req.headers], bodyBytes });
    const path = new URL(req.url).pathname;
    const file = req.method === "GET" ? served.get(path) : undefined;
    if (!file) return new Response("not found", { status: 404 });
    if (req.headers.get("if-none-match") === file.etag) return new Response(null, { status: 304 });
    return new Response(file.body, { headers: { "content-type": "application/json", etag: file.etag } });
  };
  // Review r6 S1: each port opens one window in the whole-log scan, so a port the OS hands out again
  // is given back.
  let server = Deno.serve({ hostname: "127.0.0.1", port: 0, onListen() {} }, handler);
  while (usedPorts.has(server.addr.port)) {
    await server.shutdown();
    server = Deno.serve({ hostname: "127.0.0.1", port: 0, onListen() {} }, handler);
  }
  usedPorts.add(server.addr.port);
  const host = `127.0.0.1:${server.addr.port}`;
  mark(`open/${server.addr.port}`);
  // Review r3 S2 / r4 M1: a request the step's permissions refuse never reaches the server, so a
  // caller that catches the error would look clean. Every network permission check in this process
  // while the recorder is open is read back from the audit log; any target but the recorder fails.
  // A subprocess is not seen (README.md).
  const problems = (minRequests: number) => {
    const expect = { host, etags, served: new Set(served.keys()), userAgent };
    const lines = requests.flatMap((r, i) => violations(r, expect).map((v) => `#${i} ${r.method} ${r.url}: ${v}`));
    // Before the read, so the whole-log scan knows every line up to here was judged.
    mark(`checked/${server.addr.port}`);
    let audit = "";
    try {
      audit = new TextDecoder().decode(Deno.readFileSync(AUDIT_LOG).subarray(auditFrom));
    } catch (e) {
      lines.push(`cannot read the permission audit log: ${(e as Error).message}`);
    }
    lines.push(...auditViolations(audit, host));
    if (requests.length < minRequests) lines.push(`${requests.length} requests, expected at least ${minRequests}`);
    return lines;
  };
  const fail = (lines: string[]) => {
    if (lines.length > 0) throw new Error(`privacy recorder: ${lines.length} violation(s)\n${lines.join("\n")}`);
  };
  return {
    baseUrl: `http://${host}/`,
    requests,
    etag(path) {
      const f = served.get(path);
      if (!f) throw new Error(`no fixture at ${path}`);
      return f.etag;
    },
    assertWholeFileGets(minRequests = 0) {
      fail(problems(minRequests));
    },
    assertFetchedExactly(paths) {
      // Review r4 S5: a fixed order (index.json, then the data files as index.json lists them), so the
      // order cannot put the user's vendors first.
      if (paths[0] !== "/v1/index.json") throw new Error("assertFetchedExactly: the expected list must start with /v1/index.json");
      const got = requests.filter((r) => r.method === "GET").map((r) => new URL(r.url).pathname);
      const counts = new Map<string, number>();
      for (const p of got) counts.set(p, (counts.get(p) ?? 0) + 1);
      const want = new Set(paths);
      // A file fetched twice tells the host which vendors the user has (review r3 S3).
      const lines = [
        ...problems(paths.length),
        ...[...want].filter((p) => !counts.has(p)).map((p) => `not fetched: ${p}`),
        ...[...counts.keys()].filter((p) => !want.has(p)).map((p) => `fetched but not expected: ${p}`),
        ...[...counts].filter(([, n]) => n > 1).map(([p, n]) => `fetched ${n} times: ${p}`),
      ];
      if (lines.length === 0 && got.join("\n") !== paths.join("\n")) lines.push(`fetched out of order: ${got.join(", ")}`);
      fail(lines);
    },
    close: () => server.shutdown(),
  };
}
