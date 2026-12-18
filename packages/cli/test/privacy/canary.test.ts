// U4.11b: per-command privacy cases (CLAUDE.md rule 3). An inventory carries a canary string in its
// client, device and model cells; each command runs through main.ts on a temp "machine" (its data,
// state and config folders under one temp root) and:
//   - may write only under that root: the test's own permissions narrow read and write to it, with no
//     network, env, run, ffi or sys, so a write anywhere else throws;
//   - leaves the canary only in the user's state folder (history, U4.6; per-client output, U4.7) and
//     the inventory file itself, never in the data or config folder or anywhere else under the root;
//   - never calls fetch, except sync, whose every request must be a whole-file GET of a file the
//     served index lists, with no query, a version-only User-Agent, no body, and no canary in its URL
//     or headers; sync makes the same requests whatever the inventory.
// Runs in the no-network step (deno task test).
import { strict as assert } from "node:assert";
import { dirname, isAbsolute, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveDirs } from "../../src/dirs.ts";
import { run } from "../../src/main.ts";
import { DEFAULT_BASE_URL, diskStore } from "../../src/sync.ts";
import { storeFrom } from "../inventory/inventory-fixtures.ts";
import { aRows } from "../inventory/set-a.ts";
import { baseRows, hasSentinel, sentinelLines } from "../inventory/set-g.ts";
import { baseIndex, CLI_VERSION, type Entry, encode, entryFor, fixtureFiles, HOUR, sample } from "../sync-fixtures.ts";
import { ALLOWED_PATHS } from "./recorder.ts";
import { seedSynced } from "./seed-synced.ts";

const CANARY = "Qz7canaryX41";
const OS = Deno.build.os === "windows" ? "windows" : Deno.build.os === "darwin" ? "darwin" : "linux";

type Machine = { root: string; data: string; state: string; config: string; inventory: string };

const envOf = (root: string) => ({
  HOME: root,
  USERPROFILE: root,
  LOCALAPPDATA: root,
  XDG_DATA_HOME: `${root}/xdg-data`,
  XDG_STATE_HOME: `${root}/xdg-state`,
  XDG_CONFIG_HOME: `${root}/xdg-config`,
});

// The folders main.ts resolves on this OS (the state folder is also passed as --state-dir), with "/".
function machine(root: string): Machine {
  const d = resolveDirs({ os: OS, env: envOf(root), home: root });
  const norm = (p: string) => p.replaceAll("\\", "/");
  return { root, data: norm(d.data), state: norm(d.state), config: norm(d.config), inventory: `${root}/inbox/inventory.csv` };
}

const HEADER = "client,device,vendor,product,version,model,internet_facing,criticality";
const ROWS = [
  `Acme ${CANARY},fw-${CANARY},Fortinet,FortiOS,7.2.5,60F-${CANARY},yes,high`,
  `Acme ${CANARY},mail-${CANARY},Fortinet,FortiMail,7.4.2,,,`,
  `Beta ${CANARY},gw-${CANARY},SonicWall,SonicOS,7.3.0-7012,,,medium`,
  `Beta ${CANARY},odd-${CANARY},Fortinet,FortiOS,7.2.${CANARY},,,`,
];

// Synced data on disk, fresh (an hour after the last ingest), and an inventory with the canary in it.
async function seed(m: Machine, rows: readonly string[] = ROWS): Promise<void> {
  await seedSynced(m.data);
  Deno.mkdirSync(`${m.root}/inbox`, { recursive: true });
  Deno.writeTextFileSync(m.inventory, [HEADER, ...rows, ""].join("\n"));
}

// One request as fetch would send it, read from the Request that fetch builds from its arguments, so
// a Request object passed in is read the same as a URL with options. body is its text ("" for none).
type Sent = { url: string; method: string; headers: [string, string][]; body: string };
type Captured = { out: string; err: string; fetches: Sent[]; paths: string[] };

// A path a Deno file call was given, as an absolute path with `.` and `..` resolved, or "" when it is
// not one (a relative path resolves against the working folder, which is outside the machine).
function absolutePath(p: unknown): string {
  const s = p instanceof URL ? (p.protocol === "file:" ? fileURLToPath(p) : "") : String(p);
  return s && isAbsolute(s) ? normalize(s).replaceAll("\\", "/") : "";
}
const fold = (p: string) => (Deno.build.os === "windows" ? p.toLowerCase() : p);
const isUnder = (p: unknown, dir: string) => {
  const abs = absolutePath(p);
  return abs !== "" && fold(abs).startsWith(fold(`${dir}/`));
};

// Deno's file calls that create, change or open a path. Each call's path arguments are recorded, so a
// write outside the machine that the CLI attempts and then swallows the permission error for is still
// seen. A temp file or folder with no `dir` goes to the OS temp folder, outside the machine. Each path
// is recorded resolved (absolutePath), as given when it is not absolute.
const FILE_CALLS = [
  "writeFile", "writeTextFile", "open", "create", "mkdir", "rename", "copyFile", "remove", "makeTempFile", "makeTempDir",
  "symlink", "link", "truncate", "chmod", "chown", "utime",
].flatMap((n) => [n, `${n}Sync`]);

function recordFileCalls(paths: string[]): () => void {
  const deno = Deno as unknown as Record<string, (...a: unknown[]) => unknown>;
  const saved = new Map(FILE_CALLS.map((n) => [n, deno[n]]));
  for (const [n, real] of saved) {
    deno[n] = (...a: unknown[]) => {
      const given = n.startsWith("makeTemp")
        ? [(a[0] as { dir?: string } | undefined)?.dir ?? "<OS temp folder>"]
        : n.startsWith("rename") || n.startsWith("copyFile") || n.startsWith("symlink") || n.startsWith("link")
        ? a.slice(0, 2)
        : a.slice(0, 1);
      for (const p of given) paths.push(absolutePath(p) || String(p));
      return real.apply(Deno, a);
    };
  }
  return () => {
    for (const [n, real] of saved) deno[n] = real;
  };
}

// Runs the CLI with its output captured (console, and Deno.stdout and Deno.stderr writes) and fetch
// replaced. host.files maps a published path ("v1/...") to its bytes; anything else (or no host) is
// refused. host.etag, if set, is the index's ETag.
const INDEX = "v1/index.json";
type Host = { files: Map<string, Uint8Array>; etag?: string };
async function cli(m: Machine, args: string[], host?: Host): Promise<{ code: number } & Captured> {
  const cap: Captured = { out: "", err: "", fetches: [], paths: [] };
  const restoreFileCalls = recordFileCalls(cap.paths);
  const CONSOLE = [
    "log", "info", "debug", "dir", "dirxml", "table", "error", "warn", "trace", "assert",
    "count", "countReset", "time", "timeLog", "timeEnd", "group", "groupCollapsed", "groupEnd",
  ] as const;
  const con = console as unknown as Record<string, unknown>;
  const savedConsole = new Map(CONSOLE.map((n) => [n, con[n]]));
  const savedFetch = globalThis.fetch;
  const bodyReads: Promise<unknown>[] = [];
  const streams = [Deno.stdout, Deno.stderr] as unknown as Record<string, unknown>[];
  // writable: the stream's own property, if it had one (Deno's is a getter on the prototype).
  const savedStreams = streams.map((s) => ({ write: s.write, writeSync: s.writeSync, writable: Object.getOwnPropertyDescriptor(s, "writable") }));
  const fmt = (a: unknown[]) => `${a.map((v) => (typeof v === "string" ? v : Deno.inspect(v))).join(" ")}\n`;
  const toOut = (...a: unknown[]) => {
    cap.out += fmt(a);
  };
  const toErr = (...a: unknown[]) => {
    cap.err += fmt(a);
  };
  Object.assign(console, {
    log: toOut,
    info: toOut,
    debug: toOut,
    dir: toOut,
    dirxml: toOut,
    table: toOut,
    error: toErr,
    warn: toErr,
    trace: toErr,
    assert: (ok: unknown, ...a: unknown[]) => void (ok || toErr("Assertion failed", ...a)),
    // Each prints its label (and any data) to stdout; captured whatever it would print.
    count: toOut,
    countReset: toOut,
    time: toOut,
    timeLog: toOut,
    timeEnd: toOut,
    group: toOut,
    groupCollapsed: toOut,
    groupEnd: toOut,
  });
  streams.forEach((s, i) => {
    const add = (b: Uint8Array) => {
      const text = new TextDecoder().decode(b);
      if (i === 0) cap.out += text;
      else cap.err += text;
      return b.byteLength;
    };
    s.writeSync = add;
    s.write = (b: Uint8Array) => Promise.resolve(add(b));
    // The stream form (Deno.stdout.writable), an own property over the prototype's getter until restored.
    Object.defineProperty(s, "writable", { configurable: true, value: new WritableStream<Uint8Array>({ write: (b) => void add(b) }) });
  });
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    let req: Request;
    try {
      req = new Request(input, init);
    } catch {
      // fetch would refuse it too (a GET with a body, say); recorded so the test sees the attempt.
      cap.fetches.push({ url: input instanceof Request ? input.url : String(input), method: String(init?.method ?? "GET"), headers: [], body: "<a request fetch refuses>" });
      throw new Error("network refused in test");
    }
    // Recorded at once, before any await, so a request the command does not await is still seen; its
    // body is filled in by a read that cli() awaits before it returns.
    const sent: Sent = { url: req.url, method: req.method, headers: [...req.headers], body: req.body ? "<body not read yet>" : "" };
    cap.fetches.push(sent);
    if (req.body) {
      const read = req.text().then((t) => (sent.body = t === "" ? "<empty body>" : t), () => (sent.body = "<unreadable body>"));
      bodyReads.push(read);
      await read;
    }
    const path = req.url.startsWith(DEFAULT_BASE_URL) ? req.url.slice(DEFAULT_BASE_URL.length) : null;
    const body = path === null ? undefined : host?.files.get(path);
    if (!body) throw new Error("network refused in test");
    // The index carries the host's ETag, and a conditional GET that names it gets 304.
    const etag = path === INDEX && host?.etag ? { etag: host.etag } : undefined;
    if (etag && req.headers.get("if-none-match") === host?.etag) return new Response(null, { status: 304, headers: etag });
    return new Response(body.slice(), { status: 200, headers: { "content-type": "application/json", ...etag } });
  }) as typeof fetch;
  try {
    const code = await run(["--state-dir", m.state, ...args], { env: envOf(m.root), home: m.root });
    await Promise.all(bodyReads);
    const outside = cap.paths.filter((p) => !isUnder(p, m.root));
    assert.deepEqual(outside, [], `${args[0]} touched a path outside the machine`);
    return { code, ...cap };
  } finally {
    restoreFileCalls();
    for (const [n, f] of savedConsole) con[n] = f;
    for (const [i, s] of streams.entries()) {
      s.write = savedStreams[i].write;
      s.writeSync = savedStreams[i].writeSync;
      if (savedStreams[i].writable) Object.defineProperty(s, "writable", savedStreams[i].writable);
      else delete s.writable;
    }
    globalThis.fetch = savedFetch;
  }
}

function filesUnder(dir: string): string[] {
  let entries: Deno.DirEntry[];
  try {
    entries = [...Deno.readDirSync(dir)];
  } catch (e) {
    if (e instanceof Deno.errors.NotFound) return [];
    throw e;
  }
  return entries.flatMap((e) => (e.isDirectory ? filesUnder(`${dir}/${e.name}`) : [`${dir}/${e.name}`]));
}

// Every file under the root whose path or content holds the canary (in any case: file names are
// lowercased) must be in the state folder or be the inventory itself.
const hasCanary = (s: string) => s.toLowerCase().includes(CANARY.toLowerCase());

function assertCanaryOnlyInUserFolder(m: Machine, has: (s: string) => boolean = hasCanary): string[] {
  const hits = filesUnder(m.root).filter((f) => has(f.slice(m.root.length)) || has(new TextDecoder().decode(Deno.readFileSync(f))));
  const outside = hits.filter((f) => f !== m.inventory && !f.startsWith(`${m.state}/`));
  assert.deepEqual(outside, [], "the canary is in a file outside the user's state folder");
  for (const dir of [m.data, m.config]) {
    assert.deepEqual(hits.filter((f) => f.startsWith(`${dir}/`)), [], `the canary is in ${dir}`);
  }
  return hits;
}

// Removes a folder the test made: each file, then each folder, deepest first.
function removeMachine(dir: string): void {
  for (const e of Deno.readDirSync(dir)) {
    if (e.isDirectory) removeMachine(`${dir}/${e.name}`);
    else Deno.removeSync(`${dir}/${e.name}`);
  }
  Deno.removeSync(dir);
}

// The OS temp folder, found at module load by making one empty folder and removing it at once (the
// test step may not read the TMPDIR or TEMP variable).
const probe = Deno.makeTempDirSync({ prefix: "u411b-" });
Deno.removeSync(probe);
const TEMP = dirname(probe).replaceAll("\\", "/");

// The test may read and write only its own machines, with no network or other access. The roots are
// named at module load, since the test's own permissions are fixed then, and made when the test runs
// (U4.11c), so a test that --filter skips leaves nothing; they are removed when the test ends.
async function onMachines(name: string, count: number, fn: (ms: Machine[]) => Promise<void>): Promise<void> {
  const roots = Array.from({ length: count }, () => `${TEMP}/u411b-${crypto.randomUUID()}`);
  Deno.test({
    name,
    permissions: { read: roots, write: roots, net: false, env: false, run: false, ffi: false, sys: false },
    fn: async () => {
      const made: string[] = [];
      try {
        for (const r of roots) {
          Deno.mkdirSync(r, { mode: 0o700 });
          made.push(r);
        }
        await fn(roots.map(machine));
      } finally {
        for (const r of made) removeMachine(r);
      }
    },
  });
}
const onMachine = (name: string, fn: (m: Machine) => Promise<void>) => onMachines(name, 1, ([m]) => fn(m));

await onMachine("canary: check", async (m) => {
  await seed(m);
  const r = await cli(m, ["check", "--inventory", m.inventory]);
  assert.equal(r.code, 0, r.err);
  assert.equal(r.fetches.length, 0, "check called fetch");
  assert.ok(r.paths.some((p) => isUnder(p, `${m.state}/output`)), "the file-call record saw no output write");
  const hits = assertCanaryOnlyInUserFolder(m);
  // The canary did reach the user's folder: the history (U4.6) and the per-client output files (U4.7).
  assert.ok(hits.some((f) => f.startsWith(`${m.state}/output/`) && f.endsWith(".json")), `no per-client JSON output holds the canary: ${hits.join(", ")}`);
  assert.ok(hits.some((f) => f.startsWith(`${m.state}/output/`) && f.endsWith(".csv")), `no per-client CSV output holds the canary: ${hits.join(", ")}`);
  assert.ok(hits.some((f) => !f.startsWith(`${m.state}/output/`) && f.startsWith(`${m.state}/`) && f.endsWith(".json")), `no history file holds the canary: ${hits.join(", ")}`);
});

await onMachine("canary: check failure", async (m) => {
  await seed(m);
  assert.equal((await cli(m, ["check", "--inventory", m.inventory])).code, 0);
  // Each per-client output file (named from the client, so from the canary) has a folder in its place,
  // so the second run fails writing them, with disk errors that name those paths.
  const outputs = filesUnder(`${m.state}/output`);
  assert.ok(outputs.some((f) => f.toLowerCase().includes(CANARY.toLowerCase())), `no output file is named from the client: ${outputs.join(", ")}`);
  for (const f of outputs) {
    Deno.removeSync(f);
    Deno.mkdirSync(f);
  }
  const r = await cli(m, ["check", "--inventory", m.inventory]);
  assert.equal(r.code, 1, r.err);
  // It failed for the output writes, not for some other reason.
  assert.ok(r.err.includes("Some output files may be missing or from an earlier run."), r.err);
  assert.equal(r.fetches.length, 0, "check called fetch");
  // The CLI prints fixed messages, never a disk error, which names a path built from a client name.
  const shown = `${r.out}\n${r.err}`.replaceAll("\\", "/").toLowerCase();
  // (The output folder itself is printed, by design: `Output: <state>/output`.)
  for (const f of outputs) assert.ok(!shown.includes(f.slice(`${m.state}/output`.length).toLowerCase()), `the output names the path ${f}:\n${r.err}`);
  assertCanaryOnlyInUserFolder(m);
});

await onMachine("canary: ack", async (m) => {
  await seed(m);
  assert.equal((await cli(m, ["check", "--inventory", m.inventory])).code, 0);
  const r = await cli(m, ["ack", `Acme ${CANARY}`, `fw-${CANARY}`, "CVE-2025-43892", "--note", `seen ${CANARY}`]);
  assert.equal(r.code, 0, r.err);
  assert.equal(r.fetches.length, 0, "ack called fetch");
  const hits = assertCanaryOnlyInUserFolder(m);
  assert.ok(hits.some((f) => f.endsWith(".bak")), `ack kept no .bak in the state folder: ${hits.join(", ")}`);
});

await onMachine("canary: safe-versions", async (m) => {
  await seed(m);
  assert.equal((await cli(m, ["check", "--inventory", m.inventory])).code, 0);
  const r = await cli(m, ["safe-versions"]);
  assert.equal(r.code, 0, r.err);
  assert.equal(r.fetches.length, 0, "safe-versions called fetch");
  // It prints only the published table: nothing from the inventory or the history.
  assert.ok(!hasCanary(r.out + r.err), "safe-versions printed the canary");
  assertCanaryOnlyInUserFolder(m);
});

// Every way one sync request breaks the whole-file-GET rule (as the recorder judges, U4.11a): it must
// be a GET of a file the host serves, with no query, no body, exactly the version-only User-Agent, an
// If-None-Match only on the index and only with an ETag the host issued, and no canary anywhere.
function syncProblems(fetches: Sent[], host: Host, issued: ReadonlySet<string>, has: (s: string) => boolean = hasCanary): string[] {
  const problems: string[] = [];
  for (const { url, method, headers, body } of fetches) {
    // Paths are checked from /v1/, as the recorder does (ALLOWED_PATHS).
    const path = url.startsWith(DEFAULT_BASE_URL) ? url.slice(DEFAULT_BASE_URL.length) : "";
    if (!url.startsWith(DEFAULT_BASE_URL)) problems.push(`${url}: not the published data base URL`);
    if (/[?#]/.test(url)) problems.push(`${url}: query or fragment`);
    if (!ALLOWED_PATHS.some((p) => p.test(`/${path}`))) problems.push(`${url}: not a published file path`);
    // A name the pattern accepts can still carry data (a made-up hash, a product in the vendor slug).
    else if (!host.files.has(path)) problems.push(`${url}: not a file the index lists`);
    if (method !== "GET") problems.push(`${url}: method ${method}`);
    if (body !== "") problems.push(`${url}: has a body`);
    const ua = headers.filter(([k]) => k === "user-agent").map(([, v]) => v);
    if (ua.join() !== `edge-watchlist-cli/${CLI_VERSION}`) problems.push(`${url}: user-agent ${ua.join()}`);
    for (const [k, v] of headers) {
      if (k === "if-none-match" && (path !== INDEX || !issued.has(v))) problems.push(`${url}: if-none-match ${v}`);
    }
    const text = `${url}\n${headers.map(([k, v]) => `${k}: ${v}`).join("\n")}\n${body}`;
    let decoded = text;
    try {
      decoded = decodeURIComponent(text);
    } catch {
      // Not valid percent-encoding: the raw text is checked.
    }
    if (has(text) || has(decoded)) problems.push(`${url}: the request carries the canary`);
  }
  return problems;
}

// Two machines whose inventories differ (vendors, clients, devices), so a sync whose requests depend
// on what the user runs makes different requests on each. Each runs three syncs in turn, and each sync
// must make the same requests on both machines:
//   cold: the data files deleted, no ETag known: the index, then every file it lists, in its order;
//   warm: nothing changed, the data held: one conditional GET of the index, answered 304;
//   changed: a newer index with one changed file: the index (conditional, answered 200), then that file.
await onMachines("canary: sync", 2, async ([a, b]) => {
  await seed(a);
  await seed(b, [`Gamma ${CANARY},sma-${CANARY},SonicWall,SMA1000,12.4.3-03300,SMA-${CANARY},yes,`]);
  // The published files, as the host would serve them, with a fresh index so the sync completes.
  const files = new Map<string, Uint8Array>(await fixtureFiles());
  const index = baseIndex();
  index.status.last_ingest_at = new Date(Date.now() - HOUR).toISOString();
  files.set(INDEX, encode(index));
  const first: Host = { files, etag: '"index-1"' };
  // The newer index: seq 2, the signals file changed, a new ETag.
  const signals = sample.signals();
  signals.note = "changed";
  const signalsBytes = encode(signals);
  const signalsEntry = await entryFor("signals", "signals", signalsBytes);
  const index2 = structuredClone(index);
  index2.seq = 2;
  index2.files = index2.files.map((e: Entry) => (e.kind === "signals" ? signalsEntry : e));
  const second: Host = { files: new Map(files), etag: '"index-2"' };
  second.files.set(INDEX, encode(index2));
  second.files.set(signalsEntry.path, signalsBytes);
  const issued = new Set([first.etag, second.etag] as string[]);
  // want: the paths fetched, in order; conditional: the If-None-Match each request sends ("" for none).
  const phases: { name: string; host: Host; want: string[]; conditional: string[]; before?: (m: Machine) => void }[] = [
    {
      name: "cold",
      host: first,
      // Every file sync must fetch: the index, then each data file it lists, in its order (ARCHITECTURE
      // 4.1: every vendor file, every time). The sample index lists only kinds the CLI fetches.
      want: [INDEX, ...index.files.map((e: Entry) => e.path)],
      conditional: [INDEX, ...index.files].map(() => ""),
      before: (m) => {
        for (const f of filesUnder(`${m.data}/v1`)) Deno.removeSync(f);
      },
    },
    { name: "warm", host: first, want: [INDEX], conditional: [first.etag as string] },
    { name: "changed", host: second, want: [INDEX, signalsEntry.path], conditional: [first.etag as string, ""] },
  ];
  for (const m of [a, b]) assert.equal((await cli(m, ["check", "--inventory", m.inventory])).code, 0);
  for (const phase of phases) {
    const sent: Sent[][] = [];
    for (const m of [a, b]) {
      phase.before?.(m);
      const r = await cli(m, ["sync"], phase.host);
      assert.equal(r.code, 0, `${phase.name}: ${r.err}`);
      assert.deepEqual(syncProblems(r.fetches, phase.host, issued), [], phase.name);
      assert.deepEqual(r.fetches.map((f) => f.url.slice(DEFAULT_BASE_URL.length)), phase.want, `${phase.name}: sync did not fetch exactly what it should`);
      const inm = r.fetches.map((f) => f.headers.find(([k]) => k === "if-none-match")?.[1] ?? "");
      assert.deepEqual(inm, phase.conditional, `${phase.name}: not the conditional GETs expected`);
      assert.ok(!hasCanary(r.out + r.err), `${phase.name}: sync printed the canary`);
      assertCanaryOnlyInUserFolder(m);
      sent.push(r.fetches);
    }
    assert.deepEqual(sent[1], sent[0], `${phase.name}: sync's requests depend on the inventory`);
  }
});

// U4.20 E: every client and device cell of sets A and G (the labelled rows and the catalog-generated base
// rows) carries its own sentinel, on data built from the real catalog so the rows reach matching, row errors
// and output. check, sync and safe-versions run in turn: no sentinel may reach a request, a printed line of
// sync or safe-versions, or any file but the inventory and the state folder. Built at module load, before
// the test's permissions narrow.
const sentinelRows = await (async () => {
  const a = await aRows();
  const store = await storeFrom(a.fixtures, { files: a.files, index: (i) => (i.status.last_ingest_at = new Date(Date.now() - HOUR).toISOString()) });
  return { lines: sentinelLines(a.rows, baseRows(a.files).rows), store };
})();

await onMachine("U4.20 E: per-cell sentinels over sets A and G reach no request, printed line or file outside the state folder", async (m) => {
  const disk = diskStore(m.data);
  for (const [name, bytes] of sentinelRows.store.files) disk.write(name, bytes);
  Deno.mkdirSync(`${m.root}/inbox`, { recursive: true });
  Deno.writeTextFileSync(m.inventory, [HEADER, ...sentinelRows.lines, ""].join("\n"));

  const checked = await cli(m, ["check", "--inventory", m.inventory]);
  assert.equal(checked.code, 0, checked.err.slice(0, 2000));
  assert.equal(checked.fetches.length, 0, "check called fetch");
  // Review r1 S1: check's printed lines (row messages on stderr, the summary on stdout) name no client or device.
  // Only the messages about a repeated or conflicting device name them, by design, on the user's own terminal
  // (csv.ts, csv-spec section 5); every A and G row has its own client and device, so none of those fire here.
  assert.ok(!hasSentinel(checked.out + checked.err), `check printed a sentinel:\n${(checked.out + checked.err).split("\n").filter(hasSentinel).slice(0, 5).join("\n")}`);
  const hits = assertCanaryOnlyInUserFolder(m, hasSentinel);
  assert.ok(hits.some((f) => f.startsWith(`${m.state}/output/`)), "no output file holds a sentinel, so the run did not reach output");

  // sync, as the host serves the same files: every request is a clean whole-file GET with no sentinel.
  const files = new Map<string, Uint8Array>();
  for (const [name, bytes] of sentinelRows.store.files) files.set(name === "index.json" ? INDEX : name, bytes);
  const host: Host = { files, etag: '"index-s"' };
  const synced = await cli(m, ["sync"], host);
  assert.equal(synced.code, 0, synced.err);
  assert.ok(synced.fetches.length > 0, "sync made no request");
  assert.deepEqual(syncProblems(synced.fetches, host, new Set(['"index-s"']), hasSentinel), []);
  assert.ok(!hasSentinel(synced.out + synced.err), "sync printed a sentinel");

  const safe = await cli(m, ["safe-versions"]);
  assert.equal(safe.code, 0, safe.err);
  assert.ok(!hasSentinel(safe.out + safe.err), "safe-versions printed a sentinel");
  assertCanaryOnlyInUserFolder(m, hasSentinel);
});
