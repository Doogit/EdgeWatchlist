// U4.11b: per-command privacy cases (CLAUDE.md rule 3). An inventory carries a canary string in its
// client, device and model cells; each command runs through main.ts on a temp "machine" (its data,
// state and config folders under one temp root) and:
//   - may write only under that root: the test's own permissions narrow read and write to it, with no
//     network, env, run, ffi or sys, so a write anywhere else throws;
//   - leaves the canary only in the user's state folder (history, U4.6; per-client output, U4.7) and
//     the inventory file itself, never in the data or config folder or anywhere else under the root;
//   - never calls fetch, except sync, whose every request must be a whole-file GET with no query, a
//     version-only User-Agent, no body, and no canary in its URL or headers.
// Runs in the no-network step (deno task test).
import { strict as assert } from "node:assert";
import { resolveDirs } from "../../src/dirs.ts";
import { run } from "../../src/main.ts";
import { DEFAULT_BASE_URL } from "../../src/sync.ts";
import { baseIndex, CLI_VERSION, encode, fixtureFiles, HOUR } from "../sync-fixtures.ts";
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

// Synced data on disk, fresh (an hour after the last ingest), and an inventory with the canary in it.
async function seed(m: Machine): Promise<void> {
  await seedSynced(m.data);
  Deno.mkdirSync(`${m.root}/inbox`, { recursive: true });
  Deno.writeTextFileSync(
    m.inventory,
    [
      "client,device,vendor,product,version,model,internet_facing,criticality",
      `Acme ${CANARY},fw-${CANARY},Fortinet,FortiOS,7.2.5,60F-${CANARY},yes,high`,
      `Acme ${CANARY},mail-${CANARY},Fortinet,FortiMail,7.4.2,,,`,
      `Beta ${CANARY},gw-${CANARY},SonicWall,SonicOS,7.3.0-7012,,,medium`,
      `Beta ${CANARY},odd-${CANARY},Fortinet,FortiOS,7.2.${CANARY},,,`,
      "",
    ].join("\n"),
  );
}

type Captured = { out: string; err: string; fetches: { url: string; init: RequestInit | undefined }[]; paths: string[] };

// Deno's file calls that create, change or open a path. Each call's path arguments are recorded, so a
// write outside the machine that the CLI attempts and then swallows the permission error for is still
// seen. A temp file or folder with no `dir` goes to the OS temp folder, outside the machine.
const FILE_CALLS = [
  "writeFile", "writeTextFile", "open", "create", "mkdir", "rename", "copyFile", "remove", "makeTempFile", "makeTempDir",
  "symlink", "link", "truncate", "chmod", "chown", "utime",
].flatMap((n) => [n, `${n}Sync`]);

function recordFileCalls(paths: string[]): () => void {
  const deno = Deno as unknown as Record<string, (...a: unknown[]) => unknown>;
  const saved = new Map(FILE_CALLS.map((n) => [n, deno[n]]));
  for (const [n, real] of saved) {
    deno[n] = (...a: unknown[]) => {
      if (n.startsWith("makeTemp")) paths.push(String((a[0] as { dir?: string } | undefined)?.dir ?? "<OS temp folder>"));
      else for (const p of n.startsWith("rename") || n.startsWith("copyFile") || n.startsWith("symlink") || n.startsWith("link") ? a.slice(0, 2) : a.slice(0, 1)) paths.push(String(p));
      return real.apply(Deno, a);
    };
  }
  return () => {
    for (const [n, real] of saved) deno[n] = real;
  };
}

// Runs the CLI with console output captured and fetch replaced. serve maps a published path
// ("v1/...") to its bytes; anything else (or no map) is refused.
async function cli(m: Machine, args: string[], serve?: Map<string, Uint8Array>): Promise<{ code: number } & Captured> {
  const cap: Captured = { out: "", err: "", fetches: [], paths: [] };
  const restoreFileCalls = recordFileCalls(cap.paths);
  const saved = { log: console.log, error: console.error, warn: console.warn, info: console.info, debug: console.debug, fetch: globalThis.fetch };
  const fmt = (a: unknown[]) => `${a.map(String).join(" ")}\n`;
  const toOut = (...a: unknown[]) => {
    cap.out += fmt(a);
  };
  const toErr = (...a: unknown[]) => {
    cap.err += fmt(a);
  };
  Object.assign(console, { log: toOut, info: toOut, debug: toOut, error: toErr, warn: toErr });
  globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    cap.fetches.push({ url, init });
    const path = url.startsWith(DEFAULT_BASE_URL) ? url.slice(DEFAULT_BASE_URL.length) : null;
    const body = path === null ? undefined : serve?.get(path);
    if (!body) return Promise.reject(new Error("network refused in test"));
    return Promise.resolve(new Response(body.slice(), { status: 200, headers: { "content-type": "application/json" } }));
  }) as typeof fetch;
  try {
    const code = await run(["--state-dir", m.state, ...args], { env: envOf(m.root), home: m.root });
    const outside = cap.paths.filter((p) => !p.replaceAll("\\", "/").startsWith(`${m.root}/`));
    assert.deepEqual(outside, [], `${args[0]} touched a path outside the machine`);
    return { code, ...cap };
  } finally {
    restoreFileCalls();
    Object.assign(console, { log: saved.log, error: saved.error, warn: saved.warn, info: saved.info, debug: saved.debug });
    globalThis.fetch = saved.fetch;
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

function assertCanaryOnlyInUserFolder(m: Machine): string[] {
  const hits = filesUnder(m.root).filter((f) => hasCanary(f.slice(m.root.length)) || hasCanary(new TextDecoder().decode(Deno.readFileSync(f))));
  const outside = hits.filter((f) => f !== m.inventory && !f.startsWith(`${m.state}/`));
  assert.deepEqual(outside, [], "the canary is in a file outside the user's state folder");
  for (const dir of [m.data, m.config]) {
    assert.deepEqual(hits.filter((f) => f.startsWith(`${dir}/`)), [], `the canary is in ${dir}`);
  }
  return hits;
}

// The test may read and write only its own machine, with no network or other access. The root is made
// first (at module load), since the test's own permissions cannot write outside it. It is left in the
// OS temp folder; it holds only test data.
async function onMachine(name: string, fn: (m: Machine) => Promise<void>): Promise<void> {
  const root = (await Deno.makeTempDir({ prefix: "u411b-" })).replaceAll("\\", "/");
  Deno.test({
    name,
    permissions: { read: [root], write: [root], net: false, env: false, run: false, ffi: false, sys: false },
    fn: () => fn(machine(root)),
  });
}

await onMachine("canary: check", async (m) => {
  await seed(m);
  const r = await cli(m, ["check", "--inventory", m.inventory]);
  assert.equal(r.code, 0, r.err);
  assert.equal(r.fetches.length, 0, "check called fetch");
  assert.ok(r.paths.some((p) => p.replaceAll("\\", "/").startsWith(`${m.state}/output`)), "the file-call record saw no output write");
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

await onMachine("canary: sync", async (m) => {
  await seed(m);
  assert.equal((await cli(m, ["check", "--inventory", m.inventory])).code, 0);
  // The published files, as the host would serve them, with a fresh index so the sync completes.
  const serve = new Map<string, Uint8Array>();
  for (const [p, b] of await fixtureFiles()) serve.set(p, b);
  const index = baseIndex();
  index.status.last_ingest_at = new Date(Date.now() - HOUR).toISOString();
  serve.set("v1/index.json", encode(index));
  const r = await cli(m, ["sync"], serve);
  assert.equal(r.code, 0, r.err);
  assert.ok(r.fetches.length >= 1, "sync made no request");
  const problems: string[] = [];
  for (const { url, init } of r.fetches) {
    // Paths are checked from /v1/, as the recorder does (ALLOWED_PATHS).
    const path = `/${url.slice(DEFAULT_BASE_URL.length)}`;
    if (!url.startsWith(DEFAULT_BASE_URL)) problems.push(`${url}: not the published data base URL`);
    if (/[?#]/.test(url)) problems.push(`${url}: query or fragment`);
    if (!ALLOWED_PATHS.some((p) => p.test(path))) problems.push(`${url}: not a published file path`);
    if ((init?.method ?? "GET") !== "GET") problems.push(`${url}: method ${init?.method}`);
    if (init?.body !== undefined && init.body !== null) problems.push(`${url}: has a body`);
    const headers = new Headers(init?.headers);
    if (headers.get("user-agent") !== `edge-watchlist-cli/${CLI_VERSION}`) problems.push(`${url}: user-agent ${headers.get("user-agent")}`);
    const sent = `${url}\n${[...headers].map(([k, v]) => `${k}: ${v}`).join("\n")}`;
    if (hasCanary(decodeURIComponent(sent))) problems.push(`${url}: the request carries the canary`);
  }
  assert.deepEqual(problems, []);
  assert.ok(!hasCanary(r.out + r.err), "sync printed the canary");
  assertCanaryOnlyInUserFolder(m);
});
