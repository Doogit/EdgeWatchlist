// U4.7 output: per-client JSON and CSV files, the run summary, the missing-product link and the exit
// code. Written before the code from ARCHITECTURE 4.3 and 7.2, csv-spec sections 5, 7, 9 and 10, D-21,
// D-47, D-48, D-56 and review C23. Oracles not written here: the CLI output JSON Schema
// (schemas/v1/cli-output.1.0.schema.json, written with U3.4) for the file shape, and the published
// sample set (schemas/v1/fixtures) for the header values.
//
// Module API pinned here (src/output.ts):
//   csvCell(s) -> string                 one quoted CSV cell, formula-leading text neutralised (C23)
//   termSafe(s) -> string                text safe to print: control, bidi and invisible characters as \uXXXX
//   clientFileName(client | null) -> Promise<string>   "<slug>-<8 hex>" or "_no-client"
//   fixText(fix) -> string
//   headerFrom(index, now) -> OutputHeader
//   buildClientFiles(result, header, history?) -> Promise<ClientFile[]>  { name, client, json, csv }
//   fileOutputWriter({ dir, store, now }) -> OutputWriter & { written: string[] }
//   exitCodeOf(result, strict) -> 0 | 1 | 2
//   summaryLines(result) -> string[];  messageLines(result) -> string[]
//   ISSUE_URL, PUBLIC_ISSUE_NOTE
// History seam (U4.6): the second argument of OutputWriter.write is state.ts's HistoryView; its
// `get(line, cve)` (cve null for a whole-device row) gives each row's change, first_seen,
// acknowledged_at and the acknowledgement's note (`ack_note`; `note` stays the matcher's note).
import { strict as assert } from "node:assert";
import schema10 from "../../../schemas/v1/cli-output.1.0.schema.json" with { type: "json" };
import schema from "../../../schemas/v1/cli-output.1.1.schema.json" with { type: "json" };
import { type CheckResult, runCheck } from "../src/check.ts";
import { run as ackCommand } from "../src/commands/ack.ts";
import { run } from "../src/commands/check.ts";
import {
  buildClientFiles,
  clientFileName,
  csvCell,
  exitCodeOf,
  fileOutputWriter,
  fixText,
  headerFrom,
  ISSUE_URL,
  messageLines,
  OutputCollisionError,
  OutputWriteError,
  PUBLIC_ISSUE_NOTE,
  summaryLines,
  termSafe,
} from "../src/output.ts";
import { StateError } from "../src/state.ts";
import { diskStore, LOCAL_INDEX, memoryStore, readLocalIndex, type Store } from "../src/sync.ts";
import { CLI_VERSION } from "../src/version.ts";
import { checkStore, csv, fresh, HAPPY_ROWS, HEADER, rewriteVendor, stale, withNoFetch } from "./check-fixtures.ts";
import { baseIndex, encode, type Json } from "./sync-fixtures.ts";

const isWindows = Deno.build.os === "windows";

async function result(lines: string[], store?: Store): Promise<CheckResult> {
  const out = await runCheck({ csv: csv(lines), store: store ?? (await checkStore()), now: fresh });
  assert.ok(out.ok, out.ok ? "" : out.message);
  return out.result;
}

async function header() {
  const idx = readLocalIndex(await checkStore());
  assert.ok(idx);
  return headerFrom(idx, fresh());
}

const filesOf = async (lines: string[], history?: unknown) => buildClientFiles(await result(lines), await header(), history);

/** Every file under dir, as paths relative to dir with "/" separators. */
function walk(dir: string, prefix = ""): string[] {
  const out: string[] = [];
  for (const e of Deno.readDirSync(dir)) {
    const rel = prefix ? `${prefix}/${e.name}` : e.name;
    if (e.isDirectory) out.push(`${rel}/`, ...walk(`${dir}/${e.name}`, rel));
    else out.push(rel);
  }
  return out.sort();
}

/** Removes what walk() listed, deepest first, one entry at a time (no recursive delete). */
/** The output folder as the run prints it: joined with the separator the state dir already uses (r20 K-N1). */
function outputFolderShown(state: string): string {
  return `${state}${state.includes("\\") ? "\\" : "/"}output`;
}

function removeAll(dir: string): void {
  for (const rel of walk(dir).reverse()) Deno.removeSync(`${dir}/${rel.replace(/\/$/, "")}`);
  Deno.removeSync(dir);
}

/** Runs the check command on a disk copy of a check store; returns the exit code, stdout and stderr, and the temp dir. */
async function command(lines: string[] | Uint8Array, args: string[] = [], store?: Store & { files: Map<string, Uint8Array> }, deps: Parameters<typeof run>[2] = {}) {
  const dir = await Deno.makeTempDir();
  const mem = store ?? (await checkStore());
  const disk = diskStore(`${dir}/data`);
  for (const [name, bytes] of mem.files) disk.write(name, bytes);
  const csvPath = `${dir}/inventory.csv`;
  await Deno.writeFile(csvPath, lines instanceof Uint8Array ? lines : csv(lines));
  const before = walk(dir);
  const o = console.log;
  const e = console.error;
  let out = "";
  let err = "";
  console.log = (...a: unknown[]) => {
    out += `${a.join(" ")}\n`;
  };
  console.error = (...a: unknown[]) => {
    err += `${a.join(" ")}\n`;
  };
  try {
    const code = await run(["--inventory", csvPath, ...args], { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` }, { now: fresh, ...deps });
    return { code, out, err, dir, before, after: walk(dir) };
  } finally {
    console.log = o;
    console.error = e;
  }
}

// ---------------------------------------------------------------------------------------------
// 1. CSV cells (C23, csv-spec section 7)

Deno.test("U4.7 C23 (-): a cell starting with = + - @ tab or CR gets a leading single quote", () => {
  for (const s of ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx", '=HYPERLINK("http://x","y")']) {
    const cell = csvCell(s);
    assert.ok(cell.startsWith(`"'`), `${JSON.stringify(s)} -> ${cell}`);
  }
});

Deno.test("U4.7 C23 (+): ordinary text is quoted and kept; an inner quote is doubled", () => {
  assert.equal(csvCell("FortiOS 7.2.5"), '"FortiOS 7.2.5"');
  assert.equal(csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(csvCell(""), '""');
  assert.equal(csvCell("a=b"), '"a=b"', "only a leading formula character is neutralised");
});

Deno.test("U4.7 C23 (-): line breaks, control, bidi and invisible characters never reach a CSV cell raw", () => {
  const bad = ["\n", "\r", "\u0000", "\u001b", "\u007f", "\u0085", "\u000b", "\u000c", "\u2028", "\u2029", "\u202e", "\u2066", "\u200b", "\u200e", "\u061c", "\ufeff"];
  for (const ch of bad) {
    const cell = csvCell(`a${ch}b`);
    assert.ok(!cell.includes(ch), `U+${ch.codePointAt(0)?.toString(16)} is raw in ${cell}`);
    assert.ok(cell.includes("\\u"), cell);
  }
});

// ---------------------------------------------------------------------------------------------
// 2. Printing (rule 5: fetched text is data; csv-spec section 9 escaping)

Deno.test("U4.7 (-): termSafe escapes terminal control, line, bidi and invisible characters", () => {
  const s = termSafe("ok\u001b[2J\r\nforged\u2028\u202eexe\u200b\u0085");
  // biome-ignore lint/suspicious/noControlCharactersInRegex: the test looks for control characters
  assert.ok(!/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff\u061c]/.test(s), s);
  assert.ok(s.startsWith("ok\\u001b[2J"), s);
});

Deno.test("U4.7 (+): termSafe leaves ordinary text alone", () => {
  assert.equal(termSafe('Line 3: vendor/product "Foo / Bar" is not in the catalog. Unverified.'), 'Line 3: vendor/product "Foo / Bar" is not in the catalog. Unverified.');
  assert.equal(termSafe("Müller GmbH"), "Müller GmbH");
});

// ---------------------------------------------------------------------------------------------
// 3. Client file names (ARCHITECTURE 7.2, D-56)

const SAFE_NAME = /^[a-z0-9]+(-[a-z0-9]+)*-[0-9a-f]{8}$/;
const HOSTILE_CLIENTS = [
  "../../escape",
  "..\\..\\escape",
  "/etc/passwd",
  "C:\\Windows\\System32",
  "\\\\server\\share",
  "CON",
  "nul",
  "COM1",
  "LPT9",
  "aux.txt",
  "trailing. . .",
  ".",
  "..",
  "x".repeat(200),
  "\u202eexe.txt",
  "a\u200bb",
  "=cmd|' /C calc'!A0",
  "\u001b[2Jclear",
  "Ａｃｍｅ",
  "日本語",
  "con:stream",
  "a\u0000b",
];

Deno.test("U4.7 (-) hostile names: every client file name is a short slug plus a hash, with no path or reserved name", async () => {
  const reserved = /^(con|prn|aux|nul|com[0-9]|lpt[0-9])$/i;
  for (const c of HOSTILE_CLIENTS) {
    const n = await clientFileName(c);
    assert.match(n, SAFE_NAME, JSON.stringify(c));
    assert.ok(n.length <= 49, `${JSON.stringify(c)} -> ${n}`); // slug of at most 40, "-" and 8 hex digits
    assert.ok(!reserved.test(n), n);
  }
});

Deno.test("U4.7 (+): the file name is stable and follows the key rule (Acme and ACME are one client)", async () => {
  assert.equal(await clientFileName("Acme"), await clientFileName("ACME"));
  assert.equal(await clientFileName("Acme"), await clientFileName("Acme"));
  assert.match(await clientFileName("Acme Ltd"), /^acme-ltd-[0-9a-f]{8}$/);
});

Deno.test("U4.7 (-): two clients that slug alike get different file names", async () => {
  const pairs = [["Acme Inc", "Acme-Inc"], ["a\u200bb", "ab"], ["Acme.", "Acme"], ["../x", "x"], ["Ａｃｍｅ", "Acme"]];
  for (const [a, b] of pairs) assert.notEqual(await clientFileName(a), await clientFileName(b), `${a} / ${b}`);
});

Deno.test("U4.7 (+): rows with no readable client go to one file of their own", async () => {
  assert.equal(await clientFileName(null), "_no-client");
  assert.match(await clientFileName("日本語"), /^client-[0-9a-f]{8}$/);
});

// ---------------------------------------------------------------------------------------------
// 4. File content (ARCHITECTURE 4.3, the cli-output 1.0 schema)

type SchemaNode = { required?: string[]; properties?: Record<string, SchemaNode>; items?: SchemaNode; allOf?: Array<{ $ref: string }>; type?: string | string[]; $ref?: string; pattern?: string; minimum?: number };
const defs = (schema as Json).definitions as Record<string, SchemaNode>;

/** Required keys of a schema node, following one level of allOf $ref (the schema's own shape). */
function requiredOf(node: SchemaNode): string[] {
  const own = node.required ?? [];
  const refs = (node.allOf ?? []).flatMap((r) => defs[r.$ref.replace("#/definitions/", "")]?.required ?? []);
  return [...own, ...refs];
}

function assertRequired(obj: Record<string, unknown>, node: SchemaNode, where: string) {
  for (const k of requiredOf(node)) assert.ok(Object.hasOwn(obj, k), `${where}: missing ${k}`);
}

const typeOk = (v: unknown, t: string | string[] | undefined): boolean => {
  if (t === undefined) return true;
  const ts = Array.isArray(t) ? t : [t];
  return ts.some((x) =>
    x === "null" ? v === null : x === "array" ? Array.isArray(v) : x === "integer" ? Number.isInteger(v) : x === "object" ? typeof v === "object" && v !== null && !Array.isArray(v) : typeof v === x
  );
};

/** One value against its node: type, pattern, minimum, then nested properties and array items (r4 K-N2). */
function assertValue(v: unknown, node: SchemaNode, where: string) {
  const n = node.$ref ? { ...(defs[node.$ref.replace("#/definitions/", "")] ?? {}), ...node } : node;
  assert.ok(typeOk(v, n.type), `${where}: ${JSON.stringify(v)} is not ${JSON.stringify(n.type)}`);
  if (typeof v === "string" && n.pattern !== undefined) assert.ok(new RegExp(n.pattern).test(v), `${where}: ${JSON.stringify(v)} does not match ${n.pattern}`);
  if (typeof v === "number" && n.minimum !== undefined) assert.ok(v >= n.minimum, `${where}: ${v} is below ${n.minimum}`);
  if (Array.isArray(v) && n.items) for (const [i, x] of v.entries()) assertValue(x, n.items, `${where}[${i}]`);
  if (v !== null && typeof v === "object" && !Array.isArray(v) && (n.properties || n.required)) assertRequired(v as Record<string, unknown>, n, where);
  if (v !== null && typeof v === "object" && !Array.isArray(v) && n.properties) assertTypes(v as Record<string, unknown>, n, where);
}

function assertTypes(obj: Record<string, unknown>, node: SchemaNode, where: string) {
  const props = { ...(node.properties ?? {}) };
  for (const r of node.allOf ?? []) Object.assign(props, defs[r.$ref.replace("#/definitions/", "")]?.properties ?? {});
  for (const [k, p] of Object.entries(props)) {
    if (Object.hasOwn(obj, k)) assertValue(obj[k], p, `${where}.${k}`);
  }
}

/** Checks a client file against the schema's required keys and property types, at every level it defines. */
function assertSchema(json: Json) {
  const top = schema as unknown as SchemaNode;
  assertRequired(json, top, "file");
  assertTypes(json, top, "file");
  const props = top.properties as Record<string, SchemaNode>;
  assertRequired(json.data, props.data, "data");
  assertTypes(json.data, props.data, "data");
  assertRequired(json.coverage, defs.coverage, "coverage");
  for (const [list, node] of [["devices", props.devices.items as SchemaNode], ["rows", props.rows.items as SchemaNode], ["input_rows", props.input_rows.items as SchemaNode]] as const) {
    for (const [i, x] of (json[list] as Json[]).entries()) {
      assertRequired(x, node, `${list}[${i}]`);
      assertTypes(x, node, `${list}[${i}]`);
    }
  }
}

Deno.test("U4.7 (+) schema: each client file has every field the cli-output 1.0 schema requires, with its type", async () => {
  const files = await filesOf(HAPPY_ROWS);
  assert.deepEqual(files.map((f) => f.client).sort(), ["Acme", "Beta"]);
  for (const f of files) assertSchema(f.json);
});

Deno.test("U4.7 (+) header: schema_version, generated_at, data seq and age, rules_format, CLI version, coverage and attribution", async () => {
  const idx = baseIndex();
  const [f] = await filesOf([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"]);
  const j = f.json as Json;
  assert.equal(j.schema_version, "1.1");
  assert.equal(j.generated_at, fresh().toISOString());
  assert.equal(j.cli_version, CLI_VERSION);
  assert.equal(j.rules_format, idx.rules_format);
  assert.equal(j.data.seq, idx.seq);
  assert.equal(j.data.generated_at, idx.generated_at);
  assert.equal(j.data.last_ingest_at, idx.status.last_ingest_at);
  assert.equal(j.data.age_minutes, 60, "fresh() is one hour after the sample's last ingest");
  assert.deepEqual(j.coverage, idx.coverage);
  assert.equal(j.attribution, idx.attribution);
  assert.equal(j.client, "Acme");
});

Deno.test("U4.7 (+) ARCHITECTURE 4.3: rows hold only affected and unverified items, with fix, priority and its reasons", async () => {
  const files = await filesOf(HAPPY_ROWS);
  const rows = files.flatMap((f) => (f.json as Json).rows as Json[]);
  assert.ok(rows.length > 0);
  for (const r of rows) assert.ok(r.verdict === "affected" || r.verdict === "unverified", JSON.stringify(r));
  // Hand-pinned from HAPPY_VERDICTS: lines 2, 4, 6, 8 affected, line 5 unverified; 3, 7, 9 and 10 have no row.
  assert.deepEqual(rows.map((r) => [r.line, r.cve, r.verdict]).sort(), [
    [2, "CVE-2025-43892", "affected"],
    [4, "CVE-2026-104286", "affected"],
    [5, "CVE-2026-104286", "unverified"],
    [6, "CVE-2026-15409", "affected"],
    [8, "CVE-2026-19868", "affected"],
  ]);
  const unverified = rows.find((r) => r.line === 5);
  assert.equal(unverified.priority, "check");
  for (const r of rows) assert.ok(Array.isArray(r.priority_reasons));
});

Deno.test("U4.7 (+): one device's rows are ordered by priority, then by CVE id", async () => {
  const res = await result(HAPPY_ROWS);
  const d = res.devices.find((x) => x.items.some((i) => i.verdict === "affected"));
  const item = d?.items.find((i) => i.verdict === "affected");
  assert.ok(d && item?.priority);
  const at = (cve: string, level: string) => ({ ...item, cve, priority: { ...item.priority, level } }) as typeof item;
  d.items = [
    at("CVE-2026-0001", "unknown"),
    at("CVE-2026-0002", "check"),
    at("CVE-2026-0003", "track"),
    at("CVE-2026-0004", "schedule"),
    at("CVE-2026-0006", "act"),
    at("CVE-2026-0005", "act"),
  ];
  const files = await buildClientFiles({ ...res, devices: [d] }, await header());
  const rows = files.flatMap((f) => (f.json as Json).rows as Json[]);
  assert.deepEqual(rows.map((r) => r.cve.slice(-1)), ["5", "6", "4", "3", "2", "1"]);
});

Deno.test("U4.7 (+) D-21: every device carries counts for all four verdicts, not_listed included", async () => {
  const files = await filesOf(HAPPY_ROWS);
  const devices = files.flatMap((f) => (f.json as Json).devices as Json[]);
  assert.equal(devices.length, 9);
  const d7 = devices.find((d) => d.line === 7);
  assert.deepEqual(d7.counts, { affected: 0, unverified: 0, not_affected: 0, not_listed: 1 });
  const d3 = devices.find((d) => d.line === 3);
  assert.deepEqual(d3.counts, { affected: 0, unverified: 0, not_affected: 1, not_listed: 0 });
});

Deno.test("U4.7 (+) history seam: without history, change, acknowledged_at and ack_note are null and first_seen is the run date", async () => {
  const [f] = await filesOf([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"]);
  const [r] = (f.json as Json).rows;
  assert.equal(r.change, null);
  assert.equal(r.acknowledged_at, null);
  assert.equal(r.ack_note, null);
  assert.equal(r.first_seen, fresh().toISOString().slice(0, 10));
});

Deno.test("U4.7 (+) history seam: a HistoryView's get(line, cve) fills change, first_seen, acknowledged_at and ack_note; the matcher note stays", async () => {
  const calls: Array<[number, string | null]> = [];
  const history = {
    rows: [],
    get(line: number, cve: string | null) {
      calls.push([line, cve]);
      return { line, cve, verdict: "affected", change: "verdict_changed", first_seen: "2026-11-30T08:00:00.000Z", acknowledged_at: "2026-12-01T00:00:00.000Z", note: "mitigated by ACL", withdrawn_at: null };
    },
  };
  const res = await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"]);
  res.devices[0].items[0].note = "a matcher note";
  const [f] = await buildClientFiles(res, await header(), history);
  const [r] = (f.json as Json).rows;
  assert.equal(r.change, "verdict_changed");
  assert.equal(r.first_seen, "2026-11-30T08:00:00.000Z");
  assert.equal(r.acknowledged_at, "2026-12-01T00:00:00.000Z");
  assert.equal(r.ack_note, "mitigated by ACL");
  assert.equal(r.note, "a matcher note", "the ack note does not replace the matcher's note");
  assert.deepEqual(calls, [[2, "CVE-2025-43892"]]);
});

Deno.test("U4.7 (+) history seam: rows are keyed by CSV line, and a whole-device row asks get(line, null)", async () => {
  const store = await checkStore({ index: (i) => (i.out_of_sync = ["fortinet"]) });
  const res = await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,", "Acme,fw-2,Fortinet,FortiOS,7.2.5,,,"], store);
  const history = {
    rows: [],
    get: (line: number, cve: string | null) =>
      line === 3 && cve === null ? { line, cve, verdict: "unverified", change: "new", first_seen: "2026-11-29T00:00:00.000Z", acknowledged_at: null, note: null, withdrawn_at: null } : undefined,
  };
  const [f] = await buildClientFiles(res, await header(), history);
  const rows = (f.json as Json).rows.filter((r: Json) => r.cve === null);
  assert.equal(rows.length, 2);
  const two = rows.find((r: Json) => r.line === 2);
  const three = rows.find((r: Json) => r.line === 3);
  assert.deepEqual([two.change, two.first_seen], [null, fresh().toISOString().slice(0, 10)], "no history row: the run date");
  assert.deepEqual([three.change, three.first_seen], ["new", "2026-11-29T00:00:00.000Z"]);
});

/** Runs the check command `n` times on one state folder with the real history writer, as a user would. */
async function historyRuns() {
  const dir = await Deno.makeTempDir();
  const mem = await checkStore();
  const disk = diskStore(`${dir}/data`);
  for (const [name, bytes] of mem.files) disk.write(name, bytes);
  const csvPath = `${dir}/inventory.csv`;
  // Line 2: affected CVE-2025-43892. Line 3: "7.2" fails the FortiOS pattern, a whole-device unverified row.
  await Deno.writeFile(csvPath, csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,,", "Acme,fw-edge-02,Fortinet,FortiOS,7.2,,,"]));
  const dirs = { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` };
  const check = async (at: Date, opts: { code?: number; args?: string[] } = {}) => {
    const o = console.log;
    const e = console.error;
    console.log = console.error = () => {};
    try {
      assert.equal(await run(["--inventory", csvPath, ...(opts.args ?? [])], dirs, { now: () => at }), opts.code ?? 0);
    } finally {
      console.log = o;
      console.error = e;
    }
    const json = Deno.readDirSync(`${dir}/state/output`).find((x) => x.name.endsWith(".json"));
    assert.ok(json);
    const j = JSON.parse(Deno.readTextFileSync(`${dir}/state/output/${json.name}`));
    const text = Deno.readTextFileSync(`${dir}/state/output/${json.name.replace(/\.json$/, ".csv")}`);
    const lines = text.slice(1).split("\r\n").filter((l) => l !== "");
    const header = cellsOf(lines[0]);
    const csvRows = lines.slice(1).map((l) => Object.fromEntries(header.map((c, k) => [c, cellsOf(l)[k]])));
    return { json: j, csvRows };
  };
  return { dir, disk, dirs, check };
}

const T_RUN1 = new Date(fresh().getTime());
const T_ACK = new Date(fresh().getTime() + 30_000);
const T_RUN2 = new Date(fresh().getTime() + 60_000);
const T_RUN3 = new Date(fresh().getTime() + 120_000);
const CVE_A = "CVE-2025-43892";

Deno.test("U4.7 seam (+): the output files carry change, first_seen, acknowledged_at and ack_note from the real U4.6 history", async () => {
  const h = await historyRuns();
  try {
    const r1 = await h.check(T_RUN1);
    const a1 = r1.json.rows.find((r: Json) => r.line === 2 && r.cve === CVE_A);
    assert.deepEqual([a1.change, a1.first_seen, a1.acknowledged_at, a1.ack_note], ["new", T_RUN1.toISOString(), null, null]);
    const c1 = r1.csvRows.find((r) => r.line === "2" && r.cve === CVE_A);
    assert.ok(c1);
    assert.deepEqual([c1.change, c1.first_seen, c1.acknowledged_at, c1.ack_note], ["new", T_RUN1.toISOString(), "", ""]);

    const ack = await ackCommand(["Acme", "fw-edge-01", CVE_A, "--note", "mitigated by ACL"], h.dirs, { now: () => T_ACK, log: () => {}, err: () => {} });
    assert.equal(ack, 0);

    const r2 = await h.check(T_RUN2);
    const a2 = r2.json.rows.find((r: Json) => r.line === 2 && r.cve === CVE_A);
    assert.deepEqual([a2.change, a2.first_seen, a2.acknowledged_at, a2.ack_note], [null, T_RUN1.toISOString(), T_ACK.toISOString(), "mitigated by ACL"]);
    const c2 = r2.csvRows.find((r) => r.line === "2" && r.cve === CVE_A);
    assert.ok(c2);
    assert.deepEqual([c2.change, c2.first_seen, c2.acknowledged_at, c2.ack_note], ["", T_RUN1.toISOString(), T_ACK.toISOString(), "mitigated by ACL"]);
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 seam (+): a whole-device row (cve null) carries its history: new on the first run, then no change and the first date", async () => {
  const h = await historyRuns();
  try {
    const r1 = await h.check(T_RUN1);
    const d1 = r1.json.rows.find((r: Json) => r.line === 3 && r.cve === null);
    assert.ok(d1, JSON.stringify(r1.json.rows));
    assert.equal(d1.code, "version_pattern_failed");
    assert.deepEqual([d1.change, d1.first_seen], ["new", T_RUN1.toISOString()]);
    const r2 = await h.check(T_RUN2);
    const d2 = r2.json.rows.find((r: Json) => r.line === 3 && r.cve === null);
    assert.deepEqual([d2.change, d2.first_seen], [null, T_RUN1.toISOString()]);
    const c2 = r2.csvRows.find((r) => r.line === "3" && r.cve === "");
    assert.ok(c2);
    assert.deepEqual([c2.change, c2.first_seen], ["", T_RUN1.toISOString()]);
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 seam (-) rule 2, D-59: a CVE that vanished from the vendor file is an unverified row in the JSON and CSV files, with its reason and change", async () => {
  const h = await historyRuns();
  try {
    await h.check(T_RUN1);
    assert.equal(await ackCommand(["Acme", "fw-edge-01", CVE_A, "--note", "mitigated by ACL"], h.dirs, { now: () => T_ACK, log: () => {}, err: () => {} }), 0);
    await rewriteVendor(h.disk, "fortinet", (f) => {
      f.cves = f.cves.filter((x: Json) => x.id !== CVE_A);
    });
    const r = await h.check(T_RUN2);
    const v = r.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A);
    assert.ok(v, JSON.stringify(r.json.rows));
    assert.equal(v.verdict, "unverified");
    assert.equal(v.code, "record_vanished");
    assert.match(v.reason, /no longer listed for this device's product in the local data/);
    assert.equal(v.condition, "CVSS vector not available", "U4.14: a vanished CVE has no record to read a vector from");
    // The move to unverified is an escalation: it clears the acknowledgement (ARCHITECTURE 7.2).
    assert.deepEqual([v.change, v.first_seen, v.acknowledged_at, v.ack_note], ["verdict_changed", T_RUN1.toISOString(), null, null]);
    const dev = r.json.devices.find((d: Json) => d.line === 2);
    assert.equal(dev.counts.unverified, 1);
    const c = r.csvRows.find((x) => x.line === "2" && x.cve === CVE_A);
    assert.ok(c);
    assert.deepEqual([c.verdict, c.code, c.change, c.first_seen], ["unverified", "record_vanished", "verdict_changed", T_RUN1.toISOString()]);
    assert.match(c.reason, /no longer listed for this device's product in the local data/);
    // Still listed on the next run, with no change mark.
    const r3 = await h.check(T_RUN3);
    const v3 = r3.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A);
    assert.deepEqual([v3?.verdict, v3?.code, v3?.change], ["unverified", "record_vanished", null]);
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 r9 C-S1 (-) rule 2: a CVE withdrawn since the last run still has a row with change withdrawn, in the JSON and CSV files", async () => {
  const h = await historyRuns();
  try {
    await h.check(T_RUN1);
    await rewriteVendor(h.disk, "fortinet", (f) => {
      const c = f.cves.find((x: Json) => x.id === CVE_A);
      c.state = "withdrawn";
      delete c.entries;
    });
    const r = await h.check(T_RUN2);
    assertSchema(r.json);
    const w = r.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A);
    assert.ok(w, JSON.stringify(r.json.rows));
    assert.deepEqual([w.verdict, w.code, w.change, w.first_seen], ["withdrawn", "withdrawn", "withdrawn", T_RUN1.toISOString()]);
    assert.match(w.reason, /withdrawn/);
    const c = r.csvRows.find((x) => x.line === "2" && x.cve === CVE_A);
    assert.ok(c);
    assert.deepEqual([c.verdict, c.change], ["withdrawn", "withdrawn"]);
    // It is a change report, not a finding: the device's counts leave it out.
    const dev = r.json.devices.find((d: Json) => d.line === 2);
    assert.equal(dev.counts.affected, 0);
    // The next run reports it no more.
    const r3 = await h.check(T_RUN3);
    assert.equal(r3.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A), undefined);
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 r10 C-S2 K-S2 (-) rule 2: a CVE whose verdict moved to not_affected (device patched) has a verdict_changed row with priority none, in the JSON and CSV files", async () => {
  const h = await historyRuns();
  try {
    await h.check(T_RUN1);
    await Deno.writeFile(`${h.dir}/inventory.csv`, csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.6.1,60F,,", "Acme,fw-edge-02,Fortinet,FortiOS,7.2,,,"]));
    const r = await h.check(T_RUN2);
    assertSchema(r.json);
    const v = r.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A);
    assert.ok(v, JSON.stringify(r.json.rows));
    assert.deepEqual([v.verdict, v.code, v.change, v.priority, v.priority_label, v.first_seen], ["not_affected", "verdict_changed", "verdict_changed", "none", "none", T_RUN1.toISOString()]);
    assert.ok(!/no longer listed/.test(v.reason), v.reason);
    const c = r.csvRows.find((x) => x.line === "2" && x.cve === CVE_A);
    assert.ok(c);
    assert.deepEqual([c.verdict, c.code, c.change, c.priority], ["not_affected", "verdict_changed", "verdict_changed", "none"]);
    // It is a change report, not a finding: the device's counts leave it out.
    assert.equal(r.json.devices.find((d: Json) => d.line === 2).counts.affected, 0);
    // The next run reports it no more.
    const r3 = await h.check(T_RUN3);
    assert.equal(r3.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A), undefined);
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 r10 C-N1 K-N1 (-) rule 2: a withdrawn CVE is still reported on a line that is an input row in this run", async () => {
  const h = await historyRuns();
  try {
    await h.check(T_RUN1);
    await rewriteVendor(h.disk, "fortinet", (f) => {
      const c = f.cves.find((x: Json) => x.id === CVE_A);
      c.state = "withdrawn";
      delete c.entries;
    });
    await Deno.writeFile(`${h.dir}/inventory.csv`, csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOSX,7.2.5,60F,,", "Acme,fw-edge-02,Fortinet,FortiOS,7.2,,,"]));
    const r = await h.check(T_RUN2, { code: 1 });
    assertSchema(r.json);
    assert.ok(r.json.input_rows.some((x: Json) => x.line === 2 && x.code === "vendor_product_unknown"), JSON.stringify(r.json.input_rows));
    const w = r.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A);
    assert.ok(w, JSON.stringify(r.json.rows));
    assert.deepEqual([w.verdict, w.code, w.change], ["withdrawn", "withdrawn", "withdrawn"]);
    assert.ok(r.csvRows.some((x) => x.line === "2" && x.cve === CVE_A && x.change === "withdrawn"));
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 r11 K-S1 (-) rule 2: a vanished CVE on a line that is an input row keeps one record_vanished row with a verdict_changed change", async () => {
  const h = await historyRuns();
  try {
    await h.check(T_RUN1);
    await rewriteVendor(h.disk, "fortinet", (f) => {
      f.cves = f.cves.filter((x: Json) => x.id !== CVE_A);
    });
    await Deno.writeFile(`${h.dir}/inventory.csv`, csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOSX,7.2.5,60F,,", "Acme,fw-edge-02,Fortinet,FortiOS,7.2,,,"]));
    const r = await h.check(T_RUN2, { code: 1 });
    assertSchema(r.json);
    assert.ok(r.json.input_rows.some((x: Json) => x.line === 2), JSON.stringify(r.json.input_rows));
    // r12 C-S1: the vanished CVE is an unverified item (record_vanished), so it keeps its row, with the move as its change.
    const v = r.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A);
    assert.ok(v, JSON.stringify(r.json.rows));
    assert.deepEqual([v.verdict, v.code, v.change], ["unverified", "record_vanished", "verdict_changed"]);
    assert.equal(r.json.rows.filter((x: Json) => x.line === 2 && x.cve === CVE_A).length, 1);
    const c = r.csvRows.find((x) => x.line === "2" && x.cve === CVE_A);
    assert.ok(c);
    assert.deepEqual([c.verdict, c.code, c.change], ["unverified", "record_vanished", "verdict_changed"]);
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 r12 C-S1 (-) rule 2: regression guard: after the product is fixed, the vanished CVE of an earlier input-row line has one record_vanished row", async () => {
  const h = await historyRuns();
  try {
    await h.check(T_RUN1);
    await rewriteVendor(h.disk, "fortinet", (f) => {
      f.cves = f.cves.filter((x: Json) => x.id !== CVE_A);
    });
    await Deno.writeFile(`${h.dir}/inventory.csv`, csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOSX,7.2.5,60F,,", "Acme,fw-edge-02,Fortinet,FortiOS,7.2,,,"]));
    await h.check(T_RUN2, { code: 1 });
    await Deno.writeFile(`${h.dir}/inventory.csv`, csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,,", "Acme,fw-edge-02,Fortinet,FortiOS,7.2,,,"]));
    const r = await h.check(T_RUN3);
    const v = r.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A);
    assert.ok(v, JSON.stringify(r.json.rows));
    assert.deepEqual([v.verdict, v.code], ["unverified", "record_vanished"]);
    // One row, not one per run. In run 3 the row comes from the vanish sweep again; the r12 fix itself is pinned by the r11 K-S1 test.
    assert.equal(r.json.rows.filter((x: Json) => x.line === 2 && x.cve === CVE_A).length, 1);
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 r12 C-N1 (-) a collision before any file is written says the output files were not changed", async () => {
  const dir = await Deno.makeTempDir();
  try {
    const mem = await checkStore();
    const disk = diskStore(`${dir}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    Deno.writeFileSync(`${dir}/inv.csv`, csv([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"]));
    const e = console.error;
    const l = console.log;
    let text = "";
    console.error = console.log = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    try {
      assert.equal(await run(["--inventory", `${dir}/inv.csv`], { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` }, { now: fresh, outputWriter: { write: () => Promise.reject(new OutputCollisionError("x")) } } as never), 1);
    } finally {
      console.error = e;
      console.log = l;
    }
    assert.ok(text.includes("The output files were not changed"), text);
  } finally {
    removeAll(dir);
  }
});

Deno.test("U4.7 r10 K-N3 (-) --strict exits 2 when the only unverified item is a CVE that vanished from the vendor file", async () => {
  const h = await historyRuns();
  try {
    await Deno.writeFile(`${h.dir}/inventory.csv`, csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,,"]));
    await h.check(T_RUN1, { code: 0, args: ["--strict"] });
    await rewriteVendor(h.disk, "fortinet", (f) => {
      f.cves = f.cves.filter((x: Json) => x.id !== CVE_A);
    });
    await h.check(T_RUN2, { code: 0 });
    await h.check(T_RUN3, { code: 2, args: ["--strict"] });
  } finally {
    removeAll(h.dir);
  }
});

Deno.test("U4.7 r10 C-S1 K-S1 (+) the change-row step reads the history rows once, not once per device", async () => {
  const lines = Array.from({ length: 40 }, (_, i) => `Acme,fw-${i},Fortinet,FortiOS,7.2.5,,,`);
  const rows = Array.from({ length: 40 }, (_, i) => ({ line: i + 2, cve: "CVE-2000-0001", verdict: "not_affected", change: "verdict_changed", first_seen: "2026-11-30", acknowledged_at: null, note: null, withdrawn_at: null }));
  let reads = 0;
  const counted = new Proxy(rows, {
    get(t, p, r) {
      if (typeof p === "string" && /^\d+$/.test(p)) reads++;
      return Reflect.get(t, p, r);
    },
  });
  const res = await result([HEADER, ...lines]);
  const [f] = await buildClientFiles(res, await header(), { rows: counted, get: () => undefined });
  assert.equal(((f.json as Json).rows as Json[]).filter((r) => r.cve === "CVE-2000-0001").length, 40);
  assert.ok(reads <= rows.length * 2, `${reads} reads for ${rows.length} rows`);
});

Deno.test("U4.7 r10 C-N3 (-) a plain error from the output writer says the history was not saved", async () => {
  const dir = await Deno.makeTempDir();
  try {
    const mem = await checkStore();
    const disk = diskStore(`${dir}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    Deno.writeFileSync(`${dir}/inv.csv`, csv([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"]));
    const e = console.error;
    const l = console.log;
    let text = "";
    console.error = console.log = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    try {
      assert.equal(await run(["--inventory", `${dir}/inv.csv`], { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` }, { now: fresh, outputWriter: { write: () => Promise.reject(new Error("no coverage")) } } as never), 1);
    } finally {
      console.error = e;
      console.log = l;
    }
    assert.ok(text.includes("check: the history was not saved"), text);
  } finally {
    removeAll(dir);
  }
});

Deno.test("U4.7 (+) whole-device verdict: an unverified device has a row with cve null and the reason", async () => {
  const store = await checkStore({ index: (i) => (i.out_of_sync = ["fortinet"]) });
  const files = buildClientFiles(await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"], store), await header());
  const [f] = await files;
  const rows = (f.json as Json).rows as Json[];
  const whole = rows.find((r) => r.cve === null);
  assert.ok(whole, JSON.stringify(rows));
  assert.equal(whole.verdict, "unverified");
  assert.equal(whole.code, "data_out_of_sync");
  assert.ok(whole.reason.includes("out of sync"));
  assertSchema(f.json);
});

Deno.test("U4.7 r4 K-S2 (+) csv-spec 7: the CSV holds the whole-device unverified row with a blank cve", async () => {
  const store = await checkStore({ index: (i) => (i.out_of_sync = ["fortinet"]) });
  const [f] = await buildClientFiles(await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"], store), await header());
  const lines = f.csv.replace(/^﻿/, "").split("\r\n").filter((l) => l !== "");
  assert.equal(lines.length, 2, f.csv);
  const cols = lines[0].split(",").map((c) => c.replace(/^"|"$/g, ""));
  const cells = lines[1].split('","').map((c) => c.replace(/^"|"$/g, ""));
  assert.equal(cells[cols.indexOf("cve")], "");
  assert.equal(cells[cols.indexOf("verdict")], "unverified");
  assert.equal(cells[cols.indexOf("code")], "data_out_of_sync");
});

Deno.test("U4.7 (-) rule 2: every input row is accounted for, as a device or an input row, across all files", async () => {
  const lines = [
    HEADER,
    ...HAPPY_ROWS.slice(1),
    "Acme,bad-01,Fortinet,FortiOS,,,,", // required blank: input row
    "Acme,bad-02,Nope,Nothing,1.0.0,,,", // not in catalog: input row
    "Acme,x-04,Fortinet,FortiClientWindows,7.0.1,,,", // out of scope (sample catalog): input row
    "only,three,cells", // wrong cell count, no readable client: _no-client
    "Gamma,nas-01,QNAP,QTS,5.1.0,,,", // vendor file missing: a device with a whole-device row
  ];
  const r = await result(lines);
  const files = await buildClientFiles(r, await header());
  const lineSet = files.flatMap((f) => [...((f.json as Json).devices as Json[]), ...((f.json as Json).input_rows as Json[])].map((x) => x.line)).sort((a, b) => a - b);
  assert.deepEqual(lineSet, lines.slice(1).map((_, i) => i + 2));
  const noClient = files.find((f) => f.name === "_no-client");
  assert.ok(noClient, files.map((f) => f.name).join(","));
  assert.equal(noClient.client, null);
  assert.deepEqual(((noClient.json as Json).input_rows as Json[]).map((x) => x.line), [lines.length - 1]);
  const acme = files.find((f) => f.client === "Acme");
  assert.ok(acme, files.map((f) => f.name).join(","));
  const inputs = (acme.json as Json).input_rows as Json[];
  assert.deepEqual(inputs.map((x) => [x.line, x.verdict, x.code]), [
    [11, "unverified", "required_blank"],
    [12, "unverified", "vendor_product_unknown"],
    [13, "out_of_scope", "out_of_scope"],
  ]);
  for (const f of files) assertSchema(f.json);
});

Deno.test("U4.7 D-48 (+): a product not in the catalog carries the issue link, with no inventory value in it", async () => {
  const [f] = await filesOf([HEADER, "Zebra Clinic,secret-fw,Nope,Nothing,1.0.0,,,"]);
  const [x] = (f.json as Json).input_rows;
  assert.equal(x.issue_url, ISSUE_URL);
  for (const v of ["Zebra", "secret", "Nope", "Nothing", "1.0.0"]) assert.ok(!ISSUE_URL.includes(v));
  assert.equal(ISSUE_URL, "https://github.com/Doogit/EdgeWatchlist/issues/new?template=product-not-in-catalog.md");
});

Deno.test("U4.7 (+) ARCHITECTURE 5.1: a later_than hint names no fixed version", () => {
  assert.equal(fixText(null), "");
  assert.equal(fixText({ kind: "first_fixed", version: "7.2.6" }), "fixed in 7.2.6");
  assert.equal(fixText({ kind: "later_than", version: "7.2.14" }), "listed up to 7.2.14; check the advisory for a fixed version");
});

Deno.test("U4.7 (+) CSV: a header row, one line per row and input row, schema_version on each line", async () => {
  const [f] = await filesOf([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,", "Acme,bad-02,Nope,Nothing,1.0.0,,,"]);
  const text = f.csv.replace(/^\ufeff/, "");
  const lines = text.split("\r\n").filter((l) => l !== "");
  assert.equal(lines.length, 3, text);
  const head = lines[0].split(",").map((c) => c.replace(/^"|"$/g, ""));
  for (const c of ["schema_version", "line", "client", "device", "vendor", "product", "version", "cve", "verdict", "reason", "fix", "priority", "change", "first_seen", "acknowledged_at"]) {
    assert.ok(head.includes(c), `CSV header lacks ${c}`);
  }
  assert.ok(lines[1].startsWith('"1.1"'), lines[1]);
});

Deno.test("D-13: summary and both populated and header-only CSV state the actual coverage window", async () => {
  const r = await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.6.1,,,"]);
  assert.ok(summaryLines(r).some((line) => line.includes("2024-01-01") && line.includes("KEV")));
  const h = { ...await header(), coverage: { since: "2025-03-04", plus_kev: false } };
  const [empty] = await buildClientFiles(r, h);
  assert.ok(empty);
  const emptyLines = empty.csv.slice(1).split("\r\n").filter(Boolean);
  assert.equal(emptyLines.length, 1, empty.csv);
  assert.ok(emptyLines[0].includes("coverage_since=2025-03-04"));
  assert.ok(emptyLines[0].includes("coverage_plus_kev=false"));
  const populated = await filesOf([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"]);
  const dataLines = populated[0].csv.slice(1).split("\r\n").filter(Boolean);
  assert.ok(dataLines.length > 1);
  const values = cellsOf(dataLines[1]);
  assert.deepEqual(values.slice(-2), ["2024-01-01", "true"]);
});

Deno.test("U4.7 C23 (-) hostile names: CSV cells from client, device and version are neutralised", async () => {
  const [f] = await filesOf([HEADER, '"=cmd|\' /C calc\'!A0","+fw\u001b[2J",Fortinet,FortiOS,7.2.5,,,']);
  assert.ok(!f.csv.includes("\u001b"), "raw ESC in CSV");
  assert.ok(!/(^|,)"[=+\-@]/m.test(f.csv), f.csv);
  assert.ok(f.csv.includes(`"'=cmd|' /C calc'!A0"`), f.csv);
  // JSON keeps the real name as a plain string (csv-spec section 7).
  assert.equal((f.json as Json).client, "=cmd|' /C calc'!A0");
});

// ---------------------------------------------------------------------------------------------
// 5. Exit codes (csv-spec section 10)

Deno.test("U4.7 exit 0: the run finished and some rows got a verdict, unverified rows included", async () => {
  const r = await result(HAPPY_ROWS);
  assert.ok(r.counts.unverified > 0, "the happy set has an unverified item");
  assert.equal(exitCodeOf(r, false), 0);
});

Deno.test("U4.7 exit 1: no data row got a verdict (only unverified and out-of-scope rows), with or without --strict", async () => {
  const r = await result([HEADER, "Acme,bad-02,Nope,Nothing,1.0.0,,,", "Acme,x-04,Fortinet,FortiClientWindows,7.0.1,,,"]);
  assert.equal(exitCodeOf(r, false), 1);
  assert.equal(exitCodeOf(r, true), 1, "if both 1 and 2 could apply, the code is 1");
});

Deno.test("U4.7 r4 K-S1 exit 1: every device is a whole-device unverified result (no input row), with or without --strict", async () => {
  const store = await checkStore({ index: (i) => (i.out_of_sync = ["fortinet"]) });
  const r = await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"], store);
  assert.ok(r.devices.every((d) => d.status === "unverified"), JSON.stringify(r.devices.map((d) => d.status)));
  assert.equal(exitCodeOf(r, false), 1);
  assert.equal(exitCodeOf(r, true), 1);
});

Deno.test("U4.7 exit 2: --strict and at least one unverified row", async () => {
  const r = await result(HAPPY_ROWS);
  assert.equal(exitCodeOf(r, true), 2);
});

Deno.test("U4.7 exit 0 with --strict: nothing unverified", async () => {
  const r = await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"]);
  assert.equal(exitCodeOf(r, true), 0);
});

// ---------------------------------------------------------------------------------------------
// 6. Summary and messages (csv-spec sections 5 and 9)

Deno.test("U4.7 (+) summary: rows read, with a verdict, unverified, warnings, out of scope, assumed internet-facing, merged spellings", async () => {
  const r = await result([
    HEADER,
    "Acme,fw-1,Fortinet,FortiOS,7.2.5,,yes,", // verdict, tagged
    "ACME,fw-2,Fortinet,FortiOS,7.2.5,,,", // verdict, assumed internet-facing, spelling merged
    "Acme,fw-1,Fortinet,FortiOS,7.2.5,,yes,", // repeat of line 2: a row read, no new device
    "Acme,bad-02,Nope,Nothing,1.0.0,,,", // unverified, unmatched pair
    "Acme,bad-03,nope,nothing,2.0.0,,,", // unverified, same unmatched pair by key
    "Acme,x-04,Fortinet,FortiClientWindows,7.0.1,,,", // out of scope
  ]);
  const text = summaryLines(r).join("\n");
  assert.match(text, /rows read: 6\b/i);
  assert.match(text, /with a verdict: 2\b/i);
  assert.match(text, /unverified rows: 2\b/i);
  assert.match(text, /warnings: 2\b/i);
  assert.match(text, /out of scope: 1\b/i);
  assert.match(text, /assumed internet-facing: 3\b/i, "fw-2, bad-02 and bad-03 have no tag; x-04 is out of scope and not counted");
  assert.match(text, /merged client spellings: 1\b/i);
  assert.match(text, /"Nope \/ Nothing" \(2\)/);
});

Deno.test("U4.7 (+) summary: the criticality note appears only when a number was used", async () => {
  const withNum = summaryLines(await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,3"])).join("\n");
  assert.match(withNum, /criticality 1 read as low, 3 as high/);
  const words = summaryLines(await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,high"])).join("\n");
  assert.doesNotMatch(words, /criticality 1 read as low/);
});

Deno.test("U4.7 D-48 (+) summary: an unmatched product prints the issue link and the public-issue note", async () => {
  const text = summaryLines(await result([HEADER, "Acme,bad-02,Nope,Nothing,1.0.0,,,"])).join("\n");
  assert.ok(text.includes(ISSUE_URL), text);
  assert.ok(text.includes(PUBLIC_ISSUE_NOTE), text);
  assert.equal(PUBLIC_ISSUE_NOTE, "This goes to a public issue. Use the vendor's product name, not your client's.");
  const none = summaryLines(await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"])).join("\n");
  assert.ok(!none.includes(ISSUE_URL), "no link when every product resolved");
});

Deno.test("U4.7 (-) messages: row errors, input rows and warnings name the line, escaped; out-of-scope shows the catalog reason escaped", async () => {
  const store = await checkStore({
    catalog: (c) => {
      const f = c.vendors.find((v: Json) => v.slug === "fortinet");
      for (const o of f.out_of_scope) o.reason = "endpoint app\u001b[2J\u202e";
    },
  });
  const r = await result([
    HEADER,
    "Acme,bad-01,Fortinet,FortiOS,,,,",
    "Acme,\"bad\u001b]0;x\u0007\",Nope,Nothing,1.0.0,,,",
    "Acme,x-04,Fortinet,FortiClientWindows,7.0.1,,,",
  ], store);
  const lines = messageLines(r);
  for (const l of lines) {
    assert.match(l, /^Line \d+: /, l);
    // biome-ignore lint/suspicious/noControlCharactersInRegex: the test looks for control characters
    assert.ok(!/[\u0000-\u001f\u007f-\u009f\u202a-\u202e]/.test(l), JSON.stringify(l));
  }
  assert.ok(lines.some((l) => l.startsWith("Line 2: ")), lines.join("\n"));
  assert.ok(lines.some((l) => l.startsWith("Line 3: ") && l.includes("Nope / Nothing") && l.includes("not in the catalog")), lines.join("\n"));
  assert.ok(lines.some((l) => l.startsWith("Line 4: ") && l.includes("out of scope") && l.includes("endpoint app")), lines.join("\n"));
});

Deno.test("U4.7 r15 K-N2 (-) messages: come in line order even when a warning's line is before a later device's line", async () => {
  const r = await result([
    HEADER,
    "Acme,x-02,Fortinet,FortiClientWindows,7.0.1,,,",
    "Acme,x-02,Fortinet,FortiClientWindows,7.0.1,,,",
    "Acme,bad-04,Nope,Nothing,1.0.0,,,",
  ]);
  const lines = messageLines(r);
  const nums = lines.map((l) => Number(/^Line (\d+): /.exec(l)?.[1]));
  assert.ok(nums.length >= 3 && nums.every((n) => n > 0), lines.join("\n"));
  assert.deepEqual(nums, [...nums].sort((a, b) => a - b), `messages come in line order: ${lines.join("\n")}`);
});

// ---------------------------------------------------------------------------------------------
// 7. The writer (D-56 files, rule 3)

Deno.test("U4.7 (+) writer: one JSON and one CSV per client in the output folder, owner-only on Unix", async () => {
  const dir = await Deno.makeTempDir();
  try {
    const store = await checkStore();
    const w = fileOutputWriter({ dir: `${dir}/out`, store, now: fresh });
    const out = await runCheck({ csv: csv(HAPPY_ROWS), store, now: fresh, outputWriter: w });
    assert.ok(out.ok);
    const names = walk(`${dir}/out`);
    assert.equal(names.length, 4, names.join(","));
    for (const n of names) assert.match(n, /^[a-z0-9-]+-[0-9a-f]{8}\.(json|csv)$/);
    assert.equal(w.written.length, 4);
    for (const n of names.filter((x) => x.endsWith(".json"))) assertSchema(JSON.parse(Deno.readTextFileSync(`${dir}/out/${n}`)));
    if (!isWindows) {
      for (const n of names) assert.equal((Deno.statSync(`${dir}/out/${n}`).mode ?? 0) & 0o777, 0o600, n);
      assert.equal((Deno.statSync(`${dir}/out`).mode ?? 0) & 0o777, 0o700);
    }
  } finally {
    removeAll(dir);
  }
});

const HOSTILE_ROWS = [
  HEADER,
  ...HOSTILE_CLIENTS.filter((c) => !c.includes("\u0000")).map((c, i) => `"${c.replaceAll('"', '""')}","../dev-${i}",Fortinet,FortiOS,7.2.5,,,`),
  "Acme Inc,fw-a,Fortinet,FortiOS,7.2.5,,,",
  "Acme-Inc,fw-b,Fortinet,FortiOS,7.2.5,,,",
  "ACME INC,fw-c,Fortinet,FortiOS,7.2.5,,,",
  "only,three,cells",
];

Deno.test("U4.7 (-) hostile-name fixture: the command writes nothing outside the CLI's folders, and two clients never share a file", async () => {
  const r = await command(HOSTILE_ROWS);
  try {
    assert.equal(r.code, 0, r.err);
    const added = r.after.filter((p) => !r.before.includes(p));
    // U4.6's history files sit directly in the state folder, one per client, never in a subfolder.
    for (const p of added) assert.ok(p === "state/" || p.startsWith("state/output") || /^state\/[a-z0-9-]+\.json$/.test(p), `written outside the CLI's folders: ${p}`);
    const files = added.filter((p) => p.startsWith("state/output/") && !p.endsWith("/")).map((p) => p.slice("state/output/".length));
    for (const n of files) assert.match(n, /^([a-z0-9-]+-[0-9a-f]{8}|_no-client)\.(json|csv)$/, n);
    const jsons = files.filter((n) => n.endsWith(".json")).map((n) => JSON.parse(Deno.readTextFileSync(`${r.dir}/state/output/${n}`)));
    const clients = jsons.map((j) => j.client);
    assert.equal(new Set(clients).size, clients.length, "one file per client");
    // Acme Inc and ACME INC are one client (key rule); Acme-Inc is another.
    const acme = jsons.find((j) => j.client === "Acme Inc");
    assert.deepEqual(acme.devices.map((d: Json) => d.device).sort(), ["fw-a", "fw-c"]);
    assert.deepEqual(jsons.find((j) => j.client === "Acme-Inc").devices.map((d: Json) => d.device), ["fw-b"]);
    // Every input row is in some file (rule 2).
    const lines = jsons.flatMap((j) => [...j.devices, ...j.input_rows].map((x: Json) => x.line));
    assert.equal(lines.length, HOSTILE_ROWS.length - 1);
    // Nothing printed carries a raw terminal control or bidi character from a name.
    // biome-ignore lint/suspicious/noControlCharactersInRegex: the test looks for control characters
    assert.ok(!/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(r.out + r.err), JSON.stringify(r.out + r.err));
  } finally {
    removeAll(r.dir);
  }
});

Deno.test("U4.7 (-) rule 3: a writer failure prints a fixed message with no client name or path, and exits 1", async () => {
  const dir = await Deno.makeTempDir();
  try {
    // The output folder's place is taken by a file, so the writer cannot create it.
    Deno.mkdirSync(`${dir}/state`, { mode: 0o700 });
    Deno.writeTextFileSync(`${dir}/state/output`, "not a folder");
    const mem = await checkStore();
    const disk = diskStore(`${dir}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    Deno.writeFileSync(`${dir}/inv.csv`, csv([HEADER, "Zebra Clinic,secret-fw-77,Fortinet,FortiOS,7.2.5,,,"]));
    const e = console.error;
    const l = console.log;
    let text = "";
    console.error = console.log = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    let code: number;
    try {
      code = await run(["--inventory", `${dir}/inv.csv`], { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` }, { now: fresh });
    } finally {
      console.error = e;
      console.log = l;
    }
    assert.equal(code, 1);
    assert.ok(text.includes("check: the check could not be completed"), text);
    assert.ok(text.includes("Some output files may be missing or from an earlier run."), text);
    // r9 C-N1: the history is saved only after the output, so a failed output leaves it unsaved, and says so.
    assert.ok(text.includes("check: the history was not saved"), text);
    // r13 K-S1: files may be partly written, so the output is not said to be unchanged.
    assert.ok(!text.includes("The output files were not changed"), text);
    // r20 C-N2: it says where the files may be: the output folder, a fixed place under the state dir, not built from
    // any client name. That one line is the only place the temp dir may appear.
    const shown = outputFolderShown(`${dir}/state`);
    assert.ok(text.includes(`Output: ${shown}`), text);
    const rest = text.split(`Output: ${shown}`).join("");
    for (const n of ["Zebra", "secret-fw-77", "zebra-clinic", dir]) assert.ok(!rest.includes(n), `prints ${n}: ${text}`);
  } finally {
    removeAll(dir);
  }
});

Deno.test("U4.7 r9 C-N3 (-) a history failure says where the output files stand: unchanged before the save, written before a failed save", async () => {
  const dir = await Deno.makeTempDir();
  try {
    const mem = await checkStore();
    const disk = diskStore(`${dir}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    Deno.writeFileSync(`${dir}/inv.csv`, csv([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"]));
    const dirs = { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` };
    const attempt = async (stateWriter: Json): Promise<string> => {
      const e = console.error;
      const l = console.log;
      let text = "";
      console.error = console.log = (...a: unknown[]) => {
        text += `${a.join(" ")}\n`;
      };
      try {
        assert.equal(await run(["--inventory", `${dir}/inv.csv`], dirs, { now: fresh, stateWriter } as never), 1);
      } finally {
        console.error = e;
        console.log = l;
      }
      return text;
    };
    const early = await attempt({ write: () => Promise.reject(new StateError("the history file of the client on line 2 is corrupt")) });
    assert.ok(early.includes("The output files were not changed"), early);
    const late = await attempt({ write: () => ({ history: { rows: [], get: () => undefined }, commit: () => Promise.reject(new StateError("the history file of the client on line 2 changed during the run")) }) });
    assert.ok(late.includes("The output files were written before the history failed"), late);
    // r19 K-N1: it also says where the written files are.
    // r20 K-N1: with one separator style, the one the state dir uses.
    assert.ok(late.includes(`Output: ${outputFolderShown(`${dir}/state`)}`), late);
    // A non-StateError failure while saving: earlier clients may be saved.
    const other = await attempt({ write: () => ({ history: { rows: [], get: () => undefined }, commit: () => Promise.reject(new Error("disk")) }) });
    assert.ok(other.includes("check: the history was not saved") && other.includes("earlier client may be saved"), other);
    // r11 C-N2: the same plain failure at the save also says the output files were written.
    assert.ok(other.includes("The output files were written before the history failed"), other);
    // r11 C-N1: a plain failure at the state step says the output files were not changed.
    const plainEarly = await attempt({ write: () => Promise.reject(new Error("disk")) });
    assert.ok(plainEarly.includes("The output files were not changed"), plainEarly);
  } finally {
    removeAll(dir);
  }
});

// ---------------------------------------------------------------------------------------------
// 8. The command's exit codes end to end (csv-spec section 10)

Deno.test("U4.7 command exit 0: a finished run, the summary printed, the output folder named", async () => {
  const r = await command(HAPPY_ROWS);
  try {
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /rows read: 9\b/i);
    assert.ok(r.out.includes(outputFolderShown(`${r.dir}/state`)), r.out);
  } finally {
    removeAll(r.dir);
  }
});

Deno.test("U4.7 command exit 1: no row got a verdict; the rows are still written", async () => {
  const r = await command([HEADER, "Acme,bad-02,Nope,Nothing,1.0.0,,,"]);
  try {
    assert.equal(r.code, 1);
    assert.ok(r.after.some((p) => p.startsWith("state/output/") && p.endsWith(".json")), r.after.join(","));
    assert.ok(r.out.includes(ISSUE_URL), r.out);
  } finally {
    removeAll(r.dir);
  }
});

Deno.test("U4.7 command exit 1: a file error, and no usable synced data (a hard failure, csv-spec section 10)", async () => {
  const bad = await command([HEADER]);
  try {
    assert.equal(bad.code, 1);
    assert.ok(!bad.after.some((p) => p.startsWith("state/")), "no output on a file error");
  } finally {
    removeAll(bad.dir);
  }
  const empty = await command([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"], [], memoryStore());
  try {
    assert.equal(empty.code, 1);
    assert.ok((empty.out + empty.err).includes("edge-watchlist sync"));
  } finally {
    removeAll(empty.dir);
  }
});

Deno.test("U4.7 command exit 1: an unknown argument is a usage error", async () => {
  const r = await command(HAPPY_ROWS, ["--nope"]);
  try {
    assert.equal(r.code, 1);
    assert.match(r.err, /check: usage: check --inventory <file\.csv>/);
  } finally {
    removeAll(r.dir);
  }
});

Deno.test("U4.7 command exit 2: --strict with an unverified row; without --strict the same file exits 0", async () => {
  const strict = await command(HAPPY_ROWS, ["--strict"]);
  try {
    assert.equal(strict.code, 2, strict.err);
  } finally {
    removeAll(strict.dir);
  }
  const plain = await command(HAPPY_ROWS);
  try {
    assert.equal(plain.code, 0);
  } finally {
    removeAll(plain.dir);
  }
});

// ---------------------------------------------------------------------------------------------
// 9. Review r1 (#190): routing, header source, CSV layout, collisions, escaping, usage

/** The cells of one CSV line written by csvCell (every cell quoted, no `","` inside the test data). */
const cellsOf = (line: string): string[] => line.slice(1, -1).split('","').map((c) => c.replaceAll('""', '"'));
const SPEC_COLUMNS = [
  "schema_version", "generated_at", "data_seq", "data_as_of", "line", "client", "device", "vendor", "product", "version", "model",
  "cve", "verdict", "code", "reason", "note", "fix", "priority", "priority_reasons", "change", "first_seen", "acknowledged_at", "ack_note",
  "condition", "upgrade_url",
];

Deno.test("U4.7 r1 C-S1 (+): a warning on a repeat row is filed with its client, not in _no-client", async () => {
  const files = await filesOf([
    `${HEADER},notes`,
    "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,,ok",
    'Acme,fw-1,Fortinet,FortiOS,7.2.5,,,,"a\rb"',
  ]);
  assert.deepEqual(files.map((f) => f.name).filter((n) => n === "_no-client"), [], files.map((f) => f.name).join(","));
  const acme = files.find((f) => f.client === "Acme");
  assert.ok(acme);
  const codes = ((acme.json as Json).warnings as Json[]).map((w) => w.code).sort();
  assert.deepEqual(codes, ["duplicate_repeat", "row_spans_lines"]);
});

Deno.test("U4.7 r1 C-S5 (+): warnings are listed in the file of the client whose row they name", async () => {
  const files = await filesOf([
    HEADER,
    "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,",
    "ACME,fw-2,Fortinet,FortiOS,7.2.5,,,", // line 3: spelling merged (Acme file)
    "Beta,fw-3,Fortinet,FortiOS,7.2.5,,maybe,", // line 4: internet_facing_invalid (Beta file)
  ]);
  const warn = (client: string) => {
    const f = files.find((x) => x.client === client);
    assert.ok(f, client);
    return ((f.json as Json).warnings as Json[]).map((w) => [w.line, w.code]);
  };
  assert.deepEqual(warn("Acme"), [[3, "client_spelling_merged"]]);
  assert.deepEqual(warn("Beta"), [[4, "internet_facing_invalid"]]);
  for (const f of files) for (const w of (f.json as Json).warnings) assert.equal(typeof w.message, "string");
});

Deno.test("U4.7 r1 C-S2 (+): the file header comes from the index the run matched with, even if a state step rewrote index.json", async () => {
  const seqBefore = readLocalIndex(await checkStore())?.seq as number;
  const p = await prepared(HAPPY_ROWS);
  try {
    const disk = diskStore(`${p.dir}/data`);
    const stateWriter = {
      write() {
        const idx = readLocalIndex(disk) as Json;
        disk.write(LOCAL_INDEX, encode({ ...idx, seq: seqBefore + 7 }));
      },
    };
    assert.equal(await quiet(() => run(["--inventory", p.csvPath], p.dirs, { now: fresh, stateWriter })), 0);
    assert.equal(readLocalIndex(disk)?.seq, seqBefore + 7, "the state step did rewrite the index");
    const jsons = walk(`${p.dir}/state/output`).filter((n) => n.endsWith(".json"));
    assert.ok(jsons.length > 0);
    for (const n of jsons) assert.equal(JSON.parse(Deno.readTextFileSync(`${p.dir}/state/output/${n}`)).data.seq, seqBefore, n);
  } finally {
    removeAll(p.dir);
  }
});

/** A temp dir with the check store on disk and the inventory written, for tests that call run() themselves. */
async function prepared(lines: string[]) {
  const dir = await Deno.makeTempDir();
  const disk = diskStore(`${dir}/data`);
  for (const [name, bytes] of (await checkStore()).files) disk.write(name, bytes);
  const csvPath = `${dir}/inventory.csv`;
  await Deno.writeFile(csvPath, csv(lines));
  return { dir, csvPath, dirs: { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` } };
}

/** Runs f with console output swallowed. */
async function quiet<T>(f: () => Promise<T>): Promise<T> {
  const o = console.log;
  const e = console.error;
  console.log = console.error = () => {};
  try {
    return await f();
  } finally {
    console.log = o;
    console.error = e;
  }
}

Deno.test("U4.7 r1 C-S3 K-S2 (+) csv-spec 7: BOM, CRLF, the column order, fix text, space-joined priority reasons", async () => {
  const [f] = await filesOf(HAPPY_ROWS);
  assert.ok(f.csv.startsWith("﻿\""), "UTF-8 BOM first");
  assert.ok(f.csv.endsWith("\r\n"));
  assert.ok(!/[^\r]\n/.test(f.csv), "every line end is CRLF");
  const lines = f.csv.slice(1).split("\r\n").filter((l) => l !== "");
  assert.deepEqual(cellsOf(lines[0]).slice(0, SPEC_COLUMNS.length), SPEC_COLUMNS);
  assert.deepEqual(cellsOf(lines[0]).slice(SPEC_COLUMNS.length), ["coverage_since=2024-01-01", "coverage_plus_kev=true"]);
  const rows = (f.json as Json).rows as Json[];
  let withFix = 0;
  let withReasons = 0;
  for (const [i, row] of rows.entries()) {
    const cells = Object.fromEntries(SPEC_COLUMNS.map((c, k) => [c, cellsOf(lines[i + 1])[k]]));
    assert.equal(cells.schema_version, "1.1");
    assert.equal(cells.line, String(row.line));
    assert.equal(cells.cve, row.cve ?? "");
    assert.equal(cells.fix, row.fix_text);
    assert.equal(cells.priority_reasons, row.priority_reasons.join(" "));
    assert.equal(cells.priority, row.priority);
    assert.equal(cells.data_seq, String((f.json as Json).data.seq));
    if (cells.fix !== "") withFix++;
    if (cells.priority_reasons.includes(" ")) withReasons++;
  }
  assert.equal(lines.length, rows.length + (f.json as Json).input_rows.length + 1);
  assert.ok(withFix > 0, "a row with a fix hint");
  assert.ok(withReasons > 0, "a row with several priority reasons");
});

Deno.test("U4.7 r1 C-S4 K-S1 K-N8 (-): two clients with one file name stop the run; nothing is merged", async () => {
  for (const [a, b] of [["acme ^]?&!", "acme &<+;!"], ["漢漢辰", "中酉庚語"]]) {
    assert.equal(await clientFileName(a), await clientFileName(b), `precondition: ${a} / ${b}`);
    const rows = [HEADER, `"${a}",fw-1,Fortinet,FortiOS,7.2.5,,,`, `"${b}",fw-2,Fortinet,FortiOS,7.2.5,,,`];
    await assert.rejects(async () => await filesOf(rows), /same output file name/);
    const r = await command(rows);
    try {
      assert.equal(r.code, 1);
      assert.ok(r.err.includes("Rename one of them"), r.err);
      for (const n of [a, b]) assert.ok(!r.err.includes(n), "no client name in the message");
    } finally {
      removeAll(r.dir);
    }
  }
});

Deno.test("U4.7 r1 C-S6 (+): out-of-scope input rows carry catalog_reason in JSON and after the reason in the CSV", async () => {
  const store = await checkStore({
    catalog: (c) => {
      for (const o of c.vendors.find((v: Json) => v.slug === "fortinet").out_of_scope) o.reason = "endpoint app only";
    },
  });
  const r = await result([HEADER, "Acme,x-04,Fortinet,FortiClientWindows,7.0.1,,,"], store);
  const [f] = await buildClientFiles(r, await header());
  const x = (f.json as Json).input_rows[0] as Json;
  assert.equal(x.verdict, "out_of_scope");
  assert.equal(x.catalog_reason, "endpoint app only");
  assert.equal(x.issue_url, undefined, "only vendor_product_unknown rows carry the issue link");
  const cells = cellsOf(f.csv.slice(1).split("\r\n")[1]);
  assert.ok(cells[SPEC_COLUMNS.indexOf("reason")].endsWith(": endpoint app only"), cells.join("|"));
});

Deno.test("U4.7 r1 K-S3 (+): an ambiguous product is an input row (no issue link); rows carry fix_text and priority_label", async () => {
  const store = await checkStore({
    catalog: (c) => {
      const f = c.vendors.find((v: Json) => v.slug === "fortinet");
      f.products.find((p: Json) => p.slug === "fortios").aliases.push({ source: "cna", vendor: "Fortinet", product: "FortiMail" });
    },
  });
  const r = await result([HEADER, "Acme,amb-1,Fortinet,FortiMail,7.4.2,,,", "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,"], store);
  const [f] = await buildClientFiles(r, await header());
  const j = f.json as Json;
  const amb = j.input_rows.find((x: Json) => x.code === "vendor_product_ambiguous");
  assert.ok(amb, JSON.stringify(j.input_rows));
  assert.equal(amb.verdict, "unverified");
  assert.equal(amb.issue_url, undefined);
  assert.ok(!j.devices.some((d: Json) => d.device === "amb-1"));
  const row = j.rows.find((x: Json) => x.cve !== null);
  assert.match(row.fix_text, /^listed up to 7\.2\.14; /);
  assert.equal(typeof row.priority_label, "string");
  assert.ok(row.priority_label.length > 0);
});

Deno.test("U4.7 r1 C-N3 K-S5 (-): a literal backslash text and a real invisible character never give one CSV cell", () => {
  assert.equal(csvCell("a\\b"), '"a\\\\b"');
  assert.notEqual(csvCell("fw‮1"), csvCell("fw\\u202e1"));
  const hidden = ["⁠", "­", "᠎", "️", "ㅤ", "\u{e0041}", "⁧", "⁨", "⁩", "⁪", "͏", "ﾠ"];
  for (const ch of hidden) {
    const cell = csvCell(`a${ch}b`);
    assert.ok(!cell.includes(ch), `U+${ch.codePointAt(0)?.toString(16)} is raw in ${cell}`);
    assert.ok(cell.includes("\\u"), cell);
    assert.ok(!termSafe(`a${ch}b`).includes(ch), `termSafe U+${ch.codePointAt(0)?.toString(16)}`);
  }
});

Deno.test("U4.7 r1 C-N4 (+): a file name folds compatibility forms and drops accents", async () => {
  assert.match(await clientFileName("Ａｃｍｅ"), /^acme-[0-9a-f]{8}$/);
  assert.match(await clientFileName("Café"), /^cafe-[0-9a-f]{8}$/);
});

Deno.test("U4.7 r1 C-N4 K-N3 C-N5 (-): headerFrom clamps a negative age and throws on a missing guard field", async () => {
  const idx = readLocalIndex(await checkStore()) as Json;
  assert.equal(headerFrom(idx as never, new Date(Date.parse(idx.status.last_ingest_at) - 3_600_000)).data.age_minutes, 0);
  const bad: Array<(i: Json) => void> = [
    (i) => delete i.coverage,
    (i) => (i.coverage = []),
    (i) => (i.coverage = { ...i.coverage, since: 5 }),
    (i) => (i.coverage = { ...i.coverage, plus_kev: "yes" }),
    (i) => delete i.attribution,
    (i) => delete i.generated_at,
    (i) => (i.generated_at = 7),
  ];
  for (const [n, mutate] of bad.entries()) {
    const copy = structuredClone(idx);
    mutate(copy);
    assert.throws(() => headerFrom(copy as never, fresh()), `case ${n}`);
  }
});

Deno.test("U4.7 r1 C-N4 K-N7 (-) usage: a repeated --inventory, or --inventory followed by a flag, is a usage error", async () => {
  const twice = await command(HAPPY_ROWS, ["--inventory", "other.csv"]);
  try {
    assert.equal(twice.code, 1);
    assert.match(twice.err, /check: usage:/);
    assert.ok(!twice.after.some((p) => p.startsWith("state/")));
  } finally {
    removeAll(twice.dir);
  }
  const dir = await Deno.makeTempDir();
  const e = console.error;
  let err = "";
  console.error = (...a: unknown[]) => {
    err += `${a.join(" ")}\n`;
  };
  try {
    assert.equal(await run(["--inventory", "--strict"], { data: `${dir}/data`, state: `${dir}/state`, config: `${dir}/config` }, { now: fresh }), 1);
  } finally {
    console.error = e;
    removeAll(dir);
  }
  assert.match(err, /check: usage:/);
});

Deno.test("U4.7 r1 C-N4 (+) usage: --strict may come before --inventory", async () => {
  const p = await prepared(HAPPY_ROWS);
  try {
    assert.equal(await quiet(() => run(["--strict", "--inventory", p.csvPath], p.dirs, { now: fresh })), 2);
  } finally {
    removeAll(p.dir);
  }
});

Deno.test("U4.7 r2 C-S1 K-S1 (-) a local index.json that cannot be read refuses with 'run sync' (exit 1), it does not throw", async () => {
  for (const bad of ["{not json", '{"seq": 1}', '{"seq":"x"}']) {
    const p = await prepared(HAPPY_ROWS);
    const e = console.error;
    let err = "";
    console.error = (...a: unknown[]) => {
      err += `${a.join(" ")}\n`;
    };
    try {
      diskStore(p.dirs.data).write(LOCAL_INDEX, new TextEncoder().encode(bad));
      assert.equal(await run(["--inventory", p.csvPath], p.dirs, { now: fresh }), 1, bad);
    } finally {
      console.error = e;
      removeAll(p.dir);
    }
    assert.match(err, /sync/, bad);
  }
});

Deno.test("U4.7 r2 K-S2 (+) --strict exits 2 for an unverified row or device even when no CVE item is unverified", async () => {
  const r = await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,", "Acme,bad-02,Nope,Nothing,1.0.0,,,"]);
  assert.ok(!r.devices.some((d) => d.items.some((i) => i.verdict === "unverified")), "no unverified CVE item");
  assert.equal(exitCodeOf(r, true), 2);
  assert.equal(exitCodeOf(r, false), 0);
  const short = await result([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,", "only,three,cells"]);
  assert.ok(!short.devices.some((d) => d.items.some((i) => i.verdict === "unverified")));
  assert.equal(exitCodeOf(short, true), 2);
});

Deno.test("U4.7 r2 C-N2 (-) a row whose client cell has a line break is filed in _no-client, not under its own name", async () => {
  const files = await filesOf([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,", '"Ac\nme",fw-2,Fortinet,FortiOS,7.2.5,,,']);
  const names = files.map((f) => f.name);
  assert.ok(names.includes("_no-client"), names.join(","));
  assert.equal(names.length, 2, names.join(","));
});

Deno.test("U4.7 r2 C-N3 (-) a lone surrogate is written as \\uXXXX in CSV cells and printed text", () => {
  assert.ok(!csvCell("a\ud800b").includes("\ud800"));
  assert.ok(csvCell("a\ud800b").includes("\\ud800"));
  assert.notEqual(csvCell("a\ud800b"), csvCell("a\udc00b"));
  assert.equal(termSafe("x\udc00y"), "x\\udc00y");
  assert.equal(termSafe("😀"), "😀", "a valid pair stays");
});

Deno.test("U4.7 r3 C-S1 C-N3 (-) signals that fail their hash: exit 0, every priority unknown, and the summary says so", async () => {
  const bad = await checkStore({ signalsBytes: encode({}) });
  const r = await command(HAPPY_ROWS, [], bad);
  try {
    assert.equal(r.code, 0);
    assert.match(r.out, /signals/i, "the summary names the missing signals");
    assert.match(r.out, /unknown \(signals unavailable\)/);
    const good = await command(HAPPY_ROWS);
    try {
      assert.doesNotMatch(good.out, /signals unavailable/i, "no such line when the signals are there");
    } finally {
      removeAll(good.dir);
    }
  } finally {
    removeAll(r.dir);
  }
});

Deno.test("U4.7 r3 C-N1 (-) an output file that cannot be written still prints the row messages and the run summary", async () => {
  const failing = {
    async write(): Promise<void> {
      throw new OutputWriteError("the output files could not be written");
    },
  };
  // Row 2 gets a verdict, so only the write failure can make the code 1 (r4 K-N3).
  const r = await command([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,", "Acme,bad-02,Nope,Nothing,1.0.0,,,"], [], undefined, { outputWriter: failing });
  try {
    assert.equal(r.code, 1);
    assert.match(r.out, /Rows read: 2/, "the summary is printed");
    assert.match(r.err, /Line 3/, "the row message is printed");
    assert.match(r.err, /could not be completed/);
    // r13 K-S1: a write failure may leave some files written, so it must not claim the folder is unchanged.
    assert.doesNotMatch(r.err, /The output files were not changed/);
    assert.match(r.err, /Some output files may be missing or from an earlier run\./);
  } finally {
    removeAll(r.dir);
  }
});

Deno.test("U4.7 r3 K-S2 (-) a whole run with the file writer, summary and issue link makes no fetch", async () => {
  const { value, calls } = await withNoFetch(() => command([...HAPPY_ROWS, "Acme,bad-02,Nope,Nothing,1.0.0,,,"]));
  try {
    assert.equal(calls, 0);
    assert.ok(value.after.length > value.before.length, "the files were written");
    assert.ok(value.out.includes(ISSUE_URL), "the issue link is printed, not fetched");
  } finally {
    removeAll(value.dir);
  }
});

// ---------------------------------------------------------------------------------------------
// 10. Review r5 (#190): the schema declares every field written; CSV data columns; failed-row cells; stale data

/** Every key written at each level must be a declared property, and the always-written ones required. */
Deno.test("U4.7 r5 C-S1..S13 K-S1..S13 (+) schema: every field the output writes is declared in the schema", async () => {
  const store = await checkStore({
    catalog: (c) => {
      for (const o of c.vendors.find((v: Json) => v.slug === "fortinet").out_of_scope) o.reason = "endpoint app only";
    },
  });
  const r = await result(
    [
      HEADER,
      ...HAPPY_ROWS.slice(1),
      "Acme,bad-01,Fortinet,FortiOS,,,,",
      "Acme,bad-02,Nope,Nothing,1.0.0,,,",
      "Acme,x-04,Fortinet,FortiClientWindows,7.0.1,,,",
      "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,yes,high", // a repeat: duplicate_repeat warning
      "Gamma,nas-01,QNAP,QTS,5.1.0,,,",
    ],
    store,
  );
  const files = await buildClientFiles(r, await header());
  const top = schema as unknown as SchemaNode;
  const topProps = top.properties as Record<string, SchemaNode>;
  const declared =(node: SchemaNode) => {
    const props = { ...(node.properties ?? {}) };
    for (const a of node.allOf ?? []) Object.assign(props, defs[a.$ref.replace("#/definitions/", "")]?.properties ?? {});
    return props;
  };
  const seen = new Map<string, Set<string>>();
  const always = new Map<string, Set<string>>(); // keys present in every object written at a level
  const nodes = new Map<string, SchemaNode>();
  const check = (obj: Json, node: SchemaNode, where: string) => {
    const props = declared(node);
    nodes.set(where, node);
    for (const k of Object.keys(obj)) {
      assert.ok(Object.hasOwn(props, k), `${where}: the output writes ${k} but the schema does not declare it`);
      if (!seen.has(where)) seen.set(where, new Set());
      seen.get(where)?.add(k);
    }
    const prev = always.get(where);
    always.set(where, new Set(Object.keys(obj).filter((k) => prev === undefined || prev.has(k))));
  };
  for (const f of files) {
    const j = f.json as Json;
    check(j, top, "file");
    check(j.data, topProps.data, "data");
    for (const [list, node] of [["devices", topProps.devices.items as SchemaNode], ["rows", topProps.rows.items as SchemaNode], ["input_rows", topProps.input_rows.items as SchemaNode], ["warnings", topProps.warnings?.items ?? {}]] as const) {
      for (const x of (j[list] ?? []) as Json[]) check(x, node, list);
    }
  }
  // r6: a key the output writes in every object at a level is required by the schema.
  // U4.14: keys new in 1.1 stay optional (every frozen 1.0 sample must validate against the
  // newest 1.x schema, D-47), so they are exempt here; they must be new (absent from 1.0) and are
  // declared in 1.1 by the walk above.
  const NEW_IN_1_1: Record<string, string[]> = { rows: ["condition", "upgrade_url"] };
  const rows10 = ((schema10 as Json).properties.rows.items as SchemaNode).properties ?? {};
  for (const k of NEW_IN_1_1.rows) assert.ok(!Object.hasOwn(rows10, k), `rows.${k} is already in 1.0, so it cannot be exempt`);
  for (const [where, keys] of always) {
    const req = requiredOf(nodes.get(where) as SchemaNode);
    for (const k of keys) {
      if (NEW_IN_1_1[where]?.includes(k)) continue;
      assert.ok(req.includes(k), `${where}: the output always writes ${k} but the schema does not require it`);
    }
  }
  for (const k of NEW_IN_1_1.rows) assert.ok(seen.get("rows")?.has(k), `the sample wrote rows.${k}`);
  assert.ok(always.get("rows")?.has("line") && always.get("devices")?.has("status") && always.get("input_rows")?.has("model"), "the check saw the levels it claims");
  for (const k of ["catalog_reason", "issue_url"]) assert.ok(seen.get("input_rows")?.has(k), `the sample wrote input_rows.${k}`);
  assert.ok(seen.get("warnings")?.has("code"), "the sample wrote a warning");
  for (const f of files) assertSchema(f.json);
});

/** Walks a value against its schema node: every key of every nested object (counts, fix, coverage, data, rows) must be declared. */
function assertDeclaredDeep(v: unknown, node: SchemaNode, where: string) {
  const n: SchemaNode = node.$ref ? { ...(defs[node.$ref.replace("#/definitions/", "")] ?? {}), ...node } : node;
  if (Array.isArray(v)) {
    if (n.items) for (const [i, x] of v.entries()) assertDeclaredDeep(x, n.items, `${where}[${i}]`);
    return;
  }
  if (v === null || typeof v !== "object") return;
  const props = { ...(n.properties ?? {}) };
  for (const a of n.allOf ?? []) Object.assign(props, defs[a.$ref.replace("#/definitions/", "")]?.properties ?? {});
  if (Object.keys(props).length === 0) return;
  for (const [k, x] of Object.entries(v as Json)) {
    assert.ok(Object.hasOwn(props, k), `${where}: the output writes ${k} but the schema does not declare it`);
    assertDeclaredDeep(x, props[k], `${where}.${k}`);
  }
}

Deno.test("U4.7 r16 K-S1 C-N2 (-) schema: a run with history change rows writes only declared fields, at every nested level", async () => {
  for (const mode of ["withdrawn", "moved"] as const) {
    const h = await historyRuns();
    try {
      await h.check(T_RUN1);
      if (mode === "withdrawn") {
        await rewriteVendor(h.disk, "fortinet", (f) => {
          const c = f.cves.find((x: Json) => x.id === CVE_A);
          c.state = "withdrawn";
          delete c.entries;
        });
      } else {
        await Deno.writeFile(`${h.dir}/inventory.csv`, csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.6.1,60F,,", "Acme,fw-edge-02,Fortinet,FortiOS,7.2,,,"]));
      }
      const r = await h.check(T_RUN2);
      const change = r.json.rows.find((x: Json) => x.line === 2 && x.cve === CVE_A);
      assert.ok(change && (change.change === "withdrawn" || change.change === "verdict_changed"), `${mode}: a change row was written`);
      assertSchema(r.json);
      assertDeclaredDeep(r.json, schema as unknown as SchemaNode, `file(${mode})`);
    } finally {
      removeAll(h.dir);
    }
  }
});

Deno.test("U4.7 r16 C-N1 (-) client spellings that differ only by case and have no valid row are merged to the first spelling in input_rows", async () => {
  const res = await result([HEADER, "Zed,a,Fortinet,FortiOS,,,,", "ZED,b,Fortinet,FortiOS,,,,"]);
  const files = await buildClientFiles(res, await header());
  const zed = files.filter((f) => f.client !== null && f.client.toLowerCase() === "zed");
  assert.equal(zed.length, 1, "one file for the client");
  const rows = (zed[0].json as Json).input_rows as Json[];
  assert.deepEqual(rows.map((x) => x.client), ["Zed", "Zed"]);
  assert.equal(zed[0].client, "Zed");
});

Deno.test("U4.7 r17 C-N1 (-) a failed row the parser never keyed keeps its typed client spelling, so no merge goes unwarned", async () => {
  const res = await result([HEADER, "Zed,,Fortinet,FortiOS,7.2.5,,,", "ZED,fw,Fortinet,FortiOS,7.2.5,,,"]);
  assert.equal(res.warnings.filter((w) => w.code === "client_spelling_merged").length, 0);
  const files = await buildClientFiles(res, await header());
  const zed = files.filter((f) => f.client !== null && f.client.toLowerCase() === "zed");
  assert.equal(zed.length, 1, "one file for the client");
  const rows = (zed[0].json as Json).input_rows as Json[];
  assert.deepEqual(rows.map((x) => x.client), ["Zed"]);
});

Deno.test("U4.7 r18 C-S1 (-) the file's client takes the canonical spelling when its first line is an unkeyed failed row", async () => {
  const res = await result([HEADER, "ACME,,Fortinet,FortiOS,7.2.5,,,", "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,yes,high"]);
  const files = await buildClientFiles(res, await header());
  const f = files.filter((x) => x.client !== null && x.client.toLowerCase() === "acme");
  assert.equal(f.length, 1, "one file for the client");
  assert.equal(f[0].client, "Acme");
  assert.equal((f[0].json as Json).client, "Acme");
});

Deno.test("U4.7 r19 C-S1/C-N1 (-) output keys a failed row like the parser: the client spelling a merge warning names is the one in the file", async () => {
  const long = "d".repeat(500);
  const cases: { name: string; row: string; keyed: boolean }[] = [
    { name: "blank device", row: 'ACME,,Fortinet,FortiOS,7.2.5,,,', keyed: false },
    { name: "device with a line break", row: 'ACME,"fw\nx",Fortinet,FortiOS,7.2.5,,,', keyed: true },
    { name: "over-long device", row: `ACME,${long},Fortinet,FortiOS,7.2.5,,,`, keyed: false },
  ];
  for (const c of cases) {
    const res = await result([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,60F,yes,high", c.row]);
    const merged = res.warnings.filter((w) => w.code === "client_spelling_merged").length;
    assert.equal(merged > 0, c.keyed, `${c.name}: the parser warns only when it keyed the row`);
    const files = await buildClientFiles(res, await header());
    const f = files.filter((x) => x.client !== null && x.client.toLowerCase() === "acme");
    assert.equal(f.length, 1, `${c.name}: one file`);
    const rows = (f[0].json as Json).input_rows as Json[];
    const shown = rows.filter((x) => x.line === 3).map((x) => x.client);
    assert.deepEqual(shown, [c.keyed ? "Acme" : "ACME"], `${c.name}: spelling matches the warning`);
  }
});

Deno.test("U4.7 r5 K-S14 (+) CSV: each data column carries its own value, and data_as_of is the last ingest, not the index time", async () => {
  const res = await result(HAPPY_ROWS);
  const hdr = await header();
  const h = { ...hdr, data: { ...hdr.data, generated_at: "2020-01-01T00:00:00.000Z", last_ingest_at: "2020-02-02T02:02:02.000Z" } };
  const first = res.devices.find((d) => d.line === 2)?.items.find((i) => i.verdict === "affected");
  assert.ok(first);
  first.note = "a note";
  const history = {
    rows: [],
    get: (line: number, cve: string | null) =>
      line === 2 && cve === first.cve
        ? { line, cve, verdict: "affected", change: "new", first_seen: "2026-11-30", acknowledged_at: "2026-12-01T00:00:00Z", note: "ack text", withdrawn_at: null }
        : undefined,
  };
  const files = await buildClientFiles(res, h, history);
  const f = files.find((x) => x.client === "Acme");
  assert.ok(f);
  const lines = f.csv.slice(1).split("\r\n").filter((l) => l !== "");
  const row = (n: number) => Object.fromEntries(SPEC_COLUMNS.map((c, k) => [c, cellsOf(lines[n])[k]]));
  const c = row(1);
  assert.equal(c.line, "2");
  assert.deepEqual(
    [c.client, c.device, c.vendor, c.product, c.version, c.model, c.cve, c.verdict, c.note],
    ["Acme", "fw-edge-01", "Fortinet", "FortiOS", "7.2.5", "60F", first.cve, "affected", "a note"],
  );
  assert.equal(c.generated_at, hdr.generated_at);
  assert.equal(c.data_as_of, "2020-02-02T02:02:02.000Z");
  assert.equal(c.data_seq, String(hdr.data.seq));
  assert.deepEqual([c.change, c.first_seen, c.acknowledged_at, c.ack_note], ["new", "2026-11-30", "2026-12-01T00:00:00Z", "ack text"]);
  const other = row(2);
  assert.equal(other.first_seen, hdr.generated_at.slice(0, 10));
  assert.equal(other.change, "");
});

Deno.test("U4.7 r5 K-N1 (+) a failed row's input_row has trimmed cells and null for a blank one, as devices do", async () => {
  const [f] = await filesOf([HEADER, "Acme, bad-01 ,Fortinet,FortiOS,,,,"]);
  const [x] = (f.json as Json).input_rows as Json[];
  assert.equal(x.code, "required_blank");
  assert.equal(x.device, "bad-01");
  assert.equal(x.model, null);
});

Deno.test("U4.7 r5 K-N2 (-) command: stale synced data exits 1 for check", async () => {
  const r = await command(HAPPY_ROWS, [], undefined, { now: stale });
  try {
    assert.equal(r.code, 1);
    assert.ok((r.out + r.err).includes("edge-watchlist sync"), r.out + r.err);
  } finally {
    removeAll(r.dir);
  }
});

// ---------------------------------------------------------------------------------------------
// 10. Review r7 (#190)

Deno.test("U4.7 r7 K-S1 (+) CSV: an input row has blank note, fix, priority, priority_reasons, change, first_seen and acknowledged_at", async () => {
  const [f] = await filesOf([HEADER, "Acme,bad-02,Nope,Nothing,1.0.0,,,"]);
  const lines = f.csv.slice(1).split("\r\n").filter((l) => l !== "");
  assert.equal(lines.length, 2);
  const c = Object.fromEntries(SPEC_COLUMNS.map((col, k) => [col, cellsOf(lines[1])[k]]));
  assert.equal(c.verdict, "unverified");
  for (const col of ["note", "fix", "priority", "priority_reasons", "change", "first_seen", "acknowledged_at", "ack_note"]) assert.equal(c[col], "", col);
});

Deno.test("U4.7 r7 K-S2 C-S2 exit: a device whose CVE items are all unverified has a verdict: 0, and 2 with --strict", async () => {
  const r = await result([HEADER, "Acme,mail-02,Fortinet,FortiMail,7.4.abc,,yes,low"]);
  const d = r.devices[0];
  assert.equal(d.status, "checked");
  assert.ok(d.items.length > 0 && d.items.every((i) => i.verdict === "unverified"), JSON.stringify(d.items.map((i) => i.verdict)));
  assert.equal(exitCodeOf(r, false), 0);
  assert.equal(exitCodeOf(r, true), 2);
});

Deno.test("U4.7 r7 C-N1 (+): a failed row's client takes the spelling of the merged client's devices", async () => {
  const files = await filesOf([HEADER, "Acme,fw-1,Fortinet,FortiOS,7.2.5,,,", "ACME, bad-01 ,Fortinet,FortiOS,,,,"]);
  assert.equal(files.length, 1);
  const j = files[0].json as Json;
  assert.equal(j.client, "Acme");
  assert.deepEqual((j.input_rows as Json[]).map((x) => x.client), ["Acme"]);
  assert.deepEqual((j.devices as Json[]).map((x) => x.client), ["Acme"]);
});

Deno.test("U4.7 r8 K-S1 (-) a failed row's cell that swallowed another row's text through a line break never reaches the client's files", async () => {
  const swallowed = 'Acme,fw1,Fortinet,FortiOS,7.2.5,"60F\nBeta,secret-dev,Cisco,ASA,9.1",yes,low';
  const files = await filesOf([HEADER, "Acme,fw-0,Fortinet,FortiOS,7.2.5,,,", swallowed]);
  for (const f of files) {
    assert.ok(!f.csv.includes("secret-dev"), `${f.name} csv`);
    assert.ok(!JSON.stringify(f.json).includes("secret-dev"), `${f.name} json`);
  }
});

Deno.test("U4.7 r8 K-S3 (-) every unsafe range of csv-spec 7 is written as \\uXXXX", () => {
  const cps = [0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180d, 0x180f, 0x3164, 0xfe00, 0xfe0f, 0xffa0, 0xfff9, 0xfffa, 0xfffb, 0xe0000, 0xe0041, 0xe007f, 0xe0100, 0xe01ef, 0x00ad, 0x034f, 0x2060, 0x206f];
  for (const cp of cps) {
    const ch = String.fromCodePoint(cp);
    assert.ok(!csvCell(`a${ch}b`).includes(ch), `U+${cp.toString(16)} raw in CSV`);
    assert.ok(!termSafe(`a${ch}b`).includes(ch), `U+${cp.toString(16)} raw in terminal text`);
  }
});
