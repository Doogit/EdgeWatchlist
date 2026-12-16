// U4.6: local history (D-35, D-56, ARCHITECTURE 4.3 and 7.2). Written before the code from D-56 and
// ARCHITECTURE 4.3: one JSON file per client in the state folder, named by a slug of the client name with
// a collision check; written atomically (temp file in the same folder, fsync, rename) with one `.bak` of
// the previous good file; files 0600 and folders 0700 on Unix, a warning (never a failure) when looser;
// a withdrawn CVE moves to withdrawn and is never deleted. A corrupt file is never replaced by an empty
// history: the run falls back to `.bak` with a warning, or fails loudly (rule 2).
//
// Module API pinned here (src/state.ts):
//   fileStateWriter({ dir, now, store?, warn? }) -> StateWriter (src/check.ts); write(result) returns
//     { history: HistoryView, commit }, and nothing is written to disk before commit().
//   HistoryView = { rows: HistoryRow[]; get(line, cve) }    (cve null = the device-level row)
//   HistoryRow  = { line, cve, verdict, change, first_seen, acknowledged_at, note, withdrawn_at }
//   writeFileAtomic(path, bytes, ops?: { rename? }) ; slugOf(client) ; StateError ; STATE_SCHEMA_VERSION
import { strict as assert } from "node:assert";
import type { CheckDevice, CheckItem, CheckResult } from "../src/check.ts";
import { runCheck } from "../src/check.ts";
import { run as ackCommand } from "../src/commands/ack.ts";
import { run as checkCommand } from "../src/commands/check.ts";
import type { ValidRow } from "../src/csv.ts";
import { deviceEol } from "../src/eol.ts";
import { fileStateWriter, type HistoryView, loadClient, STATE_SCHEMA_VERSION, StateError, slugOf, writeFileAtomic } from "../src/state.ts";
import { diskStore, LOCAL_INDEX } from "../src/sync.ts";
import { checkStore, csv, fresh, HEADER, putVendorBytes, rewriteVendor, vendorItem } from "./check-fixtures.ts";
import { decode, encode, entryFor, type Json } from "./sync-fixtures.ts";

const isWindows = Deno.build.os === "windows";
const T1 = new Date("2026-12-01T10:00:00.000Z");
const T2 = new Date("2026-12-02T10:00:00.000Z");
const T3 = new Date("2026-12-03T10:00:00.000Z");
const NAMES = ["Zebra Clinic", "secret-fw-77"];

// Any string: the clearing tests also feed `unknown` and a level the CLI does not know.
type Level = string;

function item(cve: string, verdict: CheckItem["verdict"], level: Level | null = verdict === "affected" ? "act" : verdict === "unverified" ? "check" : null, updated_at: string | null = null): CheckItem {
  return {
    cve,
    verdict,
    reason: "r",
    note: null,
    code: null,
    fix: null,
    updated_at,
    priority: level === null ? null : ({ level } as unknown as CheckItem["priority"]),
  };
}

function row(line: number, client: string, device: string): ValidRow {
  return { line, client, device, vendor: "Fortinet", product: "FortiOS", version: "7.2.5" };
}

function dev(line: number, client: string, device: string, items: CheckItem[], status: CheckDevice["status"] = "checked", code: string | null = null): CheckDevice {
  return {
    line,
    row: row(line, client, device),
    status,
    code,
    reason: code,
    failed: null,
    catalogReason: null,
    catalogVendor: null,
    catalogProduct: null,
    eol: deviceEol(null, null, null, null, "2026-01-01", 0),
    items,
    counts: { affected: 0, unverified: 0, not_affected: 0, not_listed: 0 },
  };
}

function result(devices: CheckDevice[], withdrawn: string[] = []): CheckResult {
  return { devices, counts: { affected: 0, unverified: 0, not_affected: 0, not_listed: 0 }, signalsAvailable: true, withdrawn, warnings: [], criticalityNumbersUsed: false };
}

type Step = { history: HistoryView; commit: () => Promise<void> };

async function step(dir: string, r: CheckResult, at: Date, opts: { warn?: string[]; store?: Parameters<typeof fileStateWriter>[0]["store"] } = {}): Promise<Step> {
  const w = fileStateWriter({ dir, now: () => at, store: opts.store, warn: (m) => opts.warn?.push(m) });
  return (await w.write(r)) as unknown as Step;
}

async function runOnce(dir: string, r: CheckResult, at: Date, opts: { warn?: string[]; store?: Parameters<typeof fileStateWriter>[0]["store"] } = {}): Promise<HistoryView> {
  const s = await step(dir, r, at, opts);
  await s.commit();
  return s.history;
}

const readJson = (path: string): Json => JSON.parse(Deno.readTextFileSync(path));
const names = (dir: string): string[] => [...Deno.readDirSync(dir)].map((e) => e.name).sort();

/** Removes the files in `dir` and then `dir` itself, one level deep (no recursive delete). */
function cleanup(dir: string): void {
  for (const e of Deno.readDirSync(dir)) {
    if (e.isDirectory) cleanup(`${dir}/${e.name}`);
    else Deno.removeSync(`${dir}/${e.name}`);
  }
  Deno.removeSync(dir);
}

async function withDir(body: (dir: string) => Promise<void>): Promise<void> {
  const root = await Deno.makeTempDir();
  try {
    await body(`${root}/state`);
  } finally {
    cleanup(root);
  }
}

const ACME_1 = () => result([dev(2, "Acme", "fw-01", [item("CVE-2025-0001", "affected"), item("CVE-2025-0002", "unverified"), item("CVE-2025-0003", "not_affected")])]);

// ---------------------------------------------------------------------------------------------
// 1. Rows, first_seen and change values

Deno.test("U4.6 (+): a first run gives `new` rows for affected and unverified items, first_seen now, nothing acknowledged", async () => {
  await withDir(async (dir) => {
    const h = await runOnce(dir, ACME_1(), T1);
    const a = h.get(2, "CVE-2025-0001");
    const u = h.get(2, "CVE-2025-0002");
    assert.ok(a && u);
    assert.deepEqual([a.change, a.first_seen, a.acknowledged_at, a.verdict], ["new", T1.toISOString(), null, "affected"]);
    assert.deepEqual([u.change, u.verdict], ["new", "unverified"]);
    assert.equal(h.get(2, "CVE-2025-0003"), undefined, "a not_affected item with no history is no row");
    assert.equal(h.rows.length, 2);
  });
});

Deno.test("U4.6 (+): nothing is written before commit; commit writes one file per client with schema_version and the real client name", async () => {
  await withDir(async (dir) => {
    const s = await step(dir, ACME_1(), T1);
    let exists = true;
    try {
      Deno.statSync(dir);
    } catch {
      exists = false;
    }
    assert.ok(!exists || names(dir).length === 0, "state written before commit");
    await s.commit();
    assert.deepEqual(names(dir), ["acme.json"]);
    const f = readJson(`${dir}/acme.json`);
    assert.equal(f.schema_version, STATE_SCHEMA_VERSION);
    assert.equal(STATE_SCHEMA_VERSION, "1.0");
    assert.equal(f.client, "Acme");
  });
});

Deno.test("U4.6 (+): a second run with nothing changed gives change null and keeps first_seen", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const h = await runOnce(dir, ACME_1(), T2);
    const a = h.get(2, "CVE-2025-0001");
    assert.ok(a);
    assert.equal(a.change, null);
    assert.equal(a.first_seen, T1.toISOString());
  });
});

Deno.test("U4.6 (+): verdict_changed beats priority_changed beats record_updated", async () => {
  await withDir(async (dir) => {
    const first = result([dev(2, "Acme", "fw-01", [
      item("CVE-2025-0001", "affected", "act", "2026-11-01T00:00:00Z"),
      item("CVE-2025-0002", "affected", "act", "2026-11-01T00:00:00Z"),
      item("CVE-2025-0003", "affected", "act", "2026-11-01T00:00:00Z"),
      item("CVE-2025-0004", "affected", "act", "2026-11-01T00:00:00Z"),
    ])]);
    await runOnce(dir, first, T1);
    const second = result([dev(2, "Acme", "fw-01", [
      item("CVE-2025-0001", "unverified", "check", "2026-12-01T00:00:00Z"), // verdict, priority and record all moved
      item("CVE-2025-0002", "affected", "schedule", "2026-12-01T00:00:00Z"), // priority and record moved
      item("CVE-2025-0003", "affected", "act", "2026-12-01T00:00:00Z"), // record moved
      item("CVE-2025-0004", "affected", "act", null), // updated_at no longer given: not a change
    ])]);
    const h = await runOnce(dir, second, T2);
    assert.deepEqual(
      ["CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003", "CVE-2025-0004"].map((c) => h.get(2, c)?.change),
      ["verdict_changed", "priority_changed", "record_updated", null],
    );
    assert.equal(h.get(2, "CVE-2025-0001")?.first_seen, T1.toISOString());
  });
});

Deno.test("U4.6 (+): an affected item that becomes not_affected is a verdict_changed row; its history is kept", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const h = await runOnce(dir, result([dev(2, "Acme", "fw-01", [item("CVE-2025-0001", "not_affected"), item("CVE-2025-0002", "unverified")])]), T2);
    const a = h.get(2, "CVE-2025-0001");
    assert.ok(a);
    assert.deepEqual([a.verdict, a.change], ["not_affected", "verdict_changed"]);
    // A third run: still not_affected, so no change, and no row is needed any more.
    const h3 = await runOnce(dir, result([dev(2, "Acme", "fw-01", [item("CVE-2025-0001", "not_affected")])]), T3);
    assert.equal(h3.get(2, "CVE-2025-0001")?.change ?? null, null);
    const f = readJson(`${dir}/acme.json`);
    assert.ok(JSON.stringify(f).includes("CVE-2025-0001"), "the entry stays in the file");
  });
});

Deno.test("U4.6 (+): a device-level unverified row (cve null) is new, then unchanged, then new again after it cleared", async () => {
  await withDir(async (dir) => {
    const unv = () => result([dev(3, "Acme", "fw-02", [], "unverified", "unmapped_product")]);
    assert.equal((await runOnce(dir, unv(), T1)).get(3, null)?.change, "new");
    assert.equal((await runOnce(dir, unv(), T2)).get(3, null)?.change, null);
    await runOnce(dir, result([dev(3, "Acme", "fw-02", [])]), T3);
    const h = await runOnce(dir, unv(), new Date("2026-12-04T10:00:00Z"));
    assert.equal(h.get(3, null)?.change, "new");
    assert.equal(h.get(3, null)?.first_seen, T1.toISOString());
  });
});

// ---------------------------------------------------------------------------------------------
// 2. Withdrawn (D-47: never deleted)

Deno.test("U4.6 (+) exit check: a withdrawn CVE moves to withdrawn, keeps its history, and is not marked again", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const h = await runOnce(dir, result([dev(2, "Acme", "fw-01", [item("CVE-2025-0002", "unverified")])], ["CVE-2025-0001"]), T2);
    const w = h.get(2, "CVE-2025-0001");
    assert.ok(w);
    assert.deepEqual([w.change, w.withdrawn_at, w.first_seen, w.verdict], ["withdrawn", T2.toISOString(), T1.toISOString(), "affected"]);
    const h3 = await runOnce(dir, result([dev(2, "Acme", "fw-01", [])], ["CVE-2025-0001"]), T3);
    assert.equal(h3.get(2, "CVE-2025-0001")?.change ?? null, null);
    const text = Deno.readTextFileSync(`${dir}/acme.json`);
    assert.ok(text.includes("CVE-2025-0001"), "a withdrawn entry is never deleted");
    assert.ok(text.includes(`"withdrawn_at":"${T2.toISOString()}"`) || text.includes(`"withdrawn_at": "${T2.toISOString()}"`), "withdrawn_at keeps the first date");
  });
});

Deno.test("U4.6 (+) exit check, through runCheck: a CVE the vendor file publishes as withdrawn moves to withdrawn", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const inv = csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,"]);
    const w1 = fileStateWriter({ dir, now: () => T1, store });
    const r1 = await runCheck({ csv: inv, store, now: fresh, stateWriter: w1 });
    assert.ok(r1.ok);
    await rewriteVendor(store, "fortinet", (f) => {
      f.cves.find((x: Json) => x.id === "CVE-2025-43892").state = "withdrawn";
    });
    let history: HistoryView | undefined;
    const w2 = fileStateWriter({ dir, now: () => T2, store });
    const r2 = await runCheck({ csv: inv, store, now: fresh, stateWriter: w2, outputWriter: {
      write: (_r, h) => {
        history = h as HistoryView;
      },
    } });
    assert.ok(r2.ok);
    assert.equal(history?.get(2, "CVE-2025-43892")?.change, "withdrawn");
  });
});

Deno.test("U4.6 (+) nit: a withdrawn CVE is found in the vendor file even when no device of the vendor was matched this run", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runOnce(dir, result([dev(2, "Acme", "fw-edge-01", [item("CVE-2025-43892", "affected")])]), T1);
    await rewriteVendor(store, "fortinet", (f) => {
      f.cves.find((x: Json) => x.id === "CVE-2025-43892").state = "withdrawn";
    });
    // The device is unverified as a whole this run, so check read no fortinet file and result.withdrawn is empty.
    const h = await runOnce(dir, result([dev(2, "Acme", "fw-edge-01", [], "unverified", "data_out_of_sync")], []), T2, { store });
    assert.equal(h.get(2, "CVE-2025-43892")?.change, "withdrawn");
  });
});

// ---------------------------------------------------------------------------------------------
// 3. Atomic write and the .bak

Deno.test("U4.6 (+) exit check: a write interrupted before the rename leaves the old file valid and no temp file", async () => {
  await withDir(async (dir) => {
    Deno.mkdirSync(dir, { recursive: true });
    const path = `${dir}/x.json`;
    await writeFileAtomic(path, new TextEncoder().encode('{"a":1}'));
    await assert.rejects(writeFileAtomic(path, new TextEncoder().encode('{"a":2}'), { rename: () => { throw new Error("crash"); } }));
    assert.deepEqual(readJson(path), { a: 1 });
    assert.deepEqual(names(dir).filter((n) => n.endsWith(".tmp")), []);
  });
});

Deno.test("U4.6 (+) exit check: a commit interrupted before the rename leaves the state file valid and readable by the next run", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const before = Deno.readTextFileSync(`${dir}/acme.json`);
    const w = fileStateWriter({ dir, now: () => T2, rename: () => { throw new Error("crash"); } });
    const s = (await w.write(result([dev(2, "Acme", "fw-01", [item("CVE-2025-0009", "affected")])]))) as unknown as Step;
    await assert.rejects(s.commit());
    assert.equal(Deno.readTextFileSync(`${dir}/acme.json`), before);
    const h = await runOnce(dir, ACME_1(), T3);
    assert.equal(h.get(2, "CVE-2025-0001")?.first_seen, T1.toISOString());
  });
});

Deno.test("U4.6 (+): a truncated temp file left by a crash is ignored", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    Deno.writeTextFileSync(`${dir}/acme.json.0000.tmp`, '{"schema_ver');
    const warn: string[] = [];
    const h = await runOnce(dir, ACME_1(), T2, { warn });
    assert.equal(h.get(2, "CVE-2025-0001")?.first_seen, T1.toISOString());
    assert.deepEqual(warn, []);
  });
});

Deno.test("U4.6 (+): commit keeps exactly one .bak, holding the previous good file", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const first = Deno.readTextFileSync(`${dir}/acme.json`);
    await runOnce(dir, ACME_1(), T2);
    const second = Deno.readTextFileSync(`${dir}/acme.json`);
    await runOnce(dir, ACME_1(), T3);
    assert.deepEqual(names(dir), ["acme.json", "acme.json.bak"]);
    assert.equal(Deno.readTextFileSync(`${dir}/acme.json.bak`), second);
    assert.notEqual(second, first);
  });
});

Deno.test("U4.6 (-) rule 2: a corrupt state file falls back to .bak with a warning that names no client; the .bak is not overwritten by the corrupt file", async () => {
  await withDir(async (dir) => {
    const r = () => result([dev(4, NAMES[0], NAMES[1], [item("CVE-2025-0001", "affected")])]);
    await runOnce(dir, r(), T1);
    await runOnce(dir, r(), T2);
    const [file] = names(dir).filter((n) => n.endsWith(".json"));
    const bak = Deno.readTextFileSync(`${dir}/${file}.bak`);
    Deno.writeTextFileSync(`${dir}/${file}`, "{ not json");
    const warn: string[] = [];
    const h = await runOnce(dir, r(), T3, { warn });
    assert.equal(h.get(4, "CVE-2025-0001")?.first_seen, T1.toISOString());
    assert.equal(warn.length, 1, warn.join("\n"));
    assert.match(warn[0], /\.bak/);
    assert.match(warn[0], /line 4/);
    for (const n of NAMES) assert.ok(!warn[0].includes(n), `warning names ${n}`);
    assert.equal(Deno.readTextFileSync(`${dir}/${file}.bak`), bak);
    assert.equal(readJson(`${dir}/${file}`).schema_version, "1.0");
  });
});

Deno.test("U4.6 (-) rule 2: a corrupt state file with no usable .bak fails loudly and is left as it is", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    Deno.writeTextFileSync(`${dir}/acme.json`, '{"schema_version":"1.0","client":"Acme"');
    const w = fileStateWriter({ dir, now: () => T2 });
    await assert.rejects(Promise.resolve().then(() => w.write(ACME_1())), (e) => e instanceof StateError && /line 2/.test(e.message));
    assert.equal(Deno.readTextFileSync(`${dir}/acme.json`), '{"schema_version":"1.0","client":"Acme"');
    Deno.writeTextFileSync(`${dir}/acme.json.bak`, "garbage");
    await assert.rejects(Promise.resolve().then(() => w.write(ACME_1())), StateError);
  });
});

Deno.test("U4.6 (-) D-47: a state file from a newer major version is refused, not rewritten", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const f = readJson(`${dir}/acme.json`);
    f.schema_version = "2.0";
    const text = JSON.stringify(f);
    Deno.writeTextFileSync(`${dir}/acme.json`, text);
    const w = fileStateWriter({ dir, now: () => T2 });
    await assert.rejects(Promise.resolve().then(() => w.write(ACME_1())), (e) => e instanceof StateError && /newer/.test(e.message));
    assert.equal(Deno.readTextFileSync(`${dir}/acme.json`), text);
  });
});

Deno.test("U4.6 (+) D-47: unknown fields in the state file are kept when it is rewritten", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const f = readJson(`${dir}/acme.json`);
    f.x_future = { keep: true };
    Deno.writeTextFileSync(`${dir}/acme.json`, JSON.stringify(f));
    await runOnce(dir, ACME_1(), T2);
    assert.deepEqual(readJson(`${dir}/acme.json`).x_future, { keep: true });
  });
});

Deno.test("U4.6 (-): a state file changed by another run between write and commit is not overwritten", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const s = await step(dir, ACME_1(), T2);
    const f = readJson(`${dir}/acme.json`);
    f.updated_at = "2026-12-02T09:00:00.000Z";
    const other = JSON.stringify(f);
    Deno.writeTextFileSync(`${dir}/acme.json`, other);
    await assert.rejects(s.commit(), StateError);
    assert.equal(Deno.readTextFileSync(`${dir}/acme.json`), other);
  });
});

// ---------------------------------------------------------------------------------------------
// 4. File names (D-56: slug with a collision check)

Deno.test("U4.6 (+) D-56: file names are a slug of the client; case spellings share one file; a slug collision gets its own file", async () => {
  await withDir(async (dir) => {
    assert.equal(slugOf("Acme Inc."), "acme-inc");
    assert.equal(slugOf("../../etc/passwd"), "etc-passwd");
    assert.ok(!/^(con|nul|aux|prn|com\d|lpt\d)$/.test(slugOf("CON")), "a Windows device name is not a file name");
    assert.ok(slugOf("Ünïcode Ünïcode Ünïcode Ünïcode Ünïcode Ünïcode Ünïcode").length <= 40);
    assert.match(slugOf("!!!"), /^[a-z0-9-]+$/);
    await runOnce(dir, result([dev(2, "Acme Inc", "fw-01", [item("CVE-2025-0001", "affected")])]), T1);
    await runOnce(dir, result([dev(2, "ACME INC", "fw-01", [item("CVE-2025-0001", "affected")])]), T2);
    await runOnce(dir, result([dev(2, "acme-inc", "fw-01", [item("CVE-2025-0001", "affected")])]), T2);
    const files = names(dir).filter((n) => n.endsWith(".json"));
    assert.deepEqual(files, ["acme-inc-2.json", "acme-inc.json"]);
    assert.equal(readJson(`${dir}/acme-inc.json`).client, "Acme Inc");
    assert.equal(readJson(`${dir}/acme-inc-2.json`).client, "acme-inc");
  });
});

// ---------------------------------------------------------------------------------------------
// 5. Permissions (D-56; Unix only, Windows relies on the profile's ACLs)

Deno.test({
  name: "U4.6 (+) D-56: a new state folder is 0700 and state files 0600",
  ignore: isWindows,
  fn: async () => {
    await withDir(async (dir) => {
      await runOnce(dir, ACME_1(), T1);
      await runOnce(dir, ACME_1(), T2);
      assert.equal((Deno.statSync(dir).mode ?? 0) & 0o777, 0o700);
      assert.equal((Deno.statSync(`${dir}/acme.json`).mode ?? 0) & 0o777, 0o600);
      assert.equal((Deno.statSync(`${dir}/acme.json.bak`).mode ?? 0) & 0o777, 0o600);
    });
  },
});

Deno.test({
  name: "U4.6 (-) D-56 nit: an existing loose state folder or file gives a warning and is not changed",
  ignore: isWindows,
  fn: async () => {
    await withDir(async (dir) => {
      await runOnce(dir, ACME_1(), T1);
      Deno.chmodSync(dir, 0o755);
      Deno.chmodSync(`${dir}/acme.json`, 0o644);
      const warn: string[] = [];
      await runOnce(dir, ACME_1(), T2, { warn });
      assert.equal((Deno.statSync(dir).mode ?? 0) & 0o777, 0o755, "a user's folder is not chmodded");
      assert.ok(warn.some((w) => /755/.test(w)), warn.join("\n"));
      assert.ok(warn.some((w) => /644/.test(w) && /line 2/.test(w)), warn.join("\n"));
      for (const w of warn) assert.ok(!w.toLowerCase().includes("acme"), "a warning names the client");
    });
  },
});

// ---------------------------------------------------------------------------------------------
// 6. The check command writes history

Deno.test("U4.6 (+): the check command writes the client's state file under dirs.state, with no client name in what it prints", async () => {
  const root = await Deno.makeTempDir();
  try {
    const mem = await checkStore();
    const disk = diskStore(`${root}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    const csvPath = `${root}/inventory.csv`;
    await Deno.writeFile(csvPath, csv([HEADER, `${NAMES[0]},${NAMES[1]},Fortinet,FortiOS,7.2.5,,,`]));
    const e = console.error;
    const l = console.log;
    let text = "";
    const capture = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    console.error = capture;
    console.log = capture;
    try {
      const dirs = { data: `${root}/data`, state: `${root}/state`, config: `${root}/config` };
      assert.equal(await checkCommand(["--inventory", csvPath], dirs, { now: fresh }), 0);
      assert.equal(await checkCommand(["--inventory", csvPath], dirs, { now: fresh }), 0);
    } finally {
      console.error = e;
      console.log = l;
    }
    const files = names(`${root}/state`);
    // `output` is U4.7's output folder (ARCHITECTURE 4.3); the history files sit beside it.
    assert.deepEqual(files, ["output", "zebra-clinic.json", "zebra-clinic.json.bak"]);
    const f = readJson(`${root}/state/zebra-clinic.json`);
    assert.equal(f.client, NAMES[0]);
    assert.ok(JSON.stringify(f).includes("CVE-2025-43892"));
    for (const n of NAMES) assert.ok(!text.includes(n), `output names ${n}`);
  } finally {
    cleanup(root);
  }
});

Deno.test("U4.6 (-) csv-spec 10: the check command gives exit 1 (hard failure) and the state error's text when a state file cannot be read", async () => {
  const root = await Deno.makeTempDir();
  try {
    const mem = await checkStore();
    const disk = diskStore(`${root}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    const csvPath = `${root}/inventory.csv`;
    await Deno.writeFile(csvPath, csv([HEADER, `${NAMES[0]},${NAMES[1]},Fortinet,FortiOS,7.2.5,,,`]));
    Deno.mkdirSync(`${root}/state`);
    Deno.writeTextFileSync(`${root}/state/zebra-clinic.json`, "not json");
    const e = console.error;
    const l = console.log;
    let text = "";
    const capture = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    console.error = capture;
    console.log = capture;
    let code: number;
    try {
      code = await checkCommand(["--inventory", csvPath], { data: `${root}/data`, state: `${root}/state`, config: `${root}/config` }, { now: fresh });
    } finally {
      console.error = e;
      console.log = l;
    }
    assert.equal(code, 1);
    assert.match(text, /history/);
    assert.match(text, /line 2/);
    for (const n of NAMES) assert.ok(!text.includes(n), `output names ${n}`);
    assert.equal(Deno.readTextFileSync(`${root}/state/zebra-clinic.json`), "not json");
  } finally {
    cleanup(root);
  }
});

Deno.test("U4.6 (-) csv-spec 10: the check command gives exit 1 when the history cannot be saved (changed by another run)", async () => {
  const root = await Deno.makeTempDir();
  try {
    const mem = await checkStore();
    const disk = diskStore(`${root}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    const csvPath = `${root}/inventory.csv`;
    await Deno.writeFile(csvPath, csv([HEADER, `${NAMES[0]},${NAMES[1]},Fortinet,FortiOS,7.2.5,,,`]));
    const stateWriter = {
      write: () => ({
        history: { rows: [], get: () => undefined },
        commit: () => Promise.reject(new StateError("history: the file for the client on line 2 changed during this run (another check or ack?); it was not saved; run again")),
      }),
    };
    const e = console.error;
    const l = console.log;
    let text = "";
    const capture = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    console.error = capture;
    console.log = capture;
    let code: number;
    try {
      code = await checkCommand(["--inventory", csvPath], { data: `${root}/data`, state: `${root}/state`, config: `${root}/config` }, { now: fresh, stateWriter });
    } finally {
      console.error = e;
      console.log = l;
    }
    assert.equal(code, 1, text);
    assert.match(text, /changed during this run/);
  } finally {
    cleanup(root);
  }
});

Deno.test("U4.6 r9 C-N1 (-) csv-spec 10: when the history cannot be saved after the output was written, the summary line is still printed and the exit is 1", async () => {
  const root = await Deno.makeTempDir();
  try {
    const mem = await checkStore();
    const disk = diskStore(`${root}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    const csvPath = `${root}/inventory.csv`;
    await Deno.writeFile(csvPath, csv([HEADER, `${NAMES[0]},${NAMES[1]},Fortinet,FortiOS,7.2.5,,,`]));
    const stateWriter = {
      write: () => ({
        history: { rows: [], get: () => undefined },
        commit: () => Promise.reject(new StateError("history: the file for the client on line 2 changed during this run; it was not saved; run again")),
      }),
    };
    const e = console.error;
    const l = console.log;
    let text = "";
    const capture = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    console.error = capture;
    console.log = capture;
    let code: number;
    try {
      code = await checkCommand(["--inventory", csvPath], { data: `${root}/data`, state: `${root}/state`, config: `${root}/config` }, { now: fresh, stateWriter });
    } finally {
      console.error = e;
      console.log = l;
    }
    assert.equal(code, 1, text);
    assert.match(text, /changed during this run/);
    assert.match(text, /^Devices: 1\. Affected: 1,/m, text);
    for (const n of NAMES) assert.ok(!text.includes(n), `output names ${n}`);
  } finally {
    cleanup(root);
  }
});

Deno.test("U4.6 r11 C-N1 (-) csv-spec 10: a non-StateError failure while saving the history says the history was not saved, names no path, and exits 1", async () => {
  const root = await Deno.makeTempDir();
  try {
    const mem = await checkStore();
    const disk = diskStore(`${root}/data`);
    for (const [name, bytes] of mem.files) disk.write(name, bytes);
    const csvPath = `${root}/inventory.csv`;
    await Deno.writeFile(csvPath, csv([HEADER, `${NAMES[0]},${NAMES[1]},Fortinet,FortiOS,7.2.5,,,`]));
    const stateWriter = {
      write: () => ({
        history: { rows: [], get: () => undefined },
        commit: () => Promise.reject(new Error(`ENOSPC: no space left on device, write '/secret/${NAMES[0]}.json'`)),
      }),
    };
    const e = console.error;
    const l = console.log;
    let text = "";
    const capture = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    console.error = capture;
    console.log = capture;
    let code: number;
    try {
      code = await checkCommand(["--inventory", csvPath], { data: `${root}/data`, state: `${root}/state`, config: `${root}/config` }, { now: fresh, stateWriter });
    } finally {
      console.error = e;
      console.log = l;
    }
    assert.equal(code, 1, text);
    assert.match(text, /check: the history was not saved/);
    assert.match(text, /^Devices: 1\. Affected: 1,/m, text);
    assert.ok(!text.includes("secret"), text);
    for (const n of NAMES) assert.ok(!text.includes(n), `output names ${n}`);
  } finally {
    cleanup(root);
  }
});

async function captureCheck(root: string, store: Awaited<ReturnType<typeof checkStore>>, lines: string[]): Promise<{ code: number; text: string }> {
  const disk = diskStore(`${root}/data`);
  for (const [name, bytes] of store.files) disk.write(name, bytes);
  const csvPath = `${root}/inventory.csv`;
  await Deno.writeFile(csvPath, csv([HEADER, ...lines]));
  const e = console.error;
  const l = console.log;
  let text = "";
  const capture = (...a: unknown[]) => {
    text += `${a.join(" ")}\n`;
  };
  console.error = capture;
  console.log = capture;
  try {
    const code = await checkCommand(["--inventory", csvPath], { data: `${root}/data`, state: `${root}/state`, config: `${root}/config` }, { now: fresh });
    return { code, text };
  } finally {
    console.error = e;
    console.log = l;
  }
}

Deno.test("U4.6 r10 K-N3 (-) csv-spec 10: when the history cannot be read, the summary line is still printed, and says its counts are incomplete", async () => {
  const root = await Deno.makeTempDir();
  try {
    Deno.mkdirSync(`${root}/state`);
    Deno.writeTextFileSync(`${root}/state/zebra-clinic.json`, "not json");
    const { code, text } = await captureCheck(root, await checkStore(), [`${NAMES[0]},${NAMES[1]},Fortinet,FortiOS,7.2.5,,,`]);
    assert.equal(code, 1, text);
    assert.match(text, /^Devices: 1\. Affected: 1,/m, text);
    assert.match(text, /incomplete/);
  } finally {
    cleanup(root);
  }
});

Deno.test("U4.6 r10 C-S1 (-) rule 2: a history that fails on a later client does not print a reassuring 'unverified: 0' without saying the counts are incomplete", async () => {
  const root = await Deno.makeTempDir();
  try {
    const store = await checkStore();
    const acme = "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,";
    assert.equal((await captureCheck(root, store, [acme])).code, 0);
    await dropCve(store);
    Deno.writeTextFileSync(`${root}/state/zed.json`, "not json");
    const { code, text } = await captureCheck(root, store, [acme, "Zed,fw-02,Fortinet,FortiOS,7.2.5,,,"]);
    assert.equal(code, 1, text);
    assert.match(text, /line 3/);
    assert.match(text, /^Devices: 2\./m, text);
    assert.match(text, /incomplete/);
  } finally {
    cleanup(root);
  }
});

Deno.test("U4.6 r10 C-S1 (+): when the history was computed and only the save fails, the summary carries no incomplete note", async () => {
  const root = await Deno.makeTempDir();
  try {
    const disk = diskStore(`${root}/data`);
    for (const [name, bytes] of (await checkStore()).files) disk.write(name, bytes);
    const csvPath = `${root}/inventory.csv`;
    await Deno.writeFile(csvPath, csv([HEADER, `${NAMES[0]},${NAMES[1]},Fortinet,FortiOS,7.2.5,,,`]));
    const stateWriter = {
      write: () => ({ history: { rows: [], get: () => undefined }, commit: () => Promise.reject(new StateError("history: changed during this run")) }),
    };
    const e = console.error;
    const l = console.log;
    let text = "";
    const capture = (...a: unknown[]) => {
      text += `${a.join(" ")}\n`;
    };
    console.error = capture;
    console.log = capture;
    try {
      await checkCommand(["--inventory", csvPath], { data: `${root}/data`, state: `${root}/state`, config: `${root}/config` }, { now: fresh, stateWriter });
    } finally {
      console.error = e;
      console.log = l;
    }
    assert.match(text, /^Devices: 1\./m, text);
    assert.ok(!/incomplete/.test(text), text);
  } finally {
    cleanup(root);
  }
});

Deno.test("U4.6 r10 C-N1 (-): an unreadable file read for a client whose name only shares its slug is not called that client's own", async () => {
  await withDir(async (dir) => {
    Deno.mkdirSync(dir);
    Deno.writeTextFileSync(`${dir}/acme.json`, "not json");
    let msg = "";
    try {
      loadClient(dir, "ACME!", "the client on line 4", () => {});
    } catch (e) {
      msg = (e as Error).message;
    }
    assert.match(msg, /line 4 or a client sharing its file name/);
  });
});

Deno.test("U4.6 r10 K-N1 (-) D-47: an entry whose stored verdict this CLI does not know can vanish, as unverified", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, async () => {
      const f = readJson(`${dir}/acme.json`);
      f.devices[0].entries.find((x: Json) => x.cve === "CVE-2025-43892").verdict = "x_future_verdict";
      Deno.writeTextFileSync(`${dir}/acme.json`, JSON.stringify(f));
      await dropCve(store);
    });
    const r = h?.get(2, "CVE-2025-43892");
    assert.equal(r?.verdict, "unverified");
    assert.equal(readJson(`${dir}/acme.json`).devices[0].entries.find((x: Json) => x.cve === "CVE-2025-43892").verdict, "unverified");
  });
});

// ---------------------------------------------------------------------------------------------
// 7. Acknowledgement clearing (panel 2026-12-14, ARCHITECTURE 7.2): a later escalation clears the live
// ack (acknowledged_at and note go to null) and writes one `ack_cleared` event with the old date and note.
// Compared with the previous run. Escalation: the verdict moves to affected or unverified (a withdrawn CVE
// published again counts, even with the same verdict string), or the priority level moves in any way that
// is not provably lower (act > schedule > track; into or out of check, unknown, null or an unknown string).
// Kept: de-escalation, record_updated, withdrawn, no change.

const C = "CVE-2025-0001";
const day = (i: number) => new Date(Date.UTC(2026, 11, 1 + i, 10));
const iso = (i: number) => day(i).toISOString();
const one = (verdict: CheckItem["verdict"], level?: Level | null, updated_at: string | null = null) => result([dev(2, "Acme", "fw-01", [item(C, verdict, level, updated_at)])]);
const WITHDRAWN = () => result([dev(2, "Acme", "fw-01", [])], [C]);
type Play = CheckResult | { ack: string | null };

/** Runs each step on its own day (index = day): a check run, or an `ack` of CVE C on Acme fw-01. Returns the last check's history. */
async function play(dir: string, steps: Play[]): Promise<HistoryView> {
  let h: HistoryView | undefined;
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    if ("ack" in s) {
      const err: string[] = [];
      const args = ["Acme", "fw-01", C, ...(s.ack === null ? [] : ["--note", s.ack])];
      const code = await ackCommand(args, { data: `${dir}-data`, state: dir, config: `${dir}-config` }, { now: () => day(i), log: () => {}, err: (m) => err.push(m) });
      assert.equal(code, 0, err.join("\n"));
    } else {
      h = await runOnce(dir, s, day(i));
    }
  }
  assert.ok(h, "no check run");
  return h;
}

const entryOf = (dir: string): Json => readJson(`${dir}/acme.json`).devices[0].entries.find((e: Json) => e.cve === C);
const clears = (dir: string): Json[] => entryOf(dir).events.filter((e: Json) => e.change === "ack_cleared");

function assertCleared(dir: string, h: HistoryView, ackDay: number, note: string | null, runDay: number, reason: string): void {
  const r = h.get(2, C);
  assert.ok(r);
  assert.deepEqual([r.acknowledged_at, r.note], [null, null], "the row shows no acknowledgement");
  const e = entryOf(dir);
  assert.deepEqual([e.acknowledged_at, e.note], [null, null], "the entry's live ack is cleared");
  assert.deepEqual(clears(dir), [{ at: iso(runDay), change: "ack_cleared", acknowledged_at: iso(ackDay), note, reason }]);
  const changes = e.events.map((x: Json) => x.change);
  assert.equal(changes.at(-1), "ack_cleared", "ack_cleared comes after the run's change event");
  assert.equal(changes.at(-2), reason);
}

function assertKept(dir: string, h: HistoryView, ackDay: number, note: string | null, change: string | null): void {
  const r = h.get(2, C);
  assert.ok(r);
  assert.equal(r.change, change);
  assert.deepEqual([r.acknowledged_at, r.note], [iso(ackDay), note]);
  assert.deepEqual([entryOf(dir).acknowledged_at, entryOf(dir).note], [iso(ackDay), note]);
  assert.deepEqual(clears(dir), []);
}

Deno.test("U4.6 ack-clear 1 (+): not_listed -> affected clears the ack; the ack_cleared event keeps the old date and note", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), one("not_listed"), { ack: "n1" }, one("affected")]);
    assert.equal(h.get(2, C)?.change, "verdict_changed");
    assertCleared(dir, h, 2, "n1", 3, "verdict_changed");
  });
});

Deno.test("U4.6 ack-clear 2 (+): unverified -> affected clears the ack", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("unverified"), { ack: "n1" }, one("affected")]);
    assertCleared(dir, h, 1, "n1", 2, "verdict_changed");
  });
});

Deno.test("U4.6 ack-clear 3 (+): affected -> unverified clears the ack", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), { ack: "n1" }, one("unverified")]);
    assertCleared(dir, h, 1, "n1", 2, "verdict_changed");
  });
});

Deno.test("U4.6 ack-clear 4 (-): affected -> not_affected keeps the ack; the row shows the change with acknowledged_at", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), { ack: "n1" }, one("not_affected")]);
    assertKept(dir, h, 1, "n1", "verdict_changed");
  });
});

Deno.test("U4.6 ack-clear 5 (-): affected -> not_listed keeps the ack", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), { ack: "n1" }, one("not_listed")]);
    assertKept(dir, h, 1, "n1", "verdict_changed");
  });
});

Deno.test("U4.6 ack-clear 6 (+): a rise in the table (track -> act, schedule -> act) clears the ack", async () => {
  for (const from of ["track", "schedule"]) {
    await withDir(async (dir) => {
      const h = await play(dir, [one("affected", from), { ack: "n1" }, one("affected", "act")]);
      assert.equal(h.get(2, C)?.change, "priority_changed", from);
      assertCleared(dir, h, 1, "n1", 2, "priority_changed");
    });
  }
});

Deno.test("U4.6 ack-clear 7 (-): a fall in the table (act -> schedule, schedule -> track, act -> track) keeps the ack", async () => {
  for (const [from, to] of [["act", "schedule"], ["schedule", "track"], ["act", "track"]]) {
    await withDir(async (dir) => {
      const h = await play(dir, [one("affected", from), { ack: "n1" }, one("affected", to)]);
      assertKept(dir, h, 1, "n1", "priority_changed");
    });
  }
});

Deno.test("U4.6 ack-clear 8 (+): any move into or out of check, unknown, null or an unknown level string clears the ack", async () => {
  const moves: Array<[string | null, string | null]> = [
    ["act", "unknown"],
    ["unknown", "track"],
    ["check", "track"],
    ["track", "check"],
    [null, "act"],
    ["act", null],
    ["track", "x_future_level"],
    ["x_future_level", "track"],
  ];
  for (const [from, to] of moves) {
    await withDir(async (dir) => {
      const h = await play(dir, [one("affected", from), { ack: "n1" }, one("affected", to)]);
      assert.equal(h.get(2, C)?.change, "priority_changed", `${from} -> ${to}`);
      assertCleared(dir, h, 1, "n1", 2, "priority_changed");
    });
  }
});

Deno.test("U4.6 ack-clear 9 (-): record_updated only keeps the ack and writes no ack_cleared event", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected", "act", "2026-11-01T00:00:00Z"), { ack: "n1" }, one("affected", "act", "2026-12-01T00:00:00Z")]);
    assertKept(dir, h, 1, "n1", "record_updated");
  });
});

Deno.test("U4.6 ack-clear 10 (+/-): withdrawn keeps the ack; published again as affected (same verdict string) clears it; again as not_affected keeps it", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), { ack: "n1" }, WITHDRAWN()]);
    assertKept(dir, h, 1, "n1", "withdrawn");
  });
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), { ack: "n1" }, WITHDRAWN(), one("affected")]);
    assert.equal(h.get(2, C)?.change, "verdict_changed");
    assertCleared(dir, h, 1, "n1", 3, "verdict_changed");
  });
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), { ack: "n1" }, WITHDRAWN(), one("not_affected")]);
    assertKept(dir, h, 1, "n1", "verdict_changed");
  });
});

Deno.test("U4.6 ack-clear 11 (-): a run with no change keeps the ack and writes no ack_cleared event", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), { ack: "n1" }, one("affected")]);
    assertKept(dir, h, 1, "n1", null);
  });
});

Deno.test("U4.6 ack-clear 12 (+): verdict and priority both change in one run: exactly one ack_cleared, reason verdict_changed", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected", "track"), { ack: "n1" }, one("unverified", "check")]);
    assert.equal(h.get(2, C)?.change, "verdict_changed");
    assertCleared(dir, h, 1, "n1", 2, "verdict_changed");
  });
});

Deno.test("U4.6 ack-clear 13 (+): a re-ack after a clear adds a new acknowledged event; the earlier events stay in order", async () => {
  await withDir(async (dir) => {
    await play(dir, [one("affected"), { ack: "n1" }, one("unverified"), { ack: "n2" }, one("unverified")]);
    const e = entryOf(dir);
    assert.deepEqual(e.events.map((x: Json) => x.change), ["new", "acknowledged", "verdict_changed", "ack_cleared", "acknowledged"]);
    assert.deepEqual([e.acknowledged_at, e.note], [iso(3), "n2"]);
    const acks = e.events.filter((x: Json) => x.change === "acknowledged");
    assert.deepEqual(acks[0], { at: iso(1), change: "acknowledged", note: "n1", verdict: "affected", priority: "act" });
    assert.deepEqual(acks[1], { at: iso(3), change: "acknowledged", note: "n2", verdict: "unverified", priority: "check" });
  });
});

Deno.test("U4.6 ack-clear 14 (+): two acks with different notes keep both notes in the events", async () => {
  await withDir(async (dir) => {
    await play(dir, [one("affected"), { ack: "first note" }, { ack: "second note" }, one("affected")]);
    const e = entryOf(dir);
    assert.deepEqual(e.events.filter((x: Json) => x.change === "acknowledged").map((x: Json) => x.note), ["first note", "second note"]);
    assert.equal(e.note, "second note");
  });
});

Deno.test("U4.6 ack-clear 15 (+) D-47: an ack_cleared event, unknown event fields and an unknown change value survive a load and rewrite", async () => {
  await withDir(async (dir) => {
    await play(dir, [one("affected"), { ack: "n1" }, one("unverified")]);
    const f = readJson(`${dir}/acme.json`);
    const e = f.devices[0].entries.find((x: Json) => x.cve === C);
    e.events.find((x: Json) => x.change === "ack_cleared").x_extra = { keep: 1 };
    e.events.push({ at: iso(3), change: "x_future_change", x_field: [1, 2] });
    Deno.writeTextFileSync(`${dir}/acme.json`, JSON.stringify(f));
    const before = structuredClone(e.events);
    await runOnce(dir, one("unverified"), day(4));
    assert.deepEqual(entryOf(dir).events, before);
  });
});

Deno.test("U4.6 ack-clear 16 (-): an unacknowledged entry that escalates gets no ack_cleared event", async () => {
  await withDir(async (dir) => {
    await play(dir, [one("affected", "track"), one("unverified"), one("affected", "act")]);
    assert.deepEqual(clears(dir), []);
    assert.equal(entryOf(dir).acknowledged_at, null);
  });
});

Deno.test("U4.6 ack-clear 17 (-): ack with a non-CVE third argument exits 1 and leaves the file unchanged; device-level rows print acknowledged_at null", async () => {
  await withDir(async (dir) => {
    const r = result([dev(3, "Acme", "fw-02", [], "unverified", "unmapped_product")]);
    await runOnce(dir, r, day(0));
    const before = Deno.readTextFileSync(`${dir}/acme.json`);
    const err: string[] = [];
    const code = await ackCommand(["Acme", "fw-02", "unmapped_product"], { data: `${dir}-data`, state: dir, config: `${dir}-config` }, { now: () => day(1), log: () => {}, err: (m) => err.push(m) });
    assert.equal(code, 1);
    assert.equal(Deno.readTextFileSync(`${dir}/acme.json`), before);
    const h = await runOnce(dir, r, day(2));
    assert.equal(h.get(3, null)?.acknowledged_at, null);
  });
});

// ---------------------------------------------------------------------------------------------
// 8. Review r1 (#189)

Deno.test("U4.6 r1 C-S1 (+): two new clients with the same slug in one run get their own files and both are saved", async () => {
  await withDir(async (dir) => {
    const r = result([dev(2, "Acme Inc", "fw-01", [item("CVE-2025-0001", "affected")]), dev(3, "acme-inc", "fw-01", [item("CVE-2025-0002", "affected")])]);
    const h = await runOnce(dir, r, T1);
    assert.deepEqual(names(dir).filter((n) => n.endsWith(".json")), ["acme-inc-2.json", "acme-inc.json"]);
    assert.equal(readJson(`${dir}/acme-inc.json`).client, "Acme Inc");
    assert.equal(readJson(`${dir}/acme-inc-2.json`).client, "acme-inc");
    assert.ok(h.get(2, "CVE-2025-0001") && h.get(3, "CVE-2025-0002"));
    const h2 = await runOnce(dir, r, T2);
    assert.equal(h2.get(3, "CVE-2025-0002")?.first_seen, T1.toISOString());
  });
});

Deno.test("U4.6 r1 C-S2 (+): a CVE listed this run and also withdrawn in another vendor file does not flip on every run", async () => {
  await withDir(async (dir) => {
    const W = () => result([dev(2, "Acme", "fw-01", [item(C, "affected")])], [C]);
    const h1 = await play(dir, [W()]);
    assert.deepEqual(h1.rows.filter((r) => r.cve === C).map((r) => r.change), ["withdrawn"], "one row for the CVE");
    const h = await play(dir, [W(), { ack: "kept" }, W(), W()]);
    const rows = h.rows.filter((r) => r.cve === C);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].change, null);
    assert.ok(rows[0].withdrawn_at !== null);
    assert.ok(rows[0].acknowledged_at !== null, "the ack stays");
    assert.ok(!entryOf(dir).events.some((x: Json) => x.change === "verdict_changed" || x.change === "ack_cleared"));
  });
});

Deno.test("U4.6 r1 C-S3 (+) rule 2: a missing state file with a good .bak uses the .bak with a warning", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    await runOnce(dir, ACME_1(), T2);
    Deno.removeSync(`${dir}/acme.json`);
    const warn: string[] = [];
    const h = await runOnce(dir, ACME_1(), T3, { warn });
    assert.equal(h.get(2, "CVE-2025-0001")?.first_seen, T1.toISOString());
    assert.equal(warn.length, 1, warn.join("\n"));
    assert.match(warn[0], /missing/);
    assert.match(warn[0], /\.bak/);
  });
});

Deno.test("U4.6 r1 C-S3 (-) rule 2: a missing state file with a corrupt .bak stops the run, and the .bak is left as it is", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    await runOnce(dir, ACME_1(), T2);
    Deno.removeSync(`${dir}/acme.json`);
    Deno.writeTextFileSync(`${dir}/acme.json.bak`, "garbage");
    const w = fileStateWriter({ dir, now: () => T3 });
    await assert.rejects(Promise.resolve().then(() => w.write(ACME_1())), (e) => e instanceof StateError && /line 2/.test(e.message));
    assert.deepEqual(names(dir), ["acme.json.bak"]);
    assert.equal(Deno.readTextFileSync(`${dir}/acme.json.bak`), "garbage");
  });
});

Deno.test("U4.6 r1 C-S4 (-) D-53: a vendor file that does not match the index is not read for withdrawn CVEs", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runOnce(dir, result([dev(2, "Acme", "fw-edge-01", [item("CVE-2025-43892", "affected")])]), T1);
    await putVendorBytes(store, "fortinet", (bytes) => {
      const f = JSON.parse(new TextDecoder().decode(bytes));
      f.cves.find((x: Json) => x.id === "CVE-2025-43892").state = "withdrawn";
      return new TextEncoder().encode(JSON.stringify(f));
    }, false);
    const h = await runOnce(dir, result([dev(2, "Acme", "fw-edge-01", [], "unverified", "data_out_of_sync")], []), T2, { store });
    assert.equal(h.get(2, "CVE-2025-43892")?.change ?? null, null);
    assert.equal(h.get(2, "CVE-2025-43892")?.withdrawn_at ?? null, null);
  });
});

Deno.test("U4.6 r1 C-N1 (+): the first updated_at an entry learns is not a change; a later move is record_updated", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, one("affected", "act", null), day(0));
    const h2 = await runOnce(dir, one("affected", "act", "2026-11-30T00:00:00.000Z"), day(1));
    assert.equal(h2.get(2, C)?.change ?? null, null);
    const h3 = await runOnce(dir, one("affected", "act", "2026-12-01T00:00:00.000Z"), day(2));
    assert.equal(h3.get(2, C)?.change, "record_updated");
  });
});

Deno.test("U4.6 r1 C-N2 (+) K-N2: a re-ack without --note keeps the live note, and its event records no note", async () => {
  await withDir(async (dir) => {
    await play(dir, [one("affected"), { ack: "first" }, { ack: null }]);
    const e = entryOf(dir);
    assert.deepEqual([e.acknowledged_at, e.note], [iso(2), "first"]);
    const acks = e.events.filter((x: Json) => x.change === "acknowledged");
    assert.deepEqual(acks.map((x: Json) => x.note), ["first", null]);
  });
});

Deno.test({
  name: "U4.6 r1 K-S2 (+) D-56: on Windows a busy rename is retried; after six refusals the write fails and leaves no temp file",
  ignore: !isWindows,
  fn: async () => {
    await withDir(async (dir) => {
      Deno.mkdirSync(dir, { recursive: true });
      const path = `${dir}/f.json`;
      let calls = 0;
      await writeFileAtomic(path, new TextEncoder().encode("ok"), {
        rename: (from, to) => {
          if (++calls <= 2) throw new Deno.errors.PermissionDenied("busy");
          Deno.renameSync(from, to);
        },
      });
      assert.equal(calls, 3);
      assert.deepEqual(names(dir), ["f.json"]);
      let n = 0;
      await assert.rejects(
        writeFileAtomic(path, new TextEncoder().encode("no"), {
          rename: () => {
            n++;
            throw new Deno.errors.PermissionDenied("busy");
          },
        }),
        Deno.errors.PermissionDenied,
      );
      assert.equal(n, 6);
      assert.deepEqual(names(dir), ["f.json"]);
      assert.equal(Deno.readTextFileSync(path), "ok");
    });
  },
});

Deno.test("U4.6 r1 K-S2 (-): a rename that fails for any other reason is not retried, and leaves no temp file", async () => {
  await withDir(async (dir) => {
    Deno.mkdirSync(dir, { recursive: true });
    let n = 0;
    await assert.rejects(
      writeFileAtomic(`${dir}/f.json`, new TextEncoder().encode("x"), {
        rename: () => {
          n++;
          throw new Deno.errors.NotFound("gone");
        },
      }),
      Deno.errors.NotFound,
    );
    assert.equal(n, 1);
    assert.deepEqual(names(dir), []);
  });
});

Deno.test({
  name: "U4.6 r1 K-N9 (-) D-56: a .bak with loose permissions that is used gives a warning",
  ignore: isWindows,
  fn: async () => {
    await withDir(async (dir) => {
      await runOnce(dir, ACME_1(), T1);
      await runOnce(dir, ACME_1(), T2);
      Deno.writeTextFileSync(`${dir}/acme.json`, "{ broken");
      Deno.chmodSync(`${dir}/acme.json.bak`, 0o644);
      const warn: string[] = [];
      await runOnce(dir, ACME_1(), T3, { warn });
      assert.ok(warn.some((w) => /644/.test(w) && /line 2/.test(w)), warn.join("\n"));
    });
  },
});

// ---------------------------------------------------------------------------------------------
// 9. Review r2 (#189)

Deno.test("U4.6 r2 C-S1 (+): a CVE still withdrawn in another vendor file that escalates clears the ack and records the change", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected", "track"), { ack: "low risk" }, WITHDRAWN(), result([dev(2, "Acme", "fw-01", [item(C, "unverified", "check")])], [C])]);
    assert.equal(h.get(2, C)?.change, "verdict_changed");
    assert.ok(entryOf(dir).withdrawn_at !== null, "still withdrawn");
    assertCleared(dir, h, 1, "low risk", 3, "verdict_changed");
  });
});

Deno.test("U4.6 r2 K-N2 (+): a CVE that becomes listed and withdrawn in the same run keeps its ack", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected"), { ack: "n1" }, one("not_affected"), result([dev(2, "Acme", "fw-01", [item(C, "affected")])], [C])]);
    assertKept(dir, h, 1, "n1", "withdrawn");
    assert.ok(entryOf(dir).withdrawn_at !== null);
  });
});

Deno.test("U4.6 r2 C-N1 (-): a not_affected item whose only change is record_updated gives no row", async () => {
  await withDir(async (dir) => {
    const h = await play(dir, [one("affected", "act", "2026-11-01T00:00:00Z"), one("not_affected", null, "2026-11-01T00:00:00Z"), one("not_affected", null, "2026-12-01T00:00:00Z")]);
    assert.equal(h.get(2, C), undefined);
    assert.equal(h.rows.length, 0);
  });
});

Deno.test("U4.6 r2 C-N2 (-): a newer-schema .bak behind an unreadable file gives the newer-version message", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    await runOnce(dir, ACME_1(), T2);
    Deno.writeTextFileSync(`${dir}/acme.json`, "{ broken");
    const bak = readJson(`${dir}/acme.json.bak`);
    bak.schema_version = "2.0";
    Deno.writeTextFileSync(`${dir}/acme.json.bak`, JSON.stringify(bak));
    const w = fileStateWriter({ dir, now: () => T3 });
    await assert.rejects(Promise.resolve().then(() => w.write(ACME_1())), (e) => e instanceof StateError && /newer version/.test(e.message));
  });
});

Deno.test("U4.6 r2 K-S1 (+) D-47: a state file with a newer 1.x minor is accepted and rewritten with its unknown fields", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const f = readJson(`${dir}/acme.json`);
    f.schema_version = "1.1";
    f.devices[0].x_dev = { keep: 1 };
    f.devices[0].entries[0].x_ent = [2];
    Deno.writeTextFileSync(`${dir}/acme.json`, JSON.stringify(f));
    await runOnce(dir, ACME_1(), T2);
    const g = readJson(`${dir}/acme.json`);
    assert.deepEqual(g.devices[0].x_dev, { keep: 1 });
    assert.deepEqual(g.devices[0].entries[0].x_ent, [2]);
    assert.equal(g.last_run_at, T2.toISOString());
    // ARCHITECTURE 7.2: the file keeps its own schema_version label.
    assert.equal(g.schema_version, "1.1");
  });
});

Deno.test("U4.6 r2 K-S2 (+): device-level entries are kept per reason code; a new code is `new`", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, result([dev(2, "Acme", "fw-01", [], "unverified", "unmapped_product")]), T1);
    const h = await runOnce(dir, result([dev(2, "Acme", "fw-01", [], "unverified", "data_out_of_sync")]), T2);
    assert.equal(h.get(2, null)?.change, "new");
    assert.deepEqual(readJson(`${dir}/acme.json`).devices[0].entries.map((e: Json) => e.code).sort(), ["data_out_of_sync", "unmapped_product"]);
  });
});

// ---------------------------------------------------------------------------------------------
// 10. Review r3 (#189)

Deno.test("U4.6 r3 C-S1 (+) D-56: clients whose names have no ASCII letters get different slugs, and 101 of them can be saved", async () => {
  assert.notEqual(slugOf("Сбербанк"), slugOf("株式会社テスト"));
  for (const n of ["Сбербанк", "株式会社テスト", "Ελληνική", "שלום", "!!!"]) {
    assert.match(slugOf(n), /^[a-z0-9-]+$/);
    assert.ok(slugOf(n).length <= 40);
  }
  await withDir(async (dir) => {
    const devices: CheckDevice[] = [];
    for (let i = 0; i < 101; i++) {
      const name = `Клиент ${String.fromCodePoint(0x430 + Math.floor(i / 12))}${String.fromCodePoint(0x430 + (i % 12))}`;
      devices.push(dev(i + 2, name, "fw-01", [item("CVE-2025-0001", "affected")]));
    }
    await runOnce(dir, result(devices), T1);
    assert.equal(names(dir).filter((n) => n.endsWith(".json")).length, 101);
  });
});

Deno.test("U4.6 r3 K-S1 (-) rule 2: a state file of the wrong shape (valid JSON) falls back to the .bak with a warning", async () => {
  const breakers: Array<[string, (f: Json) => void]> = [
    ["events null", (f) => {
      f.devices[0].entries[0].events = null;
    }],
    ["bad cve id", (f) => {
      f.devices[0].entries[0].cve = "bogus";
    }],
    ["code a number", (f) => {
      f.devices[0].entries[0].code = 5;
    }],
    ["verdict a number", (f) => {
      f.devices[0].entries[0].verdict = 1;
    }],
    ["client_key missing", (f) => {
      delete f.client_key;
    }],
    ["client missing", (f) => {
      delete f.client;
    }],
  ];
  for (const [label, brk] of breakers) {
    await withDir(async (dir) => {
      await runOnce(dir, ACME_1(), T1);
      await runOnce(dir, ACME_1(), T2);
      const f = readJson(`${dir}/acme.json`);
      brk(f);
      Deno.writeTextFileSync(`${dir}/acme.json`, JSON.stringify(f));
      const warn: string[] = [];
      const h = await runOnce(dir, ACME_1(), T3, { warn });
      assert.ok(warn.some((m) => /\.bak/.test(m)), `${label}: ${warn.join("\n")}`);
      assert.equal(h.get(2, "CVE-2025-0001")?.first_seen, T1.toISOString(), label);
      assert.deepEqual(names(dir), ["acme.json", "acme.json.bak"], label);
    });
  }
});

Deno.test("U4.6 r3 K-S2 (-): a first-seen not_affected or not_listed item makes no entry; a later affected one is `new` with that day", async () => {
  await withDir(async (dir) => {
    const two = (a: CheckItem["verdict"], b: CheckItem["verdict"]) => result([dev(2, "Acme", "fw-01", [item("CVE-2025-0001", a), item("CVE-2025-0002", b)])]);
    await runOnce(dir, two("not_listed", "not_affected"), T1);
    const text = Deno.readTextFileSync(`${dir}/acme.json`);
    assert.ok(!text.includes("CVE-2025-0001") && !text.includes("CVE-2025-0002"), "an entry was made");
    const h = await runOnce(dir, two("affected", "not_affected"), T2);
    assert.deepEqual([h.get(2, "CVE-2025-0001")?.change, h.get(2, "CVE-2025-0001")?.first_seen], ["new", T2.toISOString()]);
  });
});

Deno.test("U4.6 r3 K-N1 (+): a run with no updated_at keeps the last one, so a later date is record_updated", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, one("affected", "act", "2026-11-01T00:00:00.000Z"), day(0));
    await runOnce(dir, one("affected", "act", null), day(1));
    const h = await runOnce(dir, one("affected", "act", "2026-12-01T00:00:00.000Z"), day(2));
    assert.equal(h.get(2, C)?.change, "record_updated");
  });
});

Deno.test("U4.6 r3 C-N4 (-) rule 2: a history file that cannot be read (not corrupt) stops the run and is not replaced from the .bak", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    await runOnce(dir, ACME_1(), T2);
    Deno.removeSync(`${dir}/acme.json`);
    Deno.mkdirSync(`${dir}/acme.json`); // a folder where the file is: reading it fails, and it is not NotFound
    const w = fileStateWriter({ dir, now: () => T3 });
    await assert.rejects(Promise.resolve().then(() => w.write(ACME_1())), (e) => e instanceof StateError && /line 2/.test(e.message));
    assert.ok(Deno.statSync(`${dir}/acme.json`).isDirectory);
  });
});

Deno.test("U4.6 r3 K-N5 (-): a state folder that is a file gives the StateError, not the generic message", async () => {
  await withDir(async (dir) => {
    Deno.writeTextFileSync(dir, "x");
    const w = fileStateWriter({ dir, now: () => T1 });
    await assert.rejects(Promise.resolve().then(() => w.write(ACME_1())), (e) => e instanceof StateError && /not a folder/.test(e.message));
  });
});

// ---------------------------------------------------------------------------------------------
// 8. r4: a CVE that vanishes from a valid vendor file (D-59, ARCHITECTURE 4.1), ack argument and folder messages

async function twoRuns(dir: string, store: Awaited<ReturnType<typeof checkStore>>, between: () => Promise<void>): Promise<HistoryView | undefined> {
  const inv = csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,"]);
  const r1 = await runCheck({ csv: inv, store, now: fresh, stateWriter: fileStateWriter({ dir, now: () => T1, store }) });
  assert.ok(r1.ok);
  await between();
  let history: HistoryView | undefined;
  const r2 = await runCheck({
    csv: inv,
    store,
    now: fresh,
    stateWriter: fileStateWriter({ dir, now: () => T2, store }),
    outputWriter: { write: (_r, h) => { history = h as HistoryView; } },
  });
  assert.ok(r2.ok);
  return history;
}

const dropCve = (store: Awaited<ReturnType<typeof checkStore>>) =>
  rewriteVendor(store, "fortinet", (f) => {
    f.cves = f.cves.filter((x: Json) => x.id !== "CVE-2025-43892");
  });

Deno.test("U4.6 r4 K-M1 (-) rule 2, D-59: an affected CVE that vanishes from a valid vendor file becomes unverified, with a row and an event", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, () => dropCve(store));
    const r = h?.get(2, "CVE-2025-43892");
    assert.equal(r?.verdict, "unverified");
    assert.equal(r?.change, "verdict_changed");
    const e = readJson(`${dir}/acme.json`).devices[0].entries.find((x: Json) => x.cve === "CVE-2025-43892");
    assert.equal(e.verdict, "unverified");
    assert.equal(e.events.at(-1).change, "verdict_changed");
  });
});

Deno.test("U4.6 r4 K-M1 (-): a vanished CVE clears a live acknowledgement (the verdict moved to unverified)", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, async () => {
      assert.equal(await ackCommand(["Acme", "fw-edge-01", "CVE-2025-43892"], { data: `${dir}-d`, state: dir, config: `${dir}-c` }, { now: () => T1, log: () => {}, err: () => {} }), 0);
      await dropCve(store);
    });
    assert.equal(h?.get(2, "CVE-2025-43892")?.acknowledged_at, null);
  });
});

Deno.test("U4.6 r4 K-M1 (-): a vanished CVE keeps a row on every later run", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const inv = csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,"]);
    await twoRuns(dir, store, () => dropCve(store));
    let h: HistoryView | undefined;
    await runCheck({ csv: inv, store, now: fresh, stateWriter: fileStateWriter({ dir, now: () => T3, store }), outputWriter: { write: (_r, x) => { h = x as HistoryView; } } });
    assert.equal(h?.get(2, "CVE-2025-43892")?.verdict, "unverified");
    assert.equal(h?.get(2, "CVE-2025-43892")?.change, null);
  });
});

Deno.test("U4.6 r4 K-M1 (+): a CVE still in the file is not treated as vanished", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, async () => {});
    assert.equal(h?.get(2, "CVE-2025-43892")?.verdict, "affected");
  });
});

// Nit (vanished check, ARCHITECTURE 7.2): presence is per product. A CVE still in the vendor file whose entries
// no longer name the device's product has left the device's items, so it is treated as vanished: unverified,
// with a row and an event, never silently left as it was.
Deno.test("nit (g) rule 2, D-59: a CVE whose entries no longer name the device's product becomes unverified, with a row and an event", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, () =>
      rewriteVendor(store, "fortinet", (f) => {
        for (const e of f.cves.find((x: Json) => x.id === "CVE-2025-43892").entries) e.product = "fortimail";
      }));
    const r = h?.get(2, "CVE-2025-43892");
    assert.equal(r?.verdict, "unverified");
    assert.equal(r?.change, "verdict_changed");
    const e = readJson(`${dir}/acme.json`).devices[0].entries.find((x: Json) => x.cve === "CVE-2025-43892");
    assert.equal(e.verdict, "unverified");
    assert.equal(e.events.at(-1).change, "verdict_changed");
  });
});

Deno.test("nit (g): a device that moves to another product of the same vendor keeps its old entries untouched while the file still lists them for the old product", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const run1 = csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,"]);
    const run2 = csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiMail,7.4.2,,,"]);
    assert.ok((await runCheck({ csv: run1, store, now: fresh, stateWriter: fileStateWriter({ dir, now: () => T1, store }) })).ok);
    let history: HistoryView | undefined;
    const r2 = await runCheck({
      csv: run2,
      store,
      now: fresh,
      stateWriter: fileStateWriter({ dir, now: () => T2, store }),
      outputWriter: { write: (_r, h) => { history = h as HistoryView; } },
    });
    assert.ok(r2.ok);
    assert.equal(history?.get(2, "CVE-2025-43892"), undefined, "no row for the old product's CVE");
    const e = readJson(`${dir}/acme.json`).devices[0].entries.find((x: Json) => x.cve === "CVE-2025-43892");
    assert.equal(e.verdict, "affected");
  });
});

Deno.test("U4.6 r4 K-M1 (-) rule 2: an unreadable vendor file does not make anything vanish (those devices are unverified in the check itself)", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, () => putVendorBytes(store, "fortinet", () => new TextEncoder().encode("not json"), true));
    assert.notEqual(h?.get(2, "CVE-2025-43892")?.change, "verdict_changed");
    assert.equal(readJson(`${dir}/acme.json`).devices[0].entries.find((x: Json) => x.cve === "CVE-2025-43892").verdict, "affected");
  });
});

Deno.test("U4.6 r4 K-N3 (-): more than 100 clients on one file name stops with a StateError", () => {
  const dir = Deno.makeTempDirSync();
  try {
    const mk = (key: string) => JSON.stringify({ schema_version: "1.0", client: key, client_key: key, updated_at: "x", last_run_at: null, devices: [] });
    Deno.writeTextFileSync(`${dir}/acme.json`, mk("other-1"));
    for (let i = 2; i <= 100; i++) Deno.writeTextFileSync(`${dir}/acme-${i}.json`, mk(`other-${i}`));
    assert.throws(() => loadClient(dir, "Acme", "the client on line 2", () => {}), (e) => e instanceof StateError && /more than 100 clients/.test(e.message));
  } finally {
    cleanup(dir);
  }
});

Deno.test("U4.6 r4 K-N4 (+): ack accepts -- before the arguments, so a client named like an option can be acknowledged", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, result([dev(2, "--Lab", "fw-01", [item("CVE-2025-0001", "affected")])]), T1);
    const err: string[] = [];
    const code = await ackCommand(["--", "--Lab", "fw-01", "CVE-2025-0001"], { data: `${dir}-d`, state: dir, config: `${dir}-c` }, { now: () => T2, log: () => {}, err: (m) => err.push(m) });
    assert.equal(code, 0, err.join("\n"));
  });
});

Deno.test("U4.6 r4 C-N1 (-): ack with a state path that is a file says it is not a folder", async () => {
  await withDir(async (dir) => {
    Deno.writeTextFileSync(dir, "x");
    const err: string[] = [];
    const code = await ackCommand(["Acme", "fw-01", "CVE-2025-0001"], { data: `${dir}-d`, state: dir, config: `${dir}-c` }, { now: () => T2, log: () => {}, err: (m) => err.push(m) });
    assert.equal(code, 1);
    assert.match(err.join("\n"), /not a folder/);
    assert.doesNotMatch(err.join("\n"), /run `edge-watchlist check` first/);
  });
});

// ---------------------------------------------------------------------------------------------
// 9. r5: a vendor file the check rejects is trusted for nothing; a vanished CVE is an item of the run

const CVE_X = "CVE-2025-43892";
const entryX = (dir: string): Json => readJson(`${dir}/acme.json`).devices[0].entries.find((x: Json) => x.cve === CVE_X);
const ackX = async (dir: string) =>
  assert.equal(await ackCommand(["Acme", "fw-edge-01", CVE_X, "--note", "mitigated"], { data: `${dir}-d`, state: dir, config: `${dir}-c` }, { now: () => T1, log: () => {}, err: () => {} }), 0);

for (const [name, change] of [
  ["a newer major with a renamed CVE list", (f: Json) => { f.schema_version = "2.0"; f.records = f.cves; delete f.cves; }],
  ["a cves that is not a list", (f: Json) => { f.cves = {}; }],
] as const) {
  Deno.test(`U4.6 r5 C-S1 (-) rule 2: ${name} in a vendor file the check rejects does not make a CVE vanish or clear its ack`, async () => {
    await withDir(async (dir) => {
      const store = await checkStore();
      const h = await twoRuns(dir, store, async () => {
        await ackX(dir);
        await rewriteVendor(store, "fortinet", change);
      });
      assert.notEqual(h?.get(2, CVE_X)?.change, "verdict_changed");
      assert.equal(entryX(dir).verdict, "affected");
      assert.equal(entryX(dir).acknowledged_at, T1.toISOString());
      assert.equal(entryX(dir).note, "mitigated");
    });
  });
}

Deno.test("U4.6 r5 C-S2 (-): a withdrawn mark in a vendor file the check rejects is not applied", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, () =>
      rewriteVendor(store, "fortinet", (f) => {
        f.vendor = "other";
        f.cves.find((x: Json) => x.id === CVE_X).state = "withdrawn";
      }));
    assert.notEqual(h?.get(2, CVE_X)?.change, "withdrawn");
    assert.equal(entryX(dir).withdrawn_at, null);
  });
});

Deno.test("U4.6 r5 K-M1 (-) rule 2: a vanished CVE is an unverified item of the run, in the counts, the device items and the history", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const inv = csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,"]);
    const r1 = await runCheck({ csv: inv, store, now: fresh, stateWriter: fileStateWriter({ dir, now: () => T1, store }) });
    assert.ok(r1.ok);
    const before = r1.result.counts.unverified;
    assert.ok(r1.result.counts.affected >= 1);
    await dropCve(store);
    const r2 = await runCheck({ csv: inv, store, now: fresh, stateWriter: fileStateWriter({ dir, now: () => T2, store }) });
    assert.ok(r2.ok);
    const item = r2.result.devices[0].items.find((i) => i.cve === CVE_X);
    assert.equal(item?.verdict, "unverified");
    assert.equal(item?.code, "record_vanished");
    assert.equal(r2.result.counts.unverified, before + 1);
    assert.equal(r2.result.devices[0].counts.unverified, before + 1);
    // Still listed on the next run (the entry stays unverified), counted once, not twice.
    const r3 = await runCheck({ csv: inv, store, now: fresh, stateWriter: fileStateWriter({ dir, now: () => T3, store }) });
    assert.ok(r3.ok);
    assert.equal(r3.result.counts.unverified, before + 1);
    assert.equal(r3.result.devices[0].items.filter((i) => i.cve === CVE_X).length, 1);
  });
});

Deno.test("U4.6 r5 K-N2 (-): an out_of_scope device leaves no entry in the history file", async () => {
  await withDir(async (dir) => {
    await runOnce(
      dir,
      result([dev(2, "Acme", "fw-01", [item("CVE-2025-0001", "affected")]), dev(3, "Acme", "laptop-9", [], "out_of_scope", "out_of_scope")]),
      T1,
    );
    const keys = readJson(`${dir}/acme.json`).devices.map((d: Json) => d.key);
    assert.deepEqual(keys, ["fw-01"]);
  });
});

Deno.test("U4.6 r5 C-N1/K-N3 (-): a warning raised while reading a file that may belong to another client names no one client's line", () => {
  const dir = Deno.makeTempDirSync();
  try {
    const mk = (key: string) => JSON.stringify({ schema_version: "1.0", client: key, client_key: key, updated_at: "x", last_run_at: null, devices: [] });
    Deno.writeTextFileSync(`${dir}/a-b.json`, "{ not json");
    Deno.writeTextFileSync(`${dir}/a-b.json.bak`, mk("a b"));
    Deno.writeTextFileSync(`${dir}/a-b-2.json`, mk("a-b"));
    const warn: string[] = [];
    const l = loadClient(dir, "a-b", "the client on line 7", (m) => warn.push(m));
    assert.equal(l.label, "the client on line 7");
    assert.ok(warn.length > 0);
    for (const w of warn) assert.doesNotMatch(w, /for the client on line 7/, w);
  } finally {
    cleanup(dir);
  }
});

Deno.test("U4.6 r5 C-N2 (+): the .bak warning does not claim that changes are lost", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    await runOnce(dir, ACME_1(), T2);
    Deno.writeTextFileSync(`${dir}/acme.json`, "{ not json");
    const warn: string[] = [];
    await runOnce(dir, ACME_1(), T3, { warn });
    assert.ok(warn.some((w) => /\.bak/.test(w) && /may be lost/.test(w)), warn.join("\n"));
    assert.ok(warn.every((w) => !/changes made after that copy are lost/.test(w)), warn.join("\n"));
  });
});

// ---------------------------------------------------------------------------------------------
// 10. r6: one broken vendor does not hide a vanished CVE of another; counts; leftovers

Deno.test("U4.6 r6 C-M1 (-) rule 2, D-59: an unrelated vendor out of sync does not stop a CVE vanishing from a valid vendor file", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, async () => {
      await dropCve(store);
      const index = decode(store.read(LOCAL_INDEX) as Uint8Array);
      index.out_of_sync = ["sonicwall"];
      store.write(LOCAL_INDEX, encode(index));
    });
    assert.equal(h?.get(2, CVE_X)?.verdict, "unverified");
    assert.equal(h?.get(2, CVE_X)?.change, "verdict_changed");
  });
});

Deno.test("U4.6 r6 C-M1 (-) rule 2: an unrelated vendor file the check rejects does not stop a CVE vanishing from a valid vendor file", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const h = await twoRuns(dir, store, async () => {
      await dropCve(store);
      await rewriteVendor(store, "sonicwall", (f) => {
        f.cves = {};
      });
    });
    assert.equal(h?.get(2, CVE_X)?.verdict, "unverified");
  });
});

Deno.test("U4.6 r6 C-S1/K-S1 (-): a vanished CVE on a device that is unverified as a whole counts once, not twice", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const inv = csv([HEADER, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,"]);
    const r1 = await runCheck({ csv: inv, store, now: fresh, stateWriter: fileStateWriter({ dir, now: () => T1, store }) });
    assert.ok(r1.ok);
    await rewriteVendor(store, "fortinet", (f) => {
      f.cves = f.cves.filter((x: Json) => x.id !== CVE_X);
      f.unmapped_products.push({ product_raw: "Some Fortinet thing" });
    });
    const r2 = await runCheck({ csv: inv, store, now: fresh, stateWriter: fileStateWriter({ dir, now: () => T2, store }) });
    assert.ok(r2.ok);
    const d = r2.result.devices[0];
    assert.equal(d.status, "unverified");
    assert.ok(d.items.some((i) => i.cve === CVE_X && i.code === "record_vanished"));
    const own = d.items.filter((i) => i.verdict === "unverified").length;
    assert.equal(d.counts.unverified, own);
    assert.equal(r2.result.counts.unverified, own);
  });
});

Deno.test("U4.6 r6 C-N2 (+): a temp file left by a killed run is removed on the next save; a fresh one is kept", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const stale = `${dir}/acme.json.11111111-1111-1111-1111-111111111111.tmp`;
    const recent = `${dir}/acme.json.22222222-2222-2222-2222-222222222222.tmp`;
    Deno.writeTextFileSync(stale, "x");
    Deno.writeTextFileSync(recent, "x");
    const old = new Date(Date.now() - 2 * 3600 * 1000);
    Deno.utimeSync(stale, old, old);
    await runOnce(dir, ACME_1(), T2);
    assert.throws(() => Deno.statSync(stale), Deno.errors.NotFound);
    assert.ok(Deno.statSync(recent).isFile);
  });
});

Deno.test("U4.6 r6 C-N3 (+): the warning for a file read through its .bak says the unreadable file is replaced", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    await runOnce(dir, ACME_1(), T2);
    Deno.writeTextFileSync(`${dir}/acme.json`, "garbage");
    const warn: string[] = [];
    loadClient(dir, "Acme", "the client on line 2", (m) => warn.push(m));
    assert.ok(warn.some((w) => /\.bak/.test(w) && /replaced/.test(w)), warn.join("\n"));
  });
});

// ---------------------------------------------------------------------------------------------
// 11. r7: vanished-CVE presence is per the device's own vendor file (ARCHITECTURE 4.1, D-59)

const runAcme = (dir: string, store: Awaited<ReturnType<typeof checkStore>>, version: string, at: Date, warn: string[] = []) =>
  runCheck({
    csv: csv([HEADER, `Acme,fw-edge-01,Fortinet,FortiOS,${version},,,`]),
    store,
    now: fresh,
    stateWriter: fileStateWriter({ dir, now: () => at, store, warn: (m) => warn.push(m) }),
  });

Deno.test("U4.6 r7 K-M1 (-) rule 2, D-59: a CVE that leaves the device's vendor file but is in another vendor's file still vanishes", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    const record = vendorItem(CVE_X);
    const h = await twoRuns(dir, store, async () => {
      await dropCve(store);
      await rewriteVendor(store, "sonicwall", (f) => { f.cves.push(record); });
    });
    assert.equal(h?.get(2, CVE_X)?.verdict, "unverified");
    assert.equal(h?.get(2, CVE_X)?.change, "verdict_changed");
    assert.equal(entryX(dir).verdict, "unverified");
  });
});

Deno.test("U4.6 r7 C-S1 (-) rule 2: a device the resolve made unverified, whose vendor file is unusable, does not make a CVE vanish or clear its ack", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    assert.ok((await runAcme(dir, store, "7.2.5", T1)).ok);
    await ackX(dir);
    await putVendorBytes(store, "fortinet", () => new TextEncoder().encode("not json"), true);
    const r2 = await runAcme(dir, store, "7.2.x", T2); // version_pattern_failed: no vendor_file_* code
    assert.ok(r2.ok);
    assert.equal(r2.result.devices[0].code, "version_pattern_failed");
    assert.ok(!r2.result.devices[0].items.some((i) => i.code === "record_vanished"));
    assert.equal(entryX(dir).verdict, "affected");
    assert.equal(entryX(dir).acknowledged_at, T1.toISOString());
    assert.equal(entryX(dir).note, "mitigated");
  });
});

Deno.test("U4.6 r7 K-N3 (-): when the vanished check cannot run for a device with history, a warning says so, naming no client or device", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    assert.ok((await runAcme(dir, store, "7.2.5", T1)).ok);
    await putVendorBytes(store, "fortinet", () => new TextEncoder().encode("not json"), true);
    const warn: string[] = [];
    assert.ok((await runAcme(dir, store, "7.2.5", T2, warn)).ok);
    assert.ok(warn.some((w) => /vanish/.test(w)), warn.join("\n"));
    for (const w of warn) assert.doesNotMatch(w, /Acme|fw-edge-01/);
  });
});

Deno.test("U4.6 r7 K-N3 (+): no vanished-check warning when every vendor file is usable", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    assert.ok((await runAcme(dir, store, "7.2.5", T1)).ok);
    const warn: string[] = [];
    assert.ok((await runAcme(dir, store, "7.2.5", T2, warn)).ok);
    assert.ok(!warn.some((w) => /vanish/.test(w)), warn.join("\n"));
  });
});

Deno.test("U4.6 r7 K-N2 (-): ack refuses a note with a bidi control character", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, result([dev(2, "Acme", "fw-01", [item("CVE-2025-0001", "affected")])]), T1);
    for (const ch of ["‮", "⁦", "⁩", "‏"]) {
      const err: string[] = [];
      const code = await ackCommand(["Acme", "fw-01", "CVE-2025-0001", "--note", `ok${ch}fdp`], { data: `${dir}-d`, state: dir, config: `${dir}-c` }, { now: () => T2, log: () => {}, err: (m) => err.push(m) });
      assert.equal(code, 1, JSON.stringify(ch));
      assert.match(err.join("\n"), /note/);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// 12. r8: an entry is checked against the vendor file it was seen in; the skip paths of the vanished check

type Store8 = Awaited<ReturnType<typeof checkStore>>;
const FORTI = "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,";
const SONIC = "Acme,fw-edge-01,SonicWall,SonicOS,7.3.4-7100,,,";

async function runRow(dir: string, store: Store8, line: string, at: Date, warn: string[] = []): Promise<{ history: HistoryView | undefined; items: CheckItem[] }> {
  let history: HistoryView | undefined;
  const r = await runCheck({
    csv: csv([HEADER, line]),
    store,
    now: fresh,
    stateWriter: fileStateWriter({ dir, now: () => at, store, warn: (m) => warn.push(m) }),
    outputWriter: { write: (_r, h) => { history = h as HistoryView; } },
  });
  assert.ok(r.ok);
  return { history, items: r.result.devices[0].items };
}
const vanishedItems = (items: CheckItem[]) => items.filter((i) => i.code === "record_vanished");
const day8 = (i: number) => new Date(Date.UTC(2026, 11, 10 + i, 10));

Deno.test("U4.6 r8 C-S1/K-S1 (-) rule 2, ARCH 7.2: a device that moves to another vendor's product keeps the old vendor's CVE untouched, with no row, on every run", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    for (let i = 1; i <= 3; i++) {
      const { history, items } = await runRow(dir, store, SONIC, day8(i));
      assert.equal(vanishedItems(items).length, 0, `run ${i + 1}`);
      assert.equal(history?.get(2, CVE_X), undefined, `run ${i + 1}`);
      assert.equal(entryX(dir).verdict, "affected");
    }
  });
});

Deno.test("U4.6 r8 C-S1/K-S1 (+): after the move, a CVE that leaves the old vendor's own file still vanishes, with the fixed reason", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    await runRow(dir, store, SONIC, day8(1));
    await dropCve(store);
    const { history, items } = await runRow(dir, store, SONIC, day8(2));
    assert.equal(vanishedItems(items).length, 1);
    assert.equal(entryX(dir).verdict, "unverified");
    assert.equal(history?.get(2, CVE_X)?.change, "verdict_changed");
    const reason = vanishedItems(items)[0].reason;
    assert.doesNotMatch(reason, /in no vendor file/);
    assert.match(reason, /no longer listed for this device's product in the local data/);
  });
});

Deno.test("U4.6 r8 C-S2/K-S2 (-) rule 2: own vendor out of sync with the CVE dropped does not make it vanish; a warning says so", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    await dropCve(store);
    const index = decode(store.read(LOCAL_INDEX) as Uint8Array);
    index.out_of_sync = ["fortinet"];
    store.write(LOCAL_INDEX, encode(index));
    const warn: string[] = [];
    const { items } = await runRow(dir, store, FORTI, day8(1), warn);
    assert.equal(vanishedItems(items).length, 0);
    assert.equal(entryX(dir).verdict, "affected");
    assert.ok(warn.some((w) => /vanish/.test(w)), warn.join("\n"));
  });
});

Deno.test("U4.6 r8 C-S2/K-S2 (-) rule 2: a vendor file that does not match the index (vendor_file_mismatch) does not make a CVE vanish; a warning says so", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    await putVendorBytes(store, "fortinet", (b) => {
      const f = decode(b);
      f.cves = f.cves.filter((x: Json) => x.id !== CVE_X);
      return encode(f);
    }, false);
    const warn: string[] = [];
    const { items } = await runRow(dir, store, FORTI, day8(1), warn);
    assert.equal(vanishedItems(items).length, 0);
    assert.equal(entryX(dir).verdict, "affected");
    assert.ok(warn.some((w) => /vanish/.test(w)), warn.join("\n"));
  });
});

Deno.test("U4.6 r8 C-S2/K-S2 (-) rule 2: a vendor file that is missing from the local copy (vendor_file_missing) does not make a CVE vanish", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    const index = decode(store.read(LOCAL_INDEX) as Uint8Array);
    store.files.delete(index.files.find((f: Json) => f.kind === "vendor" && f.name === "fortinet").path);
    const warn: string[] = [];
    const { items } = await runRow(dir, store, FORTI, day8(1), warn);
    assert.equal(vanishedItems(items).length, 0);
    assert.equal(entryX(dir).verdict, "affected");
    assert.ok(warn.some((w) => /vanish/.test(w)), warn.join("\n"));
  });
});

Deno.test("U4.6 r8 C-S2/K-S2 (+) rule 2: a device the resolve made unverified (version_pattern_failed) with a usable vendor file still loses a vanished CVE", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    await dropCve(store);
    const { items } = await runRow(dir, store, "Acme,fw-edge-01,Fortinet,FortiOS,7.2.x,,,", day8(1));
    assert.equal(vanishedItems(items).length, 1);
    assert.equal(entryX(dir).verdict, "unverified");
  });
});

Deno.test("U4.6 r8 C-S2/K-S2: a product change inside the same vendor leaves a CVE still in the file untouched, and a dropped one vanishes", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    const same = await runRow(dir, store, "Acme,fw-edge-01,Fortinet,FortiMail,7.4.2,,,", day8(1));
    assert.equal(vanishedItems(same.items).length, 0);
    assert.equal(same.history?.get(2, CVE_X), undefined);
    assert.equal(entryX(dir).verdict, "affected");
    await dropCve(store);
    const gone = await runRow(dir, store, "Acme,fw-edge-01,Fortinet,FortiMail,7.4.2,,,", day8(2));
    assert.equal(vanishedItems(gone.items).length, 1);
    assert.equal(entryX(dir).verdict, "unverified");
  });
});

Deno.test("U4.6 r8 C-S2/K-S2/C-N2 (-): a vendor string not in the catalog leaves the entry untouched and gives no 'run sync' warning", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    await dropCve(store);
    const warn: string[] = [];
    const { items } = await runRow(dir, store, "Acme,fw-edge-01,Fortinett,FortiOS,7.2.5,,,", day8(1), warn);
    assert.equal(vanishedItems(items).length, 0);
    assert.equal(entryX(dir).verdict, "affected");
    assert.ok(!warn.some((w) => /sync/.test(w)), warn.join("\n"));
  });
});

Deno.test("U4.6 r9 C-N2 (-): an entry whose stored vendor left the catalog is checked against the device's current vendor file, and no 'run sync' warning is repeated", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    // Fortinet leaves the catalog and the index; the row becomes a SonicWall device.
    const index = decode(store.read(LOCAL_INDEX) as Uint8Array);
    const cat = index.files.find((f: Json) => f.kind === "catalog");
    const catalog = decode(store.read(cat.path) as Uint8Array);
    catalog.vendors = catalog.vendors.filter((v: Json) => v.slug !== "fortinet");
    const bytes = encode(catalog);
    const entry = await entryFor("catalog", "catalog", bytes);
    store.write(entry.path, bytes);
    index.files = index.files.filter((f: Json) => !(f.kind === "vendor" && f.name === "fortinet")).map((f: Json) => (f.kind === "catalog" ? entry : f));
    store.write(LOCAL_INDEX, encode(index));
    const warn: string[] = [];
    const { items } = await runRow(dir, store, SONIC, day8(1), warn);
    assert.ok(!warn.some((w) => /sync/.test(w)), warn.join("\n"));
    assert.equal(vanishedItems(items).length, 1);
    assert.equal(entryX(dir).verdict, "unverified");
  });
});

Deno.test("U4.6 r11 C-N2 (-): an entry whose stored vendor is in the catalog but has no vendor file in the index is checked against the device's current vendor file, with no 'run sync' warning", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    // Fortinet stays in the catalog but its file is no longer published; the row becomes a SonicWall device.
    const index = decode(store.read(LOCAL_INDEX) as Uint8Array);
    index.files = index.files.filter((f: Json) => !(f.kind === "vendor" && f.name === "fortinet"));
    store.write(LOCAL_INDEX, encode(index));
    const warn: string[] = [];
    const { items } = await runRow(dir, store, SONIC, day8(1), warn);
    assert.ok(!warn.some((w) => /sync/.test(w)), warn.join("\n"));
    assert.equal(vanishedItems(items).length, 1);
    assert.equal(entryX(dir).verdict, "unverified");
  });
});

Deno.test("U4.6 r11 K-N1 (-): the .bak warning is not given for another client's file that shares the file name", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    await runOnce(dir, ACME_1(), T2);
    Deno.removeSync(`${dir}/acme.json`);
    const warn: string[] = [];
    const l = loadClient(dir, "ACME!", "the client on line 5", (m) => warn.push(m));
    assert.equal(l.file, null);
    assert.deepEqual(warn, []);
  });
});

Deno.test("U4.6 r9 K-S1 (-): a vanished entry takes the vanished item's priority level, so an ack made after is not cleared by a false priority_changed", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    const before = entryX(dir).priority;
    await dropCve(store);
    const { items } = await runRow(dir, store, FORTI, day8(1));
    const level = vanishedItems(items)[0].priority?.level ?? null;
    assert.notEqual(level, before, "the test needs a level that differs from the affected one");
    assert.equal(entryX(dir).priority, level);
    assert.equal(entryX(dir).events.at(-1).priority, level);
    // The acknowledged event records the level the user saw.
    await ackX(dir);
    assert.equal(entryX(dir).events.at(-1).priority, level);
  });
});

Deno.test("U4.6 r8 K-N2 (-): a state file of a newer 1.x minor with an entry this CLI cannot read is refused like a newer version, and left as it is", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    const path = `${dir}/acme.json`;
    const f = readJson(path);
    f.schema_version = "1.1";
    f.devices[0].entries[0].cve = "not-a-cve";
    Deno.writeTextFileSync(path, JSON.stringify(f));
    const before = Deno.readFileSync(path);
    assert.throws(() => loadClient(dir, "Acme", "the client on line 2", () => {}), (e: unknown) => e instanceof StateError && /newer version/.test(e.message));
    assert.deepEqual(Deno.readFileSync(path), before);
  });
});

Deno.test("U4.6 r8 K-N2 (+): the same unreadable entry in a 1.0 file is still corrupt (read through the .bak)", async () => {
  await withDir(async (dir) => {
    await runOnce(dir, ACME_1(), T1);
    await runOnce(dir, ACME_1(), T2);
    const path = `${dir}/acme.json`;
    const f = readJson(path);
    f.devices[0].entries[0].cve = "not-a-cve";
    Deno.writeTextFileSync(path, JSON.stringify(f));
    const warn: string[] = [];
    loadClient(dir, "Acme", "the client on line 2", (m) => warn.push(m));
    assert.ok(warn.some((w) => /\.bak/.test(w)), warn.join("\n"));
  });
});

const toFortiMail = (store: Store8) =>
  rewriteVendor(store, "fortinet", (f) => {
    for (const e of f.cves.find((x: Json) => x.id === CVE_X).entries) e.product = "fortimail";
  });

Deno.test("PR #202 r1 S1 (-) rule 2: an unmapped_product item whose string is later mapped to another product does not vanish while the CVE is still in the vendor file", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    // D-13: the CVE is listed under an unmapped string, so the FortiOS device gets an unverified item for it.
    await toFortiMail(store);
    await rewriteVendor(store, "fortinet", (f) => {
      f.unmapped_products.push({ product_raw: "FortiThing", cves: [CVE_X] });
    });
    const r1 = await runRow(dir, store, FORTI, day8(0));
    assert.deepEqual(r1.items.filter((i) => i.cve === CVE_X).map((i) => [i.verdict, i.code]), [["unverified", "unmapped_product"]]);
    // The maintainer maps the string to FortiMail (an alias): the CVE leaves unmapped_products, its entries name fortimail.
    await rewriteVendor(store, "fortinet", (f) => {
      f.unmapped_products = f.unmapped_products.filter((u: Json) => u.product_raw !== "FortiThing");
    });
    for (let i = 1; i <= 2; i++) {
      const { history, items } = await runRow(dir, store, FORTI, day8(i));
      assert.equal(vanishedItems(items).length, 0, `run ${i + 1}`);
      assert.equal(history?.get(2, CVE_X), undefined, `run ${i + 1}`);
    }
  });
});

Deno.test("PR #202 r2 M1 (-) rule 2: an entry that already has products keeps them when the CVE becomes an unmapped_product item, so it vanishes once the string is removed", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    // Run 1: affected for the device's own product.
    await runRow(dir, store, FORTI, day8(0));
    const stored = entryX(dir).products;
    assert.ok(Array.isArray(stored) && stored.length > 0, JSON.stringify(stored));
    // Run 2: the CVE's entries move to FortiMail and it is listed under an unmapped string: an unverified item.
    await toFortiMail(store);
    await rewriteVendor(store, "fortinet", (f) => {
      f.unmapped_products.push({ product_raw: "FortiThing", cves: [CVE_X] });
    });
    const r2 = await runRow(dir, store, FORTI, day8(1));
    assert.deepEqual(r2.items.filter((i) => i.cve === CVE_X).map((i) => [i.verdict, i.code]), [["unverified", "unmapped_product"]]);
    assert.deepEqual(entryX(dir).products, stored, "the stored products are kept");
    // Runs 3 and 4: the string is removed. The CVE is no longer listed for the device's product: a row each run.
    await rewriteVendor(store, "fortinet", (f) => {
      f.unmapped_products = f.unmapped_products.filter((u: Json) => u.product_raw !== "FortiThing");
    });
    for (let i = 2; i <= 3; i++) {
      const { items } = await runRow(dir, store, FORTI, day8(i));
      assert.equal(vanishedItems(items).length, 1, `run ${i + 1}`);
      assert.equal(entryX(dir).verdict, "unverified", `run ${i + 1}`);
    }
  });
});

Deno.test("PR #202 r1 S1 (+) rule 2: that entry still vanishes once the CVE leaves the vendor file", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await toFortiMail(store);
    await rewriteVendor(store, "fortinet", (f) => {
      f.unmapped_products.push({ product_raw: "FortiThing", cves: [CVE_X] });
    });
    await runRow(dir, store, FORTI, day8(0));
    await rewriteVendor(store, "fortinet", (f) => {
      f.unmapped_products = f.unmapped_products.filter((u: Json) => u.product_raw !== "FortiThing");
    });
    await dropCve(store);
    const { items } = await runRow(dir, store, FORTI, day8(1));
    assert.equal(vanishedItems(items).length, 1);
  });
});

Deno.test("PR #202 r1 S2: the vanished reason for a CVE still in the vendor file but not listed for the device's product is true for that case", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    await toFortiMail(store);
    const v = vanishedItems((await runRow(dir, store, FORTI, day8(1))).items);
    assert.equal(v.length, 1);
    assert.equal(
      v[0].reason,
      "this CVE was reported for this device before and is no longer listed for this device's product in the local data; check the vendor's advisory",
    );
  });
});

// PR #202 r1 N3: presence of a CVE listed under an unmapped string, or withdrawn, is any product (D-13). The device
// moves to SonicWall so the CVE is not one of its items and the entry is checked against the Fortinet file alone.
Deno.test("PR #202 r1 N3 (-) rule 2: a CVE listed under an unmapped product string counts as present for every product", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    await toFortiMail(store);
    await rewriteVendor(store, "fortinet", (f) => {
      f.unmapped_products.push({ product_raw: "FortiThing", cves: [CVE_X] });
    });
    const { history, items } = await runRow(dir, store, SONIC, day8(1));
    assert.equal(vanishedItems(items).length, 0);
    assert.equal(history?.get(2, CVE_X), undefined);
    assert.equal(entryX(dir).verdict, "affected");
  });
});

Deno.test("PR #202 r1 N3 (-) rule 2: a withdrawn CVE counts as present for every product (it is withdrawn, not vanished)", async () => {
  await withDir(async (dir) => {
    const store = await checkStore();
    await runRow(dir, store, FORTI, day8(0));
    await rewriteVendor(store, "fortinet", (f) => {
      const c = f.cves.find((x: Json) => x.id === CVE_X);
      for (const e of c.entries) e.product = "fortimail";
      c.state = "withdrawn";
    });
    const { items } = await runRow(dir, store, SONIC, day8(1));
    assert.equal(vanishedItems(items).length, 0);
    assert.notEqual(entryX(dir).withdrawn_at, null);
  });
});
