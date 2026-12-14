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
import { run as checkCommand } from "../src/commands/check.ts";
import type { ValidRow } from "../src/csv.ts";
import { fileStateWriter, type HistoryView, STATE_SCHEMA_VERSION, StateError, slugOf, writeFileAtomic } from "../src/state.ts";
import { diskStore } from "../src/sync.ts";
import { checkStore, csv, fresh, HEADER, rewriteVendor } from "./check-fixtures.ts";
import type { Json } from "./sync-fixtures.ts";

const isWindows = Deno.build.os === "windows";
const T1 = new Date("2026-12-01T10:00:00.000Z");
const T2 = new Date("2026-12-02T10:00:00.000Z");
const T3 = new Date("2026-12-03T10:00:00.000Z");
const NAMES = ["Zebra Clinic", "secret-fw-77"];

type Level = "act" | "schedule" | "track" | "check";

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
      for (const w of warn) assert.ok(!w.includes("acme"), "a warning names the client");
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
    assert.deepEqual(files, ["zebra-clinic.json", "zebra-clinic.json.bak"]);
    const f = readJson(`${root}/state/zebra-clinic.json`);
    assert.equal(f.client, NAMES[0]);
    assert.ok(JSON.stringify(f).includes("CVE-2025-43892"));
    for (const n of NAMES) assert.ok(!text.includes(n), `output names ${n}`);
  } finally {
    cleanup(root);
  }
});

Deno.test("U4.6 (-): the check command gives exit 2 and the state error's text when a state file cannot be read", async () => {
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
    assert.equal(code, 2);
    assert.match(text, /history/);
    assert.match(text, /line 2/);
    for (const n of NAMES) assert.ok(!text.includes(n), `output names ${n}`);
    assert.equal(Deno.readTextFileSync(`${root}/state/zebra-clinic.json`), "not json");
  } finally {
    cleanup(root);
  }
});
