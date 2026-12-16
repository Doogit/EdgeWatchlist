// U4.6: `ack <client> <device> <cve> [--note <text>]` (ARCHITECTURE 7, D-35, D-56). Written before the code.
// It marks one device and CVE acknowledged in the client's local state file, with the date and an optional
// note, and writes the file atomically with a .bak (src/state.ts). Inputs are checked at the boundary. An
// unknown client, device or CVE is an error, never a silent no-op: exit 1, as bad usage (csv-spec section 10).
// A state file that cannot be read or written is exit 1 (hard failure, csv-spec section 10) and is left as
// it is. No network (rule 3).
//
// Module API pinned here (src/commands/ack.ts):
//   run(args, dirs, deps?: { now?: () => Date; log?: (m: string) => void; err?: (m: string) => void }) -> Promise<number>
import { strict as assert } from "node:assert";
import type { CheckDevice, CheckItem, CheckResult } from "../src/check.ts";
import { run as ack } from "../src/commands/ack.ts";
import { deviceEol } from "../src/eol.ts";
import { fileStateWriter, type HistoryView } from "../src/state.ts";

const T1 = new Date("2026-12-01T10:00:00.000Z");
const T2 = new Date("2026-12-02T10:00:00.000Z");
const T3 = new Date("2026-12-03T10:00:00.000Z");

const item = (cve: string): CheckItem => ({
  cve,
  verdict: "affected",
  reason: "r",
  note: null,
  code: null,
  fix: null,
  updated_at: null,
  priority: { level: "act" } as unknown as CheckItem["priority"],
});

const dev = (line: number, client: string, device: string, cves: string[]): CheckDevice => ({
  line,
  row: { line, client, device, vendor: "Fortinet", product: "FortiOS", version: "7.2.5" },
  status: "checked",
  code: null,
  reason: null,
  failed: null,
  catalogReason: null,
  catalogVendor: null,
  catalogProduct: null,
  eol: deviceEol(null, null, null, null, "2026-01-01", 0),
  items: cves.map(item),
  counts: { affected: cves.length, unverified: 0, not_affected: 0, not_listed: 0 },
});

const result = (devices: CheckDevice[]): CheckResult => ({
  devices,
  counts: { affected: 0, unverified: 0, not_affected: 0, not_listed: 0 },
  signalsAvailable: true,
  withdrawn: [],
  warnings: [],
  criticalityNumbersUsed: false,
});

const RESULT = () => result([dev(2, "Acme", "fw-01", ["CVE-2025-0001", "CVE-2025-0002"])]);

async function checkRun(state: string, at: Date): Promise<HistoryView> {
  const s = (await fileStateWriter({ dir: state, now: () => at }).write(RESULT())) as unknown as { history: HistoryView; commit: () => Promise<void> };
  await s.commit();
  return s.history;
}

function cleanup(dir: string): void {
  for (const e of Deno.readDirSync(dir)) {
    if (e.isDirectory) cleanup(`${dir}/${e.name}`);
    else Deno.removeSync(`${dir}/${e.name}`);
  }
  Deno.removeSync(dir);
}

type Ctx = { state: string; dirs: { data: string; state: string; config: string }; out: string[]; err: string[] };

async function withState(seed: boolean, body: (c: Ctx) => Promise<void>): Promise<void> {
  const root = await Deno.makeTempDir();
  const state = `${root}/state`;
  try {
    if (seed) await checkRun(state, T1);
    await body({ state, dirs: { data: `${root}/data`, state, config: `${root}/config` }, out: [], err: [] });
  } finally {
    cleanup(root);
  }
}

const runAck = (c: Ctx, args: string[], at = T2) => ack(args, c.dirs, { now: () => at, log: (m) => c.out.push(m), err: (m) => c.err.push(m) });

Deno.test("U4.6 ack (+): acknowledges a device and CVE; the date and note show in the next check's history", async () => {
  await withState(true, async (c) => {
    assert.equal(await runAck(c, ["Acme", "fw-01", "CVE-2025-0001", "--note", "vendor workaround applied"]), 0, c.err.join("\n"));
    assert.equal(c.err.length, 0);
    const h = await checkRun(c.state, T3);
    const r = h.get(2, "CVE-2025-0001");
    assert.ok(r);
    assert.equal(r.acknowledged_at, T2.toISOString());
    assert.equal(r.note, "vendor workaround applied");
    assert.equal(r.change, null, "an acknowledgement is not a change of the match");
    assert.equal(h.get(2, "CVE-2025-0002")?.acknowledged_at, null);
  });
});

Deno.test("U4.6 ack (+): client and device match by the key rule (case), and a lower-case CVE id is accepted", async () => {
  await withState(true, async (c) => {
    assert.equal(await runAck(c, ["ACME", "FW-01", "cve-2025-0002"]), 0, c.err.join("\n"));
    assert.equal((await checkRun(c.state, T3)).get(2, "CVE-2025-0002")?.acknowledged_at, T2.toISOString());
  });
});

Deno.test("U4.6 ack (+): ack writes atomically and keeps one .bak of the file before it", async () => {
  await withState(true, async (c) => {
    const before = Deno.readTextFileSync(`${c.state}/acme.json`);
    assert.equal(await runAck(c, ["Acme", "fw-01", "CVE-2025-0001"]), 0);
    assert.equal(Deno.readTextFileSync(`${c.state}/acme.json.bak`), before);
    assert.deepEqual([...Deno.readDirSync(c.state)].map((e) => e.name).sort(), ["acme.json", "acme.json.bak"]);
  });
});

Deno.test("U4.6 ack (-): an unknown client, device or CVE is exit 1 with a message, and nothing is written", async () => {
  await withState(true, async (c) => {
    const before = Deno.readTextFileSync(`${c.state}/acme.json`);
    for (const args of [["Other", "fw-01", "CVE-2025-0001"], ["Acme", "fw-99", "CVE-2025-0001"], ["Acme", "fw-01", "CVE-2025-9999"]]) {
      c.err.length = 0;
      assert.equal(await runAck(c, args), 1, args.join(" "));
      assert.equal(c.err.length, 1, args.join(" "));
      assert.match(c.err[0], /^ack: /);
    }
    assert.match(c.err[0], /CVE-2025-9999/);
    assert.equal(Deno.readTextFileSync(`${c.state}/acme.json`), before);
    assert.deepEqual([...Deno.readDirSync(c.state)].map((e) => e.name), ["acme.json"]);
  });
});

Deno.test("U4.6 ack (-): with no state folder at all, ack is exit 1 and creates nothing", async () => {
  await withState(false, async (c) => {
    assert.equal(await runAck(c, ["Acme", "fw-01", "CVE-2025-0001"]), 1);
    assert.match(c.err.join("\n"), /check/);
    let exists = true;
    try {
      Deno.statSync(c.state);
    } catch {
      exists = false;
    }
    assert.equal(exists, false);
  });
});

Deno.test("U4.6 ack (-): bad usage is exit 1: wrong argument count, a bad CVE id, an empty or over-long value, an unknown option", async () => {
  await withState(true, async (c) => {
    const cases = [
      [],
      ["Acme", "fw-01"],
      ["Acme", "fw-01", "CVE-2025-0001", "extra"],
      ["Acme", "fw-01", "CVE-25-1"],
      ["Acme", "fw-01", "CVE-2025-0001\n"],
      ["", "fw-01", "CVE-2025-0001"],
      ["Acme", "x".repeat(201), "CVE-2025-0001"],
      ["Acme", "fw-01", "CVE-2025-0001", "--note"],
      ["Acme", "fw-01", "CVE-2025-0001", "--note", "n".repeat(1001)],
      ["Acme", "fw-01", "CVE-2025-0001", "--note", "line\u001b[2Jbreak"],
      ["Acme", "fw-01", "CVE-2025-0001", "--force"],
    ];
    for (const args of cases) {
      c.err.length = 0;
      assert.equal(await runAck(c, args), 1, JSON.stringify(args));
      assert.ok(c.err.length >= 1, JSON.stringify(args));
      for (const m of c.err) assert.ok(!m.includes("\u001b"), "a control character is echoed");
    }
  });
});

Deno.test("U4.6 ack (-) rule 2, csv-spec 10: an unreadable state file with no usable .bak is exit 1 (hard failure) and is left as it is", async () => {
  await withState(true, async (c) => {
    Deno.writeTextFileSync(`${c.state}/acme.json`, "{ broken");
    assert.equal(await runAck(c, ["Acme", "fw-01", "CVE-2025-0001"]), 1);
    assert.match(c.err.join("\n"), /history/);
    assert.equal(Deno.readTextFileSync(`${c.state}/acme.json`), "{ broken");
  });
});

Deno.test("U4.6 ack (-) D-47, csv-spec 10: a state file from a newer major version is exit 1 and is left as it is", async () => {
  await withState(true, async (c) => {
    const f = JSON.parse(Deno.readTextFileSync(`${c.state}/acme.json`));
    f.schema_version = "2.0";
    const text = JSON.stringify(f);
    Deno.writeTextFileSync(`${c.state}/acme.json`, text);
    assert.equal(await runAck(c, ["Acme", "fw-01", "CVE-2025-0001"]), 1);
    assert.match(c.err.join("\n"), /newer/);
    assert.equal(Deno.readTextFileSync(`${c.state}/acme.json`), text);
  });
});

Deno.test("U4.6 r1 K-S1 (-) csv-spec 10: a history file that cannot be written is exit 1 with the generic message, and the file is left as it is", async () => {
  await withState(true, async (c) => {
    const before = Deno.readTextFileSync(`${c.state}/acme.json`);
    Deno.mkdirSync(`${c.state}/acme.json.bak`); // a folder where the .bak copy goes: the save fails
    assert.equal(await runAck(c, ["Acme", "fw-01", "CVE-2025-0001"]), 1);
    assert.deepEqual(c.err, ["ack: the history file could not be read or written"]);
    assert.equal(Deno.readTextFileSync(`${c.state}/acme.json`), before);
  });
});

Deno.test("U4.6 r1 K-S1 (-) csv-spec 10: a state folder that cannot be examined is exit 1 with its own message", async () => {
  await withState(true, async (c) => {
    const dirs = { ...c.dirs, state: `${c.state}\u0000x` };
    const code = await ack(["Acme", "fw-01", "CVE-2025-0001"], dirs, { now: () => T2, log: (m) => c.out.push(m), err: (m) => c.err.push(m) });
    assert.equal(code, 1);
    assert.deepEqual(c.err, ["ack: the state folder could not be read"]);
  });
});

Deno.test("U4.6 r1 K-N8 (+): client and device are trimmed, as the inventory trims them", async () => {
  await withState(true, async (c) => {
    assert.equal(await runAck(c, ["  Acme ", " fw-01  ", "CVE-2025-0001"]), 0, c.err.join("\n"));
    assert.equal((await checkRun(c.state, T3)).get(2, "CVE-2025-0001")?.acknowledged_at, T2.toISOString());
  });
});

Deno.test({
  name: "U4.6 r1 K-N8 (-) D-56: ack warns about a state folder readable by others and still acknowledges",
  ignore: Deno.build.os === "windows",
  fn: async () => {
    await withState(true, async (c) => {
      Deno.chmodSync(c.state, 0o755);
      assert.equal(await runAck(c, ["Acme", "fw-01", "CVE-2025-0001"]), 0, c.err.join("\n"));
      assert.ok(c.err.some((m) => /^warning: state folder/.test(m) && /755/.test(m)), c.err.join("\n"));
    });
  },
});

Deno.test("U4.6 r3 K-N4 (+): ack moves updated_at to its date and leaves last_run_at at the check's", async () => {
  await withState(true, async (c) => {
    assert.equal(await runAck(c, ["Acme", "fw-01", "CVE-2025-0001"]), 0, c.err.join("\n"));
    const f = JSON.parse(Deno.readTextFileSync(`${c.state}/acme.json`));
    assert.equal(f.updated_at, T2.toISOString());
    assert.equal(f.last_run_at, T1.toISOString());
  });
});

Deno.test("U4.6 r3 K-N6 (+): a CVE id with more than 20 digits that is in the history can be acknowledged", async () => {
  const long = "CVE-2024-123456789012345678901";
  await withState(false, async (c) => {
    const s = (await fileStateWriter({ dir: c.state, now: () => T1 }).write(result([dev(2, "Acme", "fw-01", [long])]))) as unknown as { commit: () => Promise<void> };
    await s.commit();
    assert.equal(await runAck(c, ["Acme", "fw-01", long]), 0, c.err.join("\n"));
  });
});

Deno.test("U4.6 ack (+): ack --help prints the usage and exits 0", async () => {
  await withState(false, async (c) => {
    assert.equal(await runAck(c, ["--help"]), 0);
    assert.match(c.out.join("\n"), /ack <client> <device> <cve>/);
  });
});

Deno.test("U4.6 r2 K-N3 (+): client and device are trimmed like the inventory (space, tab, NBSP), not like String.trim", async () => {
  const root = await Deno.makeTempDir();
  const state = `${root}/state`;
  try {
    const s = (await fileStateWriter({ dir: state, now: () => T1 }).write(result([dev(2, "Acme", "fw-01 ", ["CVE-2025-0001"])]))) as unknown as { commit: () => Promise<void> };
    await s.commit();
    const c: Ctx = { state, dirs: { data: `${root}/data`, state, config: `${root}/config` }, out: [], err: [] };
    assert.equal(await runAck(c, [" Acme\t", " fw-01  ", "CVE-2025-0001"]), 0, c.err.join("\n"));
  } finally {
    cleanup(root);
  }
});
