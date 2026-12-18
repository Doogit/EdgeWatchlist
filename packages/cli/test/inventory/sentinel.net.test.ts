// U4.20 E (review r1 S1): the per-cell sentinel inventory over sets A and G, run in the 127.0.0.1-only net step
// under the whole-file-GET recorder, so Deno's permission audit log sees every network, read, write or run attempt
// that check and sync make with it, caught or not, and audit-scan.ts then scans the whole log. The step may read
// no file but the audit log, so the inputs come from static imports (static-data.ts) and the store is in memory.
// check runs through runCheck with the real output renderer (buildClientFiles) collected in memory: the file and
// history writers need disk, and canary.test.ts covers them in the no-network step.
import { strict as assert } from "node:assert";
import { type OutputWriter, runCheck } from "../../src/check.ts";
import { buildClientFiles, headerFrom, messageLines, summaryLines } from "../../src/output.ts";
import { LOCAL_INDEX, sync } from "../../src/sync.ts";
import { csv, HEADER } from "../check-fixtures.ts";
import { startRecorder } from "../privacy/recorder.ts";
import { CLI_VERSION, HOUR } from "../sync-fixtures.ts";
import { storeFrom } from "./inventory-fixtures.ts";
import { aRowsFrom } from "./set-a.ts";
import { baseRows, hasSentinel, sentinelLines } from "./set-g.ts";
import { STATIC_CATALOG, STATIC_FIXTURES, STATIC_LABELS } from "./static-data.ts";

Deno.test("U4.20 E over the recorder: per-cell sentinels reach no request, printed line or audit-log attempt in check and sync", async () => {
  const a = aRowsFrom(STATIC_LABELS, STATIC_FIXTURES, STATIC_CATALOG);
  const lines = sentinelLines(a.rows, baseRows(STATIC_CATALOG).rows);
  const now = () => new Date();
  const store = await storeFrom(a.fixtures, { files: STATIC_CATALOG, index: (i) => (i.status.last_ingest_at = new Date(Date.now() - HOUR).toISOString()) });
  // The host serves the same files the store holds, so the sync after check completes.
  const files: Record<string, Uint8Array<ArrayBuffer>> = {};
  for (const [name, bytes] of store.files) files[name === LOCAL_INDEX ? "/v1/index.json" : `/${name}`] = bytes.slice();
  const rec = await startRecorder(files, CLI_VERSION);
  try {
    const rendered: string[] = [];
    const outputWriter: OutputWriter = {
      async write(result, history) {
        const index = result.index;
        assert.ok(index, "the result carries no index");
        for (const f of await buildClientFiles(result, headerFrom(index, now()), history)) rendered.push(JSON.stringify(f.json), f.csv);
      },
    };
    const out = await runCheck({ csv: csv([HEADER, ...lines]), store, now, outputWriter });
    assert.ok(out.ok, out.ok ? "" : out.message);
    assert.equal(out.result.devices.length, lines.length, "a row was dropped");
    assert.ok(rendered.some(hasSentinel), "no rendered output holds a sentinel, so the run did not reach output");
    const printed = [...messageLines(out.result), ...summaryLines(out.result)];
    assert.deepEqual(printed.filter(hasSentinel), [], "check printed a sentinel");
    // check makes no request at all.
    assert.equal(rec.requests.length, 0, "check made a request");

    const synced = await sync(store, { fetch: globalThis.fetch, baseUrl: rec.baseUrl, now, cliVersion: CLI_VERSION });
    assert.equal(synced.exitCode, 0, synced.messages.join("\n"));
    assert.deepEqual(synced.messages.filter(hasSentinel), [], "sync printed a sentinel");
    // Every request is a whole-file GET (the recorder's rules), and no attempt in the window went anywhere else.
    rec.assertWholeFileGets(1);
    const sent = rec.requests.map((q) => `${q.url}\n${q.headers.map(([k, v]) => `${k}: ${v}`).join("\n")}`);
    assert.deepEqual(sent.filter((s) => hasSentinel(s) || hasSentinel(decodeURIComponent(s))), [], "a request carries a sentinel");
  } finally {
    await rec.close();
  }
});
