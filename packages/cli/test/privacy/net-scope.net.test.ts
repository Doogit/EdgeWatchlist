// The *.net.test.ts step gets --allow-net=127.0.0.1 and nothing wider (U4.11a). If the step is
// given --allow-net, -A or another host, these fail.
import { strict as assert } from "node:assert";
import { startRecorder } from "./recorder.ts";

Deno.test("net step: only 127.0.0.1 is granted", () => {
  assert.equal(Deno.permissions.querySync({ name: "net", host: "127.0.0.1" }).state, "granted");
  for (const host of [undefined, "localhost", "example.com", "edgewatchlist.com", "ujrvslhtxmigiztsiwdo.supabase.co", "1.1.1.1", "[::1]"]) {
    const d: Deno.NetPermissionDescriptor = host === undefined ? { name: "net" } : { name: "net", host };
    assert.notEqual(Deno.permissions.querySync(d).state, "granted", `net ${host ?? "(any host)"} is granted`);
  }
});

// .invalid: a wrongly granted fetch fails at DNS and sends nothing.
// Review r5 M1: inside a recorder window that is then checked, so the whole-log scan (audit-scan.ts)
// counts this deliberate attempt as judged; the recorder must flag it.
Deno.test("net step: a fetch to an outside host is denied before it leaves", async () => {
  const rec = await startRecorder({ "/v1/index.json": "{}" }, "0.1.0");
  try {
    await assert.rejects(fetch("https://data.example.invalid/v1/index.json"), Deno.errors.NotCapable);
    assert.throws(() => rec.assertWholeFileGets(), /outbound attempt to \S*data\.example\.invalid/);
    await assert.rejects(
      fetch("https://ujrvslhtxmigiztsiwdo.supabase.co/storage/v1/object/public/published/v1/index.json"),
      Deno.errors.NotCapable,
    );
    assert.throws(() => rec.assertWholeFileGets(), /outbound attempt to \S*ujrvslhtxmigiztsiwdo\.supabase\.co/);
  } finally {
    await rec.close();
  }
});

// Review r3 M1: this step also runs with --cached-only, so the module loader cannot fetch. A net test
// file may not build an import at run time (net-flags.ts), so that is checked statically: NET_RUN, the
// only allowlisted net step, carries --cached-only (net-flags.test.ts).
