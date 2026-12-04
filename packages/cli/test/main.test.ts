import { strict as assert } from "node:assert";
import { run } from "../src/main.ts";

// Capture console output. No args prints usage and returns 1 (a missing command is a usage error).
async function capture(args: string[]): Promise<{ code: number; out: string; err: string }> {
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
    const code = await run(args);
    return { code, out, err };
  } finally {
    console.log = o;
    console.error = e;
  }
}

const commands = ["sync", "check", "ack", "safe-versions"];

Deno.test("--help prints usage listing the four commands and returns 0", async () => {
  const r = await capture(["--help"]);
  assert.equal(r.code, 0);
  for (const c of commands) assert.ok(r.out.includes(c), c);
});

Deno.test("no args prints usage and returns 1", async () => {
  const r = await capture([]);
  assert.equal(r.code, 1);
  for (const c of commands) assert.ok((r.out + r.err).includes(c), c);
});

Deno.test("unknown command returns 1 with usage on stderr", async () => {
  const r = await capture(["bogus"]);
  assert.equal(r.code, 1);
  for (const c of commands) assert.ok(r.err.includes(c), c);
});

for (const c of commands) {
  Deno.test(`command ${c} dispatches to its file (not implemented, 2)`, async () => {
    const r = await capture([c]);
    assert.equal(r.code, 2);
    assert.ok(r.err.includes(`${c}: not implemented yet`));
  });
}

Deno.test("--state-dir with an absolute value is parsed globally", async () => {
  const abs = Deno.build.os === "windows" ? "C:\\ew-state" : "/tmp/ew-state";
  const r = await capture(["--state-dir", abs, "sync"]);
  assert.equal(r.code, 2);
});

Deno.test("--state-dir with a relative value returns 1", async () => {
  const r = await capture(["--state-dir", "rel", "sync"]);
  assert.equal(r.code, 1);
  assert.ok(r.err.includes("absolute"));
});
