// U2.3 E9: seed-catalog.ts reports the vendors the database marked for republish
// (vendors_queued, add-only field of seed_catalog's result), and still works
// against an older database whose result lacks it. Runs the real script as a
// child process against a fake local HTTP API. Written before the code (CI plan 4a).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../seed-catalog.ts", import.meta.url));
const KEY = "SECRET-KEY-VALUE-456";

const baseStats = {
  vendors_written: 1,
  products_written: 1,
  products_retired: 0,
  aliases_written: 0,
  retired_products: [],
  retired_vendors: [],
  removed_aliases: [],
};

async function run(result: unknown): Promise<{ code: number | null; out: string; err: string; body: string }> {
  let body = "";
  const server = createServer((req, res) => {
    let b = "";
    req.on("data", (c) => {
      b += c;
    });
    req.on("end", () => {
      body = b;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(result));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  try {
    return await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--import", "tsx", script, "--local"], {
        env: {
          ...process.env,
          SUPABASE_LOCAL_URL: `http://127.0.0.1:${port}`,
          SUPABASE_LOCAL_SERVICE_KEY: KEY,
          SEED_RETIRE_VENDORS: "",
        },
      });
      let out = "";
      let err = "";
      child.stdout.on("data", (c) => {
        out += c;
      });
      child.stderr.on("data", (c) => {
        err += c;
      });
      child.on("error", reject);
      child.on("close", (code) => resolve({ code, out, err, body }));
    });
  } finally {
    server.close();
  }
}

test("E9 a result with vendors_queued prints the vendors on their own line and exits 0", async () => {
  const r = await run({ ...baseStats, vendors_queued: ["cisco", "fortinet"] });
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /seed-catalog: OK /);
  const lines = `${r.out}\n${r.err}`.split("\n").filter((l) => !l.startsWith("seed-catalog: OK "));
  assert.ok(
    lines.some((l) => /queued/i.test(l) && l.includes("cisco") && l.includes("fortinet")),
    `a line naming the queued vendors (not only the OK JSON) is printed:\n${r.out}\n${r.err}`,
  );
});

test("E9 an empty vendors_queued is reported as nothing queued, exit 0", async () => {
  const r = await run({ ...baseStats, vendors_queued: [] });
  assert.equal(r.code, 0, r.err);
  assert.match(`${r.out}\n${r.err}`.split("\n").filter((l) => !l.startsWith("seed-catalog: OK ")).join("\n"), /queued: none|no vendors queued|0 vendors queued/i);
});

test("E9 a result without vendors_queued (older database) still prints OK and exits 0", async () => {
  const r = await run(baseStats);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /seed-catalog: OK /);
  assert.ok(!r.err.includes("TypeError"), r.err);
});

test("E9 a result without vendors_queued warns that no republish was queued", async () => {
  const r = await run(baseStats);
  assert.equal(r.code, 0, r.err);
  assert.match(r.err, /vendors_queued.*(missing|absent)|no republish/i);
});

test("E9 the key is never printed", async () => {
  const r = await run({ ...baseStats, vendors_queued: ["cisco"] });
  assert.ok(!r.out.includes(KEY) && !r.err.includes(KEY));
});
