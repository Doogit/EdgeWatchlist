// The *.net.test.ts step gets --allow-net=127.0.0.1 and nothing wider (U4.11a). If the step is
// given --allow-net, -A or another host, these fail.
import { strict as assert } from "node:assert";

Deno.test("net step: only 127.0.0.1 is granted", () => {
  assert.equal(Deno.permissions.querySync({ name: "net", host: "127.0.0.1" }).state, "granted");
  for (const host of [undefined, "localhost", "example.com", "1.1.1.1", "[::1]"]) {
    const d: Deno.NetPermissionDescriptor = host === undefined ? { name: "net" } : { name: "net", host };
    assert.notEqual(Deno.permissions.querySync(d).state, "granted", `net ${host ?? "(any host)"} is granted`);
  }
});

// .invalid: a wrongly granted fetch fails at DNS and sends nothing.
Deno.test("net step: a fetch to an outside host is denied before it leaves", async () => {
  await assert.rejects(fetch("https://data.example.invalid/v1/index.json"), Deno.errors.NotCapable);
});

// Review r3 M1: this step also runs with --cached-only, so the module loader cannot fetch npm:, jsr:
// or a default https host (net-denied.test.ts has the reasoning).
Deno.test("net step: remote imports never leave the cache", async () => {
  for (const specifier of [
    ["https://raw.githubusercontent.com/denoland/deno/main", "no-such-file-u411a.ts"].join("/"),
    ["npm:no-such-pkg", "u411a"].join("-"),
    ["jsr:@std/no-such", "u411a"].join("-"),
  ]) {
    await assert.rejects(import(specifier), /--cached-only/, specifier);
  }
});
