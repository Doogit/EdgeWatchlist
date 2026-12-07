// The normal CLI test step has no network permission at all (U4.11a). It runs in that step, so if
// the step is given --allow-net (any form), -A or remote imports, these fail.
import { strict as assert } from "node:assert";

const hosts = ["127.0.0.1", "localhost", "example.com", "1.1.1.1"];

// Import permission is not checked here: under --cached-only Deno reports it granted for every host,
// because no import can leave the cache (see the module-loader test below).
Deno.test("no-net step: no host is granted net permission", () => {
  assert.notEqual(Deno.permissions.querySync({ name: "net" }).state, "granted", "net (any host) is granted");
  for (const host of hosts) {
    assert.notEqual(Deno.permissions.querySync({ name: "net", host }).state, "granted", `net ${host} is granted`);
  }
});

// Deno 2.8 throws Deno.errors.NotCapable for a denied permission when it cannot prompt (as in tests).
// The outside host is under .invalid, so a wrongly granted fetch fails at DNS and sends nothing.
Deno.test("no-net step: fetch to 127.0.0.1 and to an outside host is denied", async () => {
  await assert.rejects(fetch("http://127.0.0.1:9/v1/index.json"), Deno.errors.NotCapable);
  await assert.rejects(fetch("https://data.example.invalid/v1/index.json"), Deno.errors.NotCapable);
});

Deno.test("no-net step: listening and raw connections are denied", async () => {
  assert.throws(() => Deno.listen({ hostname: "127.0.0.1", port: 0 }), Deno.errors.NotCapable);
  await assert.rejects(Deno.connect({ hostname: "127.0.0.1", port: 9 }), Deno.errors.NotCapable);
});

// Review r3 M1: Deno's module loader fetches npm:, jsr: and a default list of https hosts with no net
// or import permission, so a specifier could carry data off the machine. Both CLI test steps run with
// --cached-only, so each import fails from the cache and nothing is fetched. The specifiers are built
// at run time so the module graph does not try to load them before the test runs. If the flag is
// dropped, these get the registry's answer ("does not exist", "Module not found") and fail.
Deno.test("no-net step: remote imports never leave the cache", async () => {
  for (const specifier of [
    ["https://example.invalid", "x.js"].join("/"),
    ["https://raw.githubusercontent.com/denoland/deno/main", "no-such-file-u411a.ts"].join("/"),
    ["https://jsr.io/@std/no-such-u411a", "mod.ts"].join("/"),
    ["npm:no-such-pkg", "u411a"].join("-"),
    ["jsr:@std/no-such", "u411a"].join("-"),
  ]) {
    await assert.rejects(import(specifier), /--cached-only/, specifier);
  }
});
