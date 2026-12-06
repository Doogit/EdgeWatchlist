// The normal CLI test step has no network permission at all (U4.11a). It runs in that step, so if
// the step is given --allow-net (any form), -A or remote imports, these fail.
import { strict as assert } from "node:assert";

const hosts = ["127.0.0.1", "localhost", "example.com", "1.1.1.1"];

Deno.test("no-net step: no host is granted net or import permission", () => {
  assert.notEqual(Deno.permissions.querySync({ name: "net" }).state, "granted", "net (any host) is granted");
  for (const host of hosts) {
    assert.notEqual(Deno.permissions.querySync({ name: "net", host }).state, "granted", `net ${host} is granted`);
  }
  for (const host of ["esm.sh", "jsr.io", "deno.land", "example.com"]) {
    const d = { name: "import", host } as unknown as Deno.PermissionDescriptor;
    assert.notEqual(Deno.permissions.querySync(d).state, "granted", `import ${host} is granted`);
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

// .invalid never resolves, so even a wrongly granted import makes no real request. The specifier is
// built at runtime so the module graph does not try to fetch it before the test runs.
Deno.test("no-net step: a remote dynamic import is refused", async () => {
  const url = ["https://example.invalid", "x.js"].join("/");
  await assert.rejects(import(url), /Requires import access/);
});
