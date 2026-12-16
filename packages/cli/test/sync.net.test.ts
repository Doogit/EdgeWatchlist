// U4.3: sync against the whole-file-GET recorder on 127.0.0.1 (test/privacy/README.md). Runs under
// `deno task test:net` with --allow-net=127.0.0.1 and no file access but the audit log, so the sync
// keeps its files in a memory store and the samples come in as static JSON imports.
import { strict as assert } from "node:assert";
import { memoryStore, readLocalIndex, sync } from "../src/sync.ts";
import { startRecorder } from "./privacy/recorder.ts";
import { baseIndex, CLI_VERSION, encode, type Entry, fixtureFiles, HOUR, INGEST_AT, type Json, sample, sha256Hex } from "./sync-fixtures.ts";

Deno.test("sync over the recorder: only whole-file GETs of published paths, index first, every file once in index order", async () => {
  const files: Record<string, Uint8Array<ArrayBuffer>> = { "/v1/index.json": encode(baseIndex()) };
  for (const [p, b] of await fixtureFiles()) files[`/${p}`] = b;
  const entries: Entry[] = baseIndex().files;
  const rec = await startRecorder(files, CLI_VERSION);
  try {
    const store = memoryStore();
    const r = await sync(store, {
      fetch: globalThis.fetch,
      baseUrl: rec.baseUrl,
      now: () => new Date(INGEST_AT + HOUR),
      cliVersion: CLI_VERSION,
    });
    assert.equal(r.exitCode, 0, r.messages.join("\n"));
    assert.equal(readLocalIndex(store)?.seq, 1);
    rec.assertFetchedExactly(["/v1/index.json", ...entries.map((e) => `/${e.path}`)]);
  } finally {
    await rec.close();
  }
});

Deno.test("sync over the recorder (U3.12): a vendor-part set is fetched whole, every part once in index order", async () => {
  const files: Record<string, Uint8Array<ArrayBuffer>> = {};
  for (const [p, b] of await fixtureFiles()) files[`/${p}`] = b;
  const idx = baseIndex();
  idx.schema_version = "1.1";
  // fortinet as a set of 2 parts, one CVE each, in place of its vendor file.
  const forti = sample.fortinet();
  const partEntries: Json[] = [];
  for (const [i, cves] of [[forti.cves[0]], forti.cves.slice(1)].entries()) {
    const n = i + 1;
    const bytes = encode({ ...forti, part: { n, of: 2 }, cves, unmapped_products: n === 1 ? forti.unmapped_products : [] });
    const sha256 = await sha256Hex(bytes);
    const path = `v1/vendor-parts/fortinet.p${n}.${sha256.slice(0, 16)}.json`;
    files[`/${path}`] = bytes;
    partEntries.push({ kind: "vendor-part", name: `fortinet.p${n}`, path, sha256, bytes: bytes.byteLength, vendor: "fortinet", part: n, parts: 2 });
  }
  const at = idx.files.findIndex((f: Json) => f.kind === "vendor" && f.name === "fortinet");
  delete files[`/${idx.files[at].path}`];
  idx.files.splice(at, 1, ...partEntries);
  files["/v1/index.json"] = encode(idx);
  const rec = await startRecorder(files, CLI_VERSION);
  try {
    const store = memoryStore();
    const r = await sync(store, {
      fetch: globalThis.fetch,
      baseUrl: rec.baseUrl,
      now: () => new Date(INGEST_AT + HOUR),
      cliVersion: CLI_VERSION,
    });
    assert.equal(r.exitCode, 0, r.messages.join("\n"));
    assert.deepEqual(r.outOfSync, []);
    assert.equal(readLocalIndex(store)?.files.filter((f) => f.kind === "vendor-part").length, 2);
    rec.assertFetchedExactly(["/v1/index.json", ...idx.files.map((e: Entry) => `/${e.path}`)]);
  } finally {
    await rec.close();
  }
});

Deno.test("sync over the recorder: a second sync sends only a conditional GET of index.json", async () => {
  const files: Record<string, Uint8Array<ArrayBuffer>> = { "/v1/index.json": encode(baseIndex()) };
  for (const [p, b] of await fixtureFiles()) files[`/${p}`] = b;
  const rec = await startRecorder(files, CLI_VERSION);
  try {
    const store = memoryStore();
    const deps = { fetch: globalThis.fetch, baseUrl: rec.baseUrl, now: () => new Date(INGEST_AT + HOUR), cliVersion: CLI_VERSION };
    assert.equal((await sync(store, deps)).exitCode, 0);
    const before = rec.requests.length;
    assert.equal((await sync(store, deps)).exitCode, 0);
    const second = rec.requests.slice(before);
    assert.deepEqual(second.map((q) => new URL(q.url).pathname), ["/v1/index.json"]);
    assert.ok(second[0].headers.some(([k]) => k === "if-none-match"), "the second index fetch is conditional");
    rec.assertWholeFileGets(second.length + before);
  } finally {
    await rec.close();
  }
});
