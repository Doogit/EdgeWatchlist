// U4.8: the shared loader that reads one verified, held file of a kind from the synced local copy
// (ARCHITECTURE 4.1, 4.3). The oracle is the published sample set in schemas/v1/fixtures.
import { strict as assert } from "node:assert";
import { loadLocalFile } from "../src/local-data.ts";
import { LOCAL_INDEX, memoryStore } from "../src/sync.ts";
import { syncedStore } from "./local-data.ts";
import { baseIndex, encode, HOUR, INGEST_AT, sample } from "./sync-fixtures.ts";

const at = (ms: number) => () => new Date(ms);
const fresh = at(INGEST_AT + HOUR);

Deno.test("loader: returns the parsed file and the local index for a held, verified kind", async () => {
  const r = await loadLocalFile(await syncedStore(), "safe-versions", fresh);
  assert.ok(r.ok);
  assert.deepEqual(r.data, sample.safeVersions());
  assert.equal(r.index.seq, baseIndex().seq);
  const c = await loadLocalFile(await syncedStore(), "catalog", fresh);
  assert.ok(c.ok);
  assert.deepEqual(c.data, sample.catalog());
});

Deno.test("loader: no synced data is refused with a run-sync message", async () => {
  const r = await loadLocalFile(memoryStore(), "safe-versions", fresh);
  assert.ok(!r.ok);
  assert.ok(r.reason.includes("edge-watchlist sync"), r.reason);
});

Deno.test("loader: an unreadable local index is refused", async () => {
  const store = memoryStore();
  store.write(LOCAL_INDEX, new TextEncoder().encode("{not json"));
  const r = await loadLocalFile(store, "safe-versions", fresh);
  assert.ok(!r.ok);
  assert.ok(r.reason.includes("edge-watchlist sync"), r.reason);
});

Deno.test("loader: data older than 24 hours is refused as stale", async () => {
  const r = await loadLocalFile(await syncedStore(), "safe-versions", at(INGEST_AT + 24 * HOUR + 1));
  assert.ok(!r.ok);
  assert.ok(r.reason.includes("stale"), r.reason);
  const ok = await loadLocalFile(await syncedStore(), "safe-versions", at(INGEST_AT + 24 * HOUR));
  assert.ok(ok.ok, "exactly 24 hours is not stale");
});

Deno.test("loader: a last ingest more than 24 hours in the future is refused", async () => {
  const r = await loadLocalFile(await syncedStore(), "safe-versions", at(INGEST_AT - 24 * HOUR - 1));
  assert.ok(!r.ok);
});

Deno.test("loader: a kind missing from the local index is refused", async () => {
  const store = await syncedStore((i) => {
    i.files = i.files.filter((f: { kind: string }) => f.kind !== "safe-versions");
  });
  const r = await loadLocalFile(store, "safe-versions", fresh);
  assert.ok(!r.ok);
  assert.ok(r.reason.includes("not in the local data"), r.reason);
});

Deno.test("loader (review r1 N2): out_of_sync holds vendor slugs, so a vendor slugged like a kind does not block the kind", async () => {
  const store = await syncedStore((i) => {
    i.out_of_sync = ["safe-versions", "catalog"];
  });
  const r = await loadLocalFile(store, "safe-versions", fresh);
  assert.ok(r.ok);
});

Deno.test("loader (review r1 S1): a single-kind entry is found by kind, whatever its name", async () => {
  const store = await syncedStore((i) => {
    const e = i.files.find((f: { kind: string }) => f.kind === "safe-versions");
    e.name = "safe_versions";
  });
  const r = await loadLocalFile(store, "safe-versions", fresh);
  assert.ok(r.ok);
});

Deno.test("loader: a held file that is gone or no longer matches its sha256 is refused", async () => {
  const gone = await syncedStore();
  const path = (JSON.parse(new TextDecoder().decode(gone.read(LOCAL_INDEX) as Uint8Array)).files as { kind: string; path: string }[])
    .find((f) => f.kind === "safe-versions")?.path as string;
  const changed = await syncedStore();
  changed.write(path, encode({ ...sample.safeVersions(), rows: [] }));
  const a = await loadLocalFile(changed, "safe-versions", fresh);
  assert.ok(!a.ok);
  assert.ok(a.reason.includes("edge-watchlist sync"), a.reason);
  gone.remove(path);
  const b = await loadLocalFile(gone, "safe-versions", fresh);
  assert.ok(!b.ok);
  assert.ok(b.reason.includes("edge-watchlist sync"), b.reason);
});

Deno.test("loader: a file whose schema_version is newer or not 1.x is refused", async () => {
  for (const [sv, word] of [["2.0", "update the CLI"], ["x", "schema_version"]]) {
    const bad = { ...sample.safeVersions(), schema_version: sv };
    const bytes = encode(bad);
    const store = await syncedStore();
    const idx = JSON.parse(new TextDecoder().decode(store.read(LOCAL_INDEX) as Uint8Array));
    const e = idx.files.find((f: { kind: string }) => f.kind === "safe-versions");
    const hex = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
    e.sha256 = hex;
    e.bytes = bytes.byteLength;
    e.path = `v1/safe-versions.${hex.slice(0, 16)}.json`;
    store.write(e.path, bytes);
    store.write(LOCAL_INDEX, encode(idx));
    const r = await loadLocalFile(store, "safe-versions", fresh);
    assert.ok(!r.ok);
    assert.ok(r.reason.includes(word), r.reason);
  }
});

Deno.test("loader: a reason never repeats text from the data files", async () => {
  const r = await loadLocalFile(await syncedStore(), "safe-versions", at(INGEST_AT + 48 * HOUR));
  assert.ok(!r.ok);
  assert.ok(!/fortios|fireware/i.test(r.reason));
});
