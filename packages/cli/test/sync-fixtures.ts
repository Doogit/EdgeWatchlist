// deno-lint-ignore-file no-explicit-any
// The published sample set in schemas/v1/fixtures, as sync tests serve it. index.1.0.json lists the
// real sha256 and bytes of the other samples, so it is a self-consistent published set made outside
// the CLI. Static JSON imports need no read permission, so the 127.0.0.1-only net step can use them.
// The samples are written as JSON.stringify(value, null, 2) + "\n"; fixtureFiles() checks every
// re-encoded file against the index's sha256 and bytes, so a drift fails loudly.
import catalog from "../../../schemas/v1/fixtures/catalog.1.0.json" with { type: "json" };
import index from "../../../schemas/v1/fixtures/index.1.0.json" with { type: "json" };
import safeVersions from "../../../schemas/v1/fixtures/safe-versions.1.0.json" with { type: "json" };
import signals from "../../../schemas/v1/fixtures/signals.1.0.json" with { type: "json" };
import fortinet from "../../../schemas/v1/fixtures/vendor.1.0.json" with { type: "json" };
import sonicwall from "../../../schemas/v1/fixtures/vendor.1.0.sonicwall.json" with { type: "json" };

export type Entry = { kind: string; name: string; path: string; sha256: string; bytes: number };
// The deno-lint-ignore-file line at the top covers this for Deno; both tools need their comment right above.
// biome-ignore lint/suspicious/noExplicitAny: a loose JSON shape the fixtures mutate freely; a narrower type breaks every caller
export type Json = any;

// The CLI's own version, so a version bump cannot leave the tests on a stale string.
export { CLI_VERSION } from "../src/version.ts";
// The sample index's status.last_ingest_at; tests run the clock from here.
export const INGEST_AT = Date.parse("2026-12-02T12:00:00Z");
export const HOUR = 3600_000;

export const encode = (value: unknown): Uint8Array<ArrayBuffer> =>
  new TextEncoder().encode(`${JSON.stringify(value, null, 2)}\n`);
export const decode = (b: Uint8Array): Json => JSON.parse(new TextDecoder().decode(b));

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// A deep copy of the sample index, to change per test.
export const baseIndex = (): Json => structuredClone(index);

// A fresh copy of a sample's parsed value, to change per test.
export const sample = {
  catalog: (): Json => structuredClone(catalog),
  fortinet: (): Json => structuredClone(fortinet),
  sonicwall: (): Json => structuredClone(sonicwall),
  signals: (): Json => structuredClone(signals),
  safeVersions: (): Json => structuredClone(safeVersions),
};

// The index entry a publisher would write for these bytes.
export async function entryFor(kind: string, name: string, bytes: Uint8Array<ArrayBuffer>): Promise<Entry> {
  const sha256 = await sha256Hex(bytes);
  const stem = kind === "vendor" ? `vendors/${name}` : kind;
  return { kind, name, path: `v1/${stem}.${sha256.slice(0, 16)}.json`, sha256, bytes: bytes.byteLength };
}

// path ("v1/...") -> bytes for every file the sample index lists, each checked against its entry.
export async function fixtureFiles(): Promise<Map<string, Uint8Array<ArrayBuffer>>> {
  const out = new Map<string, Uint8Array<ArrayBuffer>>();
  const all = [catalog, fortinet, sonicwall, signals, safeVersions].map(encode);
  for (const e of index.files as Entry[]) {
    let found: Uint8Array<ArrayBuffer> | undefined;
    for (const b of all) if ((await sha256Hex(b)) === e.sha256) found = b;
    if (!found || found.byteLength !== e.bytes) throw new Error(`sample for ${e.path} does not match the index`);
    out.set(e.path, found);
  }
  return out;
}
