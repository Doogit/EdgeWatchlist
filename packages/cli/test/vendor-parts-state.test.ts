// U3.12 r2: the history's record_vanished sweep (state.ts) reads a vendor-part set as one vendor file.
// A device's history is written over a single fortinet file; the vendor then moves to a 2-part set.
import { strict as assert } from "node:assert";
import { type CheckItem, runCheck } from "../src/check.ts";
import { fileStateWriter } from "../src/state.ts";
import { LOCAL_INDEX, type Store } from "../src/sync.ts";
import { checkStore, csv, fresh, HEADER } from "./check-fixtures.ts";
import { decode, encode, type Json, sha256Hex } from "./sync-fixtures.ts";

const CVE_X = "CVE-2025-43892";
const FORTI = "Acme,fw-edge-01,Fortinet,FortiOS,7.2.5,,,";

async function runRow(dir: string, store: Store, at: Date): Promise<CheckItem[]> {
  const r = await runCheck({
    csv: csv([HEADER, FORTI]),
    store,
    now: fresh,
    stateWriter: fileStateWriter({ dir, now: () => at, store, warn: () => {} }),
  });
  assert.ok(r.ok);
  return r.result.devices[0].items;
}

// Replace the fortinet vendor file with a 2-part set built from it, after `change`. `xFirst` puts CVE_X alone in
// part 1, so the sweep must read more than the last part.
async function toParts(store: Store, change: (f: Json) => void, xFirst = false) {
  const index = decode(store.read(LOCAL_INDEX) as Uint8Array);
  const i = index.files.findIndex((f: Json) => f.kind === "vendor" && f.name === "fortinet");
  const file = decode(store.read(index.files[i].path) as Uint8Array);
  change(file);
  const isX = (c: Json) => c.id === CVE_X;
  const halves = xFirst
    ? [file.cves.filter(isX), file.cves.filter((c: Json) => !isX(c))]
    : [file.cves.slice(0, 1), file.cves.slice(1)];
  if (xFirst) assert.ok(halves[0].length === 1 && halves[1].length > 0, "CVE_X alone in part 1, others in part 2");
  const entries: Json[] = [];
  for (const [k, cves] of halves.entries()) {
    const n = k + 1;
    const body = { ...file, part: { n, of: 2 }, cves, unmapped_products: n === 1 ? file.unmapped_products : [] };
    const bytes = encode(body);
    const sha256 = await sha256Hex(bytes);
    const e = {
      kind: "vendor-part",
      name: `fortinet.p${n}`,
      path: `v1/vendor-parts/fortinet.p${n}.${sha256.slice(0, 16)}.json`,
      sha256,
      bytes: bytes.byteLength,
      vendor: "fortinet",
      part: n,
      parts: 2,
    };
    store.write(e.path, bytes);
    entries.push(e);
  }
  index.files.splice(i, 1, ...entries);
  store.write(LOCAL_INDEX, encode(index));
}

// As state.test.ts: remove the temp state dir file by file.
function cleanup(dir: string): void {
  for (const e of Deno.readDirSync(dir)) {
    if (e.isDirectory) cleanup(`${dir}/${e.name}`);
    else Deno.removeSync(`${dir}/${e.name}`);
  }
  Deno.removeSync(dir);
}

const vanished = (items: CheckItem[]) => items.filter((i) => i.code === "record_vanished").map((i) => i.cve);
const day = (n: number) => new Date(Date.UTC(2026, 11, 10 + n, 10));

for (const [name, change, want, xFirst] of [
  ["(+) kept in a part: not vanished", (_f: Json) => {}, []],
  ["(+) kept alone in part 1 of 2: not vanished", (_f: Json) => {}, [], true],
  [
    "(-) dropped from every part: vanished",
    (f: Json) => {
      f.cves = f.cves.filter((c: Json) => c.id !== CVE_X);
    },
    [CVE_X],
  ],
  [
    "(-) kept but no entry names the device's product any more: vanished",
    (f: Json) => {
      for (const c of f.cves) if (c.id === CVE_X) for (const e of c.entries) e.product = "fortiweb";
    },
    [CVE_X],
  ],
] as const) {
  Deno.test(`U3.12 r2 record_vanished over a part set: ${name}`, async () => {
    const root = await Deno.makeTempDir();
    try {
      const dir = `${root}/state`;
      const store = await checkStore();
      const first = await runRow(dir, store, day(0));
      assert.ok(
        first.some((i) => i.cve === CVE_X && (i.verdict === "affected" || i.verdict === "unverified")),
        JSON.stringify(first.map((i) => [i.cve, i.verdict])),
      );
      await toParts(store, change as (f: Json) => void, xFirst === true);
      const items = await runRow(dir, store, day(1));
      assert.deepEqual(vanished(items), want, JSON.stringify(items.map((i) => [i.cve, i.verdict, i.code])));
    } finally {
      cleanup(root);
    }
  });
}
