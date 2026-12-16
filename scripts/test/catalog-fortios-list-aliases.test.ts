// FortiOS list-string aliases: four Fortinet CNA records name FortiOS and another product in one product string,
// with all their versions as prose in one value ("FortiOS 7.2.1, 7.2.0, ...; FortiProxy ..."). They were held
// unmapped while the matcher compared such a value by plain equality and gave not_listed for versions it names
// (CVE-2022-40684, FortiOS 7.0.5). Since U2.10f such a value is never equality-matched, so the strings may map to
// fortios: every FortiOS version on them stays unverified, and none gives a safe version.
// Written before the data change: A1 is red until the catalog carries the aliases.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { evaluate } from "../../packages/matcher/src/evaluate.ts";
import { normalizeEntry } from "../../packages/matcher/src/normalize.ts";
import { buildSafeVersionTable } from "../../packages/matcher/src/safe-versions.ts";
import type { CnaAffected, NormalizedEntry } from "../../packages/matcher/src/types.ts";

type Alias = { source: string; vendor: string; product: string };
type Product = { slug: string; version_pattern?: string | null; aliases?: Alias[] };
const fortinet: { products: Product[]; out_of_scope?: Alias[] } = JSON.parse(
  readFileSync(new URL("../../catalog/vendors/fortinet.json", import.meta.url), "utf8"),
);
type Rec = { id: string; affected: CnaAffected[] };
const records: Rec[] = [
  ...JSON.parse(readFileSync(new URL("./fixtures/catalog/fortios-list-strings.json", import.meta.url), "utf8")),
  ...(JSON.parse(readFileSync(new URL("../../packages/matcher/fixtures/u2-10f-cves.json", import.meta.url), "utf8")) as Rec[]).filter(
    (r) => r.id === "CVE-2022-40684",
  ),
];

// CNA product string -> the records that use it
const STRINGS: Record<string, string[]> = {
  "Fortinet FortiOS, FortiProxy": ["CVE-2018-13379", "CVE-2018-13382"],
  "Fortinet FortiOS, FortiProxy, FortiSwitchManager": ["CVE-2022-40684"],
  "Fortinet FortiOS, fortiADC": ["CVE-2018-13374"],
};

test("A1: each FortiOS list string is an alias of fortios only, and not out of scope", () => {
  for (const product of Object.keys(STRINGS)) {
    const owners = fortinet.products.filter((p) =>
      (p.aliases ?? []).some((a) => a.source === "cna" && a.vendor === "Fortinet" && a.product === product),
    );
    assert.deepEqual(
      owners.map((p) => p.slug),
      ["fortios"],
      `${product} should be an alias of fortios`,
    );
    assert.ok(!(fortinet.out_of_scope ?? []).some((a) => a.product === product), `${product} is out of scope`);
  }
});

const fortios = fortinet.products.find((p) => p.slug === "fortios");
const pattern = fortios?.version_pattern ?? "";
const entriesOf = (id: string): NormalizedEntry[] => {
  const r = records.find((x) => x.id === id);
  assert.ok(r, `${id} is in the fixtures`);
  const mine = r.affected.filter((a) => Object.hasOwn(STRINGS, a.product ?? "") && STRINGS[a.product ?? ""].includes(id));
  assert.equal(mine.length, 1, `${id} has one entry with its list string`);
  return mine.map((a) => normalizeEntry(a, { filedByVendor: true }));
};
// Every version the FortiOS pattern admits with parts 5-7 . 0-6 . 0-12: the versions the records name, the
// versions between and around them, and later releases.
const versions: string[] = [];
for (let a = 5; a <= 7; a++) for (let b = 0; b <= 6; b++) for (let c = 0; c <= 12; c++) versions.push(`${a}.${b}.${c}`);

for (const id of Object.values(STRINGS).flat())
  test(`A2: ${id} under the fortios pattern is unverified for every version`, () => {
    assert.ok(pattern, "fortios has a pattern");
    const entries = entriesOf(id);
    for (const version of versions) {
      assert.ok(new RegExp(pattern).test(version), `pattern accepts ${version}`);
      const v = evaluate(entries, { version, versionPattern: pattern });
      assert.equal(v.status, "unverified", `${id} ${version}: ${v.status} (${v.reason})`);
    }
  });

test("A3: with a fixed CVE on the 6.0 and 7.0 trains, the list records leave no safe version on any train", () => {
  const fixed = normalizeEntry(
    {
      vendor: "Fortinet",
      product: "FortiOS",
      defaultStatus: "unaffected",
      versions: [
        { version: "6.0.0", lessThan: "6.0.5", status: "affected", versionType: "semver" },
        { version: "7.0.0", lessThan: "7.0.7", status: "affected", versionType: "semver" },
      ],
    },
    { filedByVendor: true },
  );
  const table = (extra: string[]) =>
    buildSafeVersionTable({
      product: { id: "fortios", vendor: "Fortinet", versionPattern: pattern },
      cves: [{ id: "CVE-2026-0001", entries: [fixed] }, ...extra.map((id) => ({ id, entries: entriesOf(id) }))],
      unmappedCount: 0,
      asOf: "2026-12-16",
      coverage: { since: "2024-01-01", plus_kev: true },
    });
  // Negative control: without the list records both trains are clear.
  assert.deepEqual(
    table([]).map((r) => [r.train, r.status]),
    [
      ["6.0", "clear_from"],
      ["7.0", "clear_from"],
    ],
  );
  for (const id of Object.values(STRINGS).flat())
    for (const r of table([id])) assert.equal(r.lowest_clear, null, `${id} train ${r.train}: ${r.status} ${r.lowest_clear}`);
});
