// U2.5 no-pattern check (D-22, 2026-12-13): version_pattern stays nullable, and check-catalog lists the active
// products that have none, so none is forgotten. A product with no pattern gives "version pattern not set"
// (unverified) for every version. The list is information, not a failure. Retired products leave the vendor
// files, so every product in them is active.
// Written before the change: red until check-catalog exports unpatternedProducts and prints the list.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import * as checkCatalogModule from "../check-catalog.ts";
import type { CatalogFile } from "../check-catalog.ts";

type Unpatterned = { vendor: string; slug: string; name: string };
const unpatternedProducts = (files: CatalogFile[]): Unpatterned[] => {
  const fn = (checkCatalogModule as Record<string, unknown>).unpatternedProducts;
  assert.equal(typeof fn, "function", "check-catalog does not export unpatternedProducts");
  return (fn as (f: CatalogFile[]) => Unpatterned[])(files);
};

const vendorsDir = fileURLToPath(new URL("../../catalog/vendors/", import.meta.url));
const script = fileURLToPath(new URL("../check-catalog.ts", import.meta.url));
const fx = fileURLToPath(new URL("./fixtures/catalog/", import.meta.url));

// biome-ignore lint/suspicious/noExplicitAny: test builder
type Json = any;
const vendorFile = (slug: string, products: Json[]): CatalogFile => ({
  path: `catalog/vendors/${slug}.json`,
  text: JSON.stringify({ vendor: { slug, name: `${slug} Inc` }, products }),
});
const realFiles = (): CatalogFile[] =>
  readdirSync(vendorsDir)
    .filter((n) => n.endsWith(".json"))
    .sort()
    .map((n) => ({ path: `${vendorsDir}${n}`, text: readFileSync(`${vendorsDir}${n}`, "utf8") }));

test("NP1: lists products whose version_pattern is null or absent, and leaves out patterned ones", () => {
  const files = [
    vendorFile("zeta", [
      { slug: "zeta-b", name: "Zeta B", version_pattern: null },
      { slug: "zeta-a", name: "Zeta A", version_pattern: "^\\d+$" },
    ]),
    vendorFile("alpha", [
      { slug: "alpha-os", name: "AlphaOS" },
      { slug: "alpha-app", name: "Alpha App", version_pattern: null },
    ]),
  ];
  assert.deepEqual(unpatternedProducts(files), [
    { vendor: "alpha", slug: "alpha-app", name: "Alpha App" },
    { vendor: "alpha", slug: "alpha-os", name: "AlphaOS" },
    { vendor: "zeta", slug: "zeta-b", name: "Zeta B" },
  ]);
});

test("NP2: an all-patterned catalog gives an empty list", () => {
  const files = [vendorFile("acme", [{ slug: "acme-os", name: "AcmeOS", version_pattern: "^\\d+$" }])];
  assert.deepEqual(unpatternedProducts(files), []);
});

test("NP3: a file that is not JSON or has no products array is skipped (the lint reports it)", () => {
  const files = [
    { path: "catalog/vendors/broken.json", text: "{" },
    { path: "catalog/vendors/odd.json", text: JSON.stringify({ vendor: { slug: "odd" } }) },
    vendorFile("acme", [{ slug: "acme-os", name: "AcmeOS" }]),
  ];
  assert.deepEqual(unpatternedProducts(files), [{ vendor: "acme", slug: "acme-os", name: "AcmeOS" }]);
});

// Products held on purpose, each with its reason in catalog-version-patterns.test.ts (HELD_NO_PATTERN, N2b),
// plus the two other pfSense products, which keep no pattern (same file, "Other pfSense products").
const NAMED = [
  "ltu-ptp",
  "unifi-protect-application",
  "unifi-access-application",
  "cisco-license-on-prem",
  "cisco-finesse",
  "cisco-telepresence-video-communication-server-vcs-expressway",
  "fortisandbox-cloud",
  "fortisandbox-paas",
  "cisco-utd-snort-ips-engine-software",
  "cisco-secure-email",
  "cisco-ios-xr-software",
  "cisco-meraki-mr-wireless-access-points-software",
  "cisco-meraki-mv-firmware",
  "cisco-campus-gateway-software",
  "cisco-ise-passive-identity-connector",
  "cisco-application-policy-infrastructure-controller-apic",
  "cisco-ios-xe-software",
  "cisco-catalyst-sd-wan-manager",
  "cisco-small-business-rv-series-router-firmware",
  "cisco-ios-software",
  "cisco-nexus-dashboard",
  "cisco-prime-infrastructure",
  "photo-station",
  "cisco-secure-email-and-web-manager",
  "cisco-data-center-network-manager",
  "fortios-6k7k",
  "license-center",
  "notification-center",
  "hyper-data-protector",
  "fireware-os",
  "pfsense",
  // added with no pattern for KEV record CVE-2018-0147 (D-13, 2026-12-14)
  "cisco-secure-access-control-system",
  // held after the 2026-12-28 Cisco audit (8 more Cisco exact-list holds; all 9 remaining Cisco holds pinned)
  "cisco-secure-web-appliance",
  "cisco-catalyst-sd-wan-controller",
  "cisco-sd-wan-vedge",
  "cisco-business-wireless-access-point-software",
  "cisco-fxos",
  "cisco-aironet-access-point-software",
  "cisco-small-business-smart-and-managed-switches",
  "cisco-wireless-lan-controller",
];

// 15 products added with no pattern by the ACKS alias follow-up (panel 2026-12-20): 158 -> 173, 78 -> 93.
// Meraki MX got a pattern (2026-12-22): 93 -> 92. Then SonicOS: 92 -> 91.
// 11 audited Ubiquiti products got patterns (2026-12-28): 91 -> 80.
// 13 audited Fortinet products got patterns (2026-12-28; fortios-6k7k held): 80 -> 67.
// 18 audited QNAP products got patterns (2026-12-28; license-center, notification-center and hyper-data-protector held): 67 -> 49.
// 7 audited Ubiquiti, WatchGuard and pfSense products got patterns (2026-12-28; unifi-network-application hold released): 49 -> 42.
// 2 audited Cisco products got patterns (2026-12-28; 9 more Cisco products held): 42 -> 40.
test("NP4: on the real catalog the list has 40 of 173 products, each truly unpatterned, held ones included", () => {
  const files = realFiles();
  const all = files.flatMap((f) => (JSON.parse(f.text) as { products: { slug: string; version_pattern?: string | null }[] }).products);
  assert.equal(all.length, 173);
  const list = unpatternedProducts(files);
  assert.equal(list.length, 40);
  assert.equal(new Set(list.map((p) => p.slug)).size, 40);
  const bySlug = new Map(all.map((p) => [p.slug, p]));
  for (const p of list) assert.ok(bySlug.get(p.slug)?.version_pattern == null, `${p.slug} has a pattern but is listed`);
  // independent count: every product with a pattern string is left out
  assert.equal(all.filter((p) => typeof p.version_pattern === "string").length, 173 - 40);
  const slugs = new Set(list.map((p) => p.slug));
  for (const s of NAMED) assert.ok(slugs.has(s), `${s} missing from the no-pattern list`);
});

test("NP5: the CLI prints the no-pattern list with its count after OK, and still exits 0", () => {
  const r = spawnSync(process.execPath, ["--import", "tsx", script], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /check-catalog: OK/);
  // the count is pinned once, in NP4; here it only has to agree with the function
  const n = unpatternedProducts(realFiles()).length;
  const header = `${n} active products have no version_pattern (every version is unverified):`;
  assert.ok(r.stdout.includes(header), header);
  assert.match(r.stdout, /^ {2}watchguard\/fireware-os {2}Fireware OS$/m);
  assert.match(r.stdout, /^ {2}pfsense\/pfsense /m);
  assert.ok(r.stdout.indexOf("check-catalog: OK") < r.stdout.indexOf(header), "list follows OK");
});

test("NP6: one unpatterned product reads in the singular; a failing lint prints no list", () => {
  const good = spawnSync(process.execPath, ["--import", "tsx", script, `${fx}good`], { encoding: "utf8" });
  assert.equal(good.status, 0, good.stdout + good.stderr);
  assert.match(good.stdout, /1 active product has no version_pattern \(every version is unverified\):\n {2}acme\/acme-os {2}AcmeOS\n/);
  const bad = spawnSync(process.execPath, ["--import", "tsx", script, `${fx}bad`], { encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.doesNotMatch(bad.stdout + bad.stderr, /no version_pattern/);
});
