// U3.6 / F-08: trainOf(product, version), the one rule that puts a version in a release train. Tests written
// before the change. A version maps to its own train, never a neighbour's; anything the product's version
// pattern does not accept (D-22) has no train.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { trainOf } from "../src/train.ts";

// Real catalog patterns, read by product name so the test follows the catalog.
interface CatalogProduct { name: string; version_pattern?: string | null }
const catalogDir = new URL("../../../catalog/vendors/", import.meta.url);
const products: CatalogProduct[] = readdirSync(catalogDir)
  .filter((f) => f.endsWith(".json"))
  .flatMap((f) => (JSON.parse(readFileSync(new URL(f, catalogDir), "utf8")) as { products?: CatalogProduct[] }).products ?? []);
const pattern = (name: string): string => {
  const p = products.find((x) => x.name === name)?.version_pattern;
  if (!p) throw new Error(`catalog product ${name} has no version_pattern`);
  return p;
};

// FortiOS-like, but two or three components so "7.0" is accepted too.
const TWO_OR_THREE = String.raw`^[vV]?\d{1,2}\.\d{1,2}(\.\d{1,2})?$`;
const forti = { vendor: "Fortinet", versionPattern: TWO_OR_THREE };

test("a version maps to its own train, never a neighbour's", () => {
  assert.equal(trainOf(forti, "7.10.1"), "7.10");
  assert.equal(trainOf(forti, "7.1.3"), "7.1");
  assert.equal(trainOf(forti, "7.0"), "7.0");
  assert.equal(trainOf(forti, "7.0.12"), "7.0");
  assert.equal(trainOf(forti, "7.1"), "7.1");
  assert.equal(trainOf(forti, "7.10"), "7.10");
  // The "v" prefix and surrounding spaces are read as evaluate reads them.
  assert.equal(trainOf(forti, "v7.4.5"), "7.4");
  assert.equal(trainOf(forti, " 7.4.5 "), "7.4");
  // Negatives on the same inputs: the neighbour train is never the answer.
  assert.notEqual(trainOf(forti, "7.10.1"), "7.1");
  assert.notEqual(trainOf(forti, "7.1.3"), "7.10");
  assert.notEqual(trainOf(forti, "7.0.12"), "7.0.1");
});

test("real catalog patterns: Fortinet, Cisco ASA, pfSense Plus and UniFi shapes", () => {
  assert.equal(trainOf({ vendor: "Fortinet", versionPattern: pattern("FortiOS") }, "7.4.5"), "7.4");
  assert.equal(trainOf({ vendor: "Fortinet", versionPattern: pattern("FortiOS") }, "7.6.10"), "7.6");
  const asa = { vendor: "Cisco", versionPattern: pattern("Cisco Secure Firewall Adaptive Security Appliance (ASA) Software") };
  assert.equal(trainOf(asa, "9.18.4.22"), "9.18");
  assert.equal(trainOf(asa, "9.1.7"), "9.1");
  // Leading zeros are kept as written; the pfSense profile drops "-RELEASE".
  const plus = { vendor: "Netgate", versionPattern: pattern("pfSense Plus") };
  assert.equal(trainOf(plus, "23.05.1"), "23.05");
  assert.equal(trainOf(plus, "25.07-RELEASE"), "25.07");
  assert.equal(trainOf(plus, "24.11"), "24.11");
  assert.equal(trainOf({ vendor: "Ubiquiti Inc", versionPattern: pattern("Dream Machines") }, "4.3.20"), "4.3");
  // Negative: FortiOS needs three components, so a build suffix fails the pattern and has no train.
  assert.equal(trainOf({ vendor: "Fortinet", versionPattern: pattern("FortiOS") }, "7.4.5-build2878"), null);
  assert.equal(trainOf({ vendor: "Fortinet", versionPattern: pattern("FortiOS") }, "7.4"), null);
});

test("SonicOS build shapes: the build number and letter suffix do not change the train", () => {
  // SonicOS has no catalog pattern yet; this is a SonicOS-shaped test pattern.
  const sonic = { vendor: "SonicWall", versionPattern: String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,2})?-\d{1,5}[a-z]{0,3}$` };
  assert.equal(trainOf(sonic, "7.0.1-5145"), "7.0");
  assert.equal(trainOf(sonic, "7.3.3-7015"), "7.3");
  assert.equal(trainOf(sonic, "6.5.5.1-6n"), "6.5");
  assert.equal(trainOf(sonic, "8.2.2-8015"), "8.2");
  // Negative: no build number fails this pattern.
  assert.equal(trainOf(sonic, "7.0.1"), null);
});

test("no train: version failing the pattern, no pattern, unreadable pattern", () => {
  // Positive control first.
  assert.equal(trainOf(forti, "7.4.5"), "7.4");
  assert.equal(trainOf(forti, "7.4.5-build2878"), null);
  assert.equal(trainOf(forti, "7.4.5.1"), null);
  for (const versionPattern of [null, undefined, ""]) {
    assert.equal(trainOf({ vendor: "Fortinet", versionPattern }, "7.4.5"), null, String(versionPattern));
  }
  assert.equal(trainOf({ vendor: "Fortinet" }, "7.4.5"), null);
  // Does not compile; refused for backtracking (D-22), as evaluate refuses them.
  assert.equal(trainOf({ vendor: "Fortinet", versionPattern: "^(" }, "7.4.5"), null);
  assert.equal(trainOf({ vendor: "Fortinet", versionPattern: String.raw`^(\d+)+\.\d\.\d$` }, "7.4.5"), null);
});

test("no train: one component, over 64 characters, or not a string; never throws", () => {
  const loose = { vendor: "Fortinet", versionPattern: String.raw`^\d{1,2}(\.\d{1,2})?$` };
  // Positive control first: two components are a train.
  assert.equal(trainOf(loose, "7.4"), "7.4");
  assert.equal(trainOf(loose, "7"), null);
  const any = { vendor: "Fortinet", versionPattern: "^.+$" };
  assert.equal(trainOf(any, `7.4.${"1".repeat(60)}`), "7.4"); // 64 characters: still read
  assert.equal(trainOf(any, `7.4.${"1".repeat(61)}`), null); // 65 characters
  assert.equal(trainOf(any, "beta"), null);
  for (const version of [7.4, undefined, null]) {
    assert.equal(trainOf(any, version as unknown as string), null, String(version));
  }
});
