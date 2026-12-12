// U2.4 Ubiquiti aliases: 13 CNA product strings were held out of the alias PR because the matcher read
// Ubiquiti's equal-bound ranges ({version: X, lessThan: X}, CVE-2025-23091) as empty and answered
// not_affected. Since normaliser version 5 such a range is unparsed (unverified), so the aliases go back in.
// Written before the data change: red until the catalog carries it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

type Alias = { source: string; vendor: string; product: string };
type Product = { slug: string; aliases?: Alias[] };
const ubiquiti: { products: Product[]; out_of_scope?: Alias[] } = JSON.parse(
  readFileSync(new URL("../../catalog/vendors/ubiquiti.json", import.meta.url), "utf8"),
);

// CNA product string -> the catalog product it names
const HELD: Record<string, string> = {
  UDM: "dream-machines",
  "UDM-Pro": "dream-machines",
  "UDM-SE": "dream-machines",
  "UDM-Pro-Max": "dream-machines",
  UDW: "dream-wall",
  "UCG-Max": "cloud-gateways",
  EFG: "enterprise-fortress-gateway",
  UCK: "cloud-keys",
  "UCK-Enterprise": "cloud-keys",
  UCKP: "cloud-keys",
  UNVR: "network-video-recorders",
  "UNVR PRO": "network-video-recorders",
  "UniFi Network Server": "unifi-network-application",
};

test("A1: the 13 held Ubiquiti CNA strings are each an alias of exactly one product, the expected one, and not out of scope", () => {
  assert.equal(Object.keys(HELD).length, 13);
  for (const [product, slug] of Object.entries(HELD)) {
    const owners = ubiquiti.products.filter((p) =>
      (p.aliases ?? []).some((a) => a.source === "cna" && a.vendor === "Ubiquiti Inc" && a.product === product),
    );
    assert.deepEqual(
      owners.map((p) => p.slug),
      [slug],
      `${product} should be an alias of ${slug}`,
    );
    assert.ok(!(ubiquiti.out_of_scope ?? []).some((a) => a.product === product), `${product} is out of scope`);
  }
});
