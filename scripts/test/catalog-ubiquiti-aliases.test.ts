// U2.4 Ubiquiti aliases: 13 CNA product strings were held out of the alias PR because the matcher read
// Ubiquiti's equal-bound ranges ({version: X, lessThan: X}, CVE-2025-23091) as empty and answered
// not_affected. Since normaliser version 5 such a range is unparsed (unverified), so the aliases go back in.
// Written before the data change: red until the catalog carries it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { evaluate } from "../../packages/matcher/src/evaluate.ts";
import { normalizeEntry } from "../../packages/matcher/src/normalize.ts";
import type { CnaAffected } from "../../packages/matcher/src/types.ts";

type Alias = { source: string; vendor: string; product: string };
type Product = { slug: string; version_pattern?: string | null; aliases?: Alias[] };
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

// The reason they were held: the real CVE-2025-23091 record, read through the catalog's aliases and patterns,
// must never clear a version of a patterned product (rule 2). Every version stays unverified.
const u210b = JSON.parse(
  readFileSync(new URL("../../packages/matcher/fixtures/u2-10b-cves.json", import.meta.url), "utf8"),
) as { id: string; affected: CnaAffected[] }[];
for (const slug of ["dream-machines", "cloud-gateways"])
  test(`A2: ${slug} under its catalog pattern never clears on the equal-bound record CVE-2025-23091 (affected below X, unverified from X)`, () => {
    const p = ubiquiti.products.find((x) => x.slug === slug);
    assert.ok(p?.version_pattern, `${slug} has a pattern`);
    const names = new Set((p.aliases ?? []).filter((a) => a.source === "cna").map((a) => a.product));
    const rec = u210b.find((r) => r.id === "CVE-2025-23091");
    assert.ok(rec, "CVE-2025-23091 missing from u2-10b-cves.json");
    const mine = rec.affected.filter((a) => names.has(a.product ?? ""));
    assert.deepEqual(
      mine.map((a) => a.product).sort(),
      Object.entries(HELD)
        .filter(([product, s]) => s === slug && rec.affected.some((a) => a.product === product))
        .map(([product]) => product)
        .sort(),
    );
    assert.ok(mine.length > 0);
    const entries = mine.map((a) => normalizeEntry(a, { filedByVendor: true }));
    for (const version of ["4.0.6", "4.1.12", "4.1.13", "4.2.0", "5.0.6"]) {
      assert.ok(new RegExp(p.version_pattern).test(version), `${slug} pattern accepts ${version}`);
      // Since NORMALIZER_VERSION 12 (U2.18) Ubiquiti's affected "X .. < X" is affected below X and unverified from X up.
      const expected: string = version === "4.0.6" || version === "4.1.12" ? "affected" : "unverified";
      assert.equal(evaluate(entries, { version, versionPattern: p.version_pattern }).status, expected, `${slug} ${version}`);
    }
  });
