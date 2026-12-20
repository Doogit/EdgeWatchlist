// Every catalog product that has CVEs carries observed.version_examples, so the synthetic inventory (set G) tests
// a real spelling instead of a placeholder. Examples are fixed-in bounds read from the published rules
// (index seq 418, 2026-12-19), up to three per product, with QNAP's " ( date )" suffix left off.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const vendorsDir = fileURLToPath(new URL("../../catalog/vendors/", import.meta.url));
type Product = { slug: string; observed?: { cves?: number; version_examples?: string[] } };
const products = new Map<string, Product>();
for (const f of readdirSync(vendorsDir).filter((f) => f.endsWith(".json")))
  for (const p of (JSON.parse(readFileSync(`${vendorsDir}${f}`, "utf8")) as { products: Product[] }).products) products.set(p.slug, p);

// No example exists: the product's one record (CVE-2018-0147) lists only the product name as its version.
const NO_EXAMPLE = ["cisco-secure-access-control-system"];

const FILLED: Record<string, string[]> = {
  "photo-station": ["6.4.2", "6.0.22", "5.7.18"],
  "qulog-center": ["1.5.0.738", "1.7.0.827", "1.8.2.923"],
  "media-streaming-add-on": ["500.1.1.5", "500.1.1.6"],
  qunetswitch: ["2.0.4.0415", "2.0.5.0906"],
  qufirewall: ["2.3.3", "2.4.1"],
  "qnap-helpdesk": ["3.0.3", "3.3.1", "3.3.3"],
  "mars-multi-application-recovery-service": ["1.2.1.1686"],
  myqnapcloud: ["1.0.52"],
  qfiling: ["3.13.1"],
  "malware-remover": ["6.6.8.20251023"],
  "music-station": ["5.4.0"],
};

for (const [slug, want] of Object.entries(FILLED))
  test(`version examples: ${slug} carries the published fixed-in versions`, () => {
    assert.deepEqual(products.get(slug)?.observed?.version_examples, want);
  });

test("version examples: every product with CVEs has at least one, except the named no-example products", () => {
  const missing = [...products.values()]
    .filter((p) => (p.observed?.cves ?? 0) > 0 && !(p.observed?.version_examples ?? []).length)
    .map((p) => p.slug);
  assert.deepEqual(missing, NO_EXAMPLE);
});
