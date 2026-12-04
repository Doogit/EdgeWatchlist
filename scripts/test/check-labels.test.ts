// Format contract for docs/labels/labelled-set.json (see docs/labels/README.md):
// {
//   "schema_version": "1.0",
//   "seed": <integer>,
//   "sampling": "<one line, points to docs/labels/SAMPLING.md>",
//   "labels": [ {
//     "cve_id": "CVE-YYYY-NNNN+", "vendor": <catalog vendor id>, "product": <catalog product id of that vendor>,
//     "version": "<non-empty>", "expected": "affected" | "not_affected",
//     "advisory_url": "https://...", "quote": "<non-empty text copied from the advisory>",
//     "version_range": "<affected range as the advisory states it>", "labelled_on": "YYYY-MM-DD"
//   } ]
// }
// Unique on (cve_id, product, version). 30 to 40 distinct cve_ids in the real file.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { loadCatalog, validateLabels, validateLabelsText } from "../check-labels.ts";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const realPath = fileURLToPath(new URL("../../docs/labels/labelled-set.json", import.meta.url));

const catalog = {
  vendors: [
    { id: "fortinet", products: ["fortinet-fortios", "fortinet-fortiproxy"] },
    { id: "cisco", products: ["cisco-asa"] },
  ],
};

// biome-ignore lint/suspicious/noExplicitAny: test builder mutates arbitrary shapes
type Json = any;

const label = (o: Json = {}): Json => ({
  cve_id: "CVE-2024-21762",
  vendor: "fortinet",
  product: "fortinet-fortios",
  version: "7.4.2",
  expected: "affected",
  advisory_url: "https://fortiguard.example/psirt/FG-IR-24-015",
  quote: "FortiOS 7.4.0 through 7.4.2 are affected.",
  version_range: "7.4.0 through 7.4.2",
  labelled_on: "2026-12-04",
  ...o,
});

const doc = (o: Json = {}): Json => ({
  schema_version: "1.0",
  seed: 42,
  sampling: "See docs/labels/SAMPLING.md",
  labels: [label()],
  ...o,
});

function bad(data: unknown, pattern: RegExp): void {
  const errors = validateLabels(data, catalog);
  assert.ok(errors.length >= 1, "expected at least one error");
  assert.ok(errors.some((e) => pattern.test(e)), JSON.stringify(errors));
}

function without(key: string): Json {
  const l = label();
  delete l[key];
  return l;
}

test("minimal valid fixture passes", () => {
  assert.deepEqual(validateLabels(doc(), catalog), []);
});

test("not_affected is a valid expected value", () => {
  assert.deepEqual(validateLabels(doc({ labels: [label({ expected: "not_affected" })] }), catalog), []);
});

test("real labelled-set.json exists, parses and passes with zero errors", () => {
  assert.ok(existsSync(realPath), "docs/labels/labelled-set.json is missing");
  const errors = validateLabelsText(readFileSync(realPath, "utf8"), loadCatalog(repoRoot));
  assert.deepEqual(errors, []);
});

test("real labelled-set.json covers 30 to 40 distinct cve_ids", () => {
  assert.ok(existsSync(realPath), "docs/labels/labelled-set.json is missing");
  const j = JSON.parse(readFileSync(realPath, "utf8"));
  const n = new Set((j.labels as { cve_id: string }[]).map((l) => l.cve_id)).size;
  assert.ok(n >= 30 && n <= 40, `distinct cve_ids: ${n}`);
});

test("every vendor in the real labelled-set.json is a catalog vendor", () => {
  assert.ok(existsSync(realPath), "docs/labels/labelled-set.json is missing");
  const ids = new Set(loadCatalog(repoRoot).vendors.map((v) => v.id));
  const j = JSON.parse(readFileSync(realPath, "utf8"));
  for (const l of j.labels as { vendor: string }[]) assert.ok(ids.has(l.vendor), `unknown vendor ${l.vendor}`);
});

test("rejects missing advisory_url", () => bad(doc({ labels: [without("advisory_url")] }), /advisory_url/));
test("rejects non-https advisory_url", () =>
  bad(doc({ labels: [label({ advisory_url: "http://example.com/a" })] }), /advisory_url/));
test("rejects empty quote", () => bad(doc({ labels: [label({ quote: "" })] }), /quote/));
test("rejects missing product", () => bad(doc({ labels: [without("product")] }), /product/));
test("rejects product not in that vendor's catalog products", () =>
  bad(doc({ labels: [label({ product: "cisco-asa" })] }), /product/));
test("rejects missing version", () => bad(doc({ labels: [without("version")] }), /version/));
test("rejects expected not_listed", () => bad(doc({ labels: [label({ expected: "not_listed" })] }), /expected/));
test("rejects expected unverified", () => bad(doc({ labels: [label({ expected: "unverified" })] }), /expected/));
test("rejects GHSA id as cve_id", () => bad(doc({ labels: [label({ cve_id: "GHSA-xxxx" })] }), /cve_id/));
test("rejects malformed CVE id", () => bad(doc({ labels: [label({ cve_id: "CVE-24-1" })] }), /cve_id/));
test("rejects unknown vendor", () => bad(doc({ labels: [label({ vendor: "nosuchvendor" })] }), /vendor/));
test("rejects duplicate (cve_id, product, version)", () =>
  bad(doc({ labels: [label(), label({ quote: "other" })] }), /duplicate/i));
test("rejects empty labels array", () => bad(doc({ labels: [] }), /labels/));
test("rejects wrong schema_version", () => bad(doc({ schema_version: "2.0" }), /schema_version/));

test("rejects malformed JSON file text", () => {
  const errors = validateLabelsText("{ not json", catalog);
  assert.ok(errors.length >= 1);
  assert.ok(errors.some((e) => /json/i.test(e)), JSON.stringify(errors));
});
