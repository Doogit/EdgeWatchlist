// Format contract for docs/labels/labelled-set.json (see docs/labels/README.md):
// {
//   "schema_version": "1.0",
//   "seed": <integer>,
//   "sampling": "<one line, points to docs/labels/SAMPLING.md>",
//   "labels": [ {
//     "cve_id": "CVE-YYYY-NNNN+", "vendor": <catalog vendor id>, "product": <catalog product id of that vendor>,
//     "version": "<non-empty>", "expected": "affected" | "not_affected",
//     "advisory_url": "https://...", "quote": "<non-empty text copied from the advisory>",
//     "version_range": "<affected range as the advisory states it>", "labelled_on": "YYYY-MM-DD",
//     "advisory_revision": "YYYY-MM-DD" | "unknown", "retrieved_on": "YYYY-MM-DD",
//     "conditions": "<optional non-empty text: settings, platform or feature conditions>"
//   } ]
// }
// Unique on (cve_id, product, version). At least 30 distinct cve_ids in the real file.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { distinctCveIdErrors, loadCatalog, revisionGaps, validateLabels, validateLabelsText } from "../check-labels.ts";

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
  advisory_revision: "2024-02-08",
  retrieved_on: "2026-12-04",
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

test("real labelled-set.json covers at least 30 distinct cve_ids", () => {
  assert.ok(existsSync(realPath), "docs/labels/labelled-set.json is missing");
  const j = JSON.parse(readFileSync(realPath, "utf8"));
  assert.deepEqual(distinctCveIdErrors(j), []);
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

test("rejects missing seed", () => {
  const d = doc();
  delete d.seed;
  bad(d, /seed/);
});
test("rejects non-integer seed", () => {
  bad(doc({ seed: 1.5 }), /seed/);
  bad(doc({ seed: "42" }), /seed/);
});
test("rejects missing sampling", () => {
  const d = doc();
  delete d.sampling;
  bad(d, /sampling/);
});
test("rejects missing version_range", () => bad(doc({ labels: [without("version_range")] }), /version_range/));
test("rejects bad labelled_on", () => {
  bad(doc({ labels: [label({ labelled_on: "04/12/2026" })] }), /labelled_on/);
  bad(doc({ labels: [without("labelled_on")] }), /labelled_on/);
});
test("rejects missing or malformed advisory_revision", () => {
  bad(doc({ labels: [without("advisory_revision")] }), /advisory_revision/);
  bad(doc({ labels: [label({ advisory_revision: "Feb 2024" })] }), /advisory_revision/);
});
test("accepts advisory_revision unknown, and revisionGaps counts it", () => {
  const d = doc({ labels: [label({ advisory_revision: "unknown" }), label({ version: "7.4.1" })] });
  assert.deepEqual(validateLabels(d, catalog), []);
  assert.equal(revisionGaps(d), 1);
});
test("rejects missing or malformed retrieved_on", () => {
  bad(doc({ labels: [without("retrieved_on")] }), /retrieved_on/);
  bad(doc({ labels: [label({ retrieved_on: "yesterday" })] }), /retrieved_on/);
});
test("conditions is optional but must be non-empty text when present", () => {
  assert.deepEqual(validateLabels(doc({ labels: [label({ conditions: "Only with VPN enabled" })] }), catalog), []);
  bad(doc({ labels: [label({ conditions: "" })] }), /conditions/);
  bad(doc({ labels: [label({ conditions: 5 })] }), /conditions/);
});
test("real labelled-set.json records conditions for the known conditional CVEs", () => {
  assert.ok(existsSync(realPath), "docs/labels/labelled-set.json is missing");
  const j = JSON.parse(readFileSync(realPath, "utf8"));
  for (const id of ["CVE-2024-20509", "CVE-2026-4266", "CVE-2023-25610"]) {
    const ls = (j.labels as { cve_id: string; conditions?: string }[]).filter((l) => l.cve_id === id);
    assert.ok(ls.length > 0, id);
    for (const l of ls) assert.ok(l.conditions, `${id} needs conditions`);
  }
});

test("rejects a label that is not an object", () => {
  bad(doc({ labels: ["x"] }), /labels\[0\].*object/);
  bad(doc({ labels: [null] }), /labels\[0\].*object/);
  bad(doc({ labels: [[]] }), /labels\[0\].*object/);
});
test("rejects top-level data that is not an object", () => {
  for (const d of [null, [], "x", 5]) bad(d, /object/);
});

test("rejects malformed JSON file text", () => {
  const errors = validateLabelsText("{ not json", catalog);
  assert.ok(errors.length >= 1);
  assert.ok(errors.some((e) => /json/i.test(e)), JSON.stringify(errors));
});

test("rejects impossible calendar dates in all three date fields", () => {
  bad(doc({ labels: [label({ labelled_on: "2026-13-45" })] }), /labelled_on/);
  bad(doc({ labels: [label({ retrieved_on: "2026-02-30" })] }), /retrieved_on/);
  bad(doc({ labels: [label({ advisory_revision: "2023-02-29" })] }), /advisory_revision/);
});

test("requires advisory_revision <= retrieved_on <= labelled_on", () => {
  bad(doc({ labels: [label({ advisory_revision: "2026-12-05" })] }), /advisory_revision.*retrieved_on/);
  bad(doc({ labels: [label({ retrieved_on: "2026-12-05" })] }), /retrieved_on.*labelled_on/);
  assert.deepEqual(validateLabels(doc({ labels: [label({ advisory_revision: "unknown" })] }), catalog), []);
});

test("distinctCveIdErrors enforces at least 30 distinct cve_ids, with no upper limit", () => {
  const mk = (n: number) => doc({ labels: Array.from({ length: n }, (_, i) => label({ cve_id: `CVE-2024-${1000 + i}` })) });
  assert.equal(distinctCveIdErrors(mk(29)).length, 1);
  assert.deepEqual(distinctCveIdErrors(mk(30)), []);
  assert.deepEqual(distinctCveIdErrors(mk(40)), []);
  // D-45 2026-12-16: the top-up to 20 affected labels per vendor grows the set past 40.
  assert.deepEqual(distinctCveIdErrors(mk(41)), []);
  assert.deepEqual(distinctCveIdErrors(mk(150)), []);
  const sameCve = doc({ labels: Array.from({ length: 35 }, (_, i) => label({ version: `7.4.${i}` })) });
  assert.equal(distinctCveIdErrors(sameCve).length, 1);
});
