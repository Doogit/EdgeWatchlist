// U7.1 (D-45): the coverage page shows each vendor's labelled-set result: misses with their 95% interval, the
// affected versions that came out unverified, and the CVEs left out. The figures come from docs/labels/accuracy.json.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { parseCoverage } from "../src/coverage/data.ts";
import { loadSampleCoverage } from "../src/coverage/fixtures/sample.ts";
import { renderCoverageHtml } from "../src/coverage/prerender.tsx";

const json = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const fixture = (name: string) => json(`../src/coverage/fixtures/${name}`);
const visible = (h: string) => h.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
/** Each vendor's cells after its name and product count: missed, unverified, left out. */
function figures(html: string): Record<string, string[]> {
  const body = /<tbody[^>]*>([\s\S]*?)<\/tbody>/.exec(html)?.[1] ?? "";
  const rows = [...body.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/g)].map((r) => [...(r[1] ?? "").matchAll(/<t[hd][^>]*>([\s\S]*?)<\/t[hd]>/g)].map((c) => visible(c[1] ?? "")));
  return Object.fromEntries(rows.map(([name, , ...rest]) => [name, rest]));
}

test("U7.1 (+) each vendor shows its misses with the 95% interval, its unverified count and the CVEs left out", () => {
  const got = figures(renderCoverageHtml(loadSampleCoverage(), []));
  assert.deepEqual(got.Cisco, ["0 of 22 (0% to 15.4%)", "15 of 22", "12"]);
  assert.deepEqual(got.Fortinet, ["1 of 23 (0.1% to 22%)", "0 of 23", "0"]);
});

test("U7.1 (-) a vendor under the minimum shows Unvalidated and no miss count; one with no labels shows no figure at all", () => {
  const got = figures(renderCoverageHtml(loadSampleCoverage(), []));
  assert.deepEqual(got["Netgate (pfSense)"], ["Unvalidated", "1 of 4", "1"]);
  assert.deepEqual(got.WatchGuard, ["Unvalidated", "No labels", "No labels"]);
});

test("U7.1 (+) the page says how to read the figures and when they last changed, and no longer says none are published", () => {
  const text = visible(renderCoverageHtml(loadSampleCoverage(), []));
  assert.match(text, /An unverified answer is not counted as a miss, so read the two columns together\./);
  assert.match(text, /fewer than 20 affected versions/);
  assert.match(text, /13 CVEs in all/);
  assert.match(text, /last changed on 2026-12-07/);
  assert.doesNotMatch(text, /No miss rate is claimed/);
});

test("U7.1 (+) the repository's own figures file gives a figure for every catalog vendor", () => {
  const dir = new URL("../../../catalog/vendors/", import.meta.url);
  const vendors = readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .map((f) => ({ ...JSON.parse(readFileSync(new URL(f, dir), "utf8")).vendor, products: [], out_of_scope: [] }));
  const accuracy = json("../../../docs/labels/accuracy.json");
  const got = figures(renderCoverageHtml(parseCoverage(fixture("index.json"), { schema_version: "1.0", vendors }, false, accuracy), []));
  assert.equal(Object.keys(got).length, vendors.length);
  for (const v of vendors) {
    const a = accuracy.vendors.find((x: { vendor: string }) => x.vendor === v.slug);
    assert.ok(a, `${v.slug} has figures`);
    if (!a.unvalidated) assert.ok(got[v.name]?.[0]?.startsWith(`${a.misses} of ${a.affected_labels} (`), v.name);
    assert.deepEqual(got[v.name]?.slice(1), [`${a.affected_unverified} of ${a.affected_labels}`, String(a.skips)], v.name);
  }
});

test("U7.1 (-) a malformed figures file fails the build with a message naming the field", () => {
  type Accuracy = { schema_version: unknown; generated_on: unknown; skips_total: unknown; vendors: Record<string, unknown>[] };
  const cases: [string, (a: Accuracy, first: Record<string, unknown>) => void, RegExp][] = [
    ["schema major 2", (a) => (a.schema_version = "2.0"), /accuracy\.schema_version/],
    ["generated_on not a date", (a) => (a.generated_on = "today"), /accuracy\.generated_on/],
    ["no skips_total", (a) => delete (a as Partial<Accuracy>).skips_total, /accuracy\.skips_total/],
    ["no slug", (_, v) => delete v.vendor, /accuracy\.vendors\[0\]\.vendor/],
    ["a vendor twice", (a, v) => a.vendors.push({ ...v }), /accuracy\.vendors\[6\]\.vendor/],
    ["a negative count", (_, v) => (v.misses = -1), /vendors\[0\]\.misses/],
    ["more misses and unverified than labels", (_, v) => (v.misses = 8), /vendors\[0\]\.affected_labels/],
    ["unvalidated not a boolean", (_, v) => (v.unvalidated = "no"), /vendors\[0\]\.unvalidated/],
    ["an interval in percent", (_, v) => (v.fn_interval = [0, 15.4]), /vendors\[0\]\.fn_interval/],
    ["no interval for a validated vendor", (_, v) => (v.fn_interval = null), /vendors\[0\]\.fn_interval/],
  ];
  for (const [name, mutate, message] of cases) {
    const a = fixture("accuracy.json");
    mutate(a, a.vendors[0]);
    assert.throws(() => parseCoverage(fixture("index.json"), fixture("catalog.json"), false, a), message, name);
  }
});
