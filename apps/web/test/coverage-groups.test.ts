// The coverage page's left-out products are grouped per vendor in native <details>, and its Method section
// makes no claim about what the present catalog holds.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { parseCoverage } from "../src/coverage/data.ts";
import { renderCoverageHtml } from "../src/coverage/prerender.tsx";

const readFixture = (name: string) => JSON.parse(readFileSync(new URL(`../src/coverage/fixtures/${name}`, import.meta.url), "utf8"));
const rows = (n: number, name: string) => Array.from({ length: n }, (_, i) => ({ product: `${name} Thing ${i}`, reason: "endpoint" }));
function render(left: Record<string, number>): string {
  const catalog = readFixture("catalog.json");
  for (const v of catalog.vendors) v.out_of_scope = rows(left[v.name] ?? 0, v.name);
  return renderCoverageHtml(parseCoverage(readFixture("index.json"), catalog, false, readFixture("accuracy.json")), []);
}
const groups = (html: string) => [...html.matchAll(/<details([^>]*class="left-out"[^>]*)><summary>([\s\S]*?)<\/summary>([\s\S]*?)<\/details>/g)];
const HEADING = "Products left out on purpose</h2>";

test("Method keeps the pilot commands in a closed disclosure", () => {
  const method = /<section id="method"[^>]*>([\s\S]*?)<\/section>/.exec(render({}))?.[1] ?? "";
  const details = /<details><summary>Reproduce the pilot results<\/summary>([\s\S]*?)<\/details>/.exec(method)?.[1] ?? "";
  assert.match(details, /npx tsx scripts\/proof\.ts stats/);
  assert.match(details, /npx tsx scripts\/proof\.ts watch/);
  assert.match(details, /[a-f0-9]{40}/);
});

test("one closed group per vendor with left-out products, each summary counting its own", () => {
  const found = groups(render({ Cisco: 60, Fortinet: 1 }));
  assert.deepEqual(
    found.map((g) => g[2]?.replace(/<!-- -->/g, "")),
    ["Cisco: 60 product names left out", "Fortinet: 1 product name left out"],
  );
  for (const g of found) assert.doesNotMatch(g[1] ?? "", /\bopen\b/);
});

test("every left-out product and its reason is in the static HTML, inside its vendor's group", () => {
  const [cisco, fortinet] = groups(render({ Cisco: 60, Fortinet: 2 }));
  assert.equal(cisco?.[3]?.match(/<li>/g)?.length, 60);
  assert.equal(fortinet?.[3]?.match(/<li>/g)?.length, 2);
  for (let i = 0; i < 60; i++) assert.ok(cisco?.[3]?.includes(`<li>Cisco Thing ${i}: endpoint</li>`), `row ${i}`);
});

test("the intro line sits under the heading and outside every group", () => {
  const html = render({ Cisco: 2 });
  const between = html.slice(html.indexOf(HEADING) + HEADING.length, html.indexOf("<details"));
  assert.match(between, /^<p>[^<]*left out[^<]*not checked[^<]*does not mean[^<]*<\/p>$/);
  const none = render({}); // nothing left out: no heading, intro or group
  assert.ok(!none.includes(HEADING));
  assert.equal(groups(none).length, 0);
});

test("the Method section makes no dated claim about the present catalog and separates the pilot's result from today's", () => {
  const section = /<section\b[^>]*\bid="method"[^>]*>([\s\S]*?)<\/section>/.exec(render({}))?.[1] ?? "";
  assert.doesNotMatch(section, /As of \d{4}-\d{2}-\d{2}|catalog has no/);
  assert.ok(section.includes("so it can show other results for these records, including unverified."));
  assert.ok(section.includes("The pilot&#x27;s &quot;0 apply&quot; is the pilot&#x27;s result; today&#x27;s checker may not say the same."));
});
