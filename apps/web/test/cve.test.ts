// U6.9 expected behaviour: the per-CVE page (spec section 5, tests 1-34). The page has no device version, so it
// shows no verdict: it describes the published rules in words (rule 1), shows what it cannot read as unverified
// (rule 2), sends nothing about the CVE anywhere (rule 3, D-53) and renders every fetched string as text (rule 5).
// Corpus records are named in each test; synthetic data only where the spec says so. Helpers and the module
// contract the tests rely on: cve-helpers.ts.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { attributes, load } from "./cve-helpers.ts";

const BIDI = "\u202e";

test("F3 (-) escapeVisible shows blank letters and variation selectors; an astral code point prints as \\u{XXXXX}", async () => {
  const { escapeVisible } = await load("templates/escape.ts");
  for (const [ch, shown] of [
    ["\u3164", "\\u3164"],
    ["\u115f", "\\u115F"],
    ["\u1160", "\\u1160"],
    ["\uffa0", "\\uFFA0"],
    ["\u2800", "\\u2800"],
    ["\ufe0f", "\\uFE0F"],
    ["\u{e0100}", "\\u{E0100}"],
    ["\u{e0041}", "\\u{E0041}"],
  ]) {
    assert.equal(escapeVisible(`a${ch}b`, 64), `a${shown}b`, `U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase()}`);
  }
  assert.equal(escapeVisible("a\u202eb", 64), "a\\u202Eb", "a BMP escape keeps its four-digit form");
});

// The CLI's link rule (packages/cli/src/eol.ts `link`), restated here as the oracle; the next test pins that the
// CLI still states the same rule.
const CLI_LINK = (v: string) => v.length <= 300 && /^https:\/\/[\x21-\x7e]+$/.test(v);

test("F1 (-) every href links.tsx emits passes the CLI link rule or is the CVE fragment of a validated ID", async () => {
  assert.ok(readFileSync(new URL("../../../packages/cli/src/eol.ts", import.meta.url), "utf8").includes("v.length <= 300 && /^https:\\/\\/[\\x21-\\x7e]+$/.test(v)"), "the CLI rule is unchanged");
  const links = await load("templates/links.tsx");
  const { parseCveId } = await load("cve-data.ts");
  const components = Object.keys(links).filter((k) => /^[A-Z]/.test(k) && typeof links[k] === "function").sort();
  assert.deepEqual(components, ["AdvisoryLink", "CveLink", "CveOrgLink", "FetchedUrl", "Links", "NvdLink"], "a new link component is added to this test");
  const urls: unknown[] = [
    "https://fortiguard.fortinet.com/psirt/FG-IR-26-175",
    "javascript:alert(1)",
    "JAVASCRIPT:alert(1)",
    "http://example.com/a",
    "HTTPS://example.com/a",
    "https://example.com/a b",
    `https://example.com/${BIDI}x`,
    `https://example.com/${"a".repeat(300)}`,
    "data:text/html,<script>1</script>",
    "//example.com/a",
    "#/cve/CVE-2026-1",
    " https://example.com/a",
    42,
    null,
  ];
  const ids = ["CVE-2026-104286", "cve-2026-104286", "CVE-2026-1", "<img src=x>", `CVE-2026-1${BIDI}`, "javascript:alert(1)", "CVE-2026-104286/../x", ""];
  const cves = urls.map((url) => ({ references: [{ url, name: "n", tags: ["vendor-advisory"] }] }));
  const h = createElement;
  const trees = [
    ...urls.map((url) => h(links.FetchedUrl, { url, label: "x" })),
    ...ids.flatMap((id) => [h(links.NvdLink, { id }), h(links.CveOrgLink, { id }), h(links.CveLink, { id })]),
    ...ids.flatMap((id) => [null, ...cves].map((cve) => h(links.AdvisoryLink, { id, cve }))),
    ...ids.flatMap((id) => cves.map((cve) => h(links.Links, { id, cve, extra: urls.filter((u) => typeof u === "string" && CLI_LINK(u)).map((url) => ({ label: "x", url })) }))),
  ];
  let seen = 0;
  for (const tree of trees) {
    for (const [k, v] of attributes(renderToStaticMarkup(tree))) {
      if (k !== "href") continue;
      seen++;
      const href = v.replaceAll("&amp;", "&");
      const frag = /^#\/cve\/(.*)$/.exec(href);
      const ok = frag ? parseCveId(frag[1]).ok && parseCveId(frag[1]).id === frag[1] : CLI_LINK(href);
      assert.ok(ok, `links.tsx emitted href=${href.slice(0, 80)}`);
    }
  }
  assert.ok(seen > 20, `the battery made links (${seen})`);
});
