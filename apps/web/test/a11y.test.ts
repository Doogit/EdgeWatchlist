// U6.5 expected behaviour, the parts the markup alone shows; e2e/a11y.spec.ts covers focus, titles and contrast.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AddDevice } from "../src/check-page.tsx";
import { corpusSync, renderCve } from "./cve-helpers.ts";

test("the Version field is marked required, and the optional Name field is not", () => {
  const html = renderToStaticMarkup(createElement(AddDevice, { catalog: null, onAdd: () => {} }));
  const inputs = html.match(/<input[^>]*>/g) ?? [];
  assert.equal(inputs.length, 2);
  assert.match(inputs[0] ?? "", / required=""/);
  assert.doesNotMatch(inputs[1] ?? "", / required=""/);
});

test("on the CVE page each product name is a heading under Who is affected and under Fixed version", async () => {
  const html = await renderCve(corpusSync(["CVE-2026-104286"]), "/cve/CVE-2026-104286");
  for (const id of ["cve-affected", "cve-fix"]) {
    const section = new RegExp(`<section data-testid="${id}">.*?</section>`, "s").exec(html)?.[0] ?? "";
    assert.match(section, /<h3>FortiMail<\/h3>/, id);
  }
});
