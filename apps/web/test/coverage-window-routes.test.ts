import assert from "node:assert/strict";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { CheckPage } from "../src/check-page.tsx";
import { DataContext, type DataValue } from "../src/data.tsx";
import { Home } from "../src/pages/Home.tsx";
import { renderCve, syncOf } from "./cve-helpers.ts";

const coveragePattern = /CVEs published since 2024-01-01, plus older entries in CISA\u2019s Known Exploited Vulnerabilities catalog\./;
const value: DataValue = { load: { state: "loading" }, rows: [], setRows: () => {}, retry: () => {}, cancel: () => {} };
const render = (page: "home" | "check", v = value) => renderToStaticMarkup(createElement(MemoryRouter, null, createElement(DataContext.Provider, { value: v }, createElement(page === "home" ? Home : CheckPage))));

test("D-13: checker shows the coverage window before any device is entered", () => {
  const result = syncOf([]);
  result.index.coverage = { since: "2025-03-04", plus_kev: false };
  const alternate = render("check", { ...value, load: { state: "done", result } });
  assert.match(alternate, /CVEs published since 2025-03-04\./);
  assert.doesNotMatch(alternate, /plus older/);
  assert.match(render("check"), coveragePattern);
  assert.match(render("check", { ...value, load: { state: "done", result: { ok: false, reason: "offline" } } }), coveragePattern);
  assert.match(render("check", { ...value, load: { state: "done", result: syncOf([]) } }), coveragePattern);
});

test("D-13: CVE loading, error, unknown, and invalid ID routes state the window", async () => {
  for (const v of [value, { ...value, load: { state: "done" as const, result: { ok: false as const, reason: "offline" } } }, syncOf([])]) {
    assert.match(await renderCve(v, "/cve/CVE-2026-99999"), coveragePattern);
  }
  assert.match(await renderCve(value, "/cve/invalid"), coveragePattern);
});

test("D-13: home loading and error states show the window", () => {
  assert.match(render("home"), coveragePattern);
  assert.match(render("home", { ...value, load: { state: "done", result: { ok: false, reason: "offline" } } }), coveragePattern);
});
