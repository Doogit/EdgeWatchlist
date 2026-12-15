// The Edge Functions' entry points cannot be loaded in a test (they call Deno.serve at load), so the RPC bodies
// that carry the attribution rev live in tested builders (restDb, renormalizeRpcs; PR #188). This pins, from the
// source text, that each index.ts uses them as tested: restDb(call) built per request inside the Deno.serve
// callback, so kevRev never leaks from an earlier invocation, and renormalizeRpcs spread last in the worker's
// renormalize deps, with no apply or descope key that would override the tested body.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const src = (f: string) => readFileSync(new URL(`../../supabase/functions/${f}/index.ts`, import.meta.url), "utf8");

for (const f of ["ingest-cves", "ingest-kev"]) {
  test(`${f}/index.ts builds restDb(call) inside the Deno.serve callback, once`, () => {
    const s = src(f);
    const serve = s.indexOf("Deno.serve(");
    assert.ok(serve >= 0, "Deno.serve( is there");
    assert.equal(s.split("restDb(").length - 1, 1, "restDb( appears once");
    assert.ok(s.indexOf("restDb(call)") > serve, "restDb(call) comes after Deno.serve(");
  });
}

test("worker/index.ts spreads renormalizeRpcs(rpc) last in the renormalize deps, with no apply or descope key", () => {
  const s = src("worker");
  const start = s.indexOf("makeRenormalizeHandler({");
  assert.ok(start >= 0, "makeRenormalizeHandler({ is there");
  const spread = s.indexOf("...renormalizeRpcs(rpc),", start);
  assert.ok(spread > start, "the spread is in the deps object");
  assert.match(s.slice(spread), /^\.\.\.renormalizeRpcs\(rpc\),\s*\}\),/, "nothing follows the spread in the deps object");
  assert.doesNotMatch(s.slice(start, spread), /^\s*(async\s+)?(apply|descope)\s*[:(]/m, "no apply or descope key before it");
});
