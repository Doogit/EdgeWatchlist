// U6.10 expected behaviour: vendor solution, workaround and configuration quotes on the CVE page. Each list from the
// texts file is quoted verbatim as text (rule 5), labelled, never read for a version or command, and never changes a
// verdict, fix line or priority. Blocks: <section data-testid="cve-workarounds|cve-solutions|cve-configurations">.
import assert from "node:assert/strict";
import { test } from "node:test";
import { attributes, corpusSync, renderCve, section, textOf } from "./cve-helpers.ts";

const ID = "CVE-2026-104286";
const NO_WORKAROUND = "The CVE record lists no workaround. Check the vendor advisory.";
const PAN = "This issue is applicable only to PAN-OS firewalls with the GlobalProtect portal or gateway enabled.";

const entry = (over: Record<string, unknown> = {}) => ({ id: ID, description: "A buffer overflow.", solutions: [], workarounds: [], configurations: [], truncated: false, ...over });
const textsOf = (...cves: Record<string, unknown>[]) => ({ schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, cves });
const render = (texts: unknown) => renderCve(corpusSync([ID], { texts } as never), `/cve/${ID}`);
const block = (html: string, name: string) => section(html, `cve-${name}`);
const blockText = (html: string, name: string) => {
  const s = block(html, name);
  return s === null ? null : textOf(s);
};
const hasLink = (s: string | null) => /<a [^>]*href="https:\/\//.test(s ?? "");

test("q1 (+) a workaround shows verbatim under 'mitigates, does not fix'", async () => {
  const html = await render(textsOf(entry({ workarounds: ["Disable the web interface.\nUse an ACL."] })));
  const s = block(html, "workarounds") ?? "";
  assert.ok(s.includes("Disable the web interface.\nUse an ACL."));
  assert.match(textOf(s), /mitigates, does not fix/);
  assert.doesNotMatch(html, /lists no workaround/);
});

test("q2 (+) empty workarounds: exactly the no-workaround line and the advisory link", async () => {
  const html = await render(textsOf(entry()));
  const s = block(html, "workarounds") ?? "";
  assert.ok(textOf(s).includes(NO_WORKAROUND), textOf(s));
  assert.ok(hasLink(s), "advisory anchor");
});

test("q3 (-) texts not available: no no-workaround line, no quote blocks", async () => {
  assert.ok(block(await render(textsOf(entry({ workarounds: ["w"] }))), "workarounds"), "control: a readable entry shows its block");
  for (const texts of [undefined, textsOf(entry({ id: "CVE-2026-100000" })), textsOf(entry({ truncated: "yes" })), textsOf(entry({ workarounds: ["a"] }), entry({ workarounds: ["b"] })), { schema_version: "1.0", cves: "x" }]) {
    const html = await render(texts);
    assert.doesNotMatch(html, /lists no workaround/);
    for (const n of ["workarounds", "solutions", "configurations"]) assert.equal(block(html, n), null, n);
  }
});

test("q4 (+) solutions are quoted verbatim with the vendor-solution label; empty gives no block", async () => {
  const html = await render(textsOf(entry({ solutions: ["Upgrade to 9.9.9 or later."] })));
  const s = block(html, "solutions") ?? "";
  assert.ok(s.includes("Upgrade to 9.9.9 or later."));
  assert.match(textOf(s), /Vendor solution text/);
  assert.equal(block(await render(textsOf(entry())), "solutions"), null);
});

test("q5 (+) a configuration is quoted under 'the verdict assumes this applies to you'", async () => {
  const html = await render(textsOf(entry({ configurations: [PAN] })));
  const s = block(html, "configurations") ?? "";
  assert.ok(s.includes(PAN));
  assert.match(textOf(s), /the verdict assumes this applies to you/);
  assert.equal(block(await render(textsOf(entry())), "configurations"), null);
});

test("q6 (-) truncated: a named field shows it on that block only; truncated without a list shows it on every non-empty block", async () => {
  const some = await render(textsOf(entry({ workarounds: ["w"], solutions: ["s"], truncated: true, truncated_fields: ["workarounds"] })));
  assert.match(blockText(some, "workarounds") ?? "", /truncated/);
  assert.ok(hasLink(block(some, "workarounds")));
  assert.doesNotMatch(blockText(some, "solutions") ?? "", /truncated/);
  assert.ok(!hasLink(block(some, "solutions")));
  const all = await render(textsOf(entry({ workarounds: ["w"], solutions: ["s"], configurations: ["c"], truncated: true })));
  for (const n of ["workarounds", "solutions", "configurations"]) {
    assert.match(blockText(all, n) ?? "", /truncated/, n);
    assert.ok(hasLink(block(all, n)), n);
  }
  const none = await render(textsOf(entry({ workarounds: ["w"], truncated: false })));
  assert.doesNotMatch(blockText(none, "workarounds") ?? "", /truncated/);
});

test("q7 (-) hostile quotes render as text: no script, img, javascript: href, on* attribute or raw U+202E", async () => {
  const hostile = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "rtl \u202E text", "A".repeat(4096)];
  const html = await render(textsOf(entry({ workarounds: hostile, solutions: hostile, configurations: hostile })));
  for (const n of ["workarounds", "solutions", "configurations"]) {
    const s = block(html, n) ?? "";
    assert.ok(s.length > 0, n);
    assert.ok(!/<script/i.test(s) && !/<img/i.test(s), `${n}: no element from data`);
    assert.ok(textOf(s).includes("<script>alert(1)</script>") && textOf(s).includes("\\u202E"), `${n}: shown as text, escaped`);
  }
  assert.ok(!/<script/i.test(html) && !html.includes("\u202E"));
  for (const [k, v] of attributes(html)) {
    assert.ok(!/^on/i.test(k), `no ${k} attribute`);
    assert.ok(!/^\s*javascript:/i.test(v), `no javascript: in ${k}`);
  }
});

test("q8 (-) a quote never changes the affected or fix sections, and no href comes from it", async () => {
  const text = "Fixed in 9.9.9. Upgrade to 9.9.9. See https://evil.example/x";
  const without = await render(textsOf(entry()));
  const withQ = await render(textsOf(entry({ workarounds: [text], solutions: [text], configurations: [text] })));
  assert.ok((block(withQ, "workarounds") ?? "").includes(text), "the quote is shown");
  for (const n of ["cve-affected", "cve-fix"]) assert.equal(section(withQ, n), section(without, n), n);
  for (const [, v] of attributes(withQ)) assert.ok(!v.includes("evil.example") && !v.includes("9.9.9"), v);
});

test("q9 (-) the quote wraps long text and scrolls within its block", async () => {
  const html = await render(textsOf(entry({ workarounds: ["w"], solutions: ["s"], configurations: ["c"] })));
  for (const n of ["workarounds", "solutions", "configurations"]) {
    const s = block(html, n) ?? "";
    assert.match(s, /white-space:\s*pre-wrap/, n);
    assert.match(s, /overflow-wrap:\s*anywhere/, n);
    assert.match(s, /overflow(-x|-y)?:\s*auto/, n);
  }
});

test("q10 (-) an unreadable list shows 'not available' with the advisory link in its own block; readable lists still show", async () => {
  assert.ok(block(await render(textsOf(entry({ solutions: ["s"], workarounds: ["w"] }))), "solutions"), "control: valid lists show their blocks");
  const heading = { workarounds: "Vendor workaround text", solutions: "Vendor solution text", configurations: "Vendor configuration text" };
  const cases: [string, Record<string, unknown>][] = [
    ["workarounds", { workarounds: [1] }],
    ["workarounds", { workarounds: "x" }],
    ["solutions", { solutions: [null] }],
    ["configurations", { configurations: { a: "b" } }],
    ["workarounds", { workarounds: Array(11).fill("w") }],
    ["workarounds", { workarounds: ["x".repeat(4097)] }],
  ];
  for (const [bad, over] of cases) {
    const html = await render(textsOf(entry({ solutions: ["s"], configurations: ["c"], ...over })));
    const label = JSON.stringify(over).slice(0, 40);
    const s = block(html, bad) ?? "";
    assert.ok(textOf(s).includes(`${heading[bad as keyof typeof heading]} not available. Check the vendor advisory.`), `${label}: ${textOf(s)}`);
    assert.ok(hasLink(s), `${label}: advisory anchor`);
    if (bad === "workarounds") assert.doesNotMatch(html, /lists no workaround/, label);
    for (const n of ["solutions", "configurations"]) if (n !== bad) assert.ok((block(html, n) ?? "").includes(n === "solutions" ? ">s<" : ">c<"), `${label}: ${n} still shown`);
  }
  const html = await render(textsOf(entry({ workarounds: [1], solutions: ["Upgrade."] })));
  assert.ok(textOf(block(html, "solutions") ?? "").includes("Upgrade."), "readable solutions still quoted");
});

test("q12 (-) an empty but truncated workarounds list says truncated with the link, not 'lists no workaround'", async () => {
  for (const over of [{ truncated: true, truncated_fields: ["workarounds"] }, { truncated: true }]) {
    const html = await render(textsOf(entry(over)));
    const s = block(html, "workarounds") ?? "";
    assert.match(textOf(s), /could not all be published/, JSON.stringify(over));
    assert.ok(hasLink(s), "advisory anchor");
    assert.doesNotMatch(html, /lists no workaround/, JSON.stringify(over));
  }
  const other = await render(textsOf(entry({ truncated: true, truncated_fields: ["solutions"] })));
  assert.ok(textOf(block(other, "workarounds") ?? "").includes(NO_WORKAROUND), "another field cut: workarounds still none");
});

test("q14 (-) an empty but truncated solutions or configurations list shows its block with the note and link, and no 'truncated text' claim", async () => {
  const heading = { workarounds: "Vendor workaround text", solutions: "Vendor solution text", configurations: "Vendor configuration text" };
  for (const f of ["workarounds", "solutions", "configurations"] as const) {
    for (const over of [{ truncated: true, truncated_fields: [f] }, { truncated: true }]) {
      const html = await render(textsOf(entry(over)));
      const s = block(html, f) ?? "";
      assert.ok(s.length > 0, `${f} ${JSON.stringify(over)}: block shown`);
      assert.ok(textOf(s).includes(heading[f]), `${f}: heading`);
      assert.match(textOf(s), /could not all be published/, `${f} ${JSON.stringify(over)}`);
      assert.doesNotMatch(textOf(s), /This text is truncated/, `${f}: no text is shown`);
      assert.ok(hasLink(s), `${f}: advisory anchor`);
    }
  }
});

test("q13 (+) a quote block can be scrolled by keyboard and has a name", async () => {
  const html = await render(textsOf(entry({ workarounds: ["w"] })));
  assert.match(block(html, "workarounds") ?? "", /<blockquote[^>]*tabindex="0"[^>]*aria-label="Vendor workaround text"|<blockquote[^>]*aria-label="Vendor workaround text"[^>]*tabindex="0"/);
});

test("q15 (+) a tab in a quote shows as 4 spaces, not as an escape", async () => {
  const html = await render(textsOf(entry({ workarounds: ["config\n\tset x"], solutions: ["a\tb"], configurations: ["c\td"] })));
  for (const [n, want] of [["workarounds", "config\n    set x"], ["solutions", "a    b"], ["configurations", "c    d"]] as const) assert.ok((block(html, n) ?? "").includes(`>${want}<`), n);
});

test("q11 (-) an unknown ID shows no quote blocks", async () => {
  assert.ok(block(await render(textsOf(entry({ workarounds: ["w"] }))), "workarounds"), "control: a found CVE shows its block");
  const html = await renderCve(corpusSync([ID], { texts: textsOf(entry({ id: "CVE-2030-0001", workarounds: ["w"] })) } as never), "/cve/CVE-2030-0001");
  assert.equal(block(html, "workarounds"), null);
  assert.doesNotMatch(html, /lists no workaround/);
});
