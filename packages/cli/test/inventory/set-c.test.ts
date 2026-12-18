// U7.9 sets C and C-ID (export shapes). Each folder under fixtures/csv/exports holds a raw export or API
// response (`raw.*`), a reshape recipe (`recipe.md`), the CSV the recipe gives (`inventory.csv`) and the
// expected outcome per row (`expected.json`), written by a separate-context author from docs/csv-spec.md and
// the catalog only. Pass rules (panel): every row ends checked, `unverified` or `out_of_scope` (none dropped);
// no C-ID row gives `not_listed` or `not_affected`; a row the author expects `unverified` or `out_of_scope`
// that the CLI checks with a clear verdict fails. The unverified share per product is reported, not gated.
import { strict as assert } from "node:assert";
import type { CheckResult } from "../../src/check.ts";
import { ROOT } from "./inventory-fixtures.ts";
import { checkText, EXPORTS, givesClear, shareTable } from "./set-cd.ts";

type Expected = { line: number; outcome: "checked" | "unverified" | "out_of_scope"; code?: string; why: string };
type Set = { name: string; dir: URL; text: string; expected: Expected[]; raw: string; header: string[]; rows: string[][] };

/** Minimal split for these fixtures: commas, optional double quotes, no line breaks inside cells. */
function cells(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (ch === '"') quoted = false;
      else cur += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") {
      out.push(cur.trim());
      cur = "";
    } else cur += ch;
  }
  out.push(cur.trim());
  return out;
}

async function sets(): Promise<Set[]> {
  const base = new URL(EXPORTS, ROOT);
  const names: string[] = [];
  for await (const e of Deno.readDir(base)) if (e.isDirectory) names.push(e.name);
  names.sort();
  return Promise.all(
    names.map(async (name) => {
      const dir = new URL(`${name}/`, base);
      const text = await Deno.readTextFile(new URL("inventory.csv", dir));
      const expected = JSON.parse(await Deno.readTextFile(new URL("expected.json", dir))).rows as Expected[];
      let raw = "";
      for await (const e of Deno.readDir(dir)) if (e.name.startsWith("raw.") || e.name.startsWith("raw-")) raw += await Deno.readTextFile(new URL(e.name, dir));
      const lines = text.replace(/\r?\n$/, "").split(/\r?\n/);
      return { name, dir, text, expected, raw, header: cells(lines[0] as string).map((h) => h.toLowerCase()), rows: lines.slice(1).map(cells) };
    }),
  );
}

const run = new Map<string, Promise<CheckResult>>();
const resultOf = (s: Set) => {
  if (!run.has(s.name)) run.set(s.name, checkText(s.text));
  return run.get(s.name) as Promise<CheckResult>;
};

Deno.test("U7.9 set C: every folder has a raw export, a recipe, an inventory and an expected outcome for each row", async () => {
  const all = await sets();
  assert.ok(all.length >= 8, `expected 7 tools and c-id, found ${all.map((s) => s.name).join(", ")}`);
  assert.ok(all.some((s) => s.name === "c-id"), "no c-id folder");
  for (const s of all) {
    await Deno.stat(new URL("recipe.md", s.dir));
    assert.ok(s.raw.length > 0, `${s.name}: no raw.* file`);
    const want = s.rows.map((_, i) => i + 2);
    assert.deepEqual(s.expected.map((e) => e.line).sort((a, b) => a - b), want, `${s.name}: expected.json does not give one outcome per row`);
  }
});

Deno.test("U7.9 set C: each inventory row traces to its raw export (x_raw_id is in the raw file)", async () => {
  for (const s of await sets()) {
    const col = s.header.indexOf("x_raw_id");
    assert.ok(col >= 0, `${s.name}: no x_raw_id column`);
    const missing = s.rows.map((r) => r[col] ?? "").filter((id) => id === "" || !s.raw.includes(id));
    assert.deepEqual(missing, [], `${s.name}: rows whose x_raw_id is not in the raw file`);
  }
});

Deno.test("U7.9 set C: every row ends checked, unverified or out of scope, and none is dropped", async () => {
  for (const s of await sets()) {
    const result = await resultOf(s);
    const repeats = new Set(result.warnings.filter((w) => w.code === "duplicate_repeat").map((w) => w.line));
    const dropped = s.rows
      .map((_, i) => i + 2)
      .filter((line) => !repeats.has(line) && result.devices.filter((d) => d.line === line).length !== 1);
    assert.deepEqual(dropped, [], `${s.name}: rows with no device and no repeat warning`);
    for (const d of result.devices) assert.ok(["checked", "unverified", "out_of_scope"].includes(d.status), `${s.name} line ${d.line}: ${d.status}`);
  }
});

// Panel 2026-12-18 (option B, 3 of 3): these C-ID rows are well-formed input that the CSV contract says is
// checked (the separate-context author agrees), so no CLI that follows the contract can tell them apart. They
// are pinned by line, printed on every run for the launch notes, and never excuse any other row.
//   16 FortiOS 7.0.0 from FortiManager os_ver alone; 42/44 client-name drift ("Acme Dental" vs "Acme Dental LLC")
//   17 ASA 1.1.15, a ROM monitor version the catalog's ASA pattern admits (catalog follow-up)
const UNDETECTABLE = [16, 17, 42, 44];

Deno.test("U7.9 set C-ID: no identity-confusion row gives not_listed or not_affected (pinned undetectable rows reported)", async () => {
  const s = (await sets()).find((x) => x.name === "c-id") as Set;
  const result = await resultOf(s);
  const caseCol = s.header.indexOf("x_case");
  const describe = (d: (typeof result.devices)[number]) =>
    `line ${d.line} (${s.rows[d.line - 2]?.[caseCol]}, ${d.catalogProduct}): ${d.items.map((i) => i.verdict).join(" ") || "no items"}`;
  const clear = result.devices.filter(givesClear);
  const risk = clear.filter((d) => UNDETECTABLE.includes(d.line));
  console.log(`set C-ID undetectable identity risk (reported, not gated): ${risk.length} of ${s.rows.length} rows\n  ${risk.map(describe).join("\n  ")}`);
  assert.deepEqual(clear.filter((d) => !UNDETECTABLE.includes(d.line)).map(describe), [], "C-ID rows given a clear verdict");
  // The pinned rows stay ones the author expects checked; a change there needs a new panel.
  const notChecked = UNDETECTABLE.filter((line) => s.expected.find((e) => e.line === line)?.outcome !== "checked");
  assert.deepEqual(notChecked, [], "a pinned undetectable row is no longer expected checked: update the pinned list with a panel");
});

Deno.test("U7.9 set C: no row is clearer than the author expected; the unverified share is reported", async () => {
  const failures: string[] = [];
  const gaps: string[] = [];
  const share: Array<{ key: string; unverified: boolean }> = [];
  const perTool: string[] = [];
  for (const s of await sets()) {
    const result = await resultOf(s);
    let u = 0;
    for (const e of s.expected) {
      const d = result.devices.find((x) => x.line === e.line);
      const got = d?.status ?? "repeat (no device)";
      const what = `${s.name} line ${e.line}: author ${e.outcome}${e.code ? ` ${e.code}` : ""}, CLI ${got}${d?.code ? ` ${d.code}` : ""}`;
      if (e.outcome !== "checked" && d && givesClear(d)) failures.push(`${what} with a clear verdict`);
      else if (d && (e.outcome !== got || (e.code && e.code !== d.code))) gaps.push(what);
      if (d) {
        if (d.status === "unverified") u++;
        if (s.name !== "c-id") share.push({ key: d.catalogProduct ?? "(not resolved)", unverified: d.status === "unverified" });
      }
    }
    perTool.push(`${s.name}: ${u}/${s.expected.length} rows unverified`);
  }
  console.log(`set C unverified rows per tool:\n  ${perTool.join("\n  ")}`);
  console.log(`set C unverified share per catalog product (reported, not gated):\n  ${shareTable(share).join("\n  ")}`);
  if (gaps.length > 0) console.log(`set C rows where the CLI differs from the author (reported, safe side):\n  ${gaps.join("\n  ")}`);
  assert.deepEqual(failures, [], "rows the author expects unverified or out of scope that the CLI checked clear");
});
