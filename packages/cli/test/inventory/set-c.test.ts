// U7.9 set C (export shapes). Each folder under fixtures/csv/exports holds a raw export or API response
// (`raw.*`), a reshape recipe (`recipe.md`), the CSV the recipe gives (`inventory.csv`) and the expected
// outcome per row (`expected.jsonl`: a header line, then one row per line), written by a separate-context
// author from docs/csv-spec.md and the catalog only. Pass rules (panel): every row ends checked, `unverified`
// or `out_of_scope` (none dropped); a row the author expects `unverified` or `out_of_scope` that the CLI
// checks with a clear verdict fails. The unverified share per product is reported, not gated. Set C-ID (the
// `c-id` folder, with its rule that no C-ID row gives `not_listed` or `not_affected`) is added separately.
import { strict as assert } from "node:assert";
import type { CheckResult } from "../../src/check.ts";
import { ROOT } from "./inventory-fixtures.ts";
import { checkText, EXPORTS, givesClear, parseJsonl, shareTable } from "./set-cd.ts";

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
      const expected = parseJsonl<unknown, Expected>(await Deno.readTextFile(new URL("expected.jsonl", dir)), `${name}/expected.jsonl`).rows;
      let raw = "";
      for await (const e of Deno.readDir(dir)) if (e.name.startsWith("raw.") || e.name.startsWith("raw-")) raw += await Deno.readTextFile(new URL(e.name, dir));
      const lines = text.replace(/\r?\n$/, "").split(/\r?\n/);
      return { name, dir, text, expected, raw, header: cells(lines[0] as string).map((h) => h.toLowerCase()), rows: lines.slice(1).map(cells) };
    }),
  );
}

// The export folders, by name (a missing or extra folder fails), and the rows whose raw record is kept. Raw
// exports are shape samples: invented values in each tool's documented shape, which the CLI never reads. They
// keep a sample of records (a basic device and some edge cases behind non-checked outcomes), with the fields
// the recipe reads. The rows pinned here must trace to their raw record; "all": the raw file is kept
// whole and every row traces. The other rows are written by hand to the recipe.
const TRACED: Record<string, string[] | "all"> = {
  auvik: ["FAKE-SER0078", "FAKE-SER0082", "FAKE-SER0084", "FAKE-SER0092", "FAKE-SER0108"],
  fortimanager: ["FAKE-FGT0001", "FAKE-FGT0002", "FAKE-FGT0003", "FAKE-FGT0004"],
  meraki: ["FAKE-Q2AB-1000", "FAKE-Q2CD-1014", "FAKE-Q2DE-1021", "FAKE-Q2GH-1042", "FAKE-Q2JK-1063", "FAKE-Q2OP-1098"],
  "sonicwall-nsm": "all",
};

const run = new Map<string, Promise<CheckResult>>();
const resultOf = (s: Set) => {
  if (!run.has(s.name)) run.set(s.name, checkText(s.text));
  return run.get(s.name) as Promise<CheckResult>;
};

Deno.test("U7.9 set C: every folder has a raw export, a recipe, an inventory and an expected outcome for each row", async () => {
  const all = await sets();
  assert.deepEqual(
    all.map((s) => s.name),
    Object.keys(TRACED).sort(),
    "the export folders are not exactly the expected ones",
  );
  for (const s of all) {
    await Deno.stat(new URL("recipe.md", s.dir));
    assert.ok(s.raw.length > 0, `${s.name}: no raw.* file`);
    const want = s.rows.map((_, i) => i + 2);
    assert.deepEqual(s.expected.map((e) => e.line).sort((a, b) => a - b), want, `${s.name}: expected.jsonl does not give one outcome per row`);
  }
});

Deno.test("U7.9 set C: every row has a unique FAKE- x_raw_id, and the pinned rows trace to their raw export", async () => {
  for (const s of await sets()) {
    const col = s.header.indexOf("x_raw_id");
    assert.ok(col >= 0, `${s.name}: no x_raw_id column`);
    const ids = s.rows.map((r) => r[col] ?? "");
    assert.deepEqual(ids.filter((id) => !/^FAKE-\S+$/.test(id)), [], `${s.name}: rows whose x_raw_id is not a FAKE- id`);
    assert.deepEqual(ids.filter((id, i) => ids.indexOf(id) !== i), [], `${s.name}: x_raw_id used by more than one row`);
    const traced = TRACED[s.name] ?? [];
    const pinned = traced === "all" ? ids : traced;
    assert.deepEqual(pinned.filter((id) => !ids.includes(id)), [], `${s.name}: pinned ids that no row uses`);
    // Whole-token match, so an id that is a prefix of a longer one does not pass.
    const inRaw = (id: string) => new RegExp(`(^|[^A-Za-z0-9-])${id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9-])`).test(s.raw);
    assert.deepEqual(pinned.filter((id) => !inRaw(id)), [], `${s.name}: pinned rows whose x_raw_id is not in the raw file`);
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
