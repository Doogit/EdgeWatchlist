// U7.9 sets C and C-ID (export shapes). Each folder under fixtures/csv/exports holds a raw export or API response
// (`raw.*`), a reshape recipe (`recipe.md`), the CSV the recipe gives (`inventory.csv`) and the expected
// outcome per row (`expected.jsonl`: a header line, then one row per line), written by a separate-context
// author from docs/csv-spec.md and the catalog only. Pass rules (panel): every row ends checked, `unverified`
// or `out_of_scope` (none dropped); a row the author expects `unverified` or `out_of_scope` that the CLI
// checks with a clear verdict fails. The unverified share per product is reported, not gated. Set C-ID (the
// `c-id` folder) adds a rule: no C-ID row gives `not_listed` or `not_affected`.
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
// whole and every row traces. The other rows are written by hand to the recipe. Recipes describe the full
// export, so a recipe may name fields or records (such as Panorama's HA and family fields) that a trimmed raw
// file no longer holds.
const TRACED: Record<string, string[] | "all"> = {
  auvik: ["FAKE-SER0078", "FAKE-SER0082", "FAKE-SER0084", "FAKE-SER0092", "FAKE-SER0108"],
  fortimanager: ["FAKE-FGT0001", "FAKE-FGT0002", "FAKE-FGT0003", "FAKE-FGT0004"],
  meraki: ["FAKE-Q2AB-1000", "FAKE-Q2CD-1014", "FAKE-Q2DE-1021", "FAKE-Q2GH-1042", "FAKE-Q2JK-1063", "FAKE-Q2OP-1098"],
  "sonicwall-nsm": "all",
  "n-central": ["FAKE-1299930810", "FAKE-1299930811", "FAKE-1299930815", "FAKE-1299930816", "FAKE-1299930823", "FAKE-1299930828"],
  panorama: ["FAKE-007200000057", "FAKE-007200000066", "FAKE-007200000075"],
  unifi: ["FAKE-UNF0036", "FAKE-UNF0037", "FAKE-UNF0038", "FAKE-UNF0044", "FAKE-UNF0049", "FAKE-UNF0050"],
  "c-id": "all",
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

// Panel 2026-12-18 (option B, 3 of 3): these C-ID rows are well-formed input that the CSV contract says is
// checked (the separate-context author agrees), so no CLI that follows the contract can tell them apart. They
// are pinned by line, printed on every run for the launch notes, and never excuse any other row.
//   16 FortiOS 7.0.0 from FortiManager os_ver alone; 42/44 client-name drift ("Acme Dental" vs "Acme Dental LLC")
// Line 17 (ASA ROM monitor 1.1.15) left the list when the catalog's ASA pattern was narrowed to 9.x.
// Panel 2026-12-23 (3 of 3), when SonicOS got a pattern: 48/50 client-name drift ("Cedar Legal" vs "Cedar Legal PC").
// 19 is a correct SonicOS version with its product-name prefix ("SonicOS 7.0.1-5145"), which the pattern accepts and
// which gives the same verdicts as the bare version; it is not a wrong version, so the launch notes count it apart.
// Each is pinned by line and its x_raw_id, so moving rows cannot shift the excuse onto another row.
const PINNED: Array<[number, string]> = [
  [16, "FAKE-CID0131"],
  [19, "FAKE-CID0134"],
  [42, "FAKE-CID0157"],
  [44, "FAKE-CID0159"],
  [48, "FAKE-CID0163"],
  [50, "FAKE-CID0165"],
];
const UNDETECTABLE = PINNED.map(([line]) => line);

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
  const idCol = s.header.indexOf("x_raw_id");
  const moved = PINNED.filter(([line, id]) => s.rows[line - 2]?.[idCol] !== id).map(([line, id]) => `line ${line} is not ${id}`);
  assert.deepEqual(moved, [], "a pinned row moved: re-pin it by its x_raw_id");
  // A pinned row that is no longer clear (for example after a catalog fix) leaves the list.
  const cleared = UNDETECTABLE.filter((line) => !risk.some((d) => d.line === line));
  assert.deepEqual(cleared, [], "a pinned row no longer gives a clear verdict: remove it from the pinned list");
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
