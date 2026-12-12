// Per-record golden verdicts (U2.15): one verdict per (pilot record, sample device).
// The golden file is test/golden-verdicts.tsv. test/fixtures.test.ts only reads and compares it.
// Update mode (the only thing that writes the file), from the repo root:
//   npx tsx packages/matcher/scripts/golden-verdicts.ts --write
// Then review `git diff packages/matcher/test/golden-verdicts.tsv`: every changed row must be explained.
// Importing this file has no side effects, so the test runs under Deno with read permission only.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected } from "../src/types.ts";

interface Fixture {
  id: string;
  cohort: string;
  affected: CnaAffected[];
}
interface Device {
  vendor: string;
  product: string;
  version: string;
  qualifier?: string;
}

export const GOLDEN_URL = new URL("../test/golden-verdicts.tsv", import.meta.url);
export const GOLDEN_ANY_VERSION = "^.+$"; // test-only, never a catalog value
export const GOLDEN_HEADER = "cve\tdevice\tstatus\treason\tnote";

const lt = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const clean = (s: string) => s.replace(/\s+/g, " ").trim();

// Rows for every (record, device) pair where the record names the device's product.
// Sorted by CVE id then device key, by code point (no locale), so the order is stable.
export function goldenRows(): string[] {
  const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));
  const devices: Device[] = JSON.parse(readFileSync(new URL("./sample-watchlist.json", import.meta.url), "utf8"));
  const rows: { cve: string; device: string; line: string }[] = [];
  for (const f of fixtures) {
    const entries = f.affected.map(normalizeEntry);
    for (const d of devices) {
      const named = entries.filter((e) => e.product === d.product);
      if (!named.length) continue;
      // Test-only any-version pattern (U2.8 review r3 SF-B): the golden file pins the rule logic, not the
      // catalog patterns, so it stays comparable with the file from before D-22 gated every verdict on a pattern.
      const v = evaluate(named, { version: d.version, qualifier: d.qualifier, versionPattern: GOLDEN_ANY_VERSION });
      const device = `${d.vendor}|${d.product}|${d.version}${d.qualifier ? `|${d.qualifier}` : ""}`;
      rows.push({ cve: f.id, device, line: [f.id, device, v.status, clean(v.reason), clean(v.note ?? "")].join("\t") });
    }
  }
  rows.sort((a, b) => lt(a.cve, b.cve) || lt(a.device, b.device));
  return rows.map((r) => r.line);
}

export function goldenText(): string {
  return `${[GOLDEN_HEADER, ...goldenRows()].join("\n")}\n`;
}

// Compare golden lines with current lines. Returns one printable line per difference.
export function diffRows(golden: string[], current: string[]): string[] {
  const key = (l: string) => l.split("\t").slice(0, 2).join("\t");
  const rest = (l: string) => l.split("\t").slice(2).join(" | ");
  const g = new Map(golden.map((l) => [key(l), l]));
  const c = new Map(current.map((l) => [key(l), l]));
  const out: string[] = [];
  if (g.size !== golden.length) out.push("golden file has duplicate (cve, device) rows");
  for (const [k, l] of c) {
    const old = g.get(k);
    if (old === undefined) out.push(`EXTRA   ${k.replace("\t", " @ ")}: ${rest(l)} (not in golden)`);
    else if (old !== l) out.push(`CHANGED ${k.replace("\t", " @ ")}: ${rest(old)} -> ${rest(l)}`);
  }
  for (const [k, l] of g) if (!c.has(k)) out.push(`MISSING ${k.replace("\t", " @ ")}: ${rest(l)} (in golden, not produced)`);
  return out;
}

// Only when run directly: an importer whose own argv holds --write must not rewrite the golden file.
const direct = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (direct && process.argv.includes("--write")) {
  writeFileSync(GOLDEN_URL, goldenText());
  console.log(`wrote ${GOLDEN_URL.pathname}`);
}
