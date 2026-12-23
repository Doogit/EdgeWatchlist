// Set A live run (D-49, 2026-12-22): the labelled set run once through a real CLI against the live published files.
//   deno run --allow-read --allow-write live-set-a.ts csv <inventory.csv>      write the set A rows
//   edge-watchlist --state-dir <new empty dir> sync; edge-watchlist --state-dir <dir> check --inventory <inventory.csv>
//   deno run --allow-read live-set-a.ts compare <output .json>                 compare with the labels
// The comparison reads only the CLI's output file, so it works the same for the CLI run from source or a binary.
// Pass rule: the one in set-a.test.ts. The output file lists only affected and unverified items, so a checked
// device that does not list the label's CVE is reported as "not listed" (not_listed, not_affected or missing).
import { type ARow, aLines, aRows, type Label } from "./set-a.ts";

/** D-45: a vendor's verdicts count as validated only with at least this many `affected` labels. */
const D45_MINIMUM = 20;
const NOT_LISTED = "not listed (not_listed, not_affected or missing)";

type Who = { vendor: string | null; product: string | null; version: string | null };
export type LiveOut = {
  devices: Array<{ line: number; status: string } & Who>;
  rows: Array<{ line: number; cve: string | null; verdict: string }>;
  input_rows: Array<{ line: number; verdict: string } & Who>;
};
export type Finding = { line: number | null; label: Label; got: string };
export type VendorCount = { vendor: string; checked: number; affectedLabels: number; d45: string; fails: number; falsePositives: number; skipped: number };

function observed(out: LiveOut, line: number, r: ARow): string {
  const cve = r.label.cve_id;
  const devices = out.devices.filter((d) => d.line === line);
  const inputs = out.input_rows.filter((d) => d.line === line);
  const n = devices.length + inputs.length;
  if (n === 0) return "no output for the row";
  if (n > 1) return `${n} outputs for the row`;
  // A stale or different inventory must not pass on line numbers alone (review r1 S1).
  const w = (devices[0] ?? inputs[0]) as Who;
  if (w.vendor !== r.vendor.trim() || w.product !== r.product.trim() || w.version !== r.label.version.trim()) return "output row is not this CSV row";
  if (inputs.length === 1) return (inputs[0] as LiveOut["input_rows"][number]).verdict;
  if ((devices[0] as LiveOut["devices"][number]).status === "unverified") return "unverified";
  return out.rows.find((r) => r.line === line && r.cve === cve)?.verdict ?? NOT_LISTED;
}

export function compareLive(a: { rows: ARow[]; skipped: Array<{ label: Label; why: string }> }, out: LiveOut) {
  if (!Array.isArray(out?.devices) || !Array.isArray(out.rows) || !Array.isArray(out.input_rows)) {
    throw new Error("the output file has no devices, rows and input_rows lists");
  }
  const failures: Finding[] = a.skipped.filter((s) => s.label.expected === "affected").map((s) => ({ line: null, label: s.label, got: `skipped: ${s.why}` }));
  const falsePositives: Finding[] = [];
  const tally: Record<string, number> = {};
  a.rows.forEach((r, i) => {
    const line = i + 2;
    const got = observed(out, line, r);
    const key = `${r.label.expected} -> ${got}`;
    tally[key] = (tally[key] ?? 0) + 1;
    if (r.label.expected === "affected" && got !== "affected" && got !== "unverified") failures.push({ line, label: r.label, got });
    if (r.label.expected === "not_affected" && got === "affected") falsePositives.push({ line, label: r.label, got });
  });
  const vendors = [...new Set([...a.rows.map((r) => r.label.vendor), ...a.skipped.map((s) => s.label.vendor)])].sort().map((vendor): VendorCount => {
    const ran = a.rows.filter((r) => r.label.vendor === vendor);
    const affectedLabels = ran.filter((r) => r.label.expected === "affected").length;
    return {
      vendor,
      checked: ran.length,
      affectedLabels,
      d45: affectedLabels >= D45_MINIMUM ? "met" : "unvalidated",
      fails: failures.filter((f) => f.label.vendor === vendor).length,
      falsePositives: falsePositives.filter((f) => f.label.vendor === vendor).length,
      skipped: a.skipped.filter((s) => s.label.vendor === vendor).length,
    };
  });
  // The run must cover the set and nothing else (review r1 S2).
  const problems: string[] = [];
  if (a.rows.length === 0) problems.push("set A ran no rows");
  const lines = out.devices.length + out.input_rows.length;
  if (lines !== a.rows.length) problems.push(`the output has ${lines} lines for ${a.rows.length} CSV rows`);
  return { failures, falsePositives, tally, vendors, problems };
}

const show = (f: Finding) => `${f.label.cve_id} ${f.label.vendor}/${f.label.product} ${f.label.version}: label ${f.label.expected}, CLI ${f.got}`;

async function main(args: string[]): Promise<number> {
  const [cmd, path] = args;
  if ((cmd !== "csv" && cmd !== "compare") || !path) {
    console.error("usage: live-set-a.ts csv <inventory.csv> | compare <output .json>");
    return 1;
  }
  const a = await aRows();
  if (cmd === "csv") {
    await Deno.writeTextFile(path, `${aLines(a.rows).join("\n")}\n`);
    console.log(`${a.rows.length} rows written, ${a.skipped.length} labels skipped, ${a.labels.length} labels`);
    return 0;
  }
  const json = JSON.parse(await Deno.readTextFile(path));
  const r = compareLive(a, json);
  console.log(`cli_version ${json.cli_version}; data ${JSON.stringify(json.data)}`);
  console.log(`labels ${a.labels.length}: ${a.rows.length} run, ${a.skipped.length} skipped`);
  console.log("| Vendor | Rows checked | `affected` labels | D-45 minimum (20) | Fails | False positives (reported) | Skipped |");
  console.log("|---|---|---|---|---|---|---|");
  for (const v of r.vendors) console.log(`| ${v.vendor} | ${v.checked} | ${v.affectedLabels} | ${v.d45} | ${v.fails} | ${v.falsePositives} | ${v.skipped} |`);
  console.log(`label -> CLI:\n  ${Object.entries(r.tally).sort().map(([k, n]) => `${k}: ${n}`).join("\n  ")}`);
  if (a.skipped.length > 0) console.log(`skipped:\n  ${a.skipped.map((s) => `${s.label.cve_id} ${s.label.product} (${s.label.expected}): ${s.why}`).join("\n  ")}`);
  if (r.falsePositives.length > 0) console.log(`false positives (reported, not failed):\n  ${r.falsePositives.map(show).join("\n  ")}`);
  if (r.failures.length > 0) console.log(`FAILURES:\n  ${r.failures.map(show).join("\n  ")}`);
  if (r.problems.length > 0) console.log(`PROBLEMS:\n  ${r.problems.join("\n  ")}`);
  return r.failures.length > 0 || r.problems.length > 0 ? 1 : 0;
}

if (import.meta.main) Deno.exit(await main(Deno.args));
