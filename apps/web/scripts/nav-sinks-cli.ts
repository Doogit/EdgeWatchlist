// U7.3d build gate. Usage: tsx scripts/nav-sinks-cli.ts <dist-dir> [allowed.json]
// Counts navigation sinks in every .js file under dist and exits 1 when the counts differ from the reviewed list
// (ALLOWED in nav-sinks.ts, or the JSON file given for tests), or when dist has no .js file.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { ALLOWED, countSinks, diffCounts } from "./nav-sinks.ts";

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

const [dir, allowedFile] = process.argv.slice(2);
if (!dir) {
  console.error("usage: nav-sinks-cli.ts <dist-dir> [allowed.json]");
  process.exit(1);
}
const allowed: Record<string, number> = allowedFile ? JSON.parse(readFileSync(allowedFile, "utf8")) : ALLOWED;
const js = files(dir).filter((f) => /\.[mc]?js$/.test(f));
if (js.length === 0) {
  console.error(`nav-sinks: ${dir} has no .js files`);
  process.exit(1);
}
const counts: Record<string, number> = {};
const hits: string[] = [];
for (const f of js) {
  for (const [kind, where] of Object.entries(countSinks(readFileSync(f, "utf8")))) {
    counts[kind] = (counts[kind] ?? 0) + where.length;
    for (const w of where) hits.push(`${f.slice(dir.length + 1)}: ${kind}: ${w}`);
  }
}
const diff = diffCounts(counts, allowed);
if (diff.length > 0) {
  console.error("nav-sinks: navigation sinks differ from the reviewed list in apps/web/scripts/nav-sinks.ts:");
  for (const d of diff) console.error(`  ${d}`);
  console.error("Every sink found:");
  for (const h of hits) console.error(`  ${h}`);
  console.error(`Counts found: ${JSON.stringify(counts)}`);
  process.exit(1);
}
console.log(`nav-sinks: ${js.length} files match the reviewed counts ${JSON.stringify(counts)}`);
