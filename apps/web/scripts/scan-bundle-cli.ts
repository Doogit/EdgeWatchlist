// C24 build gate. Usage: tsx scripts/scan-bundle-cli.ts <dist-dir>. Exits 1 on any hit or an empty dir.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { scanText } from "./scan-bundle.ts";

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

const dir = process.argv[2];
if (!dir) {
  console.error("usage: scan-bundle-cli.ts <dist-dir>");
  process.exit(1);
}
const all = files(dir);
if (all.length === 0) {
  console.error(`scan-bundle: ${dir} is empty`);
  process.exit(1);
}
let bad = 0;
for (const f of all) {
  for (const hit of scanText(readFileSync(f, "latin1"))) {
    console.error(`scan-bundle: ${f}: ${hit}`);
    bad++;
  }
}
if (bad > 0) process.exit(1);
console.log(`scan-bundle: ${all.length} files clean`);
