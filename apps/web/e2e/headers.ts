// Reads the `/*` block of a built `_headers` file (same shape as test/headers.test.ts parses).
import { readFileSync } from "node:fs";
import { join } from "node:path";

export function readRootHeaders(dist: string): Map<string, string> {
  const lines = readFileSync(join(dist, "_headers"), "utf8").split(/\r?\n/);
  const start = lines.findIndex((l) => l.trim() === "/*");
  if (start < 0) throw new Error("_headers has no /* block");
  const out = new Map<string, string>();
  for (const line of lines.slice(start + 1)) {
    if (!/^\s+\S/.test(line)) break;
    if (line.trim().startsWith("#")) continue;
    const i = line.indexOf(":");
    if (i < 0) throw new Error(`_headers line has no colon: ${line.trim()}`);
    out.set(line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim());
  }
  return out;
}

export function parseCsp(value: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of value.split(";")) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) out.set(name, sources);
  }
  return out;
}
