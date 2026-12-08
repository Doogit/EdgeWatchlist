// C24: fail the build if the web bundle holds a service role key, a Supabase secret key or
// any SERVICE_ROLE name. Usage: tsx scripts/scan-bundle.ts <dist-dir>
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const JWT = /eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]+/g;

export function scanText(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(JWT)) {
    try {
      const payload = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8"));
      if (payload?.role === "service_role") found.add("service_role JWT");
    } catch {
      // Not a JWT payload; ignore.
    }
  }
  if (/sb_secret_[A-Za-z0-9_-]{8,}/.test(text)) found.add("sb_secret_ key");
  if (/service_role/i.test(text)) found.add("SERVICE_ROLE name");
  return [...found];
}

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dir = process.argv[2];
  if (!dir) {
    console.error("usage: scan-bundle.ts <dist-dir>");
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
}
