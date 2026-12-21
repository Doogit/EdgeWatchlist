// U6.1 r1 review: the bundle scan fails closed when run as a CLI, and the Netlify build runs it.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const webDir = fileURLToPath(new URL("..", import.meta.url));
const repoDir = join(webDir, "..", "..");
const cli = join(webDir, "scripts", "scan-bundle-cli.ts");

function runScan(files: Record<string, string> | null): { status: number | null; stderr: string } {
  const dir = mkdtempSync(join(tmpdir(), "scan-bundle-"));
  try {
    if (files) {
      for (const [name, text] of Object.entries(files)) {
        mkdirSync(join(dir, name, ".."), { recursive: true });
        writeFileSync(join(dir, name), text);
      }
    }
    const r = spawnSync(process.execPath, ["--import", "tsx", cli, dir], { encoding: "utf8" });
    return { status: r.status, stderr: r.stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const b64url = (s: string) => Buffer.from(s).toString("base64url");
const serviceJwt = `${b64url('{"alg":"HS256","typ":"JWT"}')}.${b64url('{"iss":"supabase","role":"service_role"}')}.c2lnbmF0dXJl`;

test("scan-bundle CLI exits 1 on a planted service-role key in a nested asset", () => {
  const r = runScan({ "index.html": "<html></html>", "assets/index-x.js": `const k="${serviceJwt}"` });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /index-x\.js: service_role JWT/);
});

test("scan-bundle CLI exits 1 on an empty dist", () => {
  const r = runScan({});
  assert.equal(r.status, 1);
  assert.match(r.stderr, /is empty/);
});

test("scan-bundle CLI exits 0 on a clean dist", () => {
  assert.equal(runScan({ "index.html": "<html></html>", "assets/index-x.js": "console.log(1)" }).status, 0);
});

test("the web build script prerenders the coverage page, then runs the bundle scan and the navigation sink check over everything", () => {
  const pkg = JSON.parse(readFileSync(join(webDir, "package.json"), "utf8"));
  assert.match(
    pkg.scripts.build,
    /^vite build && tsx scripts\/prerender-coverage\.ts dist && tsx scripts\/scan-bundle-cli\.ts dist && tsx scripts\/nav-sinks-cli\.ts dist$/,
  );
});

test("netlify.toml builds through the scanned build script and publishes apps/web/dist", () => {
  const toml = readFileSync(join(repoDir, "netlify.toml"), "utf8");
  assert.match(toml, /^\s*command\s*=\s*"npm run build -w apps\/web"\s*$/m);
  assert.match(toml, /^\s*publish\s*=\s*"apps\/web\/dist"\s*$/m);
});

test("netlify.toml has one rule: /data/* is a forced 200 rewrite to the public published bucket (D-50)", () => {
  const toml = readFileSync(join(repoDir, "netlify.toml"), "utf8");
  const blocks = toml.split(/^\[\[redirects\]\]\s*$/m).slice(1);
  assert.equal(blocks.length, 1, "exactly one [[redirects]] block");
  const field = (k: string) => blocks[0].match(new RegExp(`^\\s*${k}\\s*=\\s*(.+?)\\s*$`, "m"))?.[1];
  assert.equal(field("from"), '"/data/*"');
  assert.equal(field("to"), '"https://ujrvslhtxmigiztsiwdo.supabase.co/storage/v1/object/public/published/:splat"');
  assert.equal(field("status"), "200", "a rewrite, not a redirect the client follows to the Supabase host");
  assert.equal(field("force"), "true");
});
