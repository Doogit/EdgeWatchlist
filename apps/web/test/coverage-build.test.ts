// U6.12: the production build reads the published index.json and the catalog it lists, checks them as the
// page's sync does, and prerenders /coverage from them. Any failure fails the build; no fixture fallback.
// Index and catalog are built here in the published 1.1 shape (schemas/v1), served by an injected fetch.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { CoverageData } from "../src/coverage/data.ts";
import * as prerender from "../src/coverage/prerender.tsx";
import type { SyncDeps } from "../src/sync.ts";

const webDir = fileURLToPath(new URL("..", import.meta.url));
const BASE = "https://example.test/data/";
const cssLink = '<link rel="stylesheet" crossorigin href="/assets/index-abc123.css">';
const hash = (s: string) => createHash("sha256").update(s).digest("hex");

type Json = Record<string, unknown>;
const catalogOf = (vendors: Json[]): Json => ({ schema_version: "1.1", coverage: { since: "2024-01-01", plus_kev: true }, vendors });
const vendor = (name: string, products: number, outOfScope: { product: string; reason: string }[] = []): Json => ({
  slug: name.toLowerCase(),
  name,
  profile: "generic",
  products: Array.from({ length: products }, (_, i) => ({ slug: `p${i}`, name: `P${i}`, version_pattern: null, platforms: [], aliases: [] })),
  out_of_scope: outOfScope.map((o) => ({ source: "cna", vendor: name, ...o })),
});

// A published index listing the catalog body by its real hash; signals and safe-versions are listed (the index
// requires them) but never fetched by the coverage build.
function site(catalogBody: string, over: { sha?: string } = {}) {
  const sha = over.sha ?? hash(catalogBody);
  const entry = (kind: string, h: string, bytes: number) => ({ kind, name: kind, path: `v1/${kind}.${h.slice(0, 16)}.json`, sha256: h, bytes });
  const index = {
    schema_version: "1.1",
    generated_at: "2026-12-21T21:46:01.894Z",
    seq: 537,
    rules_format: "1.0.0",
    latest_cli_version: "0.1.0",
    coverage: { since: "2024-01-01", plus_kev: true },
    status: { last_ingest_at: "2026-12-21T21:40:00Z", ingest_lag_minutes: 6 },
    attribution: "CVE records from the CVE Program",
    files: [entry("catalog", sha, Buffer.byteLength(catalogBody)), entry("signals", "a".repeat(64), 10), entry("safe-versions", "b".repeat(64), 10)],
  };
  return { index, catalogPath: index.files[0]?.path as string };
}

type Route = { status?: number; body?: string; throws?: string };
function depsFor(routes: Record<string, Route>, seen: string[] = []): SyncDeps {
  const fetch = (async (url: string | URL) => {
    const u = String(url);
    seen.push(u);
    const r = routes[u.slice(BASE.length)];
    if (!r) return new Response("missing", { status: 404 });
    if (r.throws) throw new TypeError(r.throws);
    return new Response(r.body ?? "", { status: r.status ?? 200 });
  }) as typeof globalThis.fetch;
  return { fetch, baseUrl: BASE, now: () => new Date("2026-12-21T22:00:00Z") };
}

function good() {
  const catalogBody = JSON.stringify(catalogOf([vendor("Zyxel", 3), vendor("Cisco", 2, [{ product: "Webex Meetings", reason: "Collaboration software" }])]));
  const { index, catalogPath } = site(catalogBody);
  return { routes: { "v1/index.json": { body: JSON.stringify(index) }, [catalogPath]: { body: catalogBody } } as Record<string, Route>, catalogPath, catalogBody };
}

type Loader = (deps: SyncDeps) => Promise<CoverageData>;
function loader(): Loader {
  const f = (prerender as Record<string, unknown>).loadPublishedCoverage;
  assert.equal(typeof f, "function", "prerender.tsx exports loadPublishedCoverage(deps)");
  return f as Loader;
}

test("U6.12 (+) a valid published index and catalog prerender with no sample notice and show their vendors, gaps and data date", async () => {
  const seen: string[] = [];
  const data = await loader()(depsFor(good().routes, seen));
  assert.equal(data.sample, false);
  assert.deepEqual(
    data.vendors.map((v) => [v.name, v.products]),
    [
      ["Cisco", 2],
      ["Zyxel", 3],
    ],
  );
  const html = prerender.renderCoverageHtml(data, [cssLink]);
  assert.doesNotMatch(html, /Sample data/);
  assert.ok(html.includes("Webex Meetings"), "lists the catalog's out-of-scope products");
  assert.match(html, /Data as of 2026-12-21 21:46 UTC/);
  // Rule 3: whole public files only, the index then the catalog, no query string.
  assert.deepEqual(seen, [`${BASE}v1/index.json`, `${BASE}${good().catalogPath}`]);
});

test("U6.12 (-) a fetch error, a non-200, a sha256 mismatch or an invalid catalog fails with a message naming the cause", async () => {
  const load = loader();
  const cases: [string, (r: ReturnType<typeof good>) => Record<string, Route>, RegExp][] = [
    ["index fetch error", (g) => ({ ...g.routes, "v1/index.json": { throws: "getaddrinfo ENOTFOUND" } }), /index\.json: could not fetch.*ENOTFOUND/],
    ["index HTTP 500", (g) => ({ ...g.routes, "v1/index.json": { status: 500 } }), /index\.json: HTTP 500/],
    ["index not found", (g) => ({ [g.catalogPath]: { body: g.catalogBody } }), /index\.json: not found/],
    ["catalog HTTP 503", (g) => ({ ...g.routes, [g.catalogPath]: { status: 503 } }), /catalog: HTTP 503/],
    ["catalog fetch error", (g) => ({ ...g.routes, [g.catalogPath]: { throws: "socket hang up" } }), /catalog: could not fetch.*socket hang up/],
    ["catalog sha256 mismatch", (g) => ({ ...g.routes, [g.catalogPath]: { body: g.catalogBody.replace("Zyxel", "Zyxem") } }), /catalog: sha256 does not match the index/],
    ["index not JSON", (g) => ({ ...g.routes, "v1/index.json": { body: "<html>" } }), /index\.json is not UTF-8 JSON/],
  ];
  for (const [name, routes, message] of cases) {
    await assert.rejects(load(depsFor(routes(good()))), message, name);
  }
  // An invalid catalog (hash matches, content does not parse as the page model).
  const bad = JSON.stringify(catalogOf([{ ...vendor("Cisco", 1), name: undefined }]));
  const { index, catalogPath } = site(bad);
  await assert.rejects(load(depsFor({ "v1/index.json": { body: JSON.stringify(index) }, [catalogPath]: { body: bad } })), /vendors\[0\]\.name/, "invalid catalog");
});

test("U6.12 (-) the production modules import nothing from coverage/fixtures", () => {
  for (const rel of ["src/coverage/data.ts", "src/coverage/prerender.tsx", "src/coverage/CoveragePage.tsx", "src/sync.ts", "src/config.ts"]) {
    const src = readFileSync(join(webDir, rel), "utf8");
    assert.doesNotMatch(src, /from\s+["'][^"']*fixtures\//, `${rel} imports a fixture`);
  }
});

// r1 review: the script itself has no fallback. With the network down it exits 1 and writes no page.
test("U6.12 (-) the build script fails, with no page and no fixture fallback, when the published data cannot be fetched", () => {
  const dir = mkdtempSync(join(tmpdir(), "prerender-offline-"));
  try {
    writeFileSync(join(dir, "index.html"), `<html><head>${cssLink}</head></html>`);
    const offline = join(dir, "offline.mjs");
    writeFileSync(offline, 'globalThis.fetch = async () => { throw new TypeError("offline for the test"); };\n');
    const env = { ...process.env };
    delete env.COVERAGE_SAMPLE;
    delete env.NETLIFY;
    const r = spawnSync(process.execPath, ["--import", "tsx", "--import", pathToFileURL(offline).href, join(webDir, "scripts", "prerender-coverage.ts"), dir], {
      cwd: webDir,
      encoding: "utf8",
      env,
    });
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.stderr, /index\.json: could not fetch \(offline for the test\)/);
    assert.equal(existsSync(join(dir, "coverage.html")), false, "no page is written");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("U6.12 (-) the build refuses sample data on Netlify", () => {
  const dir = mkdtempSync(join(tmpdir(), "prerender-netlify-"));
  try {
    writeFileSync(join(dir, "index.html"), `<html><head>${cssLink}</head></html>`);
    const r = spawnSync(process.execPath, ["--import", "tsx", join(webDir, "scripts", "prerender-coverage.ts"), dir], {
      cwd: webDir,
      encoding: "utf8",
      env: { ...process.env, NETLIFY: "true", COVERAGE_SAMPLE: "1" },
    });
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.stderr, /COVERAGE_SAMPLE.*Netlify/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
