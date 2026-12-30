// U6.6a expected behaviour 1-5. Specs run against the built dist served with its own _headers.
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "./guard.ts";
import { parseCsp, readRootHeaders } from "./headers.ts";

const dist = resolve(process.env.E2E_DIST ?? fileURLToPath(new URL("../dist", import.meta.url)));
const PAGES = ["/", "/coverage.html"];

test("1. CSP and referrer policy are served exactly as built", async ({ request }) => {
  const built = readRootHeaders(dist);
  for (const path of PAGES) {
    const res = await request.get(path);
    expect(res.status()).toBe(200);
    expect(res.headers()["content-security-policy"], path).toBe(built.get("content-security-policy"));
    const csp = parseCsp(res.headers()["content-security-policy"] ?? "");
    expect(csp.get("script-src")).toEqual(["'self'"]);
    expect(csp.get("connect-src")).toEqual(["'self'"]);
    expect(res.headers()["content-security-policy"]).not.toContain("supabase.co");
    expect(csp.get("default-src")).toEqual(["'none'"]);
    expect(res.headers()["referrer-policy"]).toBe("no-referrer");
  }
});

// The local server applies only the `/*` block, and keeps one value per name: anything else would go untested.
test("1b. _headers has only the /* block, and no header twice", () => {
  const lines = readFileSync(join(dist, "_headers"), "utf8").split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#"));
  expect(lines.filter((l) => /^\S/.test(l))).toEqual(["/*"]);
  const names = lines.filter((l) => /^\s/.test(l)).map((l) => l.slice(0, l.indexOf(":")).trim().toLowerCase());
  expect(names).toEqual([...readRootHeaders(dist).keys()]);
});

test("2. every request the page makes passes the route guard", async ({ page, guard, baseURL }) => {
  const reqs: string[] = [];
  page.on("request", (r) => reqs.push(r.url()));
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Find which CVEs apply to your network and edge devices—by exact firmware version." })).toBeVisible();
  await page.waitForLoadState("networkidle");
  expect(reqs.length).toBeGreaterThan(0);
  for (const u of reqs.filter((x) => !x.startsWith("data:") && !x.startsWith("blob:"))) expect(new URL(u).origin).toBe(new URL(baseURL as string).origin);
  expect(guard).toEqual([]);
});

function htmlFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    return e.isDirectory() ? htmlFiles(p) : e.name.endsWith(".html") ? [p] : [];
  });
}

test("3. no built page loads a script from another origin", async ({ page, baseURL }) => {
  const origin = new URL(baseURL as string).origin;
  const files = htmlFiles(dist);
  expect(files.length).toBeGreaterThan(0);
  for (const f of files) {
    for (const m of readFileSync(f, "utf8").matchAll(/<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)/gi)) {
      expect(new URL(m[1] ?? "", `${origin}/`).origin, `${f}: <script src=${m[1]}>`).toBe(origin);
    }
  }
  for (const path of PAGES) {
    await page.goto(path);
    const srcs = await page.locator("script[src]").evaluateAll((els) => els.map((e) => (e as HTMLScriptElement).src));
    for (const s of srcs) expect(new URL(s).origin, `${path}: ${s}`).toBe(origin);
  }
});

test.describe("4. coverage page without JavaScript", () => {
  test.use({ javaScriptEnabled: false });
  test("shows its heading and vendor table", async ({ page }) => {
    await page.goto("/coverage.html");
    await expect(page.getByRole("heading", { name: "Coverage", level: 1 })).toBeVisible();
    const table = page.locator("table").first();
    await expect(table.getByRole("columnheader", { name: "Vendor" })).toBeVisible();
    expect(await table.locator("tbody tr").count()).toBeGreaterThan(0);
  });
});

test("U6.7 the pilot subline's Method link lands on the coverage method heading; at 320 px the method section fits and Home does not scroll sideways", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto("/");
  await page.getByRole("link", { name: "Method", exact: true }).click();
  await expect(page).toHaveURL(/\/coverage\.html#method$/);
  await expect(page.getByRole("region", { name: /^Method: the pilot figure/ })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: /^Method: the pilot figure/ })).toBeInViewport();
  // The coverage page's vendor table is wider than 320 px before this change (a separate follow-up), so only the
  // method section is checked there: nothing in it reaches past the viewport.
  const overflow = await page.evaluate(() => {
    const cw = document.documentElement.clientWidth;
    return [...(document.getElementById("method")?.querySelectorAll("*") ?? [])].filter((e) => e.getBoundingClientRect().right > cw).length;
  });
  expect(overflow).toBe(0);
  await page.goto("/");
  const [scroll, client] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  expect(scroll).toBeLessThanOrEqual(client);
});

test("5. pages load with no console errors", async ({ page, consoleErrors }) => {
  for (const path of PAGES) {
    await page.goto(path);
    await page.waitForLoadState("networkidle");
  }
  expect(consoleErrors).toEqual([]);
});

test("U6.12 at 320 px the coverage page does not scroll sideways", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto("/coverage.html");
  const [scroll, client] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  expect(scroll).toBeLessThanOrEqual(client);
});

test("U6.12 every page links an icon that loads", async ({ page, request }) => {
  for (const path of PAGES) {
    await page.goto(path);
    const href = await page.locator('link[rel="icon"]').getAttribute("href");
    expect(href, path).toBeTruthy();
    const res = await request.get(new URL(href as string, page.url()).pathname);
    expect(res.status(), `${path}: ${href}`).toBe(200);
    expect(res.headers()["content-type"], `${path}: ${href}`).toMatch(/^image\//);
  }
});
