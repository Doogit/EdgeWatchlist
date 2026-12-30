// U6.7 PR 2 expected behaviour: the home page's lowest-version table in a real browser, with same-origin /data/
// served from a real-shaped data set (the route guard fails the test on any other request).
import AxeBuilder from "@axe-core/playwright";
import { build, publishedFiles } from "./dataset.ts";
import { DATA_PREFIX, expect, hiddenChannels, test } from "./guard.ts";

const files = publishedFiles(new Date().toISOString());
// The guard reads this map on every request, so a test can empty it to make the download fail.
const served = new Map(files);
test.use({ dataFiles: served });
test.describe.configure({ mode: "serial" });
test.afterEach(() => {
  for (const [k, v] of files) served.set(k, v);
});

const HEADS = ["Product", "Train", "Lowest version with no listed CVE", "End of life"];

test("H1. the home page and /#/versions load from same-origin /data/ only, with CVE window and no date of its own", async ({ page, baseURL, consoleErrors }) => {
  const reqs: string[] = [];
  page.on("request", (r) => reqs.push(r.url()));
  await page.goto("/");
  await expect(page.locator(".threats-section").getByText(/^CVEs published since /)).toBeVisible();
  await expect(page.locator(".vendor-grid .vendor-card")).toHaveCount(7);
  await page.goto("/#/versions");
  await expect(page.locator(".safe-table-region").getByText(/^CVEs published since /)).toBeVisible();
  await expect(page.getByText(/Table as of /)).toHaveCount(0);
  await expect(page.locator("table.safe-table tbody tr")).toHaveCount(4);
  const origin = new URL(baseURL as string).origin;
  for (const u of reqs.filter((x) => !x.startsWith("data:"))) expect(new URL(u).origin, u).toBe(origin);
  expect(reqs.filter((u) => new URL(u).pathname.startsWith(DATA_PREFIX)).every((u) => new URL(u).pathname.startsWith(`${DATA_PREFIX}v1/`))).toBe(true);
  expect(consoleErrors.filter((e) => !/favicon/.test(e))).toEqual([]);
});

test("H2. a failed download shows the failure copy; Try again loads the table on /#/versions", async ({ page }) => {
  served.clear();
  await page.goto("/#/versions");
  await expect(page.getByText("Could not load the table. Check your connection; the CLI works offline")).toBeVisible();
  for (const [k, v] of files) served.set(k, v);
  await page.locator(".safe-table-region").getByRole("button", { name: "Try again" }).click();
  await expect(page.locator("table.safe-table tbody tr")).toHaveCount(4);
  // Review round 1: the button is gone once the table loads; focus stays in the table's container, not the page body.
  expect(await page.evaluate(() => document.activeElement?.className)).toBe("safe-table-region");
});

test("H2b. the checker's own Try again, named apart from the table's, loads the data", async ({ page }) => {
  served.clear();
  await page.goto("/");
  await expect(page.getByText(/The data could not be loaded, so no result can be given/)).toBeVisible();
  for (const [k, v] of files) served.set(k, v);
  await page.getByRole("button", { name: "Try again: load the data for the checker" }).click();
  await expect(page.getByText("Choose a vendor and a product, and enter a version.")).toBeVisible();
  await expect(page.locator(".vendor-grid .vendor-card")).toHaveCount(7);
});

test("H3. below 640px each row is a stacked card with the same fields in the same order, and the page does not scroll sideways", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto("/#/versions");
  const first = page.locator("table.safe-table tbody tr").first();
  await expect(first).toBeVisible();
  // The header row is hidden from sight but kept for screen readers (review round 1): at most 1px, clipped.
  const head = await page.locator("table.safe-table thead").boundingBox();
  expect((head?.width ?? 0) <= 1 && (head?.height ?? 0) <= 1, JSON.stringify(head)).toBe(true);
  // The browser's own accessibility tree still has a table with column headers and cells (CSS display alone drops them).
  const cdp = await page.context().newCDPSession(page);
  const { nodes } = (await cdp.send("Accessibility.getFullAXTree")) as { nodes: { role?: { value?: string } }[] };
  const roles = nodes.map((n) => n.role?.value);
  for (const r of ["table", "columnheader", "cell"]) expect(roles, r).toContain(r);
  expect(roles.filter((r) => r === "cell")).toHaveLength(16);
  const cells = first.locator("td");
  await expect(cells).toHaveCount(4);
  const labels: string[] = [];
  const tops: number[] = [];
  for (let i = 0; i < 4; i++) {
    const c = cells.nth(i);
    labels.push(await c.evaluate((el) => getComputedStyle(el, "::before").content.replace(/^"|"$/g, "")));
    tops.push((await c.boundingBox())?.y ?? -1);
  }
  expect(labels).toEqual(HEADS);
  // Stacked: each field sits below the one before it.
  for (let i = 1; i < 4; i++) expect(tops[i]).toBeGreaterThan(tops[i - 1]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
});

test("H4. at full width the table keeps its header row", async ({ page }) => {
  await page.goto("/#/versions");
  await expect(page.locator("table.safe-table thead th")).toHaveText(HEADS);
});

test("H5. Try again is reached by keyboard and shows a focus ring", async ({ page }) => {
  served.clear();
  await page.goto("/#/versions");
  const retry = page.locator(".safe-table-region").getByRole("button", { name: "Try again" });
  await expect(retry).toBeVisible();
  for (let i = 0; i < 20 && !(await retry.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press("Tab");
  await expect(retry).toBeFocused();
  expect(await retry.evaluate((el) => getComputedStyle(el).outlineStyle)).toBe("solid");
});

test("H6. axe finds no violations on the loaded home page and /#/versions, wide and narrow", async ({ page }) => {
  for (const width of [1280, 375]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/");
    await expect(page.locator(".vendor-grid .vendor-card").first()).toBeVisible();
    const rHome = await new AxeBuilder({ page }).analyze();
    expect(rHome.violations.map((v) => `${v.id}: ${v.help}`), `home width ${width}`).toEqual([]);

    await page.goto("/#/versions");
    await expect(page.locator("table.safe-table tbody tr").first()).toBeVisible();
    const rVer = await new AxeBuilder({ page }).analyze();
    expect(rVer.violations.map((v) => `${v.id}: ${v.help}`), `versions width ${width}`).toEqual([]);
  }
});

test("H7. the built home page has no banned word in its hero, navigation or title, and the CLI button links to the releases page", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Find which CVEs apply to your network and edge devices—by exact firmware version.");
  const bannedTop = /\b(safe|clear|AI-powered|AI)\b/i;
  const bannedAll = /\b(safe|clear|AI-powered)\b/i;
  const topTexts = [await page.title(), await page.locator("header nav").textContent(), await page.locator(".home-hero-copy").textContent()];
  for (const t of topTexts) expect(t).not.toMatch(bannedTop);
  expect(await page.locator(".cli-band").textContent()).not.toMatch(bannedAll);
  const cli = page.getByRole("link", { name: /CLI/ });
  await expect(cli).toHaveAttribute("href", "https://github.com/Doogit/EdgeWatchlist/releases");
  await expect(cli).toHaveClass(/button-secondary/);
});

test("H8. no script, stylesheet, preload or preconnect link points off-origin", async ({ page, baseURL }) => {
  await page.goto("/");
  await expect(page.locator(".vendor-grid .vendor-card").first()).toBeVisible();
  const origin = new URL(baseURL as string).origin;
  const off = await page.evaluate((o) => {
    const urls = [...document.querySelectorAll<HTMLScriptElement>("script[src]")].map((s) => s.src);
    for (const l of document.querySelectorAll<HTMLLinkElement>("link[rel~=stylesheet], link[rel~=preload], link[rel~=preconnect]")) urls.push(l.href);
    return urls.filter((u) => new URL(u, location.href).origin !== o);
  }, origin);
  expect(off).toEqual([]);
  expect(await hiddenChannels(page)).toEqual([]);
});

test.describe("table filtering and pagination", () => {
  const manyRows = Array.from({ length: 30 }, (_, i) => ({
    product: i < 20 ? "fortios" : "fireware-os",
    train: `${i + 1}.0`,
    lowest_clear: i % 3 === 0 ? null : `${i + 1}.0.1`,
    lowest_clear_kind: i % 3 === 0 ? null : "first_fixed",
    status: i % 3 === 0 ? "unmapped" : "clear_from",
    cves: 1,
    not_listed: 0,
    as_of: new Date().toISOString(),
    coverage: { since: "2024-01-01", plus_kev: true },
  }));
  const many = publishedFiles(new Date().toISOString(), {
    ...build(),
    safeVersions: { schema_version: "1.1", coverage: { since: "2024-01-01", plus_kev: true }, rows: manyRows },
  });
  test.use({ dataFiles: many });

  test("H9. vendor pills, search, hide-unmapped toggle, empty state, and 25-row pagination with keyboard focus", async ({ page }) => {
    await page.goto("/#/versions");
    const region = page.locator(".safe-table-region");
    await expect(region.locator("table.safe-table tbody tr")).toHaveCount(25);
    await expect(region.getByText("Showing 1–25 of 30")).toBeVisible();

    // Pagination Next -> page 2 (5 rows), disabling Next and moving focus to .pagination-bar.
    const next = region.getByRole("button", { name: "Next" });
    await next.focus();
    await page.keyboard.press("Enter");
    await expect(region.locator("table.safe-table tbody tr")).toHaveCount(5);
    await expect(region.getByText("Page 2 of 2")).toBeVisible();
    await expect(region.locator(".pagination-bar")).toBeFocused();

    // Vendor filter pill updates aria-pressed and resets to page 1.
    const wg = region.getByRole("button", { name: "WatchGuard" });
    await wg.click();
    await expect(wg).toHaveAttribute("aria-pressed", "true");
    await expect(region.locator("table.safe-table tbody tr")).toHaveCount(10);

    // Hide unmapped / unverified checkbox hides cause rows.
    await region.getByLabel(/Hide unmapped \/ unverified/).check();
    await expect(region.locator("table.safe-table tbody tr")).toHaveCount(7);

    // Search filters rows and shows empty state when nothing matches.
    await region.getByLabel("Filter products").fill("no-such-product");
    await expect(region.locator("table.safe-table tbody tr")).toHaveCount(0);
    await expect(region.getByText("No products match the current filter.")).toBeVisible();
  });
});
