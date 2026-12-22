// The coverage page's left-out groups: native <details>, so they open without JavaScript, and nothing
// scrolls sideways at 320 px with every group open.
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "./guard.ts";

test("at 320 px every left-out group opens and the page does not scroll sideways, with no axe violations", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto("/coverage.html");
  const groups = page.locator("main details");
  expect(await groups.count()).toBeGreaterThan(0);
  for (const group of await groups.all()) {
    await expect(group.locator("li").first()).toBeHidden();
    await group.locator("summary").click();
    await expect(group.locator("li").first()).toBeVisible();
  }
  // The sample's names are short; a published name can be one long word.
  await groups.first().locator("li").first().evaluate((li) => li.append("x".repeat(150)));
  const [scroll, client] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  expect(scroll).toBeLessThanOrEqual(client);
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});

test("a printed page holds the names in the closed groups", async ({ page }) => {
  await page.goto("/coverage.html");
  const row = page.locator("main details li").first();
  await expect(row).toBeHidden();
  await page.emulateMedia({ media: "print" });
  await expect(row).toBeVisible();
});

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false });

  test("a left-out group still opens", async ({ page }) => {
    await page.goto("/coverage.html");
    const group = page.locator("main details").first();
    await group.locator("summary").click();
    await expect(group.locator("li").first()).toBeVisible();
  });
});
