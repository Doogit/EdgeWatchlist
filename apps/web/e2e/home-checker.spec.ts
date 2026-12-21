// U6.7 PR 3b expected behaviour: the single-device checker in a real browser. Same-origin /data/ only; what the
// user types never reaches a request, the address bar or browser storage (rule 3, D-68).
import { publishedFiles } from "./dataset.ts";
import { CANARY, DATA_PREFIX, expect, test } from "./guard.ts";

const files = publishedFiles(new Date().toISOString());
test.use({ dataFiles: files });

test("K1. a typed version gives a result on the home page, and the input stays in the page", async ({ page }) => {
  const reqs: string[] = [];
  page.on("request", (r) => reqs.push(r.url()));
  await page.goto("/");
  const form = page.locator("form").filter({ hasText: "Check" });
  await expect(page.getByRole("heading", { name: "Check one device" })).toBeVisible();
  await expect(page.getByText("Your device list stays in this browser.")).toBeVisible();
  await expect(form.getByLabel("Name (optional)")).toHaveCount(0);
  await expect(page.getByText("Choose a vendor and a product, and enter a version.")).toBeVisible();
  await form.getByLabel("Vendor").selectOption({ index: 1 });
  await form.getByLabel("Product").selectOption({ index: 1 });
  await form.getByLabel("Version", { exact: true }).fill(`${CANARY}-v`);
  await form.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText(/Unverified: this version could not be read/)).toBeVisible();
  await expect(page.getByText("not_listed means no CVE record names this version, not that it is safe. Unverified means we could not decide.")).toBeVisible();
  expect(page.url()).not.toContain(CANARY);
  expect(reqs.filter((u) => u.includes(CANARY))).toEqual([]);
  expect(reqs.filter((u) => !u.startsWith("data:") && new URL(u).pathname.startsWith(DATA_PREFIX)).length).toBeGreaterThan(0);
  const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, document.cookie]));
  expect(stored).not.toContain(CANARY);
});
