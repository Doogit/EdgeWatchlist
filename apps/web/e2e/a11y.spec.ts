// U6.5 expected behaviour: what the axe scans in the other specs leave out. They scan each page loaded, in the light
// scheme only, and axe cannot decide contrast over the page's grid. Here: every page state in both schemes, with the
// grid replaced by its own flat colours; keyboard focus after each control that removes or disables itself; page
// titles; WCAG 1.4.12 text spacing.
import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { build, type DeviceRow, publishedFiles, SAMPLE } from "./dataset.ts";
import { expect, test } from "./guard.ts";
import { openList } from "./open-list.ts";

const data = build();
const files = publishedFiles(new Date().toISOString(), data);
const stale = publishedFiles("2026-01-01T00:00:00Z", data);
const none = new Map<string, Uint8Array>();
const two = SAMPLE.slice(0, 2);
const ID = "CVE-2026-104286";

const at = (path: string, text: string | RegExp) => async (page: Page) => {
  await page.goto(path);
  await expect(page.locator("main").getByText(text).first()).toBeVisible();
};
const checkOne = (version: string, text: RegExp) => async (page: Page) => {
  await at("/", /^CVEs published since /)(page);
  const form = page.locator("form");
  await form.getByLabel("Vendor").selectOption({ label: "Fortinet" });
  await form.getByLabel("Product").selectOption({ label: "FortiOS" });
  await form.getByLabel("Version", { exact: true }).fill(version);
  await form.getByRole("button", { name: "Check" }).click();
  await expect(page.locator(".checker-result").getByText(text)).toBeVisible();
};
const STATES: [name: string, files: Map<string, Uint8Array>, open: (page: Page) => Promise<unknown>][] = [
  ["home, affected result", files, checkOne("7.4.8", /^Affected: /)],
  ["home, unreadable version", files, checkOne("not-a-version", /^Unverified: this version could not be read/)],
  ["home, old data", stale, checkOne("7.4.8", /^Affected: /)],
  ["home, failed download", none, at("/", /no result can be given/)],
  ["/check, no device", files, at("/#/check", /^Data from /)],
  ["/check, results", files, (page) => openList(page, two)],
  ["/check, old data", stale, (page) => openList(page, two)],
  ["/check, failed download", none, at("/#/check", /every result is unverified/)],
  ["CVE", files, at(`/#/cve/${ID}`, "Who is affected")],
  ["CVE not in the data", files, at("/#/cve/CVE-1999-0001", /not in our data/)],
  ["not a CVE ID", files, at("/#/cve/not-a-cve", /not a CVE ID/)],
  ["CVE, failed download", none, at(`/#/cve/${ID}`, /cannot show this CVE/)],
  ["page not found", files, at("/#/nowhere", "Page not found")],
  ["coverage", files, at("/coverage.html", "What is covered")],
];

/** One style sheet for the page, set by script because the page's CSP allows no inline style. */
const restyle = (page: Page, css: string) =>
  page.evaluate((text) => {
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(text);
    document.adoptedStyleSheets = [sheet];
  }, css);

for (const [name, dataFiles, open] of STATES) {
  test.describe(name, () => {
    test.use({ dataFiles });

    test("A1. axe finds no violation and leaves no contrast undecided, in both schemes", async ({ page }) => {
      await open(page);
      for (const colorScheme of ["dark", "light"] as const) {
        await page.emulateMedia({ colorScheme });
        // Text sits on the page colour or on a grid line, so it must pass on both.
        for (const ground of ["--bg", "--grid"]) {
          await restyle(page, `* { background-image: none !important; } html { background-color: var(${ground}) !important; }`);
          const r = await new AxeBuilder({ page }).analyze();
          const undecided = r.incomplete.filter((v) => v.id === "color-contrast");
          const found = [...r.violations, ...undecided].map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" | ")}`);
          expect.soft(found, `${colorScheme}, ${ground}`).toEqual([]);
          expect.soft(r.passes.some((v) => v.id === "color-contrast"), "contrast was checked").toBe(true);
        }
      }
    });

    test("A2. with WCAG 1.4.12 text spacing no button or summary is cut off and the page does not scroll sideways", async ({ page }) => {
      await open(page);
      await restyle(page, "* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; } p { margin-bottom: 2em !important; }");
      for (const width of [320, 641, 1280]) {
        await page.setViewportSize({ width, height: 800 });
        const bad = await page.evaluate(() => ({
          sideways: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
          cut: [...document.querySelectorAll("button, .button-secondary, summary")].filter((e) => e.scrollHeight > e.clientHeight + 1 || e.scrollWidth > e.clientWidth + 1).map((e) => e.textContent),
        }));
        expect.soft(bad, `width ${width}`).toEqual({ sideways: 0, cut: [] });
      }
    });
  });
}

const heading = (page: Page) => page.getByRole("heading", { level: 1 });

test.describe("with data", () => {
  test.use({ dataFiles: files });

  test("A3. each page has its own title", async ({ page }) => {
    for (const [path, title] of [
      ["/", "Edge Watchlist"],
      ["/#/check", "Check your devices - Edge Watchlist"],
      [`/#/cve/${ID}`, "CVE details - Edge Watchlist"], // never the ID: no page title carries it
      [`/#/CVE/${ID}`, "CVE details - Edge Watchlist"], // the routes match in any letter case and with a slash at the end
      ["/#/check/", "Check your devices - Edge Watchlist"],
      ["/#/cve/", "Page not found - Edge Watchlist"],
      ["/#/nowhere", "Page not found - Edge Watchlist"],
      ["/#/", "Edge Watchlist"],
    ] as const) {
      await page.goto(path);
      await expect(page).toHaveTitle(title);
    }
  });

  test("A4. a CVE opened from far down the results starts at its heading, with focus there; the first page takes no focus", async ({ page }) => {
    await openList(page, two);
    expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe("H1");
    const link = page.getByRole("link", { name: "details" }).last();
    await link.focus();
    expect(await page.evaluate(() => scrollY)).toBeGreaterThan(500);
    await page.keyboard.press("Enter");
    await expect(heading(page)).toHaveText(/^CVE-/);
    await expect(heading(page)).toBeFocused();
    await expect(heading(page)).toBeInViewport();
    await page.goBack();
    await expect(heading(page)).toHaveText("Check your devices");
    await expect(heading(page)).toBeFocused();
  });

  test("A4b. Back returns to the place left on /check, not to its top", async ({ page }) => {
    await openList(page, two);
    // A place that is on the page before the results are drawn again, so the browser can return to it.
    await page.setViewportSize({ width: 1280, height: 300 });
    await page.evaluate(() => window.scrollTo(0, 250));
    await page.locator("section").first().getByRole("link", { name: "details" }).first().evaluate((a) => (a as HTMLElement).click());
    await expect(heading(page)).toHaveText(/^CVE-/);
    await expect.poll(() => page.evaluate(() => scrollY)).toBe(0);
    await page.goBack();
    await expect(heading(page)).toBeFocused();
    await expect(heading(page)).toHaveText("Check your devices");
    await page.waitForTimeout(300);
    expect(await page.evaluate(() => scrollY)).toBe(250);
  });

  test("A4d. Back returns to the place left on /check when it is further down than the CVE page is long", async ({ page }) => {
    await openList(page, Array.from({ length: 10 }, (_, i) => two[i % 2] as DeviceRow));
    await page.setViewportSize({ width: 1280, height: 300 });
    for (let visit = 0; visit < 2; visit++) {
      await page.getByRole("link", { name: "details" }).last().focus();
      const left = await page.evaluate(() => scrollY);
      await page.keyboard.press("Enter");
      await expect(heading(page)).toHaveText(/^CVE-/);
      expect(left).toBeGreaterThan(await page.evaluate(() => document.documentElement.scrollHeight));
      await page.goBack();
      await expect(heading(page)).toHaveText("Check your devices");
      await expect(heading(page)).toBeFocused();
      await page.waitForTimeout(300);
      expect(await page.evaluate(() => scrollY)).toBe(left);
    }
  });

  // The place is noted for a link to another route only, and used once; otherwise Back would go to the wrong one.
  const used: [what: string, on: "CVE" | "check", use: (page: Page) => Promise<unknown>][] = [
    ["a link that leaves the site's routes, on the CVE page", "CVE", (page) => page.getByRole("link", { name: "Coverage" }).click()],
    ["Save list", "check", (page) => page.getByRole("button", { name: "Save list to a file" }).click()],
    ["a link opened in a new tab", "check", (page) => page.getByRole("link", { name: "details" }).last().click({ modifiers: ["Control"] })],
    ["nothing", "check", async () => {}],
  ];
  for (const [what, on, use] of used) {
    test(`A4e. Back returns to the place left on /check after using ${what}`, async ({ page }) => {
      await openList(page, Array.from({ length: 10 }, (_, i) => two[i % 2] as DeviceRow));
      await page.setViewportSize({ width: 1280, height: 300 });
      // These links would load another document or tab; only the click matters here.
      await page.evaluate(() =>
        window.addEventListener("click", (e) => (e.ctrlKey || (e.target as Element).closest('a[href="/coverage.html"]')) && e.preventDefault(), true),
      );
      const link = page.getByRole("link", { name: "details" }).last();
      await link.focus();
      let left = await page.evaluate(() => scrollY);
      await page.keyboard.press("Enter");
      await expect(heading(page)).toHaveText(/^CVE-/);
      if (on === "CVE") await use(page);
      await page.goBack();
      await expect(heading(page)).toHaveText("Check your devices");
      if (on === "check") {
        await use(page);
        left = 200;
        await page.evaluate((y) => window.scrollTo(0, y), left);
        await page.goForward();
        await expect(heading(page)).toHaveText(/^CVE-/);
        await page.goBack();
        await expect(heading(page)).toHaveText("Check your devices");
      }
      await expect(heading(page)).toBeFocused();
      await page.waitForTimeout(300);
      expect(await page.evaluate(() => scrollY)).toBe(left);
    });
  }

  test("A4c. a lower-case CVE address opened directly takes no focus when it is replaced", async ({ page }) => {
    await page.goto(`/#/cve/${ID.toLowerCase()}`);
    await expect(page).toHaveURL(new RegExp(`${ID}$`));
    await expect(page.getByTestId("cve-links")).toBeVisible();
    expect(await page.evaluate(() => document.activeElement?.tagName)).toBe("BODY");
  });

  test("A5. focus stays on Add and on Check after use, and an empty version is not added", async ({ page }) => {
    for (const [path, name] of [["/#/check", "Add"], ["/", "Check"]] as const) {
      await page.goto(path);
      const form = page.locator("form");
      await form.getByLabel("Vendor").selectOption({ label: "Fortinet" });
      await form.getByLabel("Product").selectOption({ label: "FortiOS" });
      await form.getByLabel("Version", { exact: true }).fill("7.4.8");
      const button = form.getByRole("button", { name });
      await button.focus();
      await page.keyboard.press("Enter");
      await expect(form.getByLabel("Version", { exact: true })).toHaveValue("");
      await expect(button).toBeFocused();
      if (name !== "Add") continue;
      for (const blank of ["", "  "]) {
        await form.getByLabel("Version", { exact: true }).fill(blank);
        await button.click();
        await expect(page.locator(".device-table tbody tr")).toHaveCount(1);
      }
    }
  });

  test("A6. removing the last device moves focus to the one before it, then to the Devices heading", async ({ page }) => {
    await openList(page, two);
    await page.getByRole("button", { name: "Remove device 2" }).focus();
    await page.keyboard.press("Enter");
    await expect(page.locator(".device-table tbody tr")).toHaveCount(1);
    await expect(page.getByRole("button", { name: "Remove device 1" })).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.locator(".device-table")).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Devices", exact: true })).toBeFocused();
  });

  test("A7. Next and Previous keep focus, and at either end it moves to the line that says which devices are shown", async ({ page }) => {
    await openList(page, Array.from({ length: 201 }, () => two[0] as DeviceRow));
    const press = async (name: string) => {
      await page.getByRole("button", { name }).focus();
      await page.keyboard.press("Enter");
    };
    const line = page.locator("p", { hasText: /^Devices \d+ to \d+ of 201/ });
    await press("Next");
    await expect(line).toContainText("Devices 101 to 200");
    await expect(page.getByRole("button", { name: "Next" })).toBeFocused();
    await press("Next");
    await expect(line).toContainText("Devices 201 to 201");
    await expect(line).toBeFocused();
    await press("Previous");
    await press("Previous");
    await expect(line).toContainText("Devices 1 to 100");
    await expect(line).toBeFocused();
  });

  test("A8. at 641 px the widest vendor and product names fit beside a long device name", async ({ page }) => {
    const row = { name: "n".repeat(60), version: "9".repeat(60) };
    await openList(page, [
      { ...row, vendor: "WatchGuard", product: "Fireware OS" },
      { ...row, vendor: "Fortinet", product: "FortiSwitchManager" },
    ]);
    await page.setViewportSize({ width: 641, height: 800 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  });
});

test.describe("with a failed download", () => {
  test.use({ dataFiles: none });
  for (const [path, name] of [["/", "Check one device"], ["/#/check", "Check your devices"], [`/#/cve/${ID}`, ID]] as const) {
    test(`A9. Try again on ${path} moves focus to the heading above it and does not move the page`, async ({ page }) => {
      await page.setViewportSize({ width: 375, height: 500 });
      const heading = page.getByRole("heading", { name, exact: true });
      await page.goto(path);
      const retry = page.getByRole("button", { name: /^Try again/ }).first();
      await retry.focus();
      const before = await page.evaluate(() => scrollY);
      await page.keyboard.press("Enter");
      await expect(heading).toBeFocused();
      await expect(retry).toBeVisible(); // the download failed again
      await expect(heading).toBeFocused();
      expect(await page.evaluate(() => scrollY)).toBe(before);
    });
  }

  for (const path of ["/#/check", `/#/cve/${ID}`]) {
    test(`A10. Cancel on ${path} moves focus to the page heading`, async ({ page }) => {
      await page.route("**/data/**", () => {}); // never answered
      await page.goto(path);
      await page.getByRole("button", { name: "Cancel" }).focus();
      await page.keyboard.press("Enter");
      await expect(page.getByRole("alert")).toContainText("cancelled");
      await expect(heading(page)).toBeFocused();
    });
  }
});
