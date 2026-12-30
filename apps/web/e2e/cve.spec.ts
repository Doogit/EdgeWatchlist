// U6.6b expected behaviour C1-C8: the per-CVE page in a real browser, reached directly and from /check, with
// same-origin /data/ served from a real-shaped data set (the route guard fails the test on a request to another origin,
// a non-GET, or one that carries the canary).
// C8 covers the CVE page only, for a record with no reference links. Long links at 320 px are tested in
// cve-links.spec.ts, and the /check table headers (axe) and its width at 320 px in check.spec.ts (tests 8 and 9).
import AxeBuilder from "@axe-core/playwright";
import type { BrowserContext, Page } from "@playwright/test";
import { build, publishedFiles, SAMPLE } from "./dataset.ts";
import { CANARY, DATA_PREFIX, expect, hiddenChannels, test } from "./guard.ts";
import { openList } from "./open-list.ts";

const INGEST_AT = new Date().toISOString();
const ID = "CVE-2026-104286"; // a FortiMail record the signals file also lists, as in KEV
const FORTIOS_ID = "CVE-2026-106175"; // listed for both devices below
// A short list, so /check draws each device's CVE table at once. The names are typed by the user: they never leave.
const rows = SAMPLE.slice(0, 2).map((r, i) => ({ ...r, name: `${CANARY}-${i}` }));

const DESCRIPTION = "Vendor words about the flaw.";
const WORKAROUND = "Vendor words about a workaround.";
const SOLUTION = "Vendor words about a solution.";
type Texts = { description: string; workarounds: string[]; solutions: string[]; configurations: string[] };
const textsBody = (t: Texts) => ({ schema_version: "1.0", coverage: { since: "2024-01-01", plus_kev: true }, cves: [{ id: ID, truncated: false, ...t }] });

const files = publishedFiles(INGEST_AT, {
  ...build(),
  texts: textsBody({ description: DESCRIPTION, workarounds: [WORKAROUND], solutions: [SOLUTION], configurations: [] }),
});
test.use({ dataFiles: files });

/** Every request from now on: its URL, headers and body as one text, and the /data/ paths asked for, in order. */
function record(context: BrowserContext) {
  const all: Promise<string>[] = [];
  const dataPaths: string[] = [];
  context.on("request", (r) => {
    // allHeaders() fails if the page closes first; headers() then gives all but the cookie.
    all.push(r.allHeaders().catch(() => r.headers()).then((h) => [r.url(), ...Object.entries(h).flat(), r.postData() ?? ""].join("\n")));
    const u = new URL(r.url());
    if (u.pathname.startsWith(DATA_PREFIX)) dataPaths.push(u.pathname.slice(DATA_PREFIX.length));
  });
  return { all: () => Promise.all(all), dataPaths };
}

/** Lets a request that a page starts late be seen before the assertions on requests. */
async function settle(page: Page) {
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(300);
}

const loaded = (page: Page) => expect(page.getByTestId("cve-vendor-text")).toContainText(DESCRIPTION);
const detailsLink = (page: Page) => page.locator("section").first().locator("tbody tr", { hasText: FORTIOS_ID }).getByRole("link", { name: "details" });

test("C1. a CVE's address opened directly shows its sections in order, with no console errors", async ({ page, consoleErrors }) => {
  await page.goto(`/#/cve/${ID}`);
  await loaded(page);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(ID);
  const ids = await page.locator("main section").evaluateAll((els) => els.map((e) => e.getAttribute("data-testid")));
  expect(ids).toEqual(["cve-title", "cve-affected", "cve-fix", "cve-signals", "cve-condition", "cve-vendor-text", "cve-workarounds", "cve-solutions", "cve-links"]);
  await expect(page.getByTestId("cve-affected")).toContainText("FortiMail");
  await expect(page.getByTestId("cve-affected")).toContainText("8.0.1"); // the last affected 8.0 version the CNA names
  await expect(page.getByTestId("cve-signals")).toContainText("In CISA KEV: added 2026-10-01");
  await expect(page.getByTestId("cve-workarounds").locator("blockquote")).toHaveText([WORKAROUND]);
  await expect(page.getByTestId("cve-solutions").locator("blockquote")).toHaveText([SOLUTION]);
  await expect(page.getByTestId("cve-links").getByRole("link", { name: `CVE.org: ${ID}` })).toBeVisible();
  await settle(page);
  expect(consoleErrors).toEqual([]);
});

test("C2. opening a CVE from a /check result sends no request that holds its ID, and the download runs once", async ({ page, context, guard }) => {
  const reqs = record(context);
  await openList(page, rows);
  await settle(page);
  const beforeClick = (await reqs.all()).length;
  await detailsLink(page).click();
  await expect(page).toHaveURL(new RegExp(`/#/cve/${FORTIOS_ID}$`));
  await expect(page.getByTestId("cve-affected")).toContainText("FortiOS");
  await settle(page);
  // The data is already here, so nothing is sent at all: no ID, product or version in any encoding.
  expect((await reqs.all()).slice(beforeClick), "requests sent by opening the CVE").toEqual([]);
  const number = FORTIOS_ID.slice("CVE-".length); // the ID in any case, plain or percent-encoded
  const sent = await reqs.all();
  expect(sent.filter((t) => t.includes(number) || t.replace(/%2d/gi, "-").includes(number)), "requests that hold the CVE ID").toEqual([]);
  expect([...reqs.dataPaths].sort(), "each published file is fetched once, whole").toEqual([...files.keys()].sort());
  expect(await hiddenChannels(page), "link hints or WebRTC that skip request routing").toEqual([]);
  expect(guard, "no request carries the canary or leaves the origin").toEqual([]);
});

test("C3. going back from the CVE page to /check keeps the device list and its results", async ({ page }) => {
  await openList(page, rows);
  const results = async () => {
    // The check is deferred: its heading can show before the device sections do.
    await expect(page.locator("section")).toHaveCount(rows.length);
    return {
      versions: await page.getByLabel(/^Version of device/).evaluateAll((els) => els.map((e) => (e as HTMLInputElement).value)),
      sections: await page.locator("section").allTextContents(),
    };
  };
  const before = await results();
  expect(before.versions).toEqual(rows.map((r) => r.version));
  expect(before.sections.join("\n")).toContain(FORTIOS_ID);
  await detailsLink(page).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(FORTIOS_ID);
  await page.goBack();
  await expect(page).toHaveURL(/\/#\/check$/);
  await expect(page.getByRole("heading", { name: "Results" })).toBeVisible();
  expect(await results()).toEqual(before);
});

test("C4. Cancel during the download shows the failure copy; Try again then loads the page", async ({ page }) => {
  let release = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  // Held here, then passed on to the route guard, which checks and answers it as usual.
  await page.route(`**${DATA_PREFIX}**`, async (route) => {
    await held;
    await route.fallback();
  });
  await page.goto(`/#/cve/${ID}`);
  await expect(page.getByRole("status")).toContainText("Downloading the public data");
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("alert")).toContainText("The data could not be loaded, so this page cannot show this CVE: the data download was cancelled.");
  await expect(page.getByTestId("cve-affected")).toHaveCount(0);
  release();
  await page.getByRole("button", { name: "Try again" }).click();
  await loaded(page);
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("C5. an ID that is not in the data says so, with the ID as text", async ({ page }) => {
  await page.goto("/#/cve/CVE-1999-0001");
  const title = page.getByTestId("cve-title");
  await expect(title).toContainText("This CVE is not in our data. Search NVD or the vendor advisory");
  await expect(title.getByRole("heading", { level: 1 })).toHaveText("CVE-1999-0001");
  await expect(page.getByTestId("cve-affected")).toHaveCount(0);
});

test("C5b. an address that is not a CVE ID says so and starts no data request", async ({ page, context }) => {
  const reqs = record(context);
  await page.goto("/#/cve/not-a-cve");
  await expect(page.getByTestId("cve-title")).toContainText("This is not a CVE ID. The address holds: not-a-cve");
  await settle(page);
  expect((await reqs.all()).length, "the recorder sees the page's own files").toBeGreaterThan(0);
  expect(reqs.dataPaths).toEqual([]);
});

test("C6. a lower-case address is replaced by the upper-case one and adds no extra Back step", async ({ page }) => {
  await page.goto("/#/check");
  const before = await page.evaluate(() => history.length);
  await page.goto(`/#/cve/${ID.toLowerCase()}`);
  await expect(page).toHaveURL(new RegExp(`/#/cve/${ID}$`));
  await loaded(page);
  expect(await page.evaluate(() => history.length)).toBe(before + 1);
  await page.goBack();
  await expect(page).toHaveURL(/\/#\/check$/);
  await expect(page.getByRole("heading", { level: 1, name: "Check your devices" })).toBeVisible();
});

test.describe("C7. a hostile record", () => {
  // Each probe would add an element, send a same-origin request or open a dialog if the page read it as markup.
  const probe = (n: string) =>
    `${n}\u202E<script>alert("${n}")</script><img src="/hostile-probe-${n}" onerror="alert('${n}')"><b>${n}</b><a href="javascript:alert(1)">${n}</a>`;
  const shown = (n: string) => probe(n).replace("\u202E", "\\u202E"); // hidden characters are written out
  const data = build();
  for (const file of data.vendors.values()) for (const c of file.cves) if (c.id === ID) c.title = probe("title");
  test.use({
    dataFiles: publishedFiles(INGEST_AT, {
      ...data,
      texts: textsBody({ description: probe("description"), workarounds: [probe("workaround")], solutions: [probe("solution")], configurations: [probe("configuration")] }),
    }),
  });

  test("renders as text: no new element, no request, no dialog", async ({ page, context, consoleErrors }) => {
    const reqs = record(context);
    const dialogs: string[] = [];
    page.on("dialog", (d) => {
      dialogs.push(d.message());
      void d.dismiss();
    });
    await page.goto(`/#/cve/${ID}`);
    for (const [section, n] of [
      ["cve-title", "title"],
      ["cve-vendor-text", "description"],
      ["cve-workarounds", "workaround"],
      ["cve-solutions", "solution"],
      ["cve-configurations", "configuration"],
    ] as const) {
      const text = page.getByTestId(section).getByText(shown(n), { exact: true });
      await expect(text, section).toBeVisible();
      expect(await text.evaluate((el) => el.childElementCount), `${section}: elements inside the text`).toBe(0);
    }
    await settle(page);
    // Soft, so one leak does not hide another.
    expect.soft(await page.locator('main script, main img, main b, [onerror], a[href^="javascript:"]').count(), "elements made from the record").toBe(0);
    expect.soft((await reqs.all()).filter((t) => t.includes("hostile-probe")).length, "requests made from the record").toBe(0);
    expect.soft(dialogs).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});

test("C8. axe finds no violations on the CVE page, wide and narrow, and the page does not scroll sideways at 320 px", async ({ page }) => {
  await page.goto(`/#/cve/${ID}`);
  await loaded(page);
  for (const width of [1280, 375]) {
    await page.setViewportSize({ width, height: 800 });
    const r = await new AxeBuilder({ page }).analyze();
    expect(r.violations.map((v) => `${v.id}: ${v.help}`), `width ${width}`).toEqual([]);
  }
  await page.setViewportSize({ width: 320, height: 640 });
  const [scroll, client] = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
  expect(scroll).toBeLessThanOrEqual(client);
});

test.describe("unmatched product guidance", () => {
  const data = build();
  const vendor = data.vendors.get("fortinet");
  if (!vendor) throw new Error("Missing Fortinet fixture");
  const id = "CVE-2018-13379";
  vendor.cves = [{ id, state: "published", entries: [], references: [] }];
  vendor.unmapped_products = [{ product_raw: "Fortinet FortiOS, FortiProxy", cves: [id] }];
  test.use({ dataFiles: publishedFiles(INGEST_AT, data) });
  for (const width of [320, 1280]) test("one keyboard-accessible explanation at " + width, async ({ page }) => {
    await page.setViewportSize({width,height:800});
    await page.goto("/#/cve/"+id);
    const affected = page.getByTestId("cve-affected");
    await expect(affected).toContainText("No verified fix is available");
    await expect(page.locator("[data-warning]")).toHaveCount(1);
    const link = affected.getByRole("link");
    await expect(link).toHaveAttribute("href","https://nvd.nist.gov/vuln/detail/"+id);
    await link.focus();
    await page.keyboard.press("Tab");
    await page.keyboard.press("Shift+Tab");
    await expect(link).toBeFocused();
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  });
});
