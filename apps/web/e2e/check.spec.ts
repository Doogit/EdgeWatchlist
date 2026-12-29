// U6.6a / U4.21 expected behaviour 6-7: the /check page, with same-origin /data/ served from a real-shaped data set.
// The page uses hash routes, so /#/check is the one built index.html (no server fallback is needed).
import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { build, type DeviceRow, SAMPLE, cliDevices, publishedFiles } from "./dataset.ts";
import { CANARY, DATA_PREFIX, expect, hiddenChannels, test } from "./guard.ts";
import { openList } from "./open-list.ts";

const INGEST_AT = new Date().toISOString();
const files = publishedFiles(INGEST_AT);
// Every device name holds the canary: names are typed by the user, so they must never leave the page.
const rows: DeviceRow[] = SAMPLE.map((r, i) => ({ ...r, name: `${CANARY}-${i}` }));
const LABEL: Record<string, string> = { affected: "Affected", unverified: "Unverified", not_listed: "Not listed", not_affected: "Not affected" };

test.use({ dataFiles: files });
test.describe.configure({ mode: "serial" });

test("6. the sample inventory renders verdicts on /check; sync fetches only same-origin /data/v1/... and the canary never leaves the page", async ({ page, guard, consoleErrors, baseURL }) => {
  const reqs: string[] = [];
  page.on("request", (r) => reqs.push(r.url()));
  await openList(page, rows);
  const origin = new URL(baseURL as string).origin;
  const httpReqs = reqs.filter((u) => !u.startsWith("data:") && !u.startsWith("blob:"));
  for (const u of httpReqs) expect(new URL(u).origin, u).toBe(origin);
  const dataReqs = httpReqs.filter((u) => new URL(u).pathname.startsWith(DATA_PREFIX));
  expect(dataReqs).toContain(`${origin}${DATA_PREFIX}v1/index.json`);
  expect(dataReqs.length).toBeGreaterThan(1);
  for (const u of dataReqs) expect(new URL(u).pathname, u).toMatch(/^\/data\/v1\//);
  await expect(page.locator("section")).toHaveCount(rows.length);
  await expect(page.getByText(`${CANARY}-0: `, { exact: false }).first()).toBeVisible(); // the canary is shown, locally
  // Typed paths: the add form's name and version, and a row's inline version edit.
  const form = page.locator("form").filter({ hasText: "Name (optional)" });
  await form.getByLabel("Name (optional)").fill(`${CANARY}-typed`);
  await form.getByLabel("Version", { exact: true }).fill(`${CANARY}-v`);
  await form.getByLabel("Vendor").selectOption({ index: 1 });
  await form.getByLabel("Product").selectOption({ index: 1 });
  await form.getByRole("button", { name: "Add" }).click(); // the typed name and version enter the inventory through the add path
  await expect(page.locator("section")).toHaveCount(rows.length + 1);
  await page.getByLabel("Version of device 1", { exact: true }).fill(`${CANARY}-edit`);
  await page.waitForTimeout(300);
  const text = await page.locator("main").textContent();
  expect(text).toMatch(/\d+ affected, \d+ unverified, \d+ not listed, \d+ not affected\./);
  expect(text).not.toContain("could not be loaded");
  await page.waitForLoadState("networkidle");
  expect(consoleErrors).toEqual([]);
  expect(await hiddenChannels(page), "link hints or WebRTC that skip request routing").toEqual([]);
  expect(guard).toEqual([]);
});

test("7. the verdicts the page shows equal the CLI's for the same inventory and data", async ({ page }) => {
  const cli = await cliDevices(files, SAMPLE, new Date(Date.parse(INGEST_AT) + 3600_000));
  expect(cli.length).toBe(rows.length);
  await openList(page, rows);
  const sections = page.locator("section");
  for (let i = 0; i < rows.length; i++) {
    const d = cli[i];
    const s = sections.nth(i);
    await s.locator("summary").click();
    const want = d.items
      .map((it: { cve: string; verdict: string }) => `${it.cve}|${LABEL[it.verdict]}`)
      .sort();
    if (want.length > 0) {
      await expect(s.locator("tbody tr")).toHaveCount(want.length);
      // The CVE cell also holds the "details" link to the CVE page; only the cell's own text, the ID, is compared.
      const got = (
        await s.locator("tbody tr").evaluateAll((trs) =>
          trs.map((tr) => {
            const [cve, verdict] = [...tr.querySelectorAll("td")];
            const id = [...(cve?.childNodes ?? [])].filter((n) => n.nodeType === Node.TEXT_NODE).map((n) => n.textContent).join("").trim();
            return `${id}|${verdict?.textContent}`;
          }),
        )
      ).sort();
      expect(got, `device ${i}: ${JSON.stringify(SAMPLE[i])}`).toEqual(want);
    } else {
      await expect(s.locator("tbody tr")).toHaveCount(0);
    }
    if (d.status !== "checked") await expect(s, `device ${i} status`).toContainText(d.status === "out_of_scope" ? "Out of scope" : "Unverified:");
    else await expect(s).not.toContainText("Unverified:");
  }
});

// Two devices, so the page draws each device's CVE table at once.
const two = rows.slice(0, 2);
const sideways = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

test("8. axe finds no violations on /check with results, wide and narrow", async ({ page }) => {
  await openList(page, two);
  for (const width of [1280, 375]) {
    await page.setViewportSize({ width, height: 800 });
    const r = await new AxeBuilder({ page }).analyze();
    expect.soft(r.violations.map((v) => `${v.id}: ${v.help}: ${v.nodes.map((n) => n.html.slice(0, 160)).join(" | ")}`), `width ${width}`).toEqual([]);
  }
});

test("9. /check with results does not scroll sideways, and every column stays in view, on a phone and just above it", async ({ page }) => {
  await openList(page, [...two, { ...SAMPLE[8], name: "n".repeat(60), version: "9".repeat(60) } as DeviceRow]);
  for (const width of [320, 375, 641]) {
    await page.setViewportSize({ width, height: 640 });
    expect.soft(await sideways(page), `width ${width}`).toBeLessThanOrEqual(0);
    const outside = await page.locator("main :is(td, button, input, summary)").evaluateAll((els, w) => els.filter((e) => e.getBoundingClientRect().right > w).map((e) => e.outerHTML.slice(0, 120)), width);
    expect.soft(outside, `past the right edge at ${width}`).toEqual([]);
  }
  // The product list is as wide as the vendor's longest product name.
  await page.setViewportSize({ width: 320, height: 640 });
  const vendor = page.locator("form").getByLabel("Vendor");
  for (const name of (await vendor.locator("option").allTextContents()).slice(1)) {
    await vendor.selectOption({ label: name });
    expect.soft(await sideways(page), `${name} chosen at 320`).toBeLessThanOrEqual(0);
  }
  // The narrow layout keeps the column names for screen readers. The roles are read as attributes, because the cards'
  // CSS display drops the native roles in some browsers but not in the one that runs this test.
  for (const name of ["Name", "Vendor", "Product", "Version", "Action"]) await expect(page.getByRole("columnheader", { name, exact: true })).toHaveCount(1);
  await expect(page.locator("main section table").first()).toBeVisible();
  const ROLES = { table: "table", thead: "rowgroup", tbody: "rowgroup", tr: "row", th: "columnheader", td: "cell" };
  for (const [tag, role] of Object.entries(ROLES)) {
    expect.soft(await page.locator(`main ${tag}`).count(), tag).toBeGreaterThan(0);
    await expect.soft(page.locator(`main ${tag}:not([role="${role}"])`), `${tag} without its role`).toHaveCount(0);
  }
});

/** The words in these cells drawn on more than one line: such a word has boxes at more than one height. */
const brokenWords = (page: Page, cells: string) =>
  page.locator(cells).evaluateAll((tds) =>
    tds.flatMap((td) => {
      const text = td.firstChild as Text;
      return [...text.data.matchAll(/\S+/g)].filter((m) => {
        const r = document.createRange();
        r.setStart(text, m.index);
        r.setEnd(text, m.index + m[0].length);
        return new Set([...r.getClientRects()].map((b) => b.top)).size > 1;
      });
    }).map((m) => m[0]),
  );

test("12. just above the card layout, ordinary device names stay whole and versions stay in view", async ({ page }) => {
  const named = ["Headquarters firewall", "Headquarters", "Warehouse gateway"].map((name, i) => ({ ...SAMPLE[[0, 8, 16][i] as number], name }) as DeviceRow);
  await openList(page, named);
  for (const width of [641, 700, 768, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    expect.soft(await brokenWords(page, ".device-table td:first-child"), `words broken at ${width}`).toEqual([]);
    const cut = await page.locator(".device-table input").evaluateAll((els) => (els as HTMLInputElement[]).filter((e) => e.scrollWidth > e.clientWidth).map((e) => e.value));
    expect.soft(cut, `versions cut off at ${width}`).toEqual([]);
  }
  // The longest words the catalog's names hold, beside a long typed name and version.
  const longest = { vendor: "Netgate (pfSense)", product: "Cisco Application Policy Infrastructure Controller (APIC)", name: "n".repeat(60), version: "9".repeat(60) };
  const products = ["FortiSwitchManager", "FortiAuthenticator", "FortiSwitchAXFixed", "fortiswitchmanager", "Cisco Unified Communications Manager"];
  await openList(page, [...named, longest, ...products.map((product) => ({ ...longest, product }))]);
  await expect(page.locator(".device-table tbody tr")).toHaveCount(named.length + 1 + products.length);
  for (const width of [320, 640, 641, 700, 768, 1024, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    expect.soft(await sideways(page), `width ${width}`).toBeLessThanOrEqual(0);
    expect.soft(await brokenWords(page, ".device-table td:is(:nth-child(2), :nth-child(3))"), `vendor or product words broken at ${width}`).toEqual([]);
  }
  // A vendor and a product of one long word each: only a device file edited by hand holds these.
  await openList(page, [...named, { ...longest, vendor: "v".repeat(100), product: "p".repeat(100) }]);
  await expect(page.locator(".device-table tbody tr").last()).toContainText("v".repeat(100));
  for (const width of [320, 641, 768, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    expect.soft(await sideways(page), `one-word vendor and product at ${width}`).toBeLessThanOrEqual(0);
  }
});

test("13. each Remove button's name starts with Remove and says which device it removes", async ({ page }) => {
  const [first, second] = two as [DeviceRow, DeviceRow];
  // Two devices with the same name, and one with none.
  await openList(page, [first, { ...second, name: first.name }, SAMPLE[3] as DeviceRow]);
  const buttons = page.locator(".device-table").getByRole("button");
  await expect(buttons).toHaveText(["Remove", "Remove", "Remove"]);
  const names = [`Remove device 1, ${first.name}`, `Remove device 2, ${first.name}`, "Remove device 3"];
  for (const [i, name] of names.entries()) await expect.soft(buttons.nth(i)).toHaveAccessibleName(name);
  await buttons.nth(1).click();
  await expect(page.locator(".device-table tbody tr")).toHaveCount(2);
  await expect(buttons.nth(1)).toHaveAccessibleName("Remove device 2"); // the numbers follow the list, as the Version fields' do
});

test("15. a CVE ID and an ordinary fixed version stay whole beside a long reason", async ({ page }) => {
  await openList(page, two);
  const cells = page.locator("section tbody td:nth-child(4)");
  await expect(cells.first()).toBeVisible();
  // Set in the page: the sample data holds only short fixed versions.
  const versions = ["5.5.6.5243", "26.4.0.500", "17.12.1z1a", "15.2(7)E10", "6.5.4.15-117n"];
  await cells.evaluateAll((tds, vs) => {
    for (const [i, td] of tds.entries()) td.textContent = vs[i % vs.length] as string;
  }, versions);
  expect(await cells.count()).toBeGreaterThanOrEqual(versions.length);
  for (const width of [641, 700, 768, 1024, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    // The first text in each cell: the CVE ID without the link after it, or the version.
    const broken = await page.locator("section tbody td:is(:nth-child(1), :nth-child(4))").evaluateAll((tds) =>
      tds.map((td) => td.firstChild as Text).filter((text) => {
        const r = document.createRange();
        r.selectNodeContents(text);
        return new Set([...r.getClientRects()].map((b) => b.top)).size > 1;
      }).map((text) => text.data),
    );
    expect.soft([...new Set(broken)], `broken at ${width}`).toEqual([]);
    expect.soft(await sideways(page), `width ${width}`).toBeLessThanOrEqual(0);
  }
});

test.describe("a very long version in a record", () => {
  const data = build();
  for (const file of data.vendors.values()) for (const c of file.cves) for (const e of c.entries) for (const r of e.rules) if (r.hi) r.hi = "9".repeat(200);
  test.use({ dataFiles: publishedFiles(INGEST_AT, data) });

  test("14. it wraps in the results instead of widening the page, and the other words stay whole", async ({ page }) => {
    await openList(page, two);
    await expect(page.locator("section td", { hasText: "9".repeat(100) }).first()).toBeVisible(); // the reason cuts a longer value
    for (const width of [320, 641, 768, 1280]) {
      await page.setViewportSize({ width, height: 800 });
      expect.soft(await sideways(page), `width ${width}`).toBeLessThanOrEqual(0);
      const verdicts = await page.locator("section tbody td:nth-child(2)").evaluateAll((tds) =>
        tds.filter((td) => {
          const r = document.createRange();
          r.selectNodeContents(td);
          return /^\S+$/.test(td.textContent ?? "") && new Set([...r.getClientRects()].map((b) => b.top)).size > 1;
        }).map((td) => td.textContent),
      );
      expect.soft(verdicts, `verdicts broken at ${width}`).toEqual([]);
    }
  });
});

type State = { status: string | null; height: number; typed: string | null; summary: string | null; results: string | null; devices: number };
/** Records what the page shows after each of its updates, so a state that lasts one frame is still seen. */
async function record(page: Page): Promise<() => Promise<State[]>> {
  await page.evaluate(() => {
    const main = document.querySelector("main") as HTMLElement;
    const states: unknown[] = [];
    const snap = () => {
      const status = main.querySelector(".check-status");
      states.push({
        status: status?.textContent ?? null,
        height: status?.getBoundingClientRect().height ?? 0,
        typed: main.querySelector<HTMLInputElement>('input[aria-label="Version of device 1"]')?.value ?? null,
        summary: main.querySelector("section summary")?.textContent ?? null,
        results: [...main.querySelectorAll("p")].map((p) => p.textContent ?? "").find((t) => /^\d+ affected, /.test(t)) ?? null,
        devices: main.querySelectorAll("section").length,
      });
    };
    snap();
    new MutationObserver(snap).observe(main, { subtree: true, childList: true, characterData: true, attributes: true });
    (window as unknown as { states: unknown[] }).states = states;
  });
  return () => page.evaluate(() => (window as unknown as { states: State[] }).states);
}

const PREVIOUS = "Checking your devices… The results shown are for the previous list.";

for (const width of [1280, 320]) {
  test(`10. while an edit is checked, the status line says the results are for the previous list, and does not move the page (${width} px)`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await openList(page, two);
    const states = await record(page);
    await page.getByLabel("Version of device 1", { exact: true }).fill("not-a-version");
    await expect(page.locator("section").first()).toContainText("Unverified:"); // it cannot be compared, and says so
    const seen = await states();
    // Never results for one version beside another version with nothing said about it.
    expect(seen.filter((s) => !s.status && !s.summary?.includes(` ${s.typed}:`))).toEqual([]);
    expect(seen.map((s) => s.status)).toContain(PREVIOUS);
    const line = page.locator(".check-status");
    await expect(line).toHaveAttribute("role", "status");
    await expect(line).toHaveText("");
    expect(new Set(seen.map((s) => s.height)).size, "the line's height is reserved").toBe(1);
    expect(seen[0]?.height).toBeGreaterThan(0);
  });
}

test("11. the first device never shows results, or counts of 0, before it is checked", async ({ page }) => {
  await page.goto("/#/check");
  await expect(page.getByRole("status").filter({ hasText: "Data from" })).toBeVisible();
  const states = await record(page);
  const form = page.locator("form");
  await form.getByLabel("Vendor").selectOption({ label: "Fortinet" });
  await form.getByLabel("Product").selectOption({ label: "FortiOS" });
  await form.getByLabel("Version", { exact: true }).fill("7.4.8");
  await form.getByRole("button", { name: "Add" }).click();
  await expect(page.locator("section")).toHaveCount(1);
  const seen = await states();
  expect(seen.filter((s) => s.results !== null && s.devices === 0)).toEqual([]);
  expect(seen[0]?.status, "the status line is there before any device").toBe("");
  expect(seen.map((s) => s.status)).toContain("Checking your devices…");
  expect(seen.at(-1)?.status).toBe("");
});

test("16. per-device verdict filter tabs filter rows and track aria-pressed", async ({ page }) => {
  await openList(page, two);
  const first = page.locator("main section").first();
  const allTab = first.getByRole("button", { name: /^All \(\d+\)$/ });
  await expect(allTab).toHaveAttribute("aria-pressed", "true");
  const total = await first.locator("tbody tr").count();
  expect(total).toBeGreaterThan(0);

  const affectedTab = first.getByRole("button", { name: /^Affected \(\d+\)$/ });
  await expect(affectedTab).toBeVisible();
  const expected = Number(/\d+/.exec((await affectedTab.textContent()) ?? "")?.[0] ?? 0);
  expect(expected).toBeGreaterThan(0);
  await affectedTab.click();
  await expect(affectedTab).toHaveAttribute("aria-pressed", "true");
  await expect(allTab).toHaveAttribute("aria-pressed", "false");
  await expect(first.locator("tbody tr")).toHaveCount(expected);
  for (const text of await first.locator("tbody td:nth-child(2)").allTextContents()) expect(text).toBe("Affected");
  await allTab.click();
  await expect(first.locator("tbody tr")).toHaveCount(total);
});
