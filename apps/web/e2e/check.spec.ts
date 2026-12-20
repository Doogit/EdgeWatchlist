// U6.6a / U4.21 expected behaviour 6-7: the /check page, with same-origin /data/ served from a real-shaped data set.
// The page uses hash routes, so /#/check is the one built index.html (no server fallback is needed).
import { type DeviceRow, SAMPLE, cliDevices, publishedFiles } from "./dataset.ts";
import { CANARY, DATA_PREFIX, expect, hiddenChannels, test } from "./guard.ts";

const INGEST_AT = new Date().toISOString();
const files = publishedFiles(INGEST_AT);
// Every device name holds the canary: names are typed by the user, so they must never leave the page.
const rows: DeviceRow[] = SAMPLE.map((r, i) => ({ ...r, name: `${CANARY}-${i}` }));
const LABEL: Record<string, string> = { affected: "Affected", unverified: "Unverified", not_listed: "Not listed", not_affected: "Not affected" };

test.use({ dataFiles: files });
test.describe.configure({ mode: "serial" });

async function openList(page: import("@playwright/test").Page) {
  await page.goto("/#/check");
  await expect(page.getByRole("status").filter({ hasText: "Data from" })).toBeVisible();
  const list = JSON.stringify({ schema_version: "1.0", kind: "edge-watchlist-devices", devices: rows });
  await page.locator('input[type="file"]').setInputFiles({ name: "devices.json", mimeType: "application/json", buffer: Buffer.from(list) });
  await expect(page.getByRole("heading", { name: "Results" })).toBeVisible();
}

test("6. the sample inventory renders verdicts on /check; sync fetches only same-origin /data/v1/... and the canary never leaves the page", async ({ page, guard, consoleErrors, baseURL }) => {
  const reqs: string[] = [];
  page.on("request", (r) => reqs.push(r.url()));
  await openList(page);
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
  await openList(page);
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
