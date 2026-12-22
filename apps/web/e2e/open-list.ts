// Opens /check, waits for the data and opens a saved device list holding `rows`, as a user would.
import type { Page } from "@playwright/test";
import type { DeviceRow } from "./dataset.ts";
import { expect } from "./guard.ts";

export async function openList(page: Page, rows: DeviceRow[]) {
  await page.goto("/#/check");
  await expect(page.getByRole("status").filter({ hasText: "Data from" })).toBeVisible();
  const list = JSON.stringify({ schema_version: "1.0", kind: "edge-watchlist-devices", devices: rows });
  await page.locator('input[type="file"]').setInputFiles({ name: "devices.json", mimeType: "application/json", buffer: Buffer.from(list) });
  await expect(page.getByRole("heading", { name: "Results" })).toBeVisible();
}
