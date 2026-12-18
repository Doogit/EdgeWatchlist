// Shared route guard (U6.6a). Every spec imports `test` from here, so every request the page makes is
// checked: it must be a GET, to the page's own origin or the data host, and must not carry CANARY.
// Data-host requests are answered from a local fixture and never leave the machine. Any other request
// is aborted and fails the test. U6.6b puts CANARY in the sample inventory it types into the page.
import { readFileSync } from "node:fs";
import { type ConsoleMessage, test as base, expect } from "@playwright/test";
import { DATA_HOST } from "../src/config.ts";

export const CANARY = "CANARY-9f3a7c1e-inventory-marker";
export { DATA_HOST, expect };

const fixture = readFileSync(new URL("./fixtures/index.json", import.meta.url), "utf8");

export function violation(method: string, url: string, body: string | null, pageOrigin: string): string | null {
  if (method !== "GET") return `${method} ${url} (not a GET)`;
  const origin = new URL(url).origin;
  if (origin !== pageOrigin && origin !== DATA_HOST) return `${method} ${url} (origin ${origin} is not the page or the data host)`;
  if (url.includes(CANARY) || (body?.includes(CANARY) ?? false)) return `${method} ${url} (carries the canary)`;
  return null;
}

type Fixtures = { guard: string[]; consoleErrors: string[] };

export const test = base.extend<Fixtures>({
  guard: [
    async ({ context, baseURL }, use) => {
      const pageOrigin = new URL(baseURL ?? "http://127.0.0.1").origin;
      const seen: string[] = [];
      // The raw event is checked too, in case Chromium drops a request before routing it.
      context.on("request", (r) => {
        if (r.url().startsWith("data:") || r.url().startsWith("blob:")) return;
        const v = violation(r.method(), r.url(), r.postData(), pageOrigin);
        if (v) seen.push(v);
      });
      await context.route("**/*", async (route) => {
        const r = route.request();
        if (violation(r.method(), r.url(), r.postData(), pageOrigin)) return route.abort("blockedbyclient");
        if (new URL(r.url()).origin === DATA_HOST) {
          return route.fulfill({ status: 200, contentType: "application/json", body: fixture });
        }
        return route.continue();
      });
      await use(seen);
      expect(seen, "requests the route guard rejected").toEqual([]);
    },
    { auto: true },
  ],
  consoleErrors: [
    async ({ page }, use) => {
      const errors: string[] = [];
      page.on("console", (m: ConsoleMessage) => {
        if (m.type() === "error") errors.push(m.text());
      });
      page.on("pageerror", (e) => errors.push(String(e)));
      await use(errors);
    },
    { auto: false },
  ],
});
