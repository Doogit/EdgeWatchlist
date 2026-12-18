// Shared route guard (U6.6a). Every spec imports `test` from here, so every request Playwright can route is
// checked: it must be a GET, to the page's own origin or the data host, and must not carry CANARY.
// A request that CSP blocks first (such as a same-origin POST) never reaches this guard: a spec that reads
// consoleErrors catches it through the CSP console error. WebSockets are checked with routeWebSocket.
// Not routed, so not seen by the checks above: preconnect, dns-prefetch and WebRTC ICE servers. hiddenChannels()
// covers them by looking at the DOM and at recorded RTCPeerConnection constructions instead.
// Data-host requests are answered from a local fixture and never leave the machine. Any other request
// is aborted and fails the test. U6.6b puts CANARY in the sample inventory it types into the page.
import { readFileSync } from "node:fs";
import { type ConsoleMessage, test as base, expect } from "@playwright/test";
import { DATA_HOST } from "../src/config.ts";
import { STORAGE_PREFIX } from "./dataset.ts";

export const CANARY = "CANARY-9f3a7c1e-inventory-marker";
export { DATA_HOST, expect };

const fixture = readFileSync(new URL("./fixtures/index.json", import.meta.url), "utf8");

// The canary as plain text (matched case-insensitively) and as base64 at each of the three byte alignments,
// in the original, lower and upper case, standard and URL-safe. The first and last encoded characters
// depend on the neighbouring bytes, so they are cut off.
const plainCanary = CANARY.toLowerCase();
const base64Canaries = (() => {
  const out = new Set<string>();
  for (const c of [CANARY, CANARY.toLowerCase(), CANARY.toUpperCase()]) {
    for (const [k, skip] of [[0, 0], [1, 2], [2, 3]] as const) {
      const b = Buffer.from("\0".repeat(k) + c).toString("base64").replace(/=+$/, "").slice(skip, -2);
      out.add(b);
      out.add(b.replace(/\+/g, "-").replace(/\//g, "_"));
    }
  }
  return [...out];
})();

function carriesCanary(text: string): boolean {
  let decoded = text;
  try {
    decoded = decodeURIComponent(text);
  } catch {}
  return [text, decoded].some((t) => t.toLowerCase().includes(plainCanary) || base64Canaries.some((b) => t.includes(b)));
}

export function violation(
  method: string,
  url: string,
  body: string | null,
  pageOrigin: string,
  headers: Record<string, string> = {},
): string | null {
  if (method !== "GET") return `${method} ${url} (not a GET)`;
  const origin = new URL(url).origin;
  if (origin !== pageOrigin && origin !== DATA_HOST) return `${method} ${url} (origin ${origin} is not the page or the data host)`;
  if (origin === DATA_HOST && new URL(url).search) return `${method} ${url} (data-host fetches are whole files, no query)`;
  const parts = [url, body ?? "", ...Object.entries(headers).flat()];
  if (parts.some(carriesCanary)) return `${method} ${url} (carries the canary)`;
  return null;
}

/** Channels that skip routing: link hints to a foreign origin, and any RTCPeerConnection built in the page. */
export async function hiddenChannels(page: import("@playwright/test").Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    for (const l of document.querySelectorAll<HTMLLinkElement>("link[rel]")) {
      if (!/\b(preconnect|dns-prefetch|prefetch|preload|prerender)\b/i.test(l.rel)) continue;
      if (l.href && new URL(l.href, location.href).origin !== location.origin) out.push(`link rel=${l.rel} ${l.href}`);
    }
    const rtc = (window as unknown as { __rtc?: string[] }).__rtc ?? [];
    for (const c of rtc) out.push(`RTCPeerConnection ${c}`);
    return out;
  });
}

type Fixtures ={ guard: string[]; consoleErrors: string[]; dataFiles: Map<string, Uint8Array> | null };

export const test = base.extend<Fixtures>({
  // Files the data host serves, by path under its storage prefix. Null: every data-host request gets the stand-in index.
  dataFiles: [null, { option: true }],
  guard: [
    async ({ context, baseURL, dataFiles }, use) => {
      if (!baseURL) throw new Error("baseURL is not set");
      const pageOrigin = new URL(baseURL).origin;
      const seen: string[] = [];
      // The raw event is checked too, in case Chromium drops a request before routing it.
      // allHeaders() is used because headers() leaves out Cookie and other security headers.
      // The listener's promises are awaited before the final assertion, so a late push is not lost.
      const pending: Promise<void>[] = [];
      context.on("request", (r) => {
        if (r.url().startsWith("data:") || r.url().startsWith("blob:")) return;
        pending.push(
          r.allHeaders().then((h) => {
            const v = violation(r.method(), r.url(), r.postData(), pageOrigin, h);
            if (v) seen.push(v);
          }),
        );
      });
      await context.addInitScript(() => {
        const w = window as unknown as { __rtc: string[]; RTCPeerConnection?: new (...a: unknown[]) => unknown };
        w.__rtc = [];
        const Orig = w.RTCPeerConnection;
        if (!Orig) return;
        w.RTCPeerConnection = class extends (Orig as new (...a: unknown[]) => object) {
          constructor(...a: unknown[]) {
            super(...a);
            w.__rtc.push(JSON.stringify(a[0] ?? {}));
          }
        };
      });
      await context.routeWebSocket(/.*/, (ws) => {
        seen.push(`WebSocket ${ws.url()} (WebSockets are not allowed)`);
        void ws.close();
      });
      await context.route("**/*", async (route) => {
        const r = route.request();
        const v = violation(r.method(), r.url(), r.postData(), pageOrigin, await r.allHeaders());
        if (v) {
          seen.push(v);
          return route.abort("blockedbyclient");
        }
        if (new URL(r.url()).origin === DATA_HOST) {
          if (!new URL(r.url()).pathname.startsWith(STORAGE_PREFIX)) {
            seen.push(`${r.method()} ${r.url()} (data-host path is not under the published-files prefix)`);
            return route.abort("blockedbyclient");
          }
          if (dataFiles) {
            const hit = dataFiles.get(new URL(r.url()).pathname.slice(STORAGE_PREFIX.length));
            if (!hit) return route.fulfill({ status: 404, headers: { "access-control-allow-origin": "*" }, body: "not found" });
            return route.fulfill({ status: 200, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: Buffer.from(hit) });
          }
          return route.fulfill({
            status: 200,
            contentType: "application/json",
            headers: { "access-control-allow-origin": "*" },
            body: fixture,
          });
        }
        return route.continue();
      });
      await use(seen);
      await Promise.all(pending);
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
