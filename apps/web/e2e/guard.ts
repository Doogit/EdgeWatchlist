// Shared route guard (U6.6a, U4.21). Every spec imports `test` from here, so every request Playwright can route is
// checked: it must be a GET to the page's own origin (including same-origin /data/v1/...), and must not carry CANARY.
// A request that CSP blocks first (such as a cross-origin fetch) never reaches this guard: a spec that reads
// consoleErrors catches it through the CSP console error. WebSockets are checked with routeWebSocket.
// Not routed, so not seen by the checks above: preconnect, dns-prefetch and WebRTC ICE servers. hiddenChannels()
// covers them by looking at the DOM and at recorded RTCPeerConnection constructions instead; the fixture asserts it for
// every page still open when a test ends.
// Same-origin /data/ requests are answered from a local fixture and never leave the machine. Any other request
// is aborted and fails the test. U6.6b puts CANARY in the sample inventory it types into the page.
import { readFileSync } from "node:fs";
import { type ConsoleMessage, type Request, test as base, expect } from "@playwright/test";
import { DATA_PREFIX } from "./dataset.ts";

export const CANARY = "CANARY-9f3a7c1e-inventory-marker";
export { DATA_PREFIX, expect };
/** How long the fixture waits after the test body for a late request. */
const SETTLE_MS = 500;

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

const hexCanaries = [CANARY, CANARY.toLowerCase(), CANARY.toUpperCase()].map((c) => Buffer.from(c).toString("hex"));

/** The text, then each further round of URL-decoding until nothing changes. Never throws: a stray % is left as it is. */
function decodings(text: string): string[] {
  const out = [text];
  for (;;) {
    const last = out[out.length - 1] as string;
    const next = last.replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)));
    if (next === last) return out;
    out.push(next);
  }
}

function carriesCanary(text: string): boolean {
  return decodings(text).some((t) => {
    const lower = t.toLowerCase();
    return lower.includes(plainCanary) || hexCanaries.some((h) => lower.includes(h)) || base64Canaries.some((b) => t.includes(b));
  });
}

/** The values of a query string, a form body or a JSON text (also JSON inside a query field), in order. */
function fieldValues(text: string): string[] {
  const json = (s: string): string[] | null => {
    const out: string[] = [];
    try {
      JSON.parse(s, (_k, v) => {
        if (v !== null && typeof v !== "object") out.push(String(v));
        return v;
      });
      return out;
    } catch {
      return null;
    }
  };
  return json(text) ?? [...new URLSearchParams(text).values()].flatMap((v) => json(v) ?? [v]);
}

/**
 * The canary cut into pieces, one per query or JSON field. Two checks: the values joined in order (any encoding, and
 * text around the ends), and pieces in any order or with other fields between them (plain text only). The second needs
 * every character of the canary covered by whole words of the text, so a word or two in common is not a match.
 */
function carriesSplitCanary(text: string): boolean {
  if (carriesCanary(fieldValues(text).join(""))) return true;
  const covered = new Set<number>();
  for (const word of new Set((decodings(text).at(-1) as string).toLowerCase().split(/[^a-z0-9-]+/))) {
    if (!word) continue;
    for (let i = plainCanary.indexOf(word); i >= 0; i = plainCanary.indexOf(word, i + 1)) {
      for (let j = i; j < i + word.length; j++) covered.add(j);
    }
  }
  return covered.size === plainCanary.length;
}

export function violation(
  method: string,
  url: string,
  body: string | null,
  pageOrigin: string,
  headers: Record<string, string> = {},
): string | null {
  if (method !== "GET") return `${method} ${url} (not a GET)`;
  const u = new URL(url);
  if (u.origin !== pageOrigin) return `${method} ${url} (origin ${u.origin} is not the page origin)`;
  if (u.pathname.startsWith(DATA_PREFIX) && u.search) return `${method} ${url} (data fetches are whole files, no query)`;
  const parts = [url, body ?? "", ...Object.entries(headers).flat()];
  if (parts.some(carriesCanary) || [u.search, body ?? ""].some(carriesSplitCanary)) return `${method} ${url} (carries the canary)`;
  return null;
}

type Req = Pick<Request, "method" | "url" | "postData" | "headers" | "allHeaders">;

/** A catch handler that gives `value` when the page or context has closed, and rethrows any other error. */
const ifClosed = <T>(value: () => T) => (e: unknown): T => {
  if (/has been closed/.test(String(e))) return value();
  throw e;
};

/**
 * violation() for a Playwright request. allHeaders() is used because headers() leaves out Cookie and other security
 * headers. It rejects when the page or context closes first: the request is then checked with headers(), and the
 * fixture's cookie check covers the Cookie header.
 */
export async function requestViolation(r: Req, pageOrigin: string): Promise<string | null> {
  const headers = await r.allHeaders().catch(ifClosed(() => r.headers()));
  return violation(r.method(), r.url(), r.postData(), pageOrigin, headers);
}

/** Channels that skip routing: link hints to a foreign origin, and any RTCPeerConnection built in the page. */
export async function hiddenChannels(page: import("@playwright/test").Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const hint = /\b(preconnect|dns-prefetch|prefetch|preload|prerender)\b/i;
    const seenLinks = new Set<string>();
    const check = (rel: string, href: string) => {
      if (!hint.test(rel) || !href || seenLinks.has(`${rel} ${href}`)) return;
      seenLinks.add(`${rel} ${href}`);
      if (new URL(href, location.href).origin !== location.origin) out.push(`link rel=${rel} ${href}`);
    };
    for (const l of document.querySelectorAll<HTMLLinkElement>("link[rel]")) check(l.rel, l.href);
    for (const s of (window as unknown as { __links?: string[] }).__links ?? []) {
      const i = s.indexOf(" ");
      check(s.slice(0, i), s.slice(i + 1));
    }
    const rtc = (window as unknown as { __rtc?: string[] }).__rtc ?? [];
    for (const c of rtc) out.push(`RTCPeerConnection ${c}`);
    return out;
  });
}

/** For a spec that plants a hidden channel on purpose: removes it, so the fixture's own check passes. */
export async function clearHiddenChannels(page: import("@playwright/test").Page): Promise<void> {
  await page.evaluate(() => {
    for (const l of document.querySelectorAll<HTMLLinkElement>("link[rel]")) if (new URL(l.href, location.href).origin !== location.origin) l.remove();
    const w = window as unknown as { __links: string[]; __rtc: string[] };
    w.__links = [];
    w.__rtc = [];
  });
}

type Fixtures = { guard: string[]; consoleErrors: string[]; dataFiles: Map<string, Uint8Array> | null };

export const test = base.extend<Fixtures>({
  // Files served under same-origin /data/, keyed by path under DATA_PREFIX. Null: every /data/v1/ request gets the stand-in index.
  dataFiles: [null, { option: true }],
  guard: [
    async ({ context, baseURL, dataFiles }, use) => {
      if (!baseURL) throw new Error("baseURL is not set");
      const pageOrigin = new URL(baseURL).origin;
      const seen: string[] = [];
      // The raw event is checked too, in case Chromium drops a request before routing it.
      // The listener's promises are awaited before the final assertion, so a late push is not lost.
      const pending: Promise<void>[] = [];
      context.on("request", (r) => {
        if (r.url().startsWith("data:") || r.url().startsWith("blob:")) return;
        pending.push(
          requestViolation(r, pageOrigin).then((v) => {
            if (v) seen.push(v);
          }),
        );
      });
      await context.addInitScript(() => {
        type Win = { RTCPeerConnection?: new (...a: unknown[]) => unknown; webkitRTCPeerConnection?: new (...a: unknown[]) => unknown; __wrapped?: boolean };
        // Frames record into the top window's lists (same-origin frames only; a cross-origin frame cannot be reached).
        let top = window as unknown as { __rtc: string[]; __links: string[] };
        try {
          const t = window.top as unknown as typeof top;
          if (t && t !== (window as unknown)) {
            void t.__rtc;
            top = t;
          }
        } catch {}
        if (top === (window as unknown)) {
          top.__rtc = [];
          top.__links = [];
        }
        // Wrap both constructor names in a window, and in every same-origin frame the page reaches through
        // contentWindow (an about:blank frame can be used before any init script runs in it).
        const wrap = (win: Win) => {
          if (win.__wrapped) return;
          win.__wrapped = true;
          for (const name of ["RTCPeerConnection", "webkitRTCPeerConnection"] as const) {
            const Orig = win[name];
            if (!Orig) continue;
            win[name] = class extends (Orig as new (...a: unknown[]) => object) {
              constructor(...a: unknown[]) {
                super(...a);
                top.__rtc.push(JSON.stringify(a[0] ?? {}));
              }
            };
          }
        };
        wrap(window as unknown as Win);
        const desc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, "contentWindow");
        if (desc?.get) {
          const get = desc.get;
          Object.defineProperty(HTMLIFrameElement.prototype, "contentWindow", {
            ...desc,
            get() {
              const cw = get.call(this) as Window | null;
              try {
                if (cw) wrap(cw as unknown as Win);
              } catch {}
              return cw;
            },
          });
        }
        // Record every link element added, so a hint that is removed again is still seen.
        new MutationObserver((muts) => {
          for (const m of muts) for (const n of m.addedNodes) if (n instanceof HTMLLinkElement) top.__links.push(`${n.rel} ${n.href}`);
        }).observe(document, { childList: true, subtree: true });
      });
      await context.routeWebSocket(/.*/, (ws) => {
        seen.push(`WebSocket ${ws.url()} (WebSockets are not allowed)`);
        void ws.close();
      });
      await context.route("**/*", async (route) => {
        const r = route.request();
        const v = await requestViolation(r, pageOrigin);
        if (v) {
          seen.push(v);
          return route.abort("blockedbyclient");
        }
        const u = new URL(r.url());
        if (u.origin === pageOrigin && u.pathname.startsWith(DATA_PREFIX)) {
          if (!u.pathname.startsWith(`${DATA_PREFIX}v1/`)) {
            seen.push(`${r.method()} ${r.url()} (data path is not under ${DATA_PREFIX}v1/)`);
            return route.abort("blockedbyclient");
          }
          if (dataFiles) {
            const hit = dataFiles.get(u.pathname.slice(DATA_PREFIX.length));
            if (!hit) return route.fulfill({ status: 404, body: "not found" });
            return route.fulfill({ status: 200, contentType: "application/json", body: Buffer.from(hit) });
          }
          return route.fulfill({
            status: 200,
            contentType: "application/json",
            body: fixture,
          });
        }
        return route.continue();
      });
      await use(seen);
      // The page is still open here. A request it sends shortly after the test body ends is checked too. A page the test
      // closed, and a document it navigated away from, no longer have their hidden channels to read.
      const pages = context.pages();
      if (pages.length > 0) await new Promise((r) => setTimeout(r, SETTLE_MS));
      const hidden = (await Promise.all(pages.filter((p) => !p.isClosed()).map(hiddenChannels))).flat();
      await Promise.all(pending);
      // A cookie goes out with every request, so the canary must not be in one, whether or not a request showed it.
      const jar = await context.cookies().catch(ifClosed(() => []));
      const cookies = jar.filter((c) => carriesCanary(`${c.name}=${c.value}`)).map((c) => `cookie ${c.name} (carries the canary)`);
      expect([...seen, ...hidden, ...cookies], "requests the route guard rejected, channels that skip routing, and cookies").toEqual([]);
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
