// U6.6a: the guard's own checks.
import { test as plain } from "@playwright/test";
import { CANARY, DATA_HOST, expect, hiddenChannels, test, violation } from "./guard.ts";

const origin = "http://127.0.0.1:4391";

plain("violation flags a canary in any case or base64, and a query on the data host", () => {
  expect(violation("GET", `${origin}/?q=${CANARY}`, null, origin)).toContain("canary");
  expect(violation("GET", `${origin}/?q=${CANARY.toLowerCase()}`, null, origin)).toContain("canary");
  expect(violation("GET", `${origin}/?q=${btoa(CANARY)}`, null, origin)).toContain("canary");
  expect(violation("GET", `${origin}/?q=${CANARY.toUpperCase()}`, null, origin)).toContain("canary");
  for (const pre of ["a", "ab", '{"inv":"']) {
    const b = Buffer.from(pre + CANARY).toString("base64");
    expect(violation("GET", `${origin}/`, b, origin)).toContain("canary");
  }
  expect(violation("GET", `${DATA_HOST}/index.json`, null, origin, { "x-inv": CANARY })).toContain("canary");
  expect(violation("GET", `${DATA_HOST}/index.json`, null, origin, { accept: "application/json" })).toBeNull();
  expect(violation("GET", `${DATA_HOST}/x?q=1`, null, origin)).toContain("no query");
  expect(violation("GET", `${DATA_HOST}/index.json`, null, origin)).toBeNull();
  expect(violation("POST", `${origin}/`, null, origin)).toContain("not a GET");
  expect(violation("GET", "https://other.example.com/", null, origin)).toContain("is not the page or the data host");
});

test("hiddenChannels sees a foreign link hint and a WebRTC server", async ({ page }) => {
  await page.goto("/");
  expect(await hiddenChannels(page)).toEqual([]);
  await page.evaluate(() => {
    const l = document.createElement("link");
    l.rel = "preconnect";
    l.href = "https://canary-pc.example.com";
    document.head.append(l);
    try {
      new RTCPeerConnection({ iceServers: [{ urls: "stun:canary-stun.example.com:3478" }] });
    } catch {}
  });
  const found = await hiddenChannels(page);
  expect(found.some((f) => f.includes("canary-pc.example.com"))).toBe(true);
  expect(found.some((f) => f.includes("canary-stun.example.com"))).toBe(true);
});

test("hiddenChannels sees a webkit-prefixed and an iframe peer connection, and a removed link hint", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => {
    const w = window as unknown as { webkitRTCPeerConnection: new (c: unknown) => unknown };
    const l = document.createElement("link");
    l.rel = "dns-prefetch";
    l.href = "https://removed-hint.example.com";
    document.head.append(l);
    l.remove();
    try {
      new w.webkitRTCPeerConnection({ iceServers: [{ urls: "stun:webkit-stun.example.com:3478" }] });
    } catch {}
    const f = document.createElement("iframe");
    document.body.append(f);
    try {
      const FW = (f.contentWindow as unknown as { RTCPeerConnection: new (c: unknown) => unknown }).RTCPeerConnection;
      new FW({ iceServers: [{ urls: "stun:iframe-stun.example.com:3478" }] });
    } catch {}
  });
  const found = (await hiddenChannels(page)).join("\n");
  expect(found).toContain("webkit-stun.example.com");
  expect(found).toContain("iframe-stun.example.com");
  expect(found).toContain("removed-hint.example.com");
});

test("a canary in a cookie is recorded by the guard", async ({ page, context, guard }) => {
  await page.goto("/");
  await context.addCookies([{ name: "inv", value: CANARY, url: origin }]);
  // CSP blocks a same-origin fetch (connect-src), but img-src 'self' still allows a same-origin GET.
  await page.evaluate(() => {
    new Image().src = "/a.png";
  });
  await page.waitForTimeout(300);
  expect(guard.some((g) => g.includes("carries the canary"))).toBe(true);
  guard.length = 0;
});

test("a WebSocket is recorded by the guard", async ({ page, guard }) => {
  await page.goto("/");
  await page.evaluate(() => {
    try {
      new WebSocket("ws://127.0.0.1:9/x");
    } catch {}
  });
  await page.waitForTimeout(300);
  expect(guard.some((g) => g.startsWith("WebSocket"))).toBe(true);
  guard.length = 0;
});
