// U6.6a: the guard's own checks.
import { test as plain } from "@playwright/test";
import { CANARY, DATA_HOST, expect, test, violation } from "./guard.ts";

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
