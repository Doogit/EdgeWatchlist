// U6.6a / U4.21: the guard's own checks.
import { type Page, test as plain } from "@playwright/test";
import type { FullConfig, FullResult, Suite } from "@playwright/test/reporter";
import { CANARY, DATA_PREFIX, clearHiddenChannels, expect, hiddenChannels, requestViolation, test, violation } from "./guard.ts";
import NoSkips from "./no-skips.ts";

const origin = "http://127.0.0.1:4391";
const SUPABASE_ORIGIN = "https://ujrvslhtxmigiztsiwdo.supabase.co";

plain("violation flags a canary in any case or base64, a query on /data/, and any cross-origin request", () => {
  expect(violation("GET", `${origin}/?q=${CANARY}`, null, origin)).toContain("canary");
  expect(violation("GET", `${origin}/?q=${CANARY.toLowerCase()}`, null, origin)).toContain("canary");
  expect(violation("GET", `${origin}/?q=${btoa(CANARY)}`, null, origin)).toContain("canary");
  expect(violation("GET", `${origin}/?q=${CANARY.toUpperCase()}`, null, origin)).toContain("canary");
  for (const pre of ["a", "ab", '{"inv":"']) {
    const b = Buffer.from(pre + CANARY).toString("base64");
    expect(violation("GET", `${origin}/`, b, origin)).toContain("canary");
  }
  expect(violation("GET", `${origin}${DATA_PREFIX}v1/index.json`, null, origin, { "x-inv": CANARY })).toContain("canary");
  expect(violation("GET", `${origin}${DATA_PREFIX}v1/index.json`, null, origin, { accept: "application/json" })).toBeNull();
  expect(violation("GET", `${origin}${DATA_PREFIX}v1/index.json?q=1`, null, origin)).toContain("no query");
  expect(violation("GET", `${origin}${DATA_PREFIX}v1/index.json`, null, origin)).toBeNull();
  expect(violation("POST", `${origin}/`, null, origin)).toContain("not a GET");
  expect(violation("GET", `${SUPABASE_ORIGIN}/storage/v1/object/public/published/v1/index.json`, null, origin)).toContain("is not the page origin");
  expect(violation("GET", "https://other.example.com/", null, origin)).toContain("is not the page origin");
});

const flagged = (query: string, body: string | null = null, headers: Record<string, string> = {}) => violation("GET", `${origin}/${query}`, body, origin, headers);

plain("violation flags a canary in hex, in any letter case", () => {
  for (const c of [CANARY, CANARY.toLowerCase(), CANARY.toUpperCase()]) {
    const hex = Buffer.from(`x${c}-0`).toString("hex");
    expect(flagged(`?q=${hex}`), c).toContain("canary");
    expect(flagged(`?q=${hex.toUpperCase()}`), c).toContain("canary");
  }
});

plain("violation flags a canary URL-encoded more than once, also beside a stray %", () => {
  let enc = [...CANARY].map((c) => `%${c.charCodeAt(0).toString(16)}`).join("");
  for (let i = 1; i <= 3; i++) {
    expect(flagged(`?q=${enc}`), `${i} times`).toContain("canary");
    expect(flagged(`?p=100%&q=${enc}`), `${i} times, stray %`).toContain("canary");
    enc = encodeURIComponent(enc);
  }
});

plain("violation flags text URL-encoded too many times to check, and does it quickly", () => {
  const nested = (times: number) => `?q=%${"25".repeat(times)}41`;
  expect(flagged(nested(2))).toBeNull();
  const start = Date.now();
  expect(flagged(nested(32_000))).toContain("too many times");
  expect(Date.now() - start).toBeLessThan(500);
});

plain("violation flags a canary split across query fields or JSON fields", () => {
  const [a, b, c] = [CANARY.slice(0, 11), CANARY.slice(11, 20), CANARY.slice(20)];
  // In order, with text around the ends, as a device name would have.
  expect(flagged(`?a=x${a}&b=${b}&c=${c}-0`), "query").toContain("canary");
  expect(flagged("", JSON.stringify({ d: [{ n: `x${a}` }, { n: b, v: `${c}-0` }] })), "JSON body").toContain("canary");
  expect(flagged(`?q=${encodeURIComponent(JSON.stringify([a, b, c]))}`), "JSON in a query field").toContain("canary");
  const hex = Buffer.from(CANARY).toString("hex");
  expect(flagged(`?a=${hex.slice(0, 20)}&b=${hex.slice(20)}`), "hex, split").toContain("canary");
  // Out of order, with another field between.
  expect(flagged(`?a=${c}&z=1&b=${a}&y=2&c=${b}`), "query, out of order").toContain("canary");
  expect(flagged("", JSON.stringify({ a: c, z: 1, b: { [a]: b } })), "JSON body, out of order").toContain("canary");
});

plain("violation flags a typed name cut into adjacent fields, found only when the fields are joined", () => {
  // Each piece is too short to match on its own, and the last is not a whole word of the canary.
  const [a, b, c] = [CANARY.slice(0, 10), CANARY.slice(10, 14), `${CANARY.slice(14)}-0`];
  expect(flagged(`?a=${a}&b=${b}&c=${c}`), "query").toContain("canary");
  expect(flagged("", JSON.stringify({ d: [{ n: a }, { n: b, v: c }] })), "JSON body").toContain("canary");
  expect(flagged(`?q=${encodeURIComponent(JSON.stringify([a, b, c]))}`), "JSON in a query field").toContain("canary");
  const b64 = btoa(`${CANARY}-0`);
  expect(flagged(`?a=${b64.slice(0, 20)}&b=${b64.slice(20)}`), "base64, split").toContain("canary");
});

plain("violation flags a typed name cut in two at any place, whatever the order and the fields between", () => {
  const missed: string[] = [];
  for (const name of [CANARY, `x${CANARY}-typed`, `${CANARY.toUpperCase()}-0`]) {
    for (const text of [name, Buffer.from(name).toString("hex")]) {
      for (let i = 1; i < text.length; i++) {
        const [a, b] = [text.slice(0, i), text.slice(i)];
        const json = JSON.stringify([{ n: a, id: 1 }, { n: b, id: 2 }]);
        for (const q of [`?a=${a}&z=1&b=${b}`, `?a=${b}&b=${a}`, `?${a}=${b}`, `?q=${encodeURIComponent(json)}`]) if (!flagged(q)) missed.push(q);
        if (!flagged("", json)) missed.push(json);
      }
    }
  }
  expect(missed.slice(0, 5), `${missed.length} missed`).toEqual([]);
});

plain("violation flags the canary alone, with no text around it, cut into three pieces at any two places, out of order, with fields between", () => {
  const missed: string[] = [];
  for (let i = 1; i < CANARY.length - 1; i++) {
    for (let j = i + 1; j < CANARY.length; j++) {
      const [a, b, c] = [CANARY.slice(0, i), CANARY.slice(i, j), CANARY.slice(j)];
      const json = JSON.stringify([{ n: c, id: 1 }, { n: a, id: 2 }, { n: b, id: 3 }]);
      for (const q of [`?a=${c}&z=1&b=${b}&y=2&c=${a}`, `?q=${encodeURIComponent(json)}`]) if (!flagged(q)) missed.push(q);
      if (!flagged("", json)) missed.push(json);
    }
  }
  expect(missed.slice(0, 5), `${missed.length} missed`).toEqual([]);
});

plain("violation passes ordinary requests, and words the canary shares", () => {
  const headers = { accept: "text/html,*/*;q=0.8", "accept-language": "en-US,en;q=0.9", "sec-ch-ua": '"Chromium";v="149", "Not)A;Brand";v="24"', "user-agent": "Mozilla/5.0 (X11; Linux x86_64)" };
  for (const q of ["", "?utm_source=a&page=2", "?canary=1&inventory=2&marker=3", "?q=100%", "?q=canary-inventory-marker"]) expect(flagged(q, null, headers), q).toBeNull();
  expect(flagged("", '{"canary":"inventory","marker":[1,null,true]}', headers)).toBeNull();
});

plain("a page that cannot be read is reported, not thrown, so what the guard already saw is still shown", async () => {
  const reloading = (failures: number) => {
    let calls = 0;
    const evaluate = () => (calls++ < failures ? Promise.reject(new Error("Execution context was destroyed")) : Promise.resolve([]));
    return { evaluate } as unknown as Page;
  };
  expect(await hiddenChannels(reloading(1)), "one reload: read again").toEqual([]);
  expect((await hiddenChannels(reloading(9))).join()).toContain("Execution context was destroyed");
});

plain("a request whose page closed before its full headers were read is still checked", async () => {
  const closed = (over: { method?: string; url?: string; body?: string; headers?: Record<string, string> }) =>
    requestViolation(
      {
        method: () => over.method ?? "GET",
        url: () => over.url ?? `${origin}/`,
        postData: () => over.body ?? null,
        headers: () => over.headers ?? {},
        allHeaders: () => Promise.reject(new Error("request.allHeaders: Target page, context or browser has been closed")),
      },
      origin,
    );
  expect(await closed({})).toBeNull();
  expect(await closed({ method: "POST" })).toContain("not a GET");
  expect(await closed({ url: "https://other.example.com/" })).toContain("is not the page origin");
  expect(await closed({ url: `${origin}/?q=${CANARY}` })).toContain("canary");
  expect(await closed({ body: CANARY })).toContain("canary");
  expect(await closed({ headers: { "x-inv": CANARY } })).toContain("canary");
});

plain("an error other than a closed page is not swallowed when a request is checked", async () => {
  const r = { method: () => "GET", url: () => `${origin}/`, postData: () => null, headers: () => ({}), allHeaders: () => Promise.reject(new Error("protocol error")) };
  await expect(requestViolation(r, origin)).rejects.toThrow("protocol error");
});

// These three must fail in the guard fixture, after the test body: test.fail() turns a pass into a failure. It is the
// last line of each body, so an error in the body itself still fails the run.
test("the fixture itself fails a test that leaves the canary in a cookie, with no request that shows it", async ({ page, context }) => {
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  await context.addCookies([{ name: "inv", value: CANARY, url: origin }]);
  test.fail();
});

test("the fixture itself fails a test that leaves a hidden channel behind", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => {
    const l = document.createElement("link");
    l.rel = "preconnect";
    l.href = "https://left-behind.example.com";
    document.head.append(l);
  });
  test.fail();
});

test("the fixture itself fails a test whose page sends a bad request after the body ends", async ({ page }) => {
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  await page.evaluate((c) => {
    setTimeout(() => {
      new Image().src = `/late.png?q=${c}`;
    }, 200);
  }, CANARY);
  test.fail();
});

plain("the CI reporter fails a run that has a skipped test", async () => {
  const printed: string[] = [];
  const run = async (...outcomes: string[]) => {
    const r = new NoSkips();
    r.onBegin({} as FullConfig, { allTests: () => outcomes.map((o) => ({ outcome: () => o, titlePath: () => ["", "made-up test"] })) } as unknown as Suite);
    // Captured, so that a clean run's log does not say that it fails.
    const error = console.error;
    console.error = (line: string) => printed.push(line);
    try {
      return await r.onEnd({ status: "passed" } as FullResult);
    } finally {
      console.error = error;
    }
  };
  expect(await run("expected", "expected")).toBeUndefined();
  expect(printed).toEqual([]);
  expect(await run("expected", "skipped")).toEqual({ status: "failed" });
  expect(printed[0]).toBe("skipped test: made-up test");
});

// Reads the config of the run it is in, so it is CI that checks the CI settings.
plain("on CI the run uses the skipped-test reporter and keeps the trace of a failed test", () => {
  const { config, project } = plain.info();
  const ci = !!process.env.CI;
  expect(config.reporter.some(([name]) => name.includes("no-skips"))).toBe(ci);
  expect(project.use.trace).toBe(ci ? "retain-on-failure" : "off");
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
  await clearHiddenChannels(page);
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
  await clearHiddenChannels(page);
});

test("a canary in a cookie is recorded by the guard", async ({ page, context, guard }) => {
  await page.goto("/");
  await context.addCookies([{ name: "inv", value: CANARY, url: origin }]);
  // img-src 'self' allows a same-origin GET, which carries the cookie to the guard.
  await page.evaluate(() => {
    new Image().src = "/a.png";
  });
  await page.waitForTimeout(300);
  expect(guard.some((g) => g.includes("carries the canary"))).toBe(true);
  guard.length = 0;
  await context.clearCookies();
});

test("a request to the Supabase origin is blocked by the page CSP and rejected by the route guard", async ({ page, guard, consoleErrors }) => {
  await page.goto("/");
  const target = `${SUPABASE_ORIGIN}/storage/v1/object/public/published/v1/index.json`;
  const outcome = await page.evaluate(async (url) => {
    let directive = "";
    let blocked = "";
    document.addEventListener(
      "securitypolicyviolation",
      (e) => {
        directive = e.effectiveDirective;
        blocked = e.blockedURI;
      },
      { once: true },
    );
    try {
      await fetch(url);
      return { threw: false, directive, blocked };
    } catch {
      await new Promise((r) => setTimeout(r, 50));
      return { threw: true, directive, blocked };
    }
  }, target);
  expect(outcome.threw).toBe(true);
  expect(outcome.directive).toBe("connect-src");
  expect(outcome.blocked).toContain(SUPABASE_ORIGIN);
  expect(consoleErrors.some((e) => /Content Security Policy|CSP/i.test(e))).toBe(true);
  expect(violation("GET", target, null, new URL(page.url()).origin)).toContain("is not the page origin");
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
