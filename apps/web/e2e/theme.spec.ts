// Site theme expected behaviour: self-hosted fonts, dark by default with a light variant, AA contrast and a
// visible focus ring in both schemes. Runs against the built dist, like the other specs.
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Page } from "@playwright/test";
import { publishedFiles } from "./dataset.ts";
import { expect, test } from "./guard.ts";

const dist = resolve(process.env.E2E_DIST ?? fileURLToPath(new URL("../dist", import.meta.url)));
// U6.12: only a build from the test fixtures (COVERAGE_SAMPLE, as CI builds) has the coverage sample notice;
// a build from the published data has none.
const sampleBuild = readFileSync(join(dist, "coverage.html"), "utf8").includes("Sample data.");
// Every selector listed must be on its page: a missing one fails rather than being skipped.
const TEXT: Record<string, string[]> = {
  "/": ["body", "nav a", "h1", "main p"],
  "/coverage.html": ["body", "nav a", "h1", "main p", "h2", "thead th", "tbody th", "td", ...(sampleBuild ? [".notice"] : [])],
  "/#/check": ["h1", "h2", "label", "main p"],
};
const SCHEMES = ["dark", "light"] as const;

test("1. every url() in the built CSS is a file on the site: no data: URI, no other origin", () => {
  const css = readdirSync(join(dist, "assets")).filter((f) => f.endsWith(".css"));
  expect(css.length).toBeGreaterThan(0);
  const urls = css.flatMap((f) => [...readFileSync(join(dist, "assets", f), "utf8").matchAll(/url\(\s*["']?([^"')]+)/g)].map((m) => m[1] ?? ""));
  expect(urls.length).toBeGreaterThan(0); // the fonts
  for (const u of urls) expect(u, u).toMatch(/^\/assets\/[^/:]+\.woff2$/);
});

test("2. the label and readout fonts load from the site", async ({ page, guard, baseURL }) => {
  const fonts: string[] = [];
  page.on("request", (r) => r.resourceType() === "font" && fonts.push(r.url()));
  await page.goto("/#/check"); // has labels (IBM Plex Sans) and inputs (IBM Plex Mono)
  await page.waitForLoadState("networkidle");
  await page.evaluate(() => document.fonts.ready);
  const loaded = await page.evaluate(() => [...document.fonts].filter((f) => f.status === "loaded").map((f) => f.family.replace(/["']/g, "")));
  expect(loaded).toContain("IBM Plex Sans");
  expect(loaded).toContain("IBM Plex Mono");
  expect(fonts.length).toBeGreaterThan(0);
  for (const u of fonts) expect(new URL(u).origin).toBe(new URL(baseURL as string).origin);
  expect(guard).toEqual([]);
});

/** Relative luminance (WCAG 2) of the first opaque background at or above `sel`, and of its text colour. */
async function pair(page: Page, sel: string): Promise<{ fg: number[]; bg: number[] }> {
  return page.locator(sel).first().evaluate((el) => {
    const rgb = (s: string) => (s.match(/[\d.]+/g) ?? []).map(Number);
    let n: Element | null = el;
    let bg = [0, 0, 0, 0];
    while (n) {
      bg = rgb(getComputedStyle(n).backgroundColor);
      if (bg.length === 3 || (bg[3] ?? 0) === 1) break;
      n = n.parentElement;
    }
    if (!n) bg = [255, 255, 255]; // nothing opaque: the default canvas shows through
    return { fg: rgb(getComputedStyle(el).color), bg };
  });
}

function contrast(a: number[], b: number[]): number {
  const lum = (c: number[]) => {
    const [r, g, bl] = c.slice(0, 3).map((v) => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * (r ?? 0) + 0.7152 * (g ?? 0) + 0.0722 * (bl ?? 0);
  };
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
}

for (const scheme of SCHEMES) {
  test.describe(`${scheme} scheme`, () => {
    test.use({ colorScheme: scheme, dataFiles: publishedFiles(new Date().toISOString()) });

    test("3. the page follows the visitor's scheme", async ({ page }) => {
      await page.goto("/");
      const { bg } = await pair(page, "body");
      const avg = (bg.slice(0, 3).reduce((s, v) => s + v, 0) ?? 0) / 3;
      if (scheme === "dark") expect(avg).toBeLessThan(40);
      else expect(avg).toBeGreaterThan(215);
    });

    test("4. text, links, headings, labels and table cells meet WCAG AA contrast (4.5:1)", async ({ page }) => {
      for (const [path, sels] of Object.entries(TEXT)) {
        await page.goto(path);
        for (const sel of sels) {
          await expect(page.locator(sel).first(), `${path} ${sel}`).toBeAttached();
          const { fg, bg } = await pair(page, sel);
          expect(contrast(fg, bg), `${path} ${sel} ${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
        }
      }
    });

    test("5. a focused link shows a solid outline at least 2px wide, at 3:1 against the page", async ({ page }) => {
      await page.goto("/");
      await page.keyboard.press("Tab");
      const ring = await page.evaluate(() => {
        const s = getComputedStyle(document.activeElement as Element);
        return { style: s.outlineStyle, width: Number.parseFloat(s.outlineWidth), color: s.outlineColor, tag: document.activeElement?.tagName };
      });
      expect(ring.tag).toBe("A");
      expect(ring.style).toBe("solid");
      expect(ring.width).toBeGreaterThanOrEqual(2);
      const { bg } = await pair(page, "body");
      const color = (ring.color.match(/[\d.]+/g) ?? []).map(Number);
      expect(contrast(color, bg)).toBeGreaterThanOrEqual(3);
    });

    test("6. form controls: borders at 3:1 (WCAG 1.4.11), focus rings on select and button, button text at 4.5:1 at rest and on hover", async ({ page }) => {
      await page.goto("/#/check");
      const form = page.locator("form");
      await expect(page.getByRole("status").filter({ hasText: "Data from" })).toBeVisible(); // the data has loaded
      for (const sel of ["form select", "form input"]) {
        const b = await page.locator(sel).first().evaluate((el) => {
          const s = getComputedStyle(el);
          const rgb = (x: string) => (x.match(/[\d.]+/g) ?? []).map(Number);
          return { border: rgb(s.borderTopColor), own: rgb(s.backgroundColor), panel: rgb(getComputedStyle(el.closest("form") as Element).backgroundColor) };
        });
        expect(contrast(b.border, b.own), `${sel} border on its fill`).toBeGreaterThanOrEqual(3);
        expect(contrast(b.border, b.panel), `${sel} border on the panel`).toBeGreaterThanOrEqual(3);
      }
      await form.getByLabel("Vendor").selectOption({ index: 1 });
      await form.getByLabel("Product").selectOption({ index: 1 });
      await form.getByLabel("Version", { exact: true }).fill("1.0");
      const add = form.getByRole("button", { name: "Add" });
      await expect(add).toBeEnabled();
      await page.mouse.move(0, 0);
      const rest = await pair(page, "form button");
      expect(contrast(rest.fg, rest.bg), "button at rest").toBeGreaterThanOrEqual(4.5);
      await add.hover();
      const hover = await pair(page, "form button");
      expect(contrast(hover.fg, hover.bg), "button on hover").toBeGreaterThanOrEqual(4.5);
      // Keyboard focus: Tab from the top until a select and a button have each held focus.
      await page.locator("body").focus();
      const rings: Record<string, { style: string; width: number }> = {};
      for (let i = 0; i < 30 && !(rings.SELECT && rings.BUTTON); i++) {
        await page.keyboard.press("Tab");
        const r = await page.evaluate(() => {
          const el = document.activeElement as Element;
          const s = getComputedStyle(el);
          return { tag: el.tagName, style: s.outlineStyle, width: Number.parseFloat(s.outlineWidth) };
        });
        if ((r.tag === "SELECT" || r.tag === "BUTTON") && !rings[r.tag]) rings[r.tag] = r;
      }
      for (const tag of ["SELECT", "BUTTON"]) {
        expect(rings[tag]?.style, tag).toBe("solid");
        expect(rings[tag]?.width ?? 0, tag).toBeGreaterThanOrEqual(2);
      }
    });
  });
}

test.describe("7. reduced motion", () => {
  test.use({ reducedMotion: "reduce" });
  test("nothing animates", async ({ page }) => {
    await page.goto("/");
    const result = await page.evaluate(() => ({
      running: document.getAnimations().length,
      animated: [...document.querySelectorAll("*")].filter((el) => getComputedStyle(el).animationName !== "none").length,
    }));
    expect(result).toEqual({ running: 0, animated: 0 });
  });
});

test("8. forced colours keep the frames as plain borders", async ({ page }) => {
  await page.emulateMedia({ forcedColors: "active" });
  await page.goto("/coverage.html");
  const t = await page.locator("table").first().evaluate((el) => ({ image: getComputedStyle(el).backgroundImage, border: getComputedStyle(el).borderTopStyle }));
  expect(t.image).toBe("none");
  expect(t.border).toBe("solid");
});

test("9. the font licences ship with the site", async ({ request }) => {
  for (const f of ["ibm-plex-sans-OFL.txt", "ibm-plex-mono-OFL.txt"]) {
    const res = await request.get(`/licenses/${f}`);
    expect(res.status(), f).toBe(200);
    expect(await res.text()).toContain("SIL Open Font License, Version 1.1");
  }
});
