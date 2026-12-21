// Site theme expected behaviour: self-hosted fonts, dark by default with a light variant, AA contrast and a
// visible focus ring in both schemes. Runs against the built dist, like the other specs.
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Page } from "@playwright/test";
import { expect, test } from "./guard.ts";

const dist = resolve(process.env.E2E_DIST ?? fileURLToPath(new URL("../dist", import.meta.url)));
const PAGES = ["/", "/coverage.html"];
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
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  await page.evaluate(() => document.fonts.ready);
  const loaded = await page.evaluate(() => [...document.fonts].filter((f) => f.status === "loaded").map((f) => f.family.replace(/["']/g, "")));
  expect(loaded).toContain("Barlow");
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
    test.use({ colorScheme: scheme });

    test("3. the page follows the visitor's scheme", async ({ page }) => {
      await page.goto("/");
      const { bg } = await pair(page, "body");
      const avg = (bg.slice(0, 3).reduce((s, v) => s + v, 0) ?? 0) / 3;
      if (scheme === "dark") expect(avg).toBeLessThan(40);
      else expect(avg).toBeGreaterThan(215);
    });

    test("4. text, links, headings and table headers meet WCAG AA contrast (4.5:1)", async ({ page }) => {
      for (const path of PAGES) {
        await page.goto(path);
        for (const sel of ["body", "nav a", "h1", "main p", "th", "td"]) {
          if ((await page.locator(sel).count()) === 0) continue;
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
  });
}
