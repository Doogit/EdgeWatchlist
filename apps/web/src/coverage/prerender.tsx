// Build step: render the coverage page to dist/coverage.html. The page carries no script, so it
// reads the same with JavaScript off, and it links the stylesheet Vite built for the app (the CSP
// allows no inline style).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { CoveragePage } from "./CoveragePage.tsx";
import { type CoverageData, loadSampleCoverage } from "./data.ts";

export function renderCoverageHtml(data: CoverageData, styleLinks: string[]): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="referrer" content="no-referrer" />
    <title>Coverage - Edge Watchlist</title>
    ${styleLinks.join("\n    ")}
  </head>
  <body>
    ${renderToStaticMarkup(<CoveragePage data={data} />)}
  </body>
</html>
`;
}

export function prerenderCoverage(dist: string): void {
  const index = readFileSync(join(dist, "index.html"), "utf8");
  const links = index.match(/<link rel="stylesheet"[^>]*>/g);
  if (!links) throw new Error(`prerender-coverage: no stylesheet link in ${join(dist, "index.html")}`);
  for (const link of links) {
    const href = /href="\/([^"]+)"/.exec(link)?.[1];
    if (!href || !existsSync(join(dist, href))) throw new Error(`prerender-coverage: stylesheet ${href ?? link} is not in ${dist}`);
  }
  // Until U3.5 publishes data, the page is built from the fixtures and says so.
  writeFileSync(join(dist, "coverage.html"), renderCoverageHtml(loadSampleCoverage(), links));
}
