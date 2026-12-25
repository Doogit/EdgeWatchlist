// Build step: render the coverage page to dist/coverage.html. The page carries no script, so it
// reads the same with JavaScript off, and it links the stylesheet Vite built for the app (the CSP
// allows no inline style). U6.12: the data is the published index.json and catalog, fetched whole
// and checked as the page's sync checks them; any failure throws, so the build fails. The accuracy figures are the
// repository's own (docs/labels/accuracy.json), so they change with a deploy.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import accuracy from "../../../../docs/labels/accuracy.json" with { type: "json" };
import { fetchIndexAndCatalog, type SyncDeps } from "../sync.ts";
import { CoveragePage } from "./CoveragePage.tsx";
import { type CoverageData, parseCoverage } from "./data.ts";

export async function loadPublishedCoverage(deps: SyncDeps): Promise<CoverageData> {
  const got = await fetchIndexAndCatalog(deps);
  if (!got.ok) throw new Error(`coverage data: ${got.reason}`);
  return parseCoverage(got.index, got.catalog, false, accuracy);
}

export function renderCoverageHtml(data: CoverageData, styleLinks: string[]): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="referrer" content="no-referrer" />
    <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
    <title>Coverage - Edge Watchlist</title>
    ${styleLinks.join("\n    ")}
  </head>
  <body>
    ${renderToStaticMarkup(<CoveragePage data={data} />)}
  </body>
</html>
`;
}

export function prerenderCoverage(dist: string, data: CoverageData): void {
  const index = readFileSync(join(dist, "index.html"), "utf8");
  const links = index.match(/<link rel="stylesheet"[^>]*>/g);
  if (!links) throw new Error(`prerender-coverage: no stylesheet link in ${join(dist, "index.html")}`);
  for (const link of links) {
    const href = /href="\/([^"]+)"/.exec(link)?.[1];
    if (!href || !existsSync(join(dist, href))) throw new Error(`prerender-coverage: stylesheet ${href ?? link} is not in ${dist}`);
  }
  writeFileSync(join(dist, "coverage.html"), renderCoverageHtml(data, links));
}
