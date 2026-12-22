// Usage: tsx scripts/prerender-coverage.ts <dist>. Exits 1 on any error, so the build fails.
// U6.12: reads the live published index.json and catalog (whole public files, rule 3). COVERAGE_SAMPLE=1
// builds from the test fixtures instead, with the page's "Sample data" notice, so CI never reaches the
// live site; it is refused on Netlify, so a deployed page is always built from the published data.
import { PUBLISHED_DATA_URL } from "../src/config.ts";
import type { CoverageData } from "../src/coverage/data.ts";
import { loadPublishedCoverage, prerenderCoverage } from "../src/coverage/prerender.tsx";

const dist = process.argv[2];
try {
  if (!dist) throw new Error("usage: prerender-coverage <dist>");
  let data: CoverageData;
  if (process.env.COVERAGE_SAMPLE === "1") {
    if (process.env.NETLIFY) throw new Error("prerender-coverage: COVERAGE_SAMPLE is not allowed on Netlify");
    data = (await import("../src/coverage/fixtures/sample.ts")).loadSampleCoverage();
  } else {
    data = await loadPublishedCoverage({ fetch: globalThis.fetch.bind(globalThis), baseUrl: PUBLISHED_DATA_URL, now: () => new Date() });
  }
  prerenderCoverage(dist, data);
  console.log(`prerender-coverage: wrote ${dist}/coverage.html (${data.sample ? "sample data" : `data as of ${data.generatedAt}`})`);
} catch (e) {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
}
