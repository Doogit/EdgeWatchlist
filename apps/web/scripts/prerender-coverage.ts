// Usage: tsx scripts/prerender-coverage.ts <dist>. Exits 1 on any error, so the build fails.
import { prerenderCoverage } from "../src/coverage/prerender.tsx";

const dist = process.argv[2];
try {
  if (!dist) throw new Error("usage: prerender-coverage <dist>");
  prerenderCoverage(dist);
  console.log(`prerender-coverage: wrote ${dist}/coverage.html`);
} catch (e) {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
}
