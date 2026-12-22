// Test and CI data only (U6.12): the production build never imports this; it reads the published files.
import { type CoverageData, parseCoverage } from "../data.ts";
import sampleCatalog from "./catalog.json" with { type: "json" };
import sampleIndex from "./index.json" with { type: "json" };

export function loadSampleCoverage(): CoverageData {
  return parseCoverage(sampleIndex, sampleCatalog, true);
}
