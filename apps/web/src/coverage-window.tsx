import { useContext } from "react";
import { DataContext } from "./data.tsx";

// Read without starting a download on an invalid URL. Until data loads, show the v1 policy.
export function CoverageWindow() {
  const load = useContext(DataContext)?.load;
  const coverage = load?.state === "done" && load.result.ok ? load.result.index.coverage : null;
  let since = "2024-01-01";
  let plusKev = true;
  if (coverage && typeof coverage === "object" && "since" in coverage && "plus_kev" in coverage) {
    if (typeof coverage.since !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(coverage.since) || typeof coverage.plus_kev !== "boolean") {
      return <p>The data does not state a usable coverage window.</p>;
    }
    since = coverage.since;
    plusKev = coverage.plus_kev;
  }
  return <p>CVEs published since {since}{plusKev ? ", plus older entries in CISA’s Known Exploited Vulnerabilities catalog" : ""}.</p>;
}
