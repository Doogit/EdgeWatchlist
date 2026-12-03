// CVSS pick and choice for the priority table (ARCHITECTURE section 6, "CVSS").
// Pure: no file, network or clock. Input is fetched data (rule 5): parse it, never trust it.

/** CVSS versions in the pick order: the first one present in a container wins. */
export type CvssVersion = "3.1" | "3.0" | "4.0" | "2.0";

/** One CVSS metric, as held in a vendor file's `cvss_cna` or `cvss_adp` object (section 4.1). */
export interface CvssMetric {
  version: CvssVersion;
  /** Base score, 0.0 to 10.0. */
  score: number;
  /** The vector string as published. */
  vector: string;
  /** Attack vector letter from the vector (N, A, L or P); null if absent. */
  av: string | null;
  /** Privileges required letter (N, L or H); always null for v2.0, which has no PR metric. */
  pr: string | null;
}

/** Which container a chosen metric came from. Only the CISA-ADP container counts as `adp`. */
export type CvssSource = "cna" | "adp";

/** The metric the priority table uses, with the container it came from. */
export interface ChosenCvss extends CvssMetric {
  source: CvssSource;
}

/**
 * Per-container pick: from a CVE JSON 5 container's `metrics` array (raw, untrusted),
 * the first metric in the order v3.1, v3.0, v4.0, v2.0 that has a numeric base score and a
 * vector string. Returns null when there is none.
 */
export function pickContainerCvss(_metrics: unknown): CvssMetric | null {
  throw new Error("not implemented");
}

/**
 * Cross-container choice: the higher score of CNA and CISA ADP; CNA on a tie; the one present
 * when only one is. The attack vector and privileges travel with the chosen metric.
 */
export function chooseCvss(_cna: CvssMetric | null, _adp: CvssMetric | null): ChosenCvss | null {
  throw new Error("not implemented");
}
