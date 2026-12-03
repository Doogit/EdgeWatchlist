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

const PICK_ORDER: [string, CvssVersion][] = [
  ["cvssV3_1", "3.1"],
  ["cvssV3_0", "3.0"],
  ["cvssV4_0", "4.0"],
  ["cvssV2_0", "2.0"],
];

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

// Base metrics and their allowed values per version (FIRST specifications). Every base metric
// must appear once; other metrics (temporal, environmental, supplemental) must be KEY:VALUE.
const V3_BASE: Record<string, string> = { AV: "NALP", AC: "LH", PR: "NLH", UI: "NR", S: "UC", C: "HLN", I: "HLN", A: "HLN" };
const BASE: Record<CvssVersion, Record<string, string>> = {
  "3.1": V3_BASE,
  "3.0": V3_BASE,
  "4.0": {
    AV: "NALP",
    AC: "LH",
    AT: "NP",
    PR: "NLH",
    UI: "NPA",
    VC: "HLN",
    VI: "HLN",
    VA: "HLN",
    SC: "HLN",
    SI: "HLN",
    SA: "HLN",
  },
  "2.0": { AV: "LAN", AC: "HML", Au: "MSN", C: "NPC", I: "NPC", A: "NPC" },
};

/** Parses a vector string of the given version; null if it does not parse. pr is null for 2.0. */
function parseVector(version: CvssVersion, vector: string): { av: string; pr: string | null } | null {
  const prefix = version === "2.0" ? "" : `CVSS:${version}/`;
  if (!vector.startsWith(prefix)) return null;
  const seen = new Map<string, string>();
  for (const part of vector.slice(prefix.length).split("/")) {
    const kv = /^([A-Za-z]+):([A-Za-z]+)$/.exec(part);
    if (!kv || seen.has(kv[1])) return null;
    seen.set(kv[1], kv[2]);
  }
  for (const [key, allowed] of Object.entries(BASE[version])) {
    const v = seen.get(key);
    if (v === undefined || v.length !== 1 || !allowed.includes(v)) return null;
  }
  return { av: seen.get("AV") as string, pr: version === "2.0" ? null : (seen.get("PR") as string) };
}

/**
 * Per-container pick: from a CVE JSON 5 container's `metrics` array (raw, untrusted), the
 * first metric present in the order v3.1, v3.0, v4.0, v2.0. Returns null only when none is
 * present. A present but malformed metric is still returned (never a lower version), carrying
 * what could be read (score NaN if not a number, vector "" if not a string, av/pr null if the
 * vector does not parse), so it fails isValidCvssMetric and the caller surfaces it.
 */
export function pickContainerCvss(metrics: unknown): CvssMetric | null {
  if (!Array.isArray(metrics)) return null;
  for (const [key, version] of PICK_ORDER) {
    for (const m of metrics) {
      if (!isObj(m) || m[key] === undefined) continue;
      const o = isObj(m[key]) ? m[key] : {};
      const score = typeof o.baseScore === "number" ? o.baseScore : Number.NaN;
      const vector = typeof o.vectorString === "string" ? o.vectorString : "";
      const parsed = parseVector(version, vector);
      return { version, score, vector, av: parsed?.av ?? null, pr: parsed?.pr ?? null };
    }
  }
  return null;
}

const VERSIONS: readonly unknown[] = ["3.1", "3.0", "4.0", "2.0"];

/**
 * True when a metric (from a fetched file, so untrusted) is usable: a known version, a finite
 * score from 0 to 10, a vector string that parses for that version (every base metric present
 * with an allowed value), and av/pr fields equal to the vector's (pr null for 2.0). An
 * unparseable vector or a mismatched field fails here rather than silently changing a row.
 */
export function isValidCvssMetric(m: unknown): m is CvssMetric {
  if (!isObj(m) || !VERSIONS.includes(m.version) || typeof m.vector !== "string") return false;
  if (typeof m.score !== "number" || !Number.isFinite(m.score) || m.score < 0 || m.score > 10) return false;
  const parsed = parseVector(m.version as CvssVersion, m.vector);
  return parsed !== null && m.av === parsed.av && m.pr === parsed.pr;
}

/**
 * Cross-container choice: the higher score of CNA and CISA ADP; CNA on a tie; the one present
 * when only one is. The attack vector and privileges travel with the chosen metric.
 * Throws RangeError on a metric that fails isValidCvssMetric; validate fetched data first.
 */
export function chooseCvss(cna: CvssMetric | null, adp: CvssMetric | null): ChosenCvss | null {
  for (const m of [cna, adp]) if (m !== null && !isValidCvssMetric(m)) throw new RangeError("invalid CVSS metric");
  if (adp && (!cna || adp.score > cna.score)) return { ...adp, source: "adp" };
  return cna ? { ...cna, source: "cna" } : null;
}
