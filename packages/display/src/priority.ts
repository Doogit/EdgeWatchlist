// The adopted priority table (D-34, ARCHITECTURE section 6) as a pure function.
// It never decides or changes a verdict; it only ranks items the matcher already judged.
// Pure: no file, network or clock.
import { type ChosenCvss, type CvssMetric, chooseCvss } from "./cvss.ts";

/** Row 4's CVSS threshold. Callers override it with `opts.row4Cvss` (the oracle runs at 9.0). */
export const ROW4_CVSS_DEFAULT = 7.0;

/** A matched item. Priority applies to `affected`; `unverified` always gives `check`. */
export interface PriorityItem {
  cve_id: string;
  status: "affected" | "unverified";
}

/** The user's own tags for the device (D-48, D-55). */
export interface PriorityDevice {
  /** true or false when tagged; undefined when untagged, which ranks as internet-facing. */
  internet_facing?: boolean;
  /** Device criticality, 3 = high (D-55). A sort key only, never a row. */
  criticality?: 1 | 2 | 3;
}

/** KEV entry for the CVE. */
export interface KevSignal {
  /** KEV `dueDate`, ISO date (YYYY-MM-DD). */
  due_date: string;
  /** KEV `knownRansomwareCampaignUse` is "Known". */
  ransomware: boolean;
}

/** SSVC fields from the CISA ADP container. null = the field is missing (not assessed). */
export interface SsvcSignal {
  exploitation: "none" | "poc" | "active" | null;
  automatable: "yes" | "no" | null;
  technical_impact: "partial" | "total" | null;
}

/** Signals for one CVE, read from a signals file that is present, fresh and passed its hash check. */
export interface CveSignals {
  status: "ok";
  /** null = not in KEV. */
  kev: KevSignal | null;
  /** EPSS probability 0 to 1; null = no score. */
  epss: number | null;
  /** First metric of the CNA container (cvss.ts pick); null = none. */
  cvss_cna: CvssMetric | null;
  /** First metric of the CISA-ADP container (cvss.ts pick); null = none. */
  cvss_adp: CvssMetric | null;
  ssvc: SsvcSignal;
}

/** The signals file is missing, stale or failed its hash check (D-54). */
export interface SignalsUnavailable {
  status: "missing" | "stale" | "hash_failed";
}

export type PrioritySignals = CveSignals | SignalsUnavailable;

export interface PriorityOptions {
  /** Row 4's CVSS threshold; defaults to ROW4_CVSS_DEFAULT. */
  row4Cvss?: number;
}

/** A table level. */
export type TableLevel = "act" | "schedule" | "track";

/** `check` for unverified items; `unknown` when signals are unavailable. Never "urgent". */
export type PriorityLevel = TableLevel | "check" | "unknown";

/** Inputs that fired (ARCHITECTURE section 6), plus `would_be_<level>` for an unverified item. */
export type PriorityReason =
  | "kev"
  | "ssvc_active"
  | "ssvc_poc"
  | "automatable"
  | "total_impact"
  | "epss_0.10"
  | "epss_0.04"
  | "network_no_login_cvss_7"
  | "internet_facing"
  | "internet_facing_assumed"
  | "ssvc_not_assessed"
  | "floor_2026_11_24"
  | "cvss_adp"
  | "would_be_act"
  | "would_be_schedule"
  | "would_be_track";

export interface PriorityResult {
  cve_id: string;
  level: PriorityLevel;
  /** Text shown for the level: the level itself, or "unknown (signals unavailable)". */
  label: string;
  /** For `check`, the level the table would have given; otherwise null. */
  would_be: TableLevel | null;
  priority_reasons: PriorityReason[];
  /** Row 1 badge (internet-facing, Automatable = yes or Technical Impact = total). Not a level. */
  urgent: boolean;
  /** "not assessed" when any SSVC field is missing; otherwise null. */
  ssvc_note: "not assessed" | null;
  /** KEV due date for sorting and display; null if not in KEV or signals unavailable. */
  kev_due_date: string | null;
  /** KEV ransomware flag, shown with KEV items. */
  kev_ransomware: boolean;
  /** The CVSS metric the table used; null if none. */
  cvss: ChosenCvss | null;
  /** The device's criticality, carried for sorting; null if untagged. */
  device_criticality: 1 | 2 | 3 | null;
}

const RANK: Record<TableLevel, number> = { act: 0, schedule: 1, track: 2 };
const atLeast = (x: number | null | undefined, t: number): boolean => typeof x === "number" && x >= t;

interface RowResult {
  level: TableLevel;
  reasons: PriorityReason[];
}

/** Evaluates the table top to bottom; first match wins. */
export function priority(
  item: PriorityItem,
  device: PriorityDevice,
  signals: PrioritySignals,
  opts?: PriorityOptions,
): PriorityResult {
  const device_criticality = device.criticality ?? null;
  if (signals.status !== "ok") {
    return {
      cve_id: item.cve_id,
      level: item.status === "unverified" ? "check" : "unknown",
      label: item.status === "unverified" ? "check" : "unknown (signals unavailable)",
      would_be: null,
      priority_reasons: [],
      urgent: false,
      ssvc_note: null,
      kev_due_date: null,
      kev_ransomware: false,
      cvss: null,
      device_criticality,
    };
  }

  const row4Cvss = opts?.row4Cvss ?? ROW4_CVSS_DEFAULT;
  const cvss = chooseCvss(signals.cvss_cna, signals.cvss_adp);
  const score = cvss?.score ?? null;
  const { kev, epss, ssvc } = signals;
  const inet = device.internet_facing !== false;
  const inetReason: PriorityReason = device.internet_facing === undefined ? "internet_facing_assumed" : "internet_facing";
  const automatable = ssvc.automatable === "yes";
  const totalImpact = ssvc.technical_impact === "total";

  // The adopted table (D-34). A missing SSVC field is null and never matches.
  let result: RowResult;
  if (kev || ssvc.exploitation === "active") {
    const reasons: PriorityReason[] = [];
    if (kev) reasons.push("kev");
    if (ssvc.exploitation === "active") reasons.push("ssvc_active");
    result = { level: "act", reasons };
  } else if (inet && automatable && totalImpact) {
    result = { level: "act", reasons: [inetReason, "automatable", "total_impact"] };
  } else if (inet && atLeast(epss, 0.1)) {
    result = { level: "act", reasons: [inetReason, "epss_0.10"] };
  } else {
    const reasons: PriorityReason[] = [];
    if (automatable) reasons.push("automatable");
    if (ssvc.exploitation === "poc") reasons.push("ssvc_poc");
    if (atLeast(epss, 0.04)) reasons.push("epss_0.04");
    if (cvss?.av === "N" && cvss.pr === "N" && atLeast(score, row4Cvss)) reasons.push("network_no_login_cvss_7");
    result = reasons.length > 0 ? { level: "schedule", reasons } : { level: "track", reasons: [] };
  }
  const row1 = kev !== null || ssvc.exploitation === "active";
  const urgent = row1 && (inet || automatable || totalImpact);
  if (urgent && inet) result.reasons.push(inetReason);

  // Missing SSVC: the higher of this table and the 2026-11-24 table.
  const notAssessed = ssvc.exploitation === null || ssvc.automatable === null || ssvc.technical_impact === null;
  if (notAssessed) {
    const floor = floorTable(kev !== null, inet, inetReason, device_criticality, epss, score);
    if (RANK[floor.level] < RANK[result.level]) result = { level: floor.level, reasons: [...floor.reasons, "floor_2026_11_24"] };
    result.reasons.push("ssvc_not_assessed");
  }
  if (cvss?.source === "adp") result.reasons.push("cvss_adp");

  const unverified = item.status === "unverified";
  if (unverified) result.reasons.push(`would_be_${result.level}`);
  return {
    cve_id: item.cve_id,
    level: unverified ? "check" : result.level,
    label: unverified ? "check" : result.level,
    would_be: unverified ? result.level : null,
    priority_reasons: result.reasons,
    urgent,
    ssvc_note: notAssessed ? "not assessed" : null,
    kev_due_date: kev?.due_date ?? null,
    kev_ransomware: kev?.ransomware ?? false,
    cvss,
    device_criticality,
  };
}

/** The 2026-11-24 table, kept only as the floor for records with missing SSVC. */
function floorTable(
  kev: boolean,
  inet: boolean,
  inetReason: PriorityReason,
  criticality: 1 | 2 | 3 | null,
  epss: number | null,
  score: number | null,
): RowResult {
  if (kev) return { level: "act", reasons: ["kev"] };
  if (inet && (atLeast(epss, 0.1) || atLeast(score, 9.0))) {
    return { level: "act", reasons: atLeast(epss, 0.1) ? [inetReason, "epss_0.10"] : [inetReason] };
  }
  if (criticality === 3 && atLeast(score, 9.0)) return { level: "act", reasons: [] };
  if (atLeast(score, 7.0) || atLeast(epss, 0.1)) {
    return { level: "schedule", reasons: atLeast(epss, 0.1) ? ["epss_0.10"] : [] };
  }
  return { level: "track", reasons: [] };
}

/**
 * Order within a level: KEV items first, by KEV due date, earliest first; then device
 * criticality, high first (untagged last). Callers group by level before sorting.
 */
export function comparePriority(a: PriorityResult, b: PriorityResult): number {
  if (a.kev_due_date !== b.kev_due_date) {
    if (a.kev_due_date === null) return 1;
    if (b.kev_due_date === null) return -1;
    return a.kev_due_date < b.kev_due_date ? -1 : 1;
  }
  return (b.device_criticality ?? 0) - (a.device_criticality ?? 0);
}
