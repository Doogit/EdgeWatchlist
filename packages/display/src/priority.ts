// The adopted priority table (D-34, ARCHITECTURE section 6) as a pure function.
// It never decides or changes a verdict; it only ranks items the matcher already judged.
// Pure: no file, network or clock.
import type { ChosenCvss, CvssMetric } from "./cvss.ts";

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

/** Evaluates the table top to bottom; first match wins. */
export function priority(
  _item: PriorityItem,
  _device: PriorityDevice,
  _signals: PrioritySignals,
  _opts?: PriorityOptions,
): PriorityResult {
  throw new Error("not implemented");
}

/** Order within a level: KEV due date, earliest first; then device criticality, high first. */
export function comparePriority(_a: PriorityResult, _b: PriorityResult): number {
  throw new Error("not implemented");
}
