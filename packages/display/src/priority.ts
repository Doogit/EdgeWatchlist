// The adopted priority table (D-34, ARCHITECTURE section 6) as a pure function.
// It never decides or changes a verdict; it only ranks items the matcher already judged.
// Pure: no file, network or clock.
import { type ChosenCvss, type CvssMetric, chooseCvss, isValidCvssMetric } from "./cvss.ts";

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
  /** KEV `dueDate`, ISO date (YYYY-MM-DD); null = no due date given (still KEV, reason kev_no_due_date). */
  due_date: string | null;
  /** KEV `knownRansomwareCampaignUse` is "Known"; null = not given, read as not known ransomware. */
  ransomware: boolean | null;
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

/** `check` for unverified items; `unknown` when signals are unavailable. Never "urgent" (that is a badge, see `urgent`). */
export type PriorityLevel = TableLevel | "check" | "unknown";

/** Inputs that fired (ARCHITECTURE section 6), plus `would_be_<level>` for an unverified item. */
export type PriorityReason =
  | "kev"
  /** In KEV with no due date; shown as "no due date". The level is the same as with a date. */
  | "kev_no_due_date"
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
  | "would_be_track"
  /** The signals file is missing, stale or failed its hash check. */
  | "signals_unavailable"
  /** This CVE's signals entry is malformed (bad number, vector, KEV entry or date). */
  | "signals_invalid"
  /** The item's status is not exactly "affected" or "unverified"; ranked as unverified (D-47). */
  | "status_unrecognised"
  /** The device's criticality tag is not 1, 2 or 3; the device is ranked as untagged. */
  | "device_tag_invalid";

export interface PriorityResult {
  cve_id: string;
  level: PriorityLevel;
  /** Text shown for the level: the level itself, or "unknown (signals unavailable)" or "unknown (signals invalid)". */
  label: string;
  /** For `check`, the level the table would have given; otherwise null. */
  would_be: TableLevel | null;
  priority_reasons: PriorityReason[];
  /** Row 1 badge (internet-facing, Automatable = yes or Technical Impact = total). Not a level. */
  urgent: boolean;
  /** "not assessed" when any SSVC field is missing; otherwise null. */
  ssvc_note: "not assessed" | null;
  /** KEV due date for sorting and display; null if not in KEV, if KEV gives no due date (reason kev_no_due_date), or if the signals are missing, stale or invalid. */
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
  const row4Cvss = opts?.row4Cvss ?? ROW4_CVSS_DEFAULT;
  if (typeof row4Cvss !== "number" || !Number.isFinite(row4Cvss) || row4Cvss < 0 || row4Cvss > 10) {
    throw new RangeError("row4Cvss must be a number from 0 to 10");
  }
  // Only exactly "affected" is ranked as affected; anything else is unverified (D-47).
  const unverified = item.status !== "affected";
  const statusReasons: PriorityReason[] =
    unverified && item.status !== "unverified" ? ["status_unrecognised"] : [];
  // An invalid criticality ranks the whole device as untagged (internet-facing assumed, no
  // criticality), which is never lower than any valid tagging. A non-boolean internet_facing
  // is untagged.
  const crit: unknown = device.criticality;
  const critValid = crit === undefined || crit === 1 || crit === 2 || crit === 3;
  const device_criticality = critValid ? (device.criticality ?? null) : null;
  const tagged = critValid && typeof device.internet_facing === "boolean";
  const deviceReasons: PriorityReason[] = critValid ? [] : ["device_tag_invalid"];
  if (signals.status !== "ok") return noTable(unverified, item, "signals_unavailable", statusReasons, device_criticality);
  // Signals come from a fetched file (rule 5): a malformed entry is unknown, never a lower level.
  if (!validSignals(signals)) return noTable(unverified, item, "signals_invalid", statusReasons, device_criticality);

  const cvss = chooseCvss(signals.cvss_cna, signals.cvss_adp);
  const score = cvss?.score ?? null;
  const { kev, epss } = signals;
  const ssvc = readSsvc(signals.ssvc);
  const inet = !tagged || device.internet_facing === true;
  const inetReason: PriorityReason = tagged ? "internet_facing" : "internet_facing_assumed";
  const automatable = ssvc.automatable === "yes";
  const totalImpact = ssvc.technical_impact === "total";

  // The adopted table (D-34). A missing SSVC field is null and never matches.
  let result: RowResult;
  if (kev || ssvc.exploitation === "active") {
    const reasons: PriorityReason[] = [];
    if (kev) reasons.push("kev");
    if (kev && kev.due_date === null) reasons.push("kev_no_due_date");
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
  // An untagged device is always shown as assumed internet-facing, whether or not a row used it.
  if (!tagged && !result.reasons.includes("internet_facing_assumed")) {
    result.reasons.push("internet_facing_assumed");
  }
  result.reasons.push(...deviceReasons, ...statusReasons);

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
    kev_ransomware: kev?.ransomware === true,
    cvss,
    device_criticality,
  };
}

/** No table run: `unknown` (or `check` with no would-be level for an unverified item). */
function noTable(
  unverified: boolean,
  item: PriorityItem,
  reason: "signals_unavailable" | "signals_invalid",
  statusReasons: PriorityReason[],
  device_criticality: 1 | 2 | 3 | null,
): PriorityResult {
  return {
    cve_id: item.cve_id,
    level: unverified ? "check" : "unknown",
    label: unverified ? "check" : reason === "signals_invalid" ? "unknown (signals invalid)" : "unknown (signals unavailable)",
    would_be: null,
    priority_reasons: [reason, ...statusReasons],
    urgent: false,
    ssvc_note: null,
    kev_due_date: null,
    kev_ransomware: false,
    cvss: null,
    device_criticality,
  };
}

const ISO_DATE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;
// The shape check passes 2026-02-31, so also require a real calendar date (as eol.ts does).
const isIsoDate = (v: unknown): v is string => {
  if (typeof v !== "string" || !ISO_DATE.test(v)) return false;
  const y = Number(v.slice(0, 4));
  const m = Number(v.slice(5, 7));
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return Number(v.slice(8)) <= (days[m - 1] as number);
};
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** KEV is null or a well-formed entry (due date ISO or null, ransomware boolean or null); EPSS is null or 0 to 1; each CVSS metric is null or valid. */
function validSignals(s: CveSignals): boolean {
  const kev: unknown = s.kev;
  if (
    kev !== null &&
    !(isObj(kev) && (kev.due_date === null || isIsoDate(kev.due_date)) && (kev.ransomware === null || typeof kev.ransomware === "boolean"))
  ) {
    return false;
  }
  const epss: unknown = s.epss;
  if (epss !== null && !(typeof epss === "number" && Number.isFinite(epss) && epss >= 0 && epss <= 1)) return false;
  return [s.cvss_cna, s.cvss_adp].every((m) => m === null || isValidCvssMetric(m));
}

function oneOf<T extends string>(v: unknown, allowed: readonly T[]): T | null {
  return typeof v === "string" && (allowed as readonly string[]).includes(v) ? (v as T) : null;
}

/** Any SSVC value outside the enum (or a missing object) counts as missing, i.e. not assessed. */
function readSsvc(v: unknown): SsvcSignal {
  const o = isObj(v) ? v : {};
  return {
    exploitation: oneOf(o.exploitation, ["none", "poc", "active"] as const),
    automatable: oneOf(o.automatable, ["yes", "no"] as const),
    technical_impact: oneOf(o.technical_impact, ["partial", "total"] as const),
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
 * Order within a level: KEV items first, by KEV due date, earliest first, then KEV items with
 * no due date; then device criticality, high first (untagged last). Callers group by level
 * before sorting. Throws RangeError on a KEV due date that is not YYYY-MM-DD (priority() never emits one).
 */
export function comparePriority(a: PriorityResult, b: PriorityResult): number {
  for (const d of [a.kev_due_date, b.kev_due_date]) {
    if (d !== null && !isIsoDate(d)) throw new RangeError("invalid KEV due date");
  }
  if (a.kev_due_date !== b.kev_due_date) {
    if (a.kev_due_date === null) return 1;
    if (b.kev_due_date === null) return -1;
    return a.kev_due_date < b.kev_due_date ? -1 : 1;
  }
  const noDue = (r: PriorityResult) => (r.priority_reasons.includes("kev_no_due_date") ? 0 : 1);
  if (noDue(a) !== noDue(b)) return noDue(a) - noDue(b);
  return (b.device_criticality ?? 0) - (a.device_criticality ?? 0);
}
