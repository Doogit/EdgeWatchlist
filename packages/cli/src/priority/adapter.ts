// U4.18: maps a published vendor-file item, the published signals file (ARCHITECTURE 4.1) and a
// resolved device's CSV tags to P1's `priority()` (packages/display, ARCHITECTURE 6, D-34). The table
// itself lives only in P1. Rules: priority never changes a verdict or a count; missing or bad
// signals never give a lower level than the table would (D-54); absent is not zero; the files are
// fetched data (rule 5), so they are checked here and nothing in them throws.
import { type CvssMetric, pickContainerCvss } from "../../../display/src/cvss.ts";
import {
  type CveSignals,
  type PriorityDevice,
  type PriorityOptions,
  type PriorityResult,
  priority,
  type SignalsUnavailable,
} from "../../../display/src/priority.ts";
import type { ValidRow } from "../csv.ts";
import { loadLocalFile } from "../local-data.ts";
import type { Store } from "../sync.ts";

/** A resolved device's tags, as U4.4b hands them on (`RowOutcome.row`). */
export type DeviceTags = Partial<Pick<ValidRow, "internetFacing" | "criticality" | "internetFacingInvalid" | "criticalityInvalid">>;

export type MatchVerdict = "affected" | "unverified" | "not_affected" | "not_listed";

type Entry = Record<string, unknown>;

/** The loaded signals file: unusable as a whole, or entries by CVE id ("conflict" for disagreeing duplicates). */
export type SignalsTable = { ok: false } | { ok: true; byId: Map<string, Entry | "conflict"> };

// Any refusal gives the same P1 output ("unknown (signals unavailable)"); the loader's reason
// (stale, hash, schema, missing) has no exact match in P1's status, so one value stands for all.
const UNAVAILABLE: SignalsUnavailable = { status: "missing" };
const NO_SSVC = { exploitation: null, automatable: null, technical_impact: null };
// Fails P1's validSignals, so the CVE takes P1's own `signals_invalid` path (unknown), never a lower level.
const INVALID: CveSignals = { status: "ok", kev: null, epss: Number.NaN, cvss_cna: null, cvss_adp: null, ssvc: NO_SSVC };
const INVALID_METRIC: CvssMetric = { version: "3.1", score: Number.NaN, vector: "", av: null, pr: null };
const SSVC_FIELDS = ["exploitation", "automatable", "technical_impact"] as const;
const CVE_ID =/^CVE-[0-9]{4}-[0-9]{4,}$/;
const METRIC_KEY: Record<string, string> = { "3.1": "cvssV3_1", "3.0": "cvssV3_0", "4.0": "cvssV4_0", "2.0": "cvssV2_0" };

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** JSON with object keys sorted, so the same values in another key order compare equal. */
const canonical = (v: unknown): string =>
  JSON.stringify(v, (_k, x) => (isObj(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : x));

/** True when two entries differ. A compare that cannot finish (nesting too deep) counts as a difference: unknown, never a lower level. */
function differs(a: Entry, b: Entry): boolean {
  try {
    return canonical(a) !== canonical(b);
  } catch {
    return true;
  }
}

/** Reads the synced signals file. Never throws: any refusal or malformed shape makes the whole table unavailable. */
export async function loadSignals(store: Store, now: () => Date): Promise<SignalsTable> {
  const loaded = await loadLocalFile(store, "signals", now);
  if (!loaded.ok) return { ok: false };
  const cves = loaded.data.cves;
  if (!Array.isArray(cves)) return { ok: false };
  const byId = new Map<string, Entry | "conflict">();
  for (const e of cves) {
    // An entry not tied to a CVE could be any held CVE's entry; dropping it could lower that CVE.
    if (!isObj(e) || typeof e.id !== "string" || !CVE_ID.test(e.id)) return { ok: false };
    const seen = byId.get(e.id);
    if (seen === undefined) byId.set(e.id, e);
    else if (seen === "conflict" || differs(seen, e)) byId.set(e.id, "conflict");
  }
  return { ok: true, byId };
}

/** A published `{ score, version, vector }` as P1's metric, with av/pr read from the vector by P1's own parser. */
function toMetric(v: unknown): CvssMetric | null {
  if (v === undefined) return null;
  if (!isObj(v) || typeof v.version !== "string" || !Object.hasOwn(METRIC_KEY, v.version)) return INVALID_METRIC;
  // pickContainerCvss gives score NaN / av null for a bad score or vector, which P1 then rejects.
  return pickContainerCvss([{ [METRIC_KEY[v.version]]: { baseScore: v.score, vectorString: v.vector } }]) ?? INVALID_METRIC;
}

/**
 * Vendor 1.1's cvss_cna_invalid / cvss_adp_invalid: the container has CVSS the publisher could not publish. Any
 * value but absent or false counts (a wrong type is malformed data), so that container's metric is invalid and the
 * CVE takes P1's signals_invalid path, never "no CVSS" or a fallback to the other container.
 */
const flagged = (v: unknown): boolean => v !== undefined && v !== false;

function cveSignals(item: Record<string, unknown>, entry: Entry | undefined): CveSignals {
  const e = entry ?? {};
  // Bad values are passed through unchanged so P1's validSignals rejects them (never clamped).
  // KEV `due_date: null` / `ransomware: null` (schema-allowed) pass through as null: P1 ranks the
  // entry act with reason kev_no_due_date and reads ransomware null as not known (D-34, 2026-12-12).
  // No due date is invented here.
  let kev: CveSignals["kev"] = null;
  if (e.kev !== undefined) {
    // The schema requires date_added (a string); P1 does not read it, so it is checked here.
    kev = (isObj(e.kev) && typeof e.kev.date_added === "string"
      ? { due_date: e.kev.due_date, ransomware: e.kev.ransomware }
      : { due_date: "", ransomware: false }) as CveSignals["kev"];
  }
  // A present EPSS entry needs the schema's three fields (only the score is read; the percentile
  // must be 0 to 1 and the date a string, formats beyond that are not checked); null is P1's word
  // for "absent", so it must not pass.
  let epss: number | null = null;
  if (e.epss !== undefined) {
    const p = e.epss;
    epss =
      isObj(p) && typeof p.score === "number" && typeof p.percentile === "number" && p.percentile >= 0 && p.percentile <= 1 && typeof p.date === "string"
        ? p.score
        : Number.NaN;
  }
  // A wrong-shape SSVC (not an object, or a field that is neither a string nor null) is malformed data:
  // unknown, not "not assessed". An unknown enum string stays "not assessed" in P1 (D-47).
  let ssvc: CveSignals["ssvc"] = NO_SSVC;
  if (e.ssvc !== undefined) {
    const raw = e.ssvc;
    if (!isObj(raw) || SSVC_FIELDS.some((k) => raw[k] !== undefined && raw[k] !== null && typeof raw[k] !== "string")) return INVALID;
    ssvc = raw as unknown as CveSignals["ssvc"];
  }
  return {
    status: "ok",
    kev,
    epss,
    cvss_cna: flagged(item.cvss_cna_invalid) ? INVALID_METRIC : toMetric(item.cvss_cna),
    cvss_adp: flagged(item.cvss_adp_invalid) ? INVALID_METRIC : toMetric(item.cvss_adp),
    ssvc,
  };
}

/** P1's result for one matched item; null for not_affected and not_listed (no priority). */
export function prioritise(
  item: { verdict: MatchVerdict; cve: unknown },
  device: DeviceTags,
  signals: SignalsTable,
  opts?: PriorityOptions,
): PriorityResult | null {
  if (item.verdict === "not_affected" || item.verdict === "not_listed") return null;
  const cve = isObj(item.cve) ? item.cve : {};
  const id = typeof cve.id === "string" ? cve.id : "";

  let s: CveSignals | SignalsUnavailable;
  if (!signals.ok) s = UNAVAILABLE;
  else if (!CVE_ID.test(id)) s = INVALID;
  else {
    const entry = signals.byId.get(id);
    s = entry === "conflict" ? INVALID : cveSignals(cve, entry);
  }

  // csv-spec section 5: each tag stands alone. An invalid tag is dropped (that tag is untagged) and
  // reported; the other tag is kept.
  const p1Device: PriorityDevice = {};
  if (device.internetFacing !== undefined) p1Device.internet_facing = device.internetFacing;
  if (device.criticality !== undefined) p1Device.criticality = device.criticality;
  const result = priority({ cve_id: id, status: item.verdict }, p1Device, s, opts);
  const tagInvalid = device.internetFacingInvalid !== undefined || device.criticalityInvalid !== undefined;
  if (tagInvalid && !result.priority_reasons.includes("device_tag_invalid")) {
    // P1 puts device reasons before the status and would-be reasons; keep that order.
    const r = result.priority_reasons;
    const at = r.findIndex((x) => x === "status_unrecognised" || x.startsWith("would_be_"));
    r.splice(at === -1 ? r.length : at, 0, "device_tag_invalid");
  }
  return result;
}

/** Each item with its priority added; the input items are not changed. */
export function prioritiseAll<T extends { verdict: MatchVerdict; cve: unknown }>(
  items: readonly T[],
  device: DeviceTags,
  signals: SignalsTable,
  opts?: PriorityOptions,
): Array<T & { priority: PriorityResult | null }> {
  return items.map((it) => ({ ...it, priority: prioritise(it, device, signals, opts) }));
}
