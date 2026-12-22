// U7.3g: the ops check's own series of published states, and what it decides from the clearing moves between them
// (scripts/clearing-moves.ts). Pure: the caller loads the states, runs the diffs and keeps the series in the Actions
// cache. This is an alarm, not a control: whoever can write that cache can rewrite the series.
//
// Sudden drop: the live state against the last accepted one. Slow drop: against the oldest one at most 6 days old. A
// live state is accepted only when its sudden diff passes, so a sudden failure repeats on every run until an ack is
// merged (or the moves are gone). A slow failure also ends when its baseline leaves the window. After a gap or an open
// failure of over 6 days the old baseline is dropped, so the up to 10 unacked moves accepted then are in no later slow
// count. An ack names a baseline and the hash of a move list that a failing run printed and recorded.
import { type ClearingMove, type DiffResult, hashMoves } from "./clearing-moves.ts";

// Panel decision, 2026-12-21: moves between two runs, and over the slow window. More than this fails.
export const MAX_SUDDEN_MOVES = 10;
export const MAX_SLOW_MOVES = 50;
export const SLOW_WINDOW_MS = 6 * 24 * 60 * 60 * 1000;
// A recorded move list is kept this long (ACK_MAX_DAYS in ops-check.ts), or longer while an unexpired ack names it.
export const REPORT_KEEP_MS = 14 * 24 * 60 * 60 * 1000;
const FUTURE_SKEW_MS = 5 * 60 * 1000;

export const CLEARING_RULE = "clearing-moves";
export const BASELINE_RULE = "clearing-moves-baseline";

/** An accepted state. `index_sha256` is the sha256 of the verified index the caller stored for it. */
export interface SeriesEntry {
  at: string;
  index_sha256: string;
}
/** The move list of a failing diff, so that a later ack can name it by hash. */
export interface MoveReport {
  at: string;
  baseline: string;
  hash: string;
  moves: ClearingMove[];
}
export interface Series {
  version: 1;
  started_at: string;
  entries: SeriesEntry[]; // oldest first, never empty
  reports: MoveReport[];
}

/** Ack kind for CLEARING_RULE, checked by validateAcks in ops-check.ts. It has no ceiling: it approves one move list. */
export interface ClearingAck {
  rule: typeof CLEARING_RULE;
  baseline: string;
  moves_hash: string;
  since: string;
  until: string;
  reason: string;
}

export interface Outcome {
  series: Series;
  fails: string[];
  warns: string[];
  notes: string[];
}

const SHA = /^[0-9a-f]{64}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
export const isSha = (x: unknown): x is string => typeof x === "string" && SHA.test(x);
const isMove = (x: unknown): x is ClearingMove =>
  isObj(x) && ["kind", "vendor", "cve", "product"].every((k) => typeof x[k] === "string") && Object.values(x).every((v) => typeof v === "string");

/** The stored series, or why it is broken. The caller then starts a new one; a broken series is never repaired. */
export function parseSeries(text: string, now: Date): Series | string {
  let s: unknown;
  try {
    s = JSON.parse(text);
  } catch {
    return "not JSON";
  }
  const isTime = (x: unknown): x is string => typeof x === "string" && ISO.test(x) && Date.parse(x) <= now.getTime() + FUTURE_SKEW_MS;
  if (!isObj(s) || s.version !== 1) return "not a version 1 series";
  if (!isTime(s.started_at)) return "bad started_at";
  if (!Array.isArray(s.entries) || s.entries.length === 0) return "no entries";
  let last = Date.parse(s.started_at);
  for (const e of s.entries) {
    if (!isObj(e) || !isTime(e.at) || !isSha(e.index_sha256)) return "bad entry";
    if (Date.parse(e.at) < last) return "entries out of order";
    last = Date.parse(e.at);
  }
  if (!Array.isArray(s.reports)) return "no reports list";
  for (const r of s.reports) {
    if (!isObj(r) || !isTime(r.at) || !isSha(r.baseline) || !Array.isArray(r.moves) || !r.moves.every(isMove)) return "bad report";
    if (hashMoves(r.moves) !== r.hash) return "a report does not match its hash";
  }
  return s as unknown as Series;
}

/** A series that starts now: after a cache miss, a missing file or a broken series. */
export function startSeries(indexSha256: string, now: Date): Series {
  const at = now.toISOString();
  return { version: 1, started_at: at, entries: [{ at, index_sha256: indexSha256 }], reports: [] };
}

/** The entries to compare the live state with. When every entry is older than the window, the newest serves for both. */
export function baselines(s: Series, now: Date): { sudden: SeriesEntry; slow: SeriesEntry } {
  const sudden = s.entries[s.entries.length - 1];
  return { sudden, slow: s.entries.find((e) => now.getTime() - Date.parse(e.at) <= SLOW_WINDOW_MS) ?? sudden };
}

/** The non-ackable line while the series is younger than the slow window: a slow drop could still be missed. */
export function baselineProblem(s: Series, now: Date, restarted?: string): string | null {
  const started = Date.parse(s.started_at);
  if (now.getTime() - started >= SLOW_WINDOW_MS) return null;
  const why = restarted === undefined ? "" : `${restarted}, so a new series starts now; `;
  return `${BASELINE_RULE}: ${why}the baseline is under 6 days old, so a slow drop could be missed until ${new Date(started + SLOW_WINDOW_MS).toISOString()}`;
}

const exact = (m: ClearingMove) => JSON.stringify([m.vendor, m.cve, m.product, m.kind, m.train ?? "", m.version ?? "", m.from ?? "", m.to ?? ""]);
// The slow diff starts from another baseline than the ack's, so it can find the same cleared item at another version or
// from another verdict: an acked item is matched without them. A pattern move is one per version, so it keeps its version.
// A safe-version move keeps `to`, the safe version that was approved. An older baseline can show an acked item under
// another kind of move, and an approved safe version can be raised later; either is then counted again, which fails
// loudly and takes a second ack.
// Residual: a verdict move lists only the first version that clears, so more versions of an acked item that clear later
// are not counted in the slow drop while the ack is active. The sudden drop counts them once the acked state is accepted.
const item = (m: ClearingMove) => {
  const approved = m.kind === "pattern-clear" ? m.version : m.kind.startsWith("lowest-clear-") ? m.to : undefined;
  return JSON.stringify([m.vendor, m.cve, m.product, m.kind, m.train ?? "", approved ?? ""]);
};

const movesText = (n: number) => `${n} clearing move${n === 1 ? "" : "s"}`;

/**
 * Decides one run. `slow` is the same result as `sudden` when both baselines are the same entry. The live state joins
 * the series only when the sudden diff passes. `acks` have passed validateAcks.
 */
export function applyRun(s: Series, live: string, results: { sudden: DiffResult; slow: DiffResult }, acks: readonly ClearingAck[], now: Date): Outcome {
  const at = now.toISOString();
  const today = at.slice(0, 10);
  const active = acks.filter((a) => a.since <= today && today <= a.until);
  const base = baselines(s, now);
  const out: Outcome = { series: s, fails: [], warns: [], notes: [] };
  const reports = [...s.reports];
  // The lists an ack can name: those recorded by earlier failing runs, and this run's own.
  const lists = [...s.reports];
  for (const k of ["sudden", "slow"] as const) {
    const r = results[k];
    if (r.ok) lists.push({ at, baseline: base[k].index_sha256, hash: r.hash, moves: r.moves });
  }
  const used = new Set<ClearingAck>();

  const judge = (kind: "sudden" | "slow", max: number): boolean => {
    const r = results[kind];
    const from = base[kind];
    if (!r.ok) {
      out.fails.push(`${CLEARING_RULE}: ${kind} drop not measured: ${r.reason}`);
      return false;
    }
    const key = kind === "sudden" ? exact : item;
    const covered = new Set<string>();
    const by: string[] = [];
    for (const a of active) {
      // Against the last accepted state, an ack holds only for the baseline it names.
      if (kind === "sudden" && a.baseline !== from.index_sha256) continue;
      const list = lists.find((l) => l.baseline === a.baseline && l.hash === a.moves_hash);
      const keys = new Set(list?.moves.map(key));
      if (!r.moves.some((m) => keys.has(key(m)))) continue;
      used.add(a);
      by.push(`until ${a.until}: ${a.reason}`);
      for (const k of keys) covered.add(k);
    }
    const open = r.moves.filter((m) => !covered.has(key(m)));
    const acked = r.moves.length - open.length;
    const vs = `against baseline ${from.index_sha256} of ${from.at}`;
    if (acked > 0) out.warns.push(`${CLEARING_RULE}: ${kind} drop: ${movesText(acked)} acknowledged ${vs} (ACK ${by.join("; ")})`);
    if (open.length <= max) {
      if (open.length > 0) out.notes.push(`${CLEARING_RULE}: ${kind} drop: ${movesText(open.length)} within the limit of ${max} ${vs}`);
      return true;
    }
    out.fails.push(`${CLEARING_RULE}: ${kind} drop: ${movesText(open.length)} over the limit of ${max} ${vs}; move list ${r.hash}`);
    if (!reports.some((x) => x.baseline === from.index_sha256 && x.hash === r.hash)) {
      reports.push({ at, baseline: from.index_sha256, hash: r.hash, moves: r.moves });
    }
    return false;
  };

  const accepted = judge("sudden", MAX_SUDDEN_MOVES);
  judge("slow", MAX_SLOW_MOVES);
  // A diff that was not measured says nothing about an ack.
  const measured = results.sudden.ok && results.slow.ok;
  for (const a of active) {
    if (measured && !used.has(a)) out.notes.push(`${CLEARING_RULE}: the ack of move list ${a.moves_hash} matches no move; remove it, or correct its baseline or hash`);
  }

  // Never before the last entry: a clock that stepped back would leave a series that parseSeries refuses.
  const liveAt = new Date(Math.max(now.getTime(), Date.parse(base.sudden.at))).toISOString();
  const all = accepted ? [...s.entries, { at: liveAt, index_sha256: live }] : s.entries;
  // The newest entry stays whatever its age: it is the sudden baseline while a failure is open.
  const entries = all.filter((e, i) => i === all.length - 1 || now.getTime() - Date.parse(e.at) <= SLOW_WINDOW_MS);
  const named = (r: MoveReport) => acks.some((a) => today <= a.until && a.baseline === r.baseline && a.moves_hash === r.hash);
  out.series = { ...s, entries, reports: reports.filter((r) => now.getTime() - Date.parse(r.at) <= REPORT_KEEP_MS || named(r)) };
  return out;
}
