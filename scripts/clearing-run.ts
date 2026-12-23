// U7.3g: counts published results that turned clear in bulk (clearing-check.ts, docs/ops/clearing-moves.md). A step of
// ops-check.yml in its own process, after the other rules: it parses every live file, and running out of heap cannot be
// caught, so a crash here must not hide their failures. The workflow records a crash as clearing-moves.
//
//   OPS_CLEARING_DIR=<dir> npx tsx scripts/clearing-run.ts   (ops-check.yml)
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { type ClearingLines, runClearingCheck } from "./clearing-check.ts";
import { CLEARING_RULE, type ClearingAck } from "./clearing-series.ts";
import { buildDeps, DATA_PROXY_BASE_URL, type ReportDeps, report, sanitize, validateAcks } from "./ops-check.ts";

const MAX_LOG_LINE = 4000;

export interface ClearingStepDeps extends ReportDeps {
  acks: readonly unknown[];
  check: (acks: readonly ClearingAck[]) => Promise<ClearingLines>;
}

const failed = (why: string): ClearingLines => ({ fails: [`${CLEARING_RULE}: ${why}`], warns: [], notes: [] });

/** A line of the check's own log: sanitised, and marked when it is cut, because a cut move is not valid JSON. */
export function logLine(line: string): string {
  const s = sanitize(line, Number.POSITIVE_INFINITY);
  return s.length > MAX_LOG_LINE ? `${s.slice(0, MAX_LOG_LINE)} (cut)` : s;
}

export async function runClearingStep(d: ClearingStepDeps): Promise<number> {
  const invalid = validateAcks(d.acks);
  const acks = invalid.length ? [] : d.acks.filter((a): a is ClearingAck => (a as ClearingAck).rule === CLEARING_RULE);
  let out: ClearingLines;
  try {
    out = await d.check(acks);
  } catch (e) {
    out = failed(`the check stopped: ${e instanceof Error ? e.message : String(e)}`);
  }
  // The ops check fails on the invalid list; this line only gives the reason for a failure that an ack should cover.
  const notes = invalid.length ? [`${CLEARING_RULE}: ACKS is not valid, so no ack was applied: ${invalid.join("; ")}`, ...out.notes] : out.notes;
  const lines = (level: string, ls: string[]) => ls.map((l) => `${level} ${sanitize(l, 600)}`);
  return report(d, lines("FAIL", out.fails), lines("WARN", out.warns), [], lines("NOTE", notes), [], CLEARING_RULE);
}

/** The ops check's own wiring (ACKS, catalog files, summary and failing-rules sinks) around the clearing check. */
export function buildClearingDeps(env: Record<string, string | undefined>, vendorsDir?: string, runCheck = runClearingCheck): ClearingStepDeps {
  const { log, summary, failRules, acks = [], vendors = [], vendorsError } = buildDeps(env, vendorsDir);
  const dir = env.OPS_CLEARING_DIR;
  const check = async (given: readonly ClearingAck[]): Promise<ClearingLines> => {
    if (!dir) return failed("OPS_CLEARING_DIR is not set, so no move was counted");
    // Without every version_examples list the diff would test fewer versions and could miss a move.
    if (vendorsError !== undefined) return failed(`the catalog could not be read, so no move was counted: ${vendorsError}`);
    return runCheck({ dir, baseUrl: DATA_PROXY_BASE_URL, fetch: (u, i) => fetch(u, i), now: () => new Date(), log: (l) => log(logLine(l)), vendors }, given);
  };
  return { log, acks, check, ...(summary ? { summary } : {}), ...(failRules ? { failRules } : {}) };
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  runClearingStep(buildClearingDeps(process.env)).then(
    (code) => process.exit(code),
    () => process.exit(1),
  );
}
