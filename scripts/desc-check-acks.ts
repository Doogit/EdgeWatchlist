// U2.16 step 2 desc-check: the ack list and the output lines (ported unchanged from the #245 build). Pure.
//
// - validateDescAcks(acks): problems with the ack list, [] when valid.
// - pairLine, resultLines, countTable: output lines. Every printed field goes through ops-check's sanitize; no
//   description, `affected` text or ack note is ever printed; a non-numeric point prints as `non-numeric`, a date that
//   is not ISO-8601 as `invalid-date`.
// - Caller's contract: cve, vendor and product must already match CVE_ID and SLUG; `S()` strips only controls and spaces.
import { ACK_REASONS, CVE_ID, type DescAck, INVALID_DATE, ISO_INSTANT, isObj, type PairResult, SLUG } from "./desc-check-eval.ts";
import { sanitize } from "./ops-check.ts";

export const ACK_MAX_NOTE = 200;
// Triaged flags (spec "First run and the initial ack list"): each checked by hand against NVD API 2.0, 2026-12-17
// (CVE-2022-29059 fortiweb on 2026-12-19, when the fortiweb pattern was added).
// Data errors and unclear pairs are override rows in a vendor file's `unverified_overrides`, never acks.
export const DESC_ACKS: readonly DescAck[] = [
  { cve: "CVE-2022-29059", product: "fortiweb", reason: "wider wording", cna_date: "2025-03-14T15:45:33.731Z", note: "NVD [6.2.3,<=6.2.7]; 6.2.0 not listed; data agrees (6.x is outside the fortiweb pattern)" },
  { cve: "CVE-2023-39300", product: "qts", reason: "parser noise", cna_date: "2024-09-06T16:27:04.275Z", note: "4.2.0/4.3.0 are implied train starts; NVD lists only 4.3.3/4.3.4/4.3.6/4.2.6 builds; data agrees" },
  { cve: "CVE-2023-44253", product: "fortianalyzer", reason: "description typo", cna_date: "2024-03-11T21:46:18.584Z", note: "NVD [7.2.0,<=7.2.3] 7.4.0 7.4.1; 7.2.4 not listed; data agrees" },
  { cve: "CVE-2023-44253", product: "fortimanager", reason: "description typo", cna_date: "2024-03-11T21:46:18.584Z", note: "NVD [7.2.0,<=7.2.3] 7.4.0 7.4.1; 7.2.4 not listed; data agrees" },
  { cve: "CVE-2023-44254", product: "fortianalyzer", reason: "description typo", cna_date: "2024-09-10T14:37:45.294Z", note: "NVD [6.2.0,<7.2.5] 7.4.0; 7.4.1 not listed; data agrees" },
  { cve: "CVE-2023-44254", product: "fortimanager", reason: "description typo", cna_date: "2024-09-10T14:37:45.294Z", note: "NVD [6.2.0,<7.2.5] 7.4.0; 7.4.1 not listed; data agrees" },
  { cve: "CVE-2024-32123", product: "fortianalyzer", reason: "wider wording", cna_date: "2025-03-11T14:54:38.345Z", note: "NVD fortianalyzer [6.2.0,<7.2.6] [7.4.0,<7.4.4]; trains below 6.2 are FortiManager only; data agrees" },
  { cve: "CVE-2024-33503", product: "fortimanager-cloud", reason: "wider wording", cna_date: "2026-07-08T12:59:10.104Z", note: "NVD [7.0.1,<7.2.7] [7.4.1,<7.4.4]; 7.0.0 not listed; data agrees" },
  { cve: "CVE-2024-35276", product: "fortianalyzer-cloud", reason: "wider wording", cna_date: "2026-07-08T12:53:13.789Z", note: "NVD [6.4.1,<7.0.12]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-35276", product: "fortimanager-cloud", reason: "wider wording", cna_date: "2026-07-08T12:53:13.789Z", note: "NVD [6.4.1,<7.0.12]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-35278", product: "fortiportal", reason: "description typo", cna_date: "2025-01-14T14:09:45.115Z", note: "NVD [7.0.0,<7.0.9] [7.2.0,<7.2.5]; 7.2.8 not listed; data agrees" },
  { cve: "CVE-2024-36505", product: "fortios", reason: "wider wording", cna_date: "2024-08-13T15:51:56.981Z", note: "NVD [6.4.13,<=6.4.15]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-40584", product: "fortianalyzer", reason: "parser noise", cna_date: "2025-02-11T16:09:07.423Z", note: "FortiAnalyzer BigData 7.2.x range read as FortiAnalyzer; NVD [6.2.2,<7.2.6]; data agrees" },
  { cve: "CVE-2024-46667", product: "fortisiem", reason: "wider wording", cna_date: "2025-01-14T14:09:58.844Z", note: "NVD 6.x ranges start at 6.1.0; no 6.0 train; data agrees" },
  { cve: "CVE-2024-47570", product: "fortios", reason: "wider wording", cna_date: "2026-01-14T09:18:59.532Z", note: "NVD [7.0.4,<=7.0.17]; 7.0.0 not listed; data agrees" },
  { cve: "CVE-2024-48889", product: "fortimanager", reason: "wider wording", cna_date: "2024-12-18T12:44:38.675Z", note: "NVD [6.4.10,<6.4.15] [7.0.5,<7.0.13] [7.2.3,<7.2.8]; train starts not listed; data agrees" },
  { cve: "CVE-2024-50571", product: "fortianalyzer-cloud", reason: "wider wording", cna_date: "2026-10-22T13:48:37.213Z", note: "NVD [6.4.1,<7.0.14]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-50571", product: "fortimanager-cloud", reason: "wider wording", cna_date: "2026-10-22T13:48:37.213Z", note: "NVD [6.4.1,<7.0.14]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2024-52965", product: "fortios", reason: "wider wording", cna_date: "2025-07-08T14:41:38.347Z", note: "NVD [7.0.1,<7.0.17]; 7.0.0 not listed; data agrees" },
  { cve: "CVE-2025-48418", product: "fortianalyzer-cloud", reason: "wider wording", cna_date: "2026-03-10T16:44:17.571Z", note: "NVD [6.4.1,<7.0.15]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2025-48418", product: "fortimanager-cloud", reason: "wider wording", cna_date: "2026-03-10T16:44:17.571Z", note: "NVD [6.4.1,<7.0.15]; 6.4.0 not listed; data agrees" },
  { cve: "CVE-2025-54973", product: "fortianalyzer", reason: "wider wording", cna_date: "2026-01-14T09:17:50.150Z", note: "NVD [7.0.9,<7.0.14]; 7.0.0 not listed; data agrees" },
];

// ---------- acks ----------
const ACK_KEYS = new Set(["cve", "product", "reason", "cna_date", "note"]);
// The record's own date form (ISO, exactly 3 fractional digits, `Z`): an ack is matched against it as raw text.
const ACK_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
export function validateDescAcks(acks: readonly unknown[]): string[] {
  const problems: string[] = [];
  const seen = new Set<string>();
  acks.forEach((a, i) => {
    const name = `ack ${i}`;
    if (!isObj(a)) {
      problems.push(`${name} is not an object`);
      return;
    }
    for (const k of Object.keys(a)) if (!ACK_KEYS.has(k)) problems.push(`${name}: unknown field`);
    if (typeof a.cve !== "string" || !CVE_ID.test(a.cve)) problems.push(`${name}: bad cve`);
    if (typeof a.product !== "string" || !SLUG.test(a.product)) problems.push(`${name}: bad product`);
    if (typeof a.reason !== "string" || !(ACK_REASONS as readonly string[]).includes(a.reason)) problems.push(`${name}: bad reason`);
    if (typeof a.cna_date !== "string" || !ACK_DATE.test(a.cna_date) || !Number.isFinite(Date.parse(a.cna_date))) {
      problems.push(`${name}: bad cna_date`);
    }
    if (
      typeof a.note !== "string" ||
      a.note.trim() === "" ||
      a.note.length > ACK_MAX_NOTE ||
      // biome-ignore lint/suspicious/noControlCharactersInRegex: a note is one line with no control characters
      /[\u0000-\u001f\u007f-\u009f]/.test(a.note) ||
      /\p{Zl}|\p{Zp}/u.test(a.note)
    ) {
      problems.push(`${name}: bad note`);
    }
    if (typeof a.cve === "string" && typeof a.product === "string") {
      const key = `${a.cve} ${a.product}`;
      if (seen.has(key)) problems.push(`${name}: duplicate (cve, product)`);
      seen.add(key);
    }
  });
  return problems;
}

// ---------- output ----------
const S = (s: string | null | undefined): string => (s == null || s === "" ? "-" : sanitize(s).replace(/ /g, "_"));
// A fetched date prints only in an ISO-8601 timestamp shape, else as INVALID_DATE.
const D = (s: string | null | undefined): string => (s == null || s === "" ? "-" : ISO_INSTANT.test(s) ? S(s) : INVALID_DATE);
const resultLabel = (r: PairResult): string => (r.result === "not_covered" ? `not_covered:${r.reason}` : r.result);
export function pairLine(r: PairResult): string {
  // A point can carry letters from the description ("7.2.0-some-words"): only all-numeric points are printed.
  const pts = r.points.length ? r.points.map((p) => (/^\d+(?:\.\d+)*$/.test(p) ? p : "non-numeric")).join(",") : "-";
  return (
    `${resultLabel(r)} ${S(r.cve)} ${S(r.vendor)}/${S(r.product)} ${pts} src=cvelistV5@${D(r.cnaDate)} published@${D(r.publishedUpdatedAt)}` +
    (r.truncated ? " truncated" : "")
  );
}
// Each pair's line, an `ack void` line after a pair whose ack's date differs, then an `ack unused` line per ack no pair used.
export function resultLines(results: readonly PairResult[], acks: readonly DescAck[]): { lines: string[]; void: number; unused: number } {
  const out = { lines: [] as string[], void: 0, unused: 0 };
  for (const r of results) {
    out.lines.push(pairLine(r));
    if (r.ack === "void") {
      out.void++;
      out.lines.push(`ack void (record changed) ${S(r.cve)} ${S(r.vendor)}/${S(r.product)} src=cvelistV5@${D(r.cnaDate)}`);
    }
  }
  for (const a of acks) {
    if (!results.some((r) => r.cve === a.cve && r.product === a.product && r.ack !== undefined)) {
      out.unused++;
      out.lines.push(`ack unused ${S(a.cve)} ${S(a.product)} (${sanitize(a.reason)})`);
    }
  }
  return out;
}
// The step summary's table: per vendor, the count of each result and not_covered reason.
export function countTable(results: readonly PairResult[]): string[] {
  const cols = [
    "flag",
    "override",
    "acked",
    "clean",
    "not_covered:no_parser",
    "not_covered:no_version_in_description",
    "not_covered:mapping",
    "not_covered:data_unparsed",
    "not_covered:fetch",
    "not_covered:truncated",
  ];
  const lines = [`| vendor | ${cols.join(" | ")} |`, `|${" --- |".repeat(cols.length + 1)}`];
  for (const v of [...new Set(results.map((r) => r.vendor))].sort()) {
    const counts = cols.map((c) => results.filter((r) => r.vendor === v && resultLabel(r) === c).length);
    lines.push(`| ${S(v)} | ${counts.join(" | ")} |`);
  }
  return lines;
}
