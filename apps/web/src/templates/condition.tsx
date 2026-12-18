// U6.9 section 5: one line on the conditions from the CVSS vector (P3b `conditionLine`). If the publisher flags
// either container's CVSS as invalid, nothing from either container is shown (Q5). No score or severity (Q10).
import { conditionLine } from "../../../../packages/display/src/condition.ts";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

export const CVSS_NA = "CVSS vector not available";
// Vendor 1.1: any value but absent or false counts, as in the CLI (adapter.ts `flagged`).
const flagged = (v: unknown): boolean => v !== undefined && v !== false;
const vectorOf = (v: unknown): string | null => (isObj(v) && typeof v.vector === "string" ? v.vector : null);

export function conditionText(cve: Obj): string {
  if (flagged(cve.cvss_cna_invalid) || flagged(cve.cvss_adp_invalid)) return CVSS_NA;
  const cna = vectorOf(cve.cvss_cna);
  const adp = vectorOf(cve.cvss_adp);
  // The CISA ADP container is the only ADP container the publisher writes (cvss.ts).
  return conditionLine(cna === null ? null : { vector: cna }, adp === null ? null : { vector: adp, source: "CISA-ADP" });
}

export function Condition({ cve }: { cve: Obj }) {
  return (
    <section data-testid="cve-condition">
      <h2>Conditions</h2>
      <p>{conditionText(cve)}</p>
    </section>
  );
}
