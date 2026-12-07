// Condition line from a CVSS vector (D-69, pivot plan U4.14). Pure: no I/O, no clock, no
// priority or verdict input. Stub: the build stage fills in the bodies.
//
//   conditionBody(vector)       one vector string -> label body, e.g. "network, no login, needs a user action".
//                               Missing or unparseable vector -> "CVSS vector not available".
//   conditionLine(cna, adp)     CNA first, else ADP; full line with source prefix, e.g.
//                               "Per CVSS vector (CNA): network, no login" or "... (CISA-ADP): ...".
//                               Both present and different: most permissive values plus " (sources differ)".

/** A vector with the name of the container it came from (ADP only: e.g. "CISA-ADP"). */
export interface ConditionVector {
  vector: string;
  /** Source name shown in the prefix for an ADP vector, e.g. "CISA-ADP". Ignored for the CNA. */
  source?: string;
}

export function conditionBody(_vector: string | null | undefined): string {
  throw new Error("not implemented");
}

export function conditionLine(
  _cna: ConditionVector | null | undefined,
  _adp: ConditionVector | null | undefined,
): string {
  throw new Error("not implemented");
}
