// Condition line from a CVSS vector (D-69, pivot plan U4.14). Pure: no I/O, no clock, no
// priority or verdict input. Fetched vectors are untrusted data: anything that does not parse
// gives "CVSS vector not available", never a guess.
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

const NOT_AVAILABLE = "CVSS vector not available";

const AV_TEXT: Record<string, string> = {
  N: "network",
  A: "adjacent network",
  L: "local",
  P: "physical access",
};
const PR_TEXT: Record<string, string> = {
  N: "no login",
  L: "needs any valid account (for example a VPN user)",
  H: "needs an admin account",
};
const ACTION_TEXT = "needs a user action";

// Rank: higher is more permissive (easier for an attacker).
const AV_RANK: Record<string, number> = { N: 3, A: 2, L: 1, P: 0 };
const PR_RANK: Record<string, number> = { N: 2, L: 1, H: 0 };

type Version = "3.1" | "3.0" | "4.0" | "2.0";

// Base metrics and their allowed values per version (FIRST specifications).
const V3_BASE: Record<string, string> = { AV: "NALP", AC: "LH", PR: "NLH", UI: "NR", S: "UC", C: "HLN", I: "HLN", A: "HLN" };
const BASE: Record<Version, Record<string, string>> = {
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

interface Parsed {
  v2: boolean;
  av: string;
  /** null for v2.0, which has no PR metric. */
  pr: string | null;
  action: boolean;
}

function parse(vector: unknown): Parsed | null {
  if (typeof vector !== "string") return null;
  let version: Version = "2.0";
  let rest = vector;
  const m = /^CVSS:(3\.1|3\.0|4\.0)\//.exec(vector);
  if (m) {
    version = m[1] as Version;
    rest = vector.slice(m[0].length);
  }
  const seen = new Map<string, string>();
  for (const part of rest.split("/")) {
    const kv = /^([A-Za-z]+):([A-Za-z]+)$/.exec(part);
    if (!kv || seen.has(kv[1])) return null;
    seen.set(kv[1], kv[2]);
  }
  for (const [key, allowed] of Object.entries(BASE[version])) {
    const v = seen.get(key);
    if (v === undefined || v.length !== 1 || !allowed.includes(v)) return null;
  }
  const v2 = version === "2.0";
  return {
    v2,
    av: seen.get("AV") as string,
    pr: v2 ? null : (seen.get("PR") as string),
    action: !v2 && seen.get("UI") !== "N",
  };
}

function body(p: Parsed): string {
  const parts = [AV_TEXT[p.av]];
  if (p.pr !== null) parts.push(PR_TEXT[p.pr]);
  if (p.action) parts.push(ACTION_TEXT);
  return parts.join(", ");
}

export function conditionBody(vector: string | null | undefined): string {
  const p = parse(vector);
  return p ? body(p) : NOT_AVAILABLE;
}

export function conditionLine(
  cna: ConditionVector | null | undefined,
  adp: ConditionVector | null | undefined,
): string {
  const c = parse(cna?.vector);
  const a = parse(adp?.vector);
  const adpName = adp?.source || "ADP";
  const line = (source: string, p: Parsed, suffix = "") => `Per CVSS vector (${source}): ${body(p)}${suffix}`;

  if (c && a && c.v2 === a.v2) {
    if (c.av === a.av && c.pr === a.pr && c.action === a.action) return line("CNA", c);
    const merged: Parsed = {
      v2: c.v2,
      av: AV_RANK[c.av] >= AV_RANK[a.av] ? c.av : a.av,
      pr: c.pr === null || a.pr === null ? null : PR_RANK[c.pr] >= PR_RANK[a.pr] ? c.pr : a.pr,
      action: c.action && a.action,
    };
    return line(`CNA and ${adpName}`, merged, " (sources differ)");
  }
  // One side missing, unparseable, or exactly one side v2.0: the usable side alone (CNA first).
  if (c && (!a || c.v2 === false)) return line("CNA", c);
  if (a && (!c || a.v2 === false)) return line(adpName, a);
  return NOT_AVAILABLE;
}
