// U6.9 section 4: KEV, EPSS and SSVC from the published signals file, read as the CLI reads it (Q4). A missing
// entry for a CVE the vendor files hold reads as empty, with a KEV negative dated by the index; an unreadable
// table, a conflicting or malformed entry, or a CVE with no entries shows "Signals not available" and never
// "not in KEV". No level is computed from them here.
import { escapeVisible, ROUTE_MAX } from "./escape.ts";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

export const SIGNALS_NA = "Signals not available";
const SSVC_FIELDS = [
  ["exploitation", "exploitation"],
  ["automatable", "automatable"],
  ["technical_impact", "technical impact"],
] as const;

/** An entry, no entry (read as empty, as the CLI does), or nothing the page may show. */
export type SignalsInput = { state: "entry"; entry: Obj } | { state: "none" } | { state: "unavailable" };

const text = (v: string) => escapeVisible(v, ROUTE_MAX);

/** The entry in words, or null when a present field is not in the schema's form (signals.1.0.schema.json). */
function lines(e: Obj, dataDate: string): string[] | null {
  const out: string[] = [];
  if (e.kev !== undefined) {
    const k = e.kev;
    if (!isObj(k) || typeof k.date_added !== "string" || (k.due_date !== null && typeof k.due_date !== "string")) return null;
    if (k.ransomware !== true && k.ransomware !== false && k.ransomware !== null) return null;
    const due = typeof k.due_date === "string" ? `due ${text(k.due_date)}` : "no due date given";
    const rw = k.ransomware === true ? "known to be used in ransomware campaigns" : k.ransomware === false ? "ransomware use not known" : "ransomware use not stated";
    out.push(`In CISA KEV: added ${text(k.date_added)}, ${due}; ${rw}.`);
  } else out.push(`Not in CISA KEV in the data of ${text(dataDate)}.`);
  if (e.epss !== undefined) {
    const p = e.epss;
    if (!isObj(p) || typeof p.score !== "number" || typeof p.percentile !== "number" || typeof p.date !== "string") return null;
    if (!(p.score >= 0 && p.score <= 1 && p.percentile >= 0 && p.percentile <= 1)) return null;
    out.push(`EPSS: score ${p.score}, percentile ${p.percentile}, on ${text(p.date)}.`);
  } else out.push("EPSS: no score in the data.");
  if (e.ssvc !== undefined) {
    const s = e.ssvc;
    if (!isObj(s) || SSVC_FIELDS.some(([k]) => s[k] !== undefined && s[k] !== null && typeof s[k] !== "string")) return null;
    const value = (k: string) => (typeof s[k] === "string" ? text(s[k] as string) : null);
    out.push(
      SSVC_FIELDS.every(([k]) => value(k) === null) ? "SSVC: not assessed" : `SSVC: ${SSVC_FIELDS.map(([k, label]) => `${label} ${value(k) ?? "not assessed"}`).join(", ")}`,
    );
  } else out.push("SSVC: not assessed");
  return out;
}

/** `dataDate` is the index's last ingest time: the signals file has no date of its own for its KEV copy. */
export function Signals({ input, dataDate }: { input: SignalsInput; dataDate: string }) {
  const shown = input.state === "entry" ? lines(input.entry, dataDate) : input.state === "none" ? lines({}, dataDate) : null;
  return (
    <section data-testid="cve-signals">
      <h2>Signals</h2>
      {shown ? (
        <div className="signals-grid">
          {shown.map((l) => (
            <p key={l} className={l.startsWith("In CISA KEV:") ? "signal-card signal-card-kev" : "signal-card"}>
              {l}
            </p>
          ))}
        </div>
      ) : (
        <p className="muted">{SIGNALS_NA}</p>
      )}
    </section>
  );
}
