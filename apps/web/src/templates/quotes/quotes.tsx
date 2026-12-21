// U6.10: the vendor's workaround, solution and configuration texts from the published texts file, quoted verbatim.
// They are fetched free text (rule 5): each item is one React text node with control, bidi and invisible
// characters escaped visibly (escapeVisible, as vendor-text.tsx does), never markup, markdown or a link. Nothing
// reads a version, command or URL out of a quote, and a quote is passed to nothing but this rendering, so it never
// changes a verdict, fix line or priority. A list that is not an array of strings makes the entry unavailable.
import { escapeVisible } from "../escape.ts";
import { AdvisoryLink } from "../links.tsx";

const MAX_ITEMS = 10;
const ITEM_MAX = 4096;
const LINE_MAX = ITEM_MAX * 7; // escapes can lengthen a line
const FIELDS = ["workarounds", "solutions", "configurations"] as const;
type Field = (typeof FIELDS)[number];
type Obj = Record<string, unknown>;

export const NO_WORKAROUND = "The CVE record lists no workaround. Check the vendor advisory.";

export type QuotesInput = { lists: Record<Field, string[]>; truncated: ReadonlySet<Field> };

const isList = (v: unknown): v is string[] => Array.isArray(v) && v.length <= MAX_ITEMS && v.every((s) => typeof s === "string" && s.length <= ITEM_MAX);

/** The three lists and the fields cut short, or null when any list is unreadable (then nothing is shown). */
export function quotesInput(entry: Obj): QuotesInput | null {
  const { workarounds, solutions, configurations } = entry;
  if (!isList(workarounds) || !isList(solutions) || !isList(configurations)) return null;
  const named = entry.truncated_fields;
  const namedOk = Array.isArray(named) && named.every((f) => typeof f === "string");
  const truncated = new Set<Field>(entry.truncated === true ? (namedOk ? FIELDS.filter((f) => named.includes(f)) : FIELDS) : []);
  return { lists: { workarounds, solutions, configurations }, truncated };
}

const shown = (s: string) =>
  s
    .split(/\r\n|\r|\n/)
    .map((l) => escapeVisible(l, LINE_MAX))
    .join("\n");

const LABEL: Record<Field, { heading: string; note: string }> = {
  workarounds: { heading: "Vendor workaround text", note: "mitigates, does not fix" },
  solutions: { heading: "Vendor solution text", note: "the vendor's own words" },
  configurations: { heading: "Vendor configuration text", note: "the verdict assumes this applies to you" },
};

function Block({ field, items, cut, id, cve }: { field: Field; items: string[]; cut: boolean; id: string; cve: Obj | null }) {
  return (
    <section data-testid={`cve-${field}`}>
      <h2>{LABEL[field].heading}</h2>
      <p>({LABEL[field].note})</p>
      {items.map((q, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: items have no identity of their own and never reorder
        <blockquote key={i} style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", overflow: "auto", maxHeight: "20em" }}>
          {shown(q)}
        </blockquote>
      ))}
      {cut && (
        <p>
          This text is truncated. Full advisory: <AdvisoryLink id={id} cve={cve} />
        </p>
      )}
    </section>
  );
}

export function Quotes({ id, cve, input }: { id: string; cve: Obj | null; input: QuotesInput | null }) {
  if (input === null) return null;
  const { lists, truncated } = input;
  return (
    <>
      {lists.workarounds.length > 0 ? (
        <Block field="workarounds" items={lists.workarounds} cut={truncated.has("workarounds")} id={id} cve={cve} />
      ) : (
        <section data-testid="cve-workarounds">
          <h2>Vendor workaround text</h2>
          <p>
            {NO_WORKAROUND} <AdvisoryLink id={id} cve={cve} />
          </p>
        </section>
      )}
      {lists.solutions.length > 0 && <Block field="solutions" items={lists.solutions} cut={truncated.has("solutions")} id={id} cve={cve} />}
      {lists.configurations.length > 0 && <Block field="configurations" items={lists.configurations} cut={truncated.has("configurations")} id={id} cve={cve} />}
    </>
  );
}
