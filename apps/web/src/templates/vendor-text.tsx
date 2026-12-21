// U6.9b section 6: the CNA's own description from the published texts file, labelled "vendor text". It is
// fetched free text (rule 5): one React text node, never markup, markdown or a link. Control, bidi and
// invisible characters are escaped visibly (escapeVisible) line by line, so the line breaks stay and CSS
// `white-space: pre-wrap` shows them. A cut text says so and points to the advisory.
import { AdvisoryLink } from "./links.tsx";
import { escapeVisible } from "./escape.ts";

export const VENDOR_TEXT_NA = "Vendor text not available";
// The schema caps a description at 10,000 characters; escapes can lengthen a line, so each line has room.
const LINE_MAX = 10_000 * 7;

/** The texts table's entry for this ID, or null when there is nothing the page may show. */
export type VendorTextInput = { description: string; truncated: boolean } | null;

const shown = (description: string) =>
  description
    .split(/\r\n|\r|\n/)
    .map((l) => escapeVisible(l, LINE_MAX))
    .join("\n");

export function VendorText({ id, cve, input }: { id: string; cve: Record<string, unknown> | null; input: VendorTextInput }) {
  return (
    <section data-testid="cve-vendor-text">
      <h2>Vendor text</h2>
      {input === null ? (
        <p>{VENDOR_TEXT_NA}</p>
      ) : (
        <>
          <p>The vendor's own words (the CNA's description):</p>
          <p style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{shown(input.description)}</p>
          {input.truncated && (
            <p>
              This text is truncated. Full advisory: <AdvisoryLink id={id} cve={cve} />
            </p>
          )}
        </>
      )}
    </section>
  );
}
