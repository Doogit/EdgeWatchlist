// U6.9b section 6: the CNA's own description from the published texts file, labelled "vendor text". It is
// fetched free text (rule 5): one React text node, never markup, markdown or a link. Control, bidi and
// invisible characters are escaped visibly line by line (escapeBlock), so the line breaks stay and CSS
// `white-space: pre-wrap` shows them; a tab is 4 spaces. A cut text says so and points to the advisory.
import { AdvisoryLink } from "./links.tsx";
import { escapeBlock } from "./escape.ts";

export const VENDOR_TEXT_NA = "Vendor text not available";
// The schema caps a description at 10,000 characters; escapes can lengthen a line, so each line has room.
const LINE_MAX = 10_000 * 7;

/** The texts table's entry for this ID, or null when there is nothing the page may show. */
export type VendorTextInput = { description: string; truncated: boolean } | null;

export function VendorText({ id, cve, input }: { id: string; cve: Record<string, unknown> | null; input: VendorTextInput }) {
  return (
    <section data-testid="cve-vendor-text">
      <h2>Vendor text</h2>
      {input === null ? (
        <p>{VENDOR_TEXT_NA}</p>
      ) : (
        <>
          <p>The vendor's own words (the CNA's description):</p>
          <p className="vendor-text-body" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
            {escapeBlock(input.description, LINE_MAX)}
          </p>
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
