// U6.9 section 3: fixed-in, one line per affected rule with its scope (Q7). A product the page cannot read gets
// no fix line (rule 2); the advisory link stays in section 7.
import type { VendorBlock } from "./affected.tsx";
import { UNVERIFIED } from "./affected.tsx";
import { fixLines } from "./rules.ts";

export function Fix({ blocks }: { blocks: VendorBlock[] }) {
  return (
    <section data-testid="cve-fix">
      <h2>Fixed in</h2>
      {blocks.every((b) => b.products.length === 0) && <p>{UNVERIFIED}, so no fixed version is shown.</p>}
      {blocks.flatMap((b) =>
        b.products.map((p) => (
          <div key={`${b.vendor}\0${p.slug}`}>
            <p>
              <strong>{p.name}</strong>
            </p>
            {p.unverified !== null ? (
              <p>{UNVERIFIED}, so no fixed version is shown.</p>
            ) : (
              <ul>
                {fixLines(p.entries, p.pattern).map((l, n) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: one line per rule, in published order
                  <li key={n}>{l}</li>
                ))}
              </ul>
            )}
          </div>
        )),
      )}
    </section>
  );
}
