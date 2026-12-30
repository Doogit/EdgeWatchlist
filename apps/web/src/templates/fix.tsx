// U6.9 section 3: fixed-in, one line per affected rule with its scope (Q7). A product the page cannot read gets
// no fix line (rule 2); the advisory link stays in section 7.
import type { VendorBlock } from "./affected.tsx";
import { UNVERIFIED } from "./affected.tsx";

export function Fix({ blocks }: { blocks: VendorBlock[] }) {
  return (
    <section data-testid="cve-fix">
      <h2>Fixed version</h2>
      {blocks.flatMap((b) =>
        // A vendor block with no product entries (only unmatched product strings) gets its own line.
        b.products.length === 0 ? (
          <div key={`${b.vendor}\0`} className="cve-product-card">
            <h3>{b.vendorName}</h3>
            <p data-warning="missingFix">{UNVERIFIED}, so no fixed version is shown.</p>
          </div>
        ) : (
          b.products.map((p) => (
            <div key={`${b.vendor}\0${p.slug}`} className="cve-product-card">
              <h3>{p.name}</h3>
            {p.unverified !== null ? (
              <p data-warning="missingFix">{UNVERIFIED}, so no fixed version is shown.</p>
            ) : (
              <ul>
                {p.fixes.map((l, n) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: one line per rule, in published order
                  <li key={n}>{l}</li>
                ))}
              </ul>
            )}
          </div>
          ))
        ),
      )}
    </section>
  );
}
