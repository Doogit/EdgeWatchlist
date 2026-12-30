// U6.9 section 3: fixed-in, one line per affected rule with its scope (Q7). A product the page cannot read gets
// no fix line (rule 2); the advisory link stays in section 7.
import type { VendorBlock } from "./affected.tsx";

export function Fix({ blocks }: { blocks: VendorBlock[] }) {
  const readable = blocks.flatMap((b) => b.products.filter((p) => p.unverified === null).map((p) => ({ vendor: b.vendor, p })));
  return (
    <section data-testid="cve-fix">
      <h2>Fixed version</h2>
      {readable.length === 0 && <p>See the advisory links under Who is affected.</p>}
      {readable.map(({ vendor, p }) => (
        <div key={vendor + "\0" + p.slug} className="cve-product-card">
          <h3>{p.name}</h3>
          <ul>
            {p.fixes.map((line, n) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: one line per rule, in published order
              <li key={n}>{line}</li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}
