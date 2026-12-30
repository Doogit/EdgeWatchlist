// U6.9 section 3: fixed-in, one line per affected rule with its scope (Q7). A product the page cannot read gets
// no fix line (rule 2) and is named as left out; section 2 explains it and links the advisory.
import type { VendorBlock } from "./affected.tsx";

export function Fix({ blocks }: { blocks: VendorBlock[] }) {
  const readable = blocks.flatMap((b) => b.products.filter((p) => p.unverified === null).map((p) => ({ vendor: b.vendor, p })));
  // What this section leaves out, by name: each unreadable product, or the vendor when its block names no product.
  const missing = blocks.flatMap((b) => (b.products.length ? b.products.filter((p) => p.unverified !== null).map((p) => p.name) : [b.vendorName]));
  return (
    <section data-testid="cve-fix">
      <h2>Fixed version</h2>
      {missing.length > 0 && (
        <p>
          {readable.length > 0 && `No fixed version is shown for ${missing.join(", ")}. `}See "Who is affected".
        </p>
      )}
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
