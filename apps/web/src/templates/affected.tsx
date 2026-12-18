// U6.9 section 2: who is affected, by the published rules, with the end-of-life state of the trains the rules
// name (Q3, D-67). No verdict: these are the rules in words. A product the page cannot read shows the unverified
// line and the advisory link instead of its rules (rule 2).
import { deviceEol } from "../../../../packages/cli/src/eol.ts";
import type { NormalizedEntry } from "../../../../packages/matcher/src/types.ts";
import { escapeVisible, ROUTE_MAX } from "./escape.ts";
import { AdvisoryLink } from "./links.tsx";
import { namedVersions, ruleSentence } from "./rules.ts";

type Obj = Record<string, unknown>;

export const UNVERIFIED = "We could not decide which versions this affects";
export const Q3_NOTE =
  "End-of-life state is shown only for the trains named in these rules. A range can also cover trains between its bounds; those may be affected too.";
export const UNLISTED_NOTE = "This vendor's data has a product we have not matched, so this CVE may also affect it.";
export const unmatchedLine = (productRaw: string) => `The record names a product we have not matched to our catalog: ${escapeVisible(productRaw, ROUTE_MAX)}.`;

/** One catalog product the record names, with its published entries. */
export type ProductBlock = {
  slug: string;
  name: string;
  entries: NormalizedEntry[];
  pattern: string | null;
  /** Why the page cannot read this product's rules; null when it can. */
  unverified: string | null;
  /** The fix lines, worked out once with the blocks (fixLines); empty when the product is unverified. */
  fixes: string[];
};

/** One vendor body's part of the record. */
export type VendorBlock = { vendor: string; vendorName: string; products: ProductBlock[]; unmatched: string[]; unlisted: boolean };

export function Unverified({ id, cve }: { id: string; cve: Obj | null }) {
  return (
    <p>
      {UNVERIFIED}. Check the advisory: <AdvisoryLink id={id} cve={cve} />
    </p>
  );
}

function Eol({ catalog, vendor, product }: { catalog: unknown; vendor: string; product: ProductBlock }) {
  const today = new Date().toISOString().slice(0, 10);
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const v of namedVersions(product.entries)) {
    const eol = deviceEol(catalog, vendor, product.slug, v, today, 0);
    if (eol.train === null || seen.has(eol.train)) continue;
    seen.add(eol.train);
    lines.push(`Train ${escapeVisible(eol.train, ROUTE_MAX)}: ${eol.label}`);
  }
  return (
    <>
      {lines.length > 0 && (
        <ul>
          {lines.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
      <p>{Q3_NOTE}</p>
    </>
  );
}

function Product({ id, cve, catalog, vendor, product }: { id: string; cve: Obj; catalog: unknown; vendor: string; product: ProductBlock }) {
  return (
    <div>
      <p>
        <strong>{product.name}</strong>
      </p>
      {product.unverified !== null ? (
        <Unverified id={id} cve={cve} />
      ) : (
        <>
          <ul>
            {product.entries.flatMap((e, n) =>
              e.rules.map((r, k) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: rules are listed in published order and never reorder
                <li key={`${n}.${k}`}>
                  {ruleSentence(r)}
                  {e.platforms && e.platforms.length > 0 ? ` (platforms: ${e.platforms.map((p) => escapeVisible(p, ROUTE_MAX)).join(", ")})` : ""}
                </li>
              )),
            )}
          </ul>
          {product.entries.some((e) => e.defaultStatus === "affected") && <p>Versions that no rule names are affected, by the record's default.</p>}
          {product.entries.some((e) => e.defaultStatus === "unknown") && <p>The record does not say whether versions that no rule names are affected.</p>}
          <Eol catalog={catalog} vendor={vendor} product={product} />
        </>
      )}
    </div>
  );
}

export function Affected({ id, cve, catalog, blocks }: { id: string; cve: Obj; catalog: unknown; blocks: VendorBlock[] }) {
  return (
    <section data-testid="cve-affected">
      <h2>Who is affected</h2>
      {blocks.map((b) => (
        <div key={b.vendor}>
          <p>{b.vendorName}</p>
          {b.products.map((p) => (
            <Product key={p.slug} id={id} cve={cve} catalog={catalog} vendor={b.vendor} product={p} />
          ))}
          {b.unmatched.map((u) => (
            <div key={u}>
              <p>{unmatchedLine(u)}</p>
              <Unverified id={id} cve={cve} />
            </div>
          ))}
          {b.products.length === 0 && b.unmatched.length === 0 && <Unverified id={id} cve={cve} />}
          {b.unlisted && <p>{UNLISTED_NOTE}</p>}
        </div>
      ))}
    </section>
  );
}
