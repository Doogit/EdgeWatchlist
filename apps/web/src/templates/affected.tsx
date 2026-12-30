// U6.9 section 2: who is affected, by the published rules, with the end-of-life state of the trains the rules
// name (Q3, D-67). No verdict: these are the rules in words. A product the page cannot read shows the unverified
// line and the advisory link instead of its rules (rule 2).
import { type DeviceEol, deviceEol } from "../../../../packages/cli/src/eol.ts";
import { trainOf } from "../../../../packages/matcher/src/train.ts";
import type { NormalizedEntry } from "../../../../packages/matcher/src/types.ts";
import { escapeVisible, ROUTE_MAX } from "./escape.ts";
import { AdvisoryLink } from "./links.tsx";
import { namedVersions, ruleSentence } from "./rules.ts";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

export const UNVERIFIED = "We could not decide which versions this affects";
export const Q3_NOTE =
  "End-of-life state is shown only for the trains named in these rules. A range can also cover trains between its bounds; those may be affected too.";
export const UNLISTED_NOTE = "This vendor's data has a product we have not matched, so this CVE may also affect it.";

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
  /** The end-of-life line of each train the rules name, worked out once with the blocks (eolOf). */
  eol: string[];
};

/** One vendor body's part of the record. */
export type VendorBlock = { vendor: string; vendorName: string; products: ProductBlock[]; unmatched: string[]; unlisted: boolean };

/**
 * The end-of-life state of each train the rules name (Q3), by the CLI's `deviceEol`: a line per train, in the
 * order the rules name them, and the source URL of each named version's row. The product's catalog rows are
 * indexed by train once. `deviceEol` tells apart only no row, one row or more than one row for a train, so it is
 * given at most the first two rows of the version's train and the first two "*" rows, in catalog order: the
 * work grows with the rows plus the named versions, not their product.
 */
export function eolOf(
  catalog: unknown,
  vendor: string,
  productSlug: string,
  entries: NormalizedEntry[],
  today: string,
): { lines: string[]; sources: (string | null)[] } {
  const v = isObj(catalog) && Array.isArray(catalog.vendors) ? catalog.vendors.find((x) => isObj(x) && x.slug === vendor) : undefined;
  const product = isObj(v) && Array.isArray(v.products) ? v.products.find((p) => isObj(p) && p.slug === productSlug) : undefined;
  if (!isObj(product)) return { lines: [], sources: [] };
  const pattern = typeof product.version_pattern === "string" ? product.version_pattern : null;
  const byTrain = new Map<unknown, unknown[]>();
  for (const r of Array.isArray(product.trains) ? product.trains : []) {
    if (!isObj(r)) continue;
    const list = byTrain.get(r.train);
    if (list) list.push(r);
    else byTrain.set(r.train, [r]);
  }
  const star = (byTrain.get("*") ?? []).slice(0, 2);
  const byVersionTrain = new Map<string | null, DeviceEol>();
  for (const version of namedVersions(entries)) {
    const train = trainOf({ vendor, versionPattern: pattern }, version);
    if (byVersionTrain.has(train)) continue;
    const trains = train === null || train === "*" ? star : [...(byTrain.get(train) ?? []).slice(0, 2), ...star];
    const one = { vendors: [{ slug: vendor, products: [{ slug: productSlug, version_pattern: pattern, trains }] }] };
    byVersionTrain.set(train, deviceEol(one, vendor, productSlug, version, today, 0));
  }
  const lines: string[] = [];
  for (const eol of byVersionTrain.values()) if (eol.train !== null) lines.push(`Train ${escapeVisible(eol.train, ROUTE_MAX)}: ${eol.label}`);
  return { lines, sources: [...byVersionTrain.values()].map((eol) => eol.source_url) };
}

function Guidance({ id, cve, block }: { id: string; cve: Obj; block: VendorBlock }) {
  const groups = new Map<string, string[]>();
  for (const p of block.products) {
    if (p.unverified === null) continue;
    const names = groups.get(p.unverified) ?? [];
    names.push(p.name);
    groups.set(p.unverified, names);
  }
  const unmatched = block.unmatched.length > 0;
  if (unmatched || block.unlisted || !block.products.length) {
    return (
      <div data-warning={unmatched ? "unmatched" : block.unlisted ? "unlisted" : "empty"}>
        {block.products.length > 0 && <h3>{block.products.map((p) => p.name).join(", ")}</h3>}
        <p>
          {unmatched && (
            <>The record names a product we have not matched to our catalog: {block.unmatched.map((u) => `"${escapeVisible(u, ROUTE_MAX)}"`).join(", ")}. </>
          )}
          {block.unlisted && <>{UNLISTED_NOTE} </>}
          {unmatched || block.unlisted
            ? "We cannot verify affected versions separately for each product."
            : "Our data has no version rules for this CVE, so we could not decide which versions it affects."}{" "}
          No verified fix is available here. Check the advisory: <AdvisoryLink id={id} cve={cve} />
        </p>
      </div>
    );
  }
  return [...groups].map(([reason, names]) => (
    <div key={reason} data-warning="unreadable">
      <h3>{names.join(", ")}</h3>
      <p>
        {UNVERIFIED}. Reason: {escapeVisible(reason, 200).replace(/\.$/, "")}. No verified fix is available here. Check the advisory:{" "}
        <AdvisoryLink id={id} cve={cve} />
      </p>
    </div>
  ));
}

function Eol({ lines }: { lines: string[] }) {
  return (
    <>
      {lines.length > 0 && (
        <ul>
          {lines.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
    </>
  );
}

function Product({ product }: { product: ProductBlock }) {
  return (
    <div className="cve-product-card">
      <h3>{product.name}</h3>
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
      <Eol lines={product.eol} />
    </div>
  );
}

export function Affected({ id, cve, blocks }: { id: string; cve: Obj; blocks: VendorBlock[] }) {
  return (
    <section data-testid="cve-affected">
      <h2>Who is affected</h2>
      {blocks.map((b) => (
        <div key={b.vendor}>
          <p>{b.vendorName}</p>
          <Guidance id={id} cve={cve} block={b} />
          {b.products
            .filter((p) => p.unverified === null)
            .map((p) => (
              <Product key={p.slug} product={p} />
            ))}
        </div>
      ))}
      {blocks.some((b) => b.products.some((p) => p.unverified === null)) && <p>{Q3_NOTE}</p>}
    </section>
  );
}
