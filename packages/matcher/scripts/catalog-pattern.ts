// Resolve a device (CNA vendor and product strings) to its catalog product's version_pattern (D-22).
// For the proof and golden scripts and the tests over real records; the matcher itself never reads the catalog.
import { readdirSync, readFileSync } from "node:fs";

interface CatalogProduct {
  version_pattern?: string | null;
  aliases?: { vendor: string; product: string }[];
}

const norm = (s: string) => s.trim().toLowerCase().replace(/\s+/g, " ");
const key = (vendor: string, product: string) => `${norm(vendor)}\0${norm(product)}`;

let cache: Map<string, string | null> | undefined;

function load(): Map<string, string | null> {
  if (cache) return cache;
  const dir = new URL("../../../catalog/vendors/", import.meta.url);
  const map = new Map<string, string | null>();
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".json")).sort()) {
    const file: { products?: CatalogProduct[] } = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    for (const p of file.products ?? []) {
      for (const a of p.aliases ?? []) map.set(key(a.vendor, a.product), p.version_pattern || null);
    }
  }
  cache = map;
  return map;
}

/** The product's version_pattern, or null when the device's strings match no alias or the product has none. */
export function catalogPattern(vendor: string, product: string): string | null {
  return load().get(key(vendor, product)) ?? null;
}
