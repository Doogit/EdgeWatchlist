// U2.16 step 2 desc-check, record layer: one cvelistV5 record against one published CVE (U2.16 step 2 build spec, as
// amended by panel 2 and the 2026-12-18 rebuild panel; logic ported unchanged from #245). Pure: no network, no file.
//
// - findNames(desc, names): see below.
// - readRecordText(text): the decoded record text, at most ingest LIMITS.maxRecordChars, parsed and read; null (a fetch
//   failure) when over the cap, not JSON, not PUBLISHED, with no CNA container, a CNA container over LIMITS.maxCnaChars
//   minified, more than LIMITS.maxAffectedEntries CNA `affected` items, or on any throw. The ack date is the CNA
//   container's providerMetadata.dateUpdated (never cveMetadata.dateUpdated), or INVALID_DATE when not ISO-8601.
// - evaluateRecord(input): one PairResult per (CVE, patterned product) among the published CVE's entries. Never throws:
//   a null text, an unreadable record, a record for another CVE id or a throw gives every pair not_covered: fetch.
//   CNA items map to a slug as hosted alias resolution does, and only to a published entry product. Order:
//     1. the pair has a catalog `unverified_overrides` row          -> override
//     2. no CNA item maps to the published product, or any item's
//        product string is over AFFECTED_MAX_CHARS                 -> not_covered: mapping
//     3. the description gives no point to test                     -> not_covered: truncated if cut, else
//                                                                     no_version_in_description
//     4. every mapped data item is unparsed                         -> not_covered: data_unparsed
//     5. type-A points: an ack for the pair whose cna_date equals the record's CNA date -> acked; else flag (an ack
//        with another date, or with a record whose date is missing or not ISO-8601: ack "void")
//     6. no type-A point -> not_covered: truncated if cut, else clean.
//   The ack list is validated, and the lines printed, by the run (next PR).
// Never throws on record text. The published CVE and the catalog must be pre-validated by the caller (PR 2 keeps the
// reference's entry filter); this module does not validate them.
import { LIMITS } from "../supabase/functions/ingest-cves/parse.ts";
import {
  AFFECTED_MAX_CHARS,
  type CnaItem,
  cleanDescription,
  DESC_MAX_CHARS,
  fixedContext,
  type Occurrence,
  readVersionItem,
  typeAPoints,
} from "./desc-check-compare.ts";

export const ACK_REASONS = ["description typo", "wider wording", "parser noise"] as const;
export type AckReason = (typeof ACK_REASONS)[number];
export interface DescAck {
  cve: string;
  product: string;
  reason: AckReason;
  cna_date: string;
  note: string;
}

export type Result = "flag" | "override" | "acked" | "clean" | "not_covered";
export type NotCoveredReason = "no_parser" | "no_version_in_description" | "mapping" | "data_unparsed" | "fetch" | "truncated";
export interface CatalogProduct {
  slug: string;
  version_pattern?: string | null;
  aliases?: Array<{ source: string; vendor?: string; product?: string }>;
}
export interface CatalogVendor {
  vendor: { slug: string };
  products: CatalogProduct[];
  unverified_overrides?: Array<{ cve_id: string; products: string[]; [k: string]: unknown }>;
}
export interface PublishedCve {
  id: string;
  state: string;
  updated_at: string | null;
  entries: Array<{ product: string; [k: string]: unknown }>;
  [k: string]: unknown;
}
export interface PairResult {
  cve: string;
  vendor: string;
  product: string;
  result: Result;
  reason?: NotCoveredReason;
  points: string[];
  truncated: boolean;
  ack?: "used" | "void";
  cnaDate: string | null;
  publishedUpdatedAt: string | null;
}
export interface EvaluateInput {
  vendor: string;
  text: string | null; // the decoded cvelistV5 record, or null when the fetch failed
  catalog: CatalogVendor;
  published: PublishedCve;
  acks: readonly DescAck[];
}
export interface ReadRecord {
  id: string;
  cnaDate: string | null; // INVALID_DATE when the record's string is not an ISO-8601 timestamp
  description: string; // the English description cut to DESC_MAX_CHARS + 1 characters (enough to tell it was cut)
  affected: CnaItem[]; // items with a product string over AFFECTED_MAX_CHARS left out
  overCapName: boolean; // an item's product string was over AFFECTED_MAX_CHARS
}

export const CVE_ID = /^CVE-(\d{4})-(\d{4,})$/;
export const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
export const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const MAX_DATE_CHARS = 40; // ingest-cves parse.ts normalizeUpstreamAt: a date over 40 characters is unparseable
export const INVALID_DATE ="invalid-date"; // printed in place of a fetched date that is not an ISO_INSTANT
export const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

function nameVariants(name: string): string[] {
  const out = new Set<string>();
  const n = name.trim();
  out.add(n);
  out.add(n.replace(/^(?:SonicWall|Fortinet|Ubiquiti|QNAP|WatchGuard|Netgate|Cisco)\s+/i, ""));
  out.add(n.replace(/\s+(?:Firmware|Software|Application)$/i, ""));
  const pf = n.match(/^pfSense\s+(CE|Plus)$/i);
  if (pf) out.add(pf[1]);
  return [...out].filter((x) => x.length >= 3);
}
// One UTF-16 unit as a non-unicode case-insensitive regex compares it (ECMA-262 Canonicalize, no `u` flag).
const canon = (ch: string): string => {
  const u = ch.toUpperCase();
  return u.length !== 1 || (ch.charCodeAt(0) >= 128 && u.charCodeAt(0) < 128) ? ch : u;
};
const SEP = /[\s-]/;
const ALNUM = /[A-Za-z0-9]/;
// Every literal, case-insensitive occurrence of each name, as the per-name regex `(?<![A-Za-z0-9])w1[\s-]*w2…
// (?![A-Za-z0-9-])` (flags gi) gives, with no regex and in time linear in desc per distinct name length. The text and
// each name are folded once (separators dropped, canon()); a name matches where the folded text equals it, the text
// before is not [A-Za-z0-9], after is not [A-Za-z0-9-], and each separator run falls between two of its words.
export function findNames(desc: string, names: readonly string[]): Array<{ name: string; start: number; end: number }> {
  const chars: string[] = [];
  const pos: number[] = [];
  const gapAt: boolean[] = [];
  let gap = false;
  for (let i = 0; i < desc.length; i++) {
    if (SEP.test(desc[i])) {
      gap = true;
      continue;
    }
    chars.push(canon(desc[i]));
    pos.push(i);
    gapAt.push(gap);
    gap = false;
  }
  const n = chars.length;
  const folded = chars.join("");
  const gaps = new Uint32Array((n >>> 5) + 2);
  gapAt.forEach((g, k) => {
    if (g) gaps[k >>> 5] |= 1 << (k & 31);
  });
  const gapWord = (a: number): number => {
    const w = a >>> 5;
    const b = a & 31;
    return (b === 0 ? gaps[w] : (gaps[w] >>> b) | ((gaps[w + 1] ?? 0) << (32 - b))) >>> 0;
  };
  interface Pat {
    name: string;
    forbid: Uint32Array; // bit o: offset o inside the match must not follow a separator (o > 0, not a word start)
    next: number; // the first folded index this name may match at again
    hits: Array<{ name: string; start: number; end: number }>;
  }
  const pats: Pat[] = [];
  const byFolded = new Map<string, Pat[]>();
  const seen = new Set<string>(); // names that compile to one pattern match once, under the first such name
  for (const name of names) {
    const words = name
      .trim()
      .split(/[\s-]+/)
      .filter((w) => w !== "");
    if (!words.length) continue;
    const fw = words.map((w) => Array.from({ length: w.length }, (_, i) => canon(w[i])).join(""));
    const key = fw.join(" ");
    if (seen.has(key)) continue;
    seen.add(key);
    const f = fw.join("");
    const forbid = new Uint32Array((f.length >>> 5) + 1);
    for (let o = 1; o < f.length; o++) forbid[o >>> 5] |= 1 << (o & 31);
    let at = 0;
    for (const w of fw.slice(0, -1)) {
      at += w.length;
      forbid[at >>> 5] &= ~(1 << (at & 31));
    }
    const p: Pat = { name, forbid, next: 0, hits: [] };
    pats.push(p);
    const group = byFolded.get(f);
    if (group) group.push(p);
    else byFolded.set(f, [p]);
  }
  const lengths = [...new Set([...byFolded.keys()].map((k) => k.length))].sort((a, b) => a - b);
  for (let s = 0; s < n; s++) {
    if (pos[s] > 0 && ALNUM.test(desc[pos[s] - 1])) continue;
    for (const len of lengths) {
      const e = s + len - 1; // the last folded index of the match
      if (e >= n) break;
      const after = desc[pos[e] + 1];
      if (after !== undefined && (after === "-" || ALNUM.test(after))) continue;
      const group = byFolded.get(folded.slice(s, s + len));
      if (!group) continue;
      for (const p of group) {
        if (s < p.next) continue;
        let ok = true;
        for (let j = 0; ok && j < p.forbid.length; j++) ok = (gapWord(s + 32 * j) & p.forbid[j]) === 0;
        if (!ok) continue;
        p.hits.push({ name: p.name, start: pos[s], end: pos[e] + 1 });
        p.next = s + len;
      }
    }
  }
  return pats.flatMap((p) => p.hits);
}

function readRecord(record: unknown): ReadRecord | null {
  if (!isObj(record) || !isObj(record.cveMetadata) || !isObj(record.containers)) return null;
  const meta = record.cveMetadata;
  if (meta.state !== "PUBLISHED" || typeof meta.cveId !== "string") return null;
  const c = record.containers.cna;
  if (!isObj(c)) return null;
  // Throws (stack overflow) on a container nested too deep to measure: readRecordText makes that a fetch failure.
  if (JSON.stringify(c).length > LIMITS.maxCnaChars) return null;
  if (Array.isArray(c.affected) && c.affected.length > LIMITS.maxAffectedEntries) return null;
  const pm = isObj(c.providerMetadata) ? c.providerMetadata : {};
  // A non-ISO string can never equal a valid ack's cna_date (validateDescAcks), so the marker gives the same outcome.
  const cnaDate = typeof pm.dateUpdated === "string" ? (pm.dateUpdated.length <= MAX_DATE_CHARS && ISO_INSTANT.test(pm.dateUpdated) ? pm.dateUpdated : INVALID_DATE) : null;
  const ds = Array.isArray(c.descriptions) ? c.descriptions.filter(isObj) : [];
  const en = ds.find((d) => /^en/i.test(typeof d.lang === "string" ? d.lang : "")) ?? ds[0];
  // A slice can share the full string's memory: split and join make a fresh copy of the cut.
  const description = en && typeof en.value === "string" ? en.value.slice(0, DESC_MAX_CHARS + 1).split("").join("") : "";
  const items = (Array.isArray(c.affected) ? c.affected : []).filter(isObj);
  const overCap = (a: Record<string, unknown>) => typeof a.product === "string" && a.product.length > AFFECTED_MAX_CHARS;
  const affected: CnaItem[] = items
    .filter((a) => !overCap(a)) // over the cap: never run through a regex
    .map((a) => ({
      product: typeof a.product === "string" ? a.product : "",
      defAffected: a.defaultStatus === "affected",
      ranges: (Array.isArray(a.versions) ? a.versions : []).map(readVersionItem),
    }));
  return { id: meta.cveId, cnaDate, description, affected, overCapName: items.some(overCap) };
}
export function readRecordText(text: string): ReadRecord | null {
  if (text.length > LIMITS.maxRecordChars) return null;
  try {
    return readRecord(JSON.parse(text));
  } catch {
    return null; // any throw on a fetched shape is a fetch failure, never a crash
  }
}

const aliasKey = (s: string): string => s.trim().toLowerCase();
const isPatterned = (p: CatalogProduct): boolean => typeof p.version_pattern === "string" && p.version_pattern !== "";

export function evaluateRecord(input: EvaluateInput): PairResult[] {
  const read = input.text === null ? null : readRecordText(input.text);
  const rec = read && read.id === input.published.id ? read : null;
  try {
    return evaluateRead(input, rec);
  } catch {
    return evaluateRead(input, null); // a throw on record text; the published CVE and catalog are the caller's to validate
  }
}

function evaluateRead(input: EvaluateInput, rec: ReadRecord | null): PairResult[] {
  const { vendor, catalog, published, acks } = input;
  const patterned = new Set(catalog.products.filter(isPatterned).map((p) => p.slug));
  const entryProducts = new Set(published.entries.map((e) => e.product));
  const pairs = [...entryProducts].filter((p) => patterned.has(p)).sort();
  const base = (product: string) => ({
    cve: published.id,
    vendor,
    product,
    points: [] as string[],
    truncated: false,
    cnaDate: rec?.cnaDate ?? null,
    publishedUpdatedAt: published.updated_at ?? null,
  });
  if (!rec) return pairs.map((p) => ({ ...base(p), result: "not_covered", reason: "fetch" }));

  const overridden = new Set(
    (catalog.unverified_overrides ?? []).filter((r) => r.cve_id === published.id).flatMap((r) => r.products),
  );
  // An over-cap product name cannot bound description segments: no pair is evaluated (an override row still shows).
  if (rec.overCapName) {
    return pairs.map((p): PairResult => (overridden.has(p) ? { ...base(p), result: "override" } : { ...base(p), result: "not_covered", reason: "mapping" }));
  }
  // CNA product string -> slug, by the hosted alias key; only slugs among the published entry products.
  const aliasToSlug = new Map<string, string>();
  for (const p of catalog.products) {
    for (const a of p.aliases ?? []) {
      if (a.source === "cna" && typeof a.product === "string") aliasToSlug.set(aliasKey(a.product), p.slug);
    }
  }
  const groups = new Map<string, { items: CnaItem[]; names: Set<string> }>();
  for (const a of rec.affected) {
    const slug = aliasToSlug.get(aliasKey(a.product));
    if (slug === undefined || !entryProducts.has(slug)) continue;
    const g = groups.get(slug) ?? { items: [], names: new Set<string>() };
    g.items.push(a);
    g.names.add(a.product);
    groups.set(slug, g);
  }

  const { desc, truncated } = cleanDescription(rec.description);
  // Every product name in the record (mapped or not) splits the description into segments.
  const nameKey = new Map<string, string>();
  for (const a of rec.affected) {
    if (!a.product || /^n\/?a$/i.test(a.product)) continue;
    for (const v of nameVariants(a.product)) if (!nameKey.has(v)) nameKey.set(v, a.product);
  }
  let occ: Occurrence[] = findNames(desc, [...nameKey.keys()]).map((o) => ({ key: nameKey.get(o.name) as string, s: o.start, e: o.end }));
  if (vendor === "fortinet") {
    const spans = new Set(occ.map((o) => `${o.s}:${o.e}`));
    for (const m of desc.matchAll(/(?<![A-Za-z0-9])Forti[A-Z][A-Za-z0-9]*(?:-[0-9A-Za-z]+)?(?:\s+Cloud)?/g)) {
      const s = m.index ?? 0;
      const e = s + m[0].length;
      if (!spans.has(`${s}:${e}`)) occ.push({ key: `__other:${m[0]}`, s, e });
    }
  }
  occ.sort((a, b) => a.s - b.s || b.e - b.s - (a.e - a.s));
  // Drop an occurrence that overlaps any earlier one in this order, kept or not: one linear sweep.
  let furthest = Number.NEGATIVE_INFINITY;
  occ = occ.filter((o) => {
    const keep = furthest <= o.s;
    if (o.e > furthest) furthest = o.e;
    return keep;
  });
  const fixedCtx = fixedContext(desc, vendor);

  return pairs.map((product): PairResult => {
    const g = groups.get(product);
    const points = g ? typeAPoints(g, occ, desc, fixedCtx, groups.size) : null;
    const pts = points && points !== "no_items" && points !== "data_unparsed" ? points : [];
    const b = { ...base(product), points: pts, truncated };
    if (overridden.has(product)) return { ...b, result: "override" };
    if (!g) return { ...b, result: "not_covered", reason: "mapping" };
    if (points === "no_items") return { ...b, result: "not_covered", reason: truncated ? "truncated" : "no_version_in_description" };
    if (points === "data_unparsed") return { ...b, result: "not_covered", reason: "data_unparsed" };
    if (pts.length) {
      const ack = acks.find((a) => a.cve === published.id && a.product === product);
      if (ack && rec.cnaDate !== null && ack.cna_date === rec.cnaDate) return { ...b, result: "acked", ack: "used" };
      return ack ? { ...b, result: "flag", ack: "void" } : { ...b, result: "flag" };
    }
    return truncated ? { ...b, result: "not_covered", reason: "truncated" } : { ...b, result: "clean" };
  });
}
