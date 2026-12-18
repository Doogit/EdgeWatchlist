// U2.16 step 2 desc-check, comparison layer: a CNA description against the same record's CNA `affected` version items.
// A port of the 2026-12-15 scan's analyze.js with the logic unchanged (build spec in the U2.16 step 2 plan,
// "Comparison" and "Bounds", as amended by "Decided by panel 2"). Pure: no network, no file, no state, no NVD data.
// Nothing in packages/ imports it, so it is never in the verdict path. Contracts:
//
// - readVersionItem(item): one CNA `versions[]` item as a range, or null (unparsed). A version, lessThan or
//   lessThanOrEqual is read only when it is a string or a finite number; any other value, or a string over
//   AFFECTED_MAX_CHARS, makes the item unparsed before any regex runs (review r1 and r3: no quadratic regex on long
//   whitespace, no String() on a fetched object).
// - cleanDescription(raw): cuts `raw` (the CNA English description) to DESC_MAX_CHARS before any other step, then runs
//   the analyze.js engDesc clean-up. `truncated` is true when the cut removed anything.
// - fixedContext(desc, vendor): whether "x and later" reads as a fixed version (QNAP "fixed ... following versions",
//   or any fix wording).
// - parseDescription(raw, vendor): the cleaned description run through the description parser (all nine patterns).
// - typeAPoints(g, occ, desc, fixedCtx, groupCount): for one product's CNA items `g`, the type-A points (versions the
//   description names that the data does not cover), sorted, as dotted strings without duplicates. `occ` are the
//   product-name occurrences in `desc` (non-overlapping, sorted by start): the text after each of the product's own
//   names, up to the next occurrence and cut at the first STOP phrase, is parsed; with none of its names found, one
//   product and at most one distinct name found, the whole description is. "no_items" when no description point was
//   compared, "data_unparsed" when every version item of the product is unparsed: never an empty (clean) result.
//   Work per call is bounded by sorted range indexes (O(log n) per point) and one prefix set per point length.

export const DESC_MAX_CHARS = 4000;
// A fetched `affected` string (version, lessThan, lessThanOrEqual, product) longer than this is never run through a
// regex: an over-cap version is unparsed.
export const AFFECTED_MAX_CHARS = 128;

export type VersionTokens = Array<number | string>;
export interface Span {
  lo: VersionTokens | null;
  hi: VersionTokens | null;
  hiInclusive: boolean;
}
export interface DataRange extends Span {
  status: "affected" | "unaffected" | "unknown";
  exact?: boolean;
}
export interface DescItem extends Span {
  kind: string;
}
export interface ParsedDescription {
  items: DescItem[];
  truncated: boolean;
}
// One CNA `affected` item as kept after the read: its product string, whether defaultStatus is "affected", and each
// version item already read (null = unparsed).
export interface CnaItem {
  product: string;
  defAffected: boolean;
  ranges: Array<DataRange | null>;
}
export interface Occurrence {
  key: string; // the CNA product string whose name (or name variant) was found
  s: number;
  e: number;
}
export type FixedCtx = "qnap" | "fix" | null;

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

// ---------- versions ----------
const BIG = 1e9;
function toks(s: string): VersionTokens | null {
  let t = s.trim();
  t = t.replace(/^(?:SonicOSv?|SonicOS|QTS|QuTS\s+hero|QuTS\s*cloud|version|v)\s*/i, "");
  t = t.replace(/^[vhc](?=\d)/i, "");
  t = t.replace(/\bbuild\b/gi, " ");
  t = t.replace(/\(build[^)]*\)/gi, " ");
  const out: VersionTokens = [];
  for (const m of t.matchAll(/\d+|[A-Za-z]+/g)) {
    const x = m[0];
    if (/^\d+$/.test(x)) out.push(+x);
    else if (/^x$/i.test(x)) out.push("x");
    else out.push(x.toLowerCase());
  }
  if (!out.length || typeof out[0] !== "number") return null;
  return out;
}
function cmp(a: VersionTokens, b: VersionTokens): number {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    let x = a[i];
    let y = b[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === "x") x = 0;
    if (y === "x") y = 0;
    if (x === y) continue;
    const xn = typeof x === "number";
    const yn = typeof y === "number";
    if (xn && yn) return x < y ? -1 : 1;
    if (xn !== yn) return xn ? 1 : -1; // letters sort before numbers
    return x < y ? -1 : 1;
  }
  return 0;
}
const vstr = (t: VersionTokens): string => t.join(".");
// The SonicWall three-part train (analyze.js TRAIN3) is not needed: only Fortinet and QNAP are parsed.
const trainOf = (t: VersionTokens): number[] =>
  t.map((x) => (x === "x" ? 0 : x)).filter((x): x is number => typeof x === "number").slice(0, 2);
function trainStart(t: VersionTokens): VersionTokens {
  const tr = trainOf(t);
  return tr.length === 2 ? [tr[0], tr[1], 0] : [tr[0], 0, 0];
}
function trainEnd(t: VersionTokens): VersionTokens {
  const tr = trainOf(t);
  return tr.length === 2 ? [tr[0], tr[1], BIG] : [tr[0], BIG];
}
function pred(t: VersionTokens): VersionTokens | null {
  // predecessor only when the last numeric part is > 0 (e.g. 7.2.5 -> 7.2.4); else unknown
  const c = t.slice();
  let i = c.length - 1;
  while (i >= 0 && typeof c[i] !== "number") i--;
  if (i < 1 || c[i] === 0) return null;
  c[i] = (c[i] as number) - 1;
  return c.slice(0, i + 1);
}

// ---------- CNA data ----------
// A fetched version, lessThan or lessThanOrEqual is read only when it is a string or a finite number (null when
// absent). Any other value gives undefined, so its version item is unparsed: String() on a fetched object can throw
// ({"toString":1}) or invent a version (["7.0.0"] -> "7.0.0").
const versionField = (x: unknown): string | null | undefined =>
  x == null ? null : typeof x === "string" ? x : typeof x === "number" && Number.isFinite(x) ? String(x) : undefined;
const EARLIER = /\s*(?:and|or)\s+(?:earlier|older|below|prior|lower)(?:\s+versions?)?\s*$/i;
export function readVersionItem(item: unknown): DataRange | null {
  if (!isObj(item)) return null;
  const st = item.status === "unaffected" ? "unaffected" : item.status === "affected" ? "affected" : "unknown";
  const v0 = versionField(item.version);
  const rawLt = versionField(item.lessThan);
  const rawLe = versionField(item.lessThanOrEqual);
  if (v0 === undefined || rawLt === undefined || rawLe === undefined) return null;
  const rawV = v0 ?? "";
  if ([rawV, rawLt, rawLe].some((s) => s !== null && s.length > AFFECTED_MAX_CHARS)) return null;
  const v = rawV.trim();
  const lt = rawLt?.trim() ?? null;
  const le = rawLe?.trim() ?? null;
  if (/^<=\s*/.test(v) && !lt && !le) {
    const t = toks(v.replace(/^<=\s*/, ""));
    return t ? { lo: null, hi: t, hiInclusive: true, status: st } : null;
  }
  if (EARLIER.test(v) && !lt && !le) {
    const t = toks(v.replace(EARLIER, ""));
    return t ? { lo: trainStart(t), hi: t, hiInclusive: true, status: st } : null;
  }
  const lowAny = /^(?:0|\*|-|)$/.test(v);
  let lo = lowAny ? null : toks(v);
  if (!lowAny && !lo) return null;
  if (lt != null || le != null) {
    const ub = (lt != null ? lt : le) as string;
    if (ub === "*") return { lo, hi: null, hiInclusive: false, status: st };
    // "7.2.0 .. < 7.2.*" (or <=, or ".x") is the 7.2 train from the lower bound up, as the matcher reads it
    // (normalize.ts): unparsed for an unaffected strict bound, or a lower bound missing or outside the train.
    const wild = /^(.*\d)\.[x*]$/i.exec(ub);
    if (wild) {
      const pre = toks(wild[1]);
      if (!pre || pre.includes("x") || !lo || (lt != null && st === "unaffected")) return null;
      const loT = lo.includes("x") ? trainStart(lo) : lo;
      if (pre.some((x, i) => loT[i] !== x)) return null;
      return { lo: loT, hi: [...pre, BIG], hiInclusive: true, status: st };
    }
    if (ub.includes("*")) return null;
    const hi = toks(ub);
    if (!hi || hi.includes("x")) return null;
    if (lo && lt != null && cmp(lo, hi) === 0) {
      // Ubiquiti equal-bound: affected "X < X" = "before X"; unaffected "X < X" = "X and later"
      if (st === "unaffected") return { lo, hi: null, hiInclusive: false, status: st };
      lo = null;
    }
    if (lo?.includes("x")) lo = trainStart(lo);
    return { lo, hi, hiInclusive: lt == null, status: st };
  }
  if (lowAny || !lo) return null;
  if (lo.includes("x")) return { lo: trainStart(lo), hi: trainEnd(lo), hiInclusive: true, status: st };
  return { lo, hi: lo, hiInclusive: true, status: st, exact: true };
}
// "Does any range contain v" in O(log n) per point (a record may hold tens of thousands of ranges): the ranges sorted
// by lower bound (none first), each with the highest upper bound among it and those before it. cmp is a total order
// (lexicographic over numbers and letter runs), so the ranges whose lower bound is at most v are a prefix.
interface Stab {
  los: Array<VersionTokens | null>;
  best: Array<{ hi: VersionTokens | null; inc: boolean }>;
}
function stabIndex(ranges: readonly Span[]): Stab {
  const rs = [...ranges].sort((a, b) => (a.lo === null ? (b.lo === null ? 0 : -1) : b.lo === null ? 1 : cmp(a.lo, b.lo)));
  const best: Stab["best"] = [];
  let cur: Stab["best"][number] | null = null;
  for (const r of rs) {
    const c = cur === null || cur.hi === null ? 0 : r.hi === null ? 1 : cmp(r.hi, cur.hi);
    if (cur === null || (cur.hi !== null && (c > 0 || (c === 0 && r.hiInclusive && !cur.inc)))) cur = { hi: r.hi, inc: r.hiInclusive };
    best.push(cur);
  }
  return { los: rs.map((r) => r.lo), best };
}
function stabs(s: Stab, v: VersionTokens): boolean {
  let lo = 0;
  let hi = s.los.length; // find the count of ranges whose lower bound is <= v
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const l = s.los[mid];
    if (l === null || cmp(l, v) <= 0) lo = mid + 1;
    else hi = mid;
  }
  if (lo === 0) return false;
  const b = s.best[lo - 1];
  return b.hi === null || (b.inc ? cmp(v, b.hi) <= 0 : cmp(v, b.hi) < 0);
}
// Tokens as a string key; equal keys exactly when cmp gives 0 ("x" compares as 0).
const tkey = (t: VersionTokens): string => t.map((x) => (x === "x" ? "0" : typeof x === "number" ? String(x) : `_${x}`)).join(".");
interface Data {
  ranges: DataRange[];
  unparsed: number;
  defAffected: boolean;
  exactOnly: boolean;
  affected: Stab; // ranges with status affected or unknown
  unaffected: Stab;
  prefixes: Map<number, Set<string>>; // n -> keys of the first n tokens of each longer non-unaffected lower bound
}
function buildData(items: readonly CnaItem[]): Data {
  const ranges: DataRange[] = [];
  let unparsed = 0;
  let defAffected = false;
  let exactOnly = true;
  for (const a of items) {
    if (a.defAffected) defAffected = true;
    for (const r of a.ranges) {
      if (!r) {
        unparsed++;
        continue;
      }
      if (!r.exact) exactOnly = false;
      ranges.push(r);
    }
  }
  return {
    ranges,
    unparsed,
    defAffected,
    exactOnly,
    affected: stabIndex(ranges.filter((r) => r.status !== "unaffected")),
    unaffected: stabIndex(ranges.filter((r) => r.status === "unaffected")),
    prefixes: new Map(),
  };
}
function dataCovers(d: Data, v: VersionTokens): boolean {
  if (stabs(d.unaffected, v)) return false;
  if (stabs(d.affected, v)) return true;
  return d.defAffected;
}
// Some affected or unknown range has a lower bound longer than lo that starts with lo (7.0.0 vs 7.0.0.0-1).
function hasLongerLo(d: Data, lo: VersionTokens): boolean {
  let set = d.prefixes.get(lo.length);
  if (!set) {
    set = new Set();
    for (const r of d.ranges) if (r.status !== "unaffected" && r.lo && r.lo.length > lo.length) set.add(tkey(r.lo.slice(0, lo.length)));
    d.prefixes.set(lo.length, set);
  }
  return set.has(tkey(lo));
}

// ---------- description ----------
const V = String.raw`[vhc]?\d+(?:\.(?:\d+|x|X))+(?:\(\d+[a-z]?\)[A-Za-z0-9]*)?(?:[-_+][0-9A-Za-z]+)*(?:\s*build\s*\d+)?|[vhc]?\d+\(\d+[a-z]?\)[A-Za-z0-9]*`;
const PATS: Array<[string, RegExp]> = [
  ["range", new RegExp(String.raw`(?:from\s+)?(?:versions?\s+)?(${V})\s*(?:through|thru|to|up to and including|up to|until|-|–)\s*(?:versions?\s+)?(${V})`, "gi")],
  ["allof", new RegExp(String.raw`all\s+versions?\s+of\s+(?:\w+\s+)?(${V}|\d+)`, "gi")],
  ["all", new RegExp(String.raw`(${V}|\b\d+)(?:\.all|\s+all(?:\s+versions?)?|\s*\(all\s+versions?\))`, "gi")],
  ["le", new RegExp(String.raw`(${V})(?:\s*\([^)]*\))?\s*(?:and|or|&)\s*(?:below|earlier|prior|older|lower)`, "gi")],
  ["ge", new RegExp(String.raw`(${V})\s*(?:and|or)\s*(?:later|above|newer|higher|greater)`, "gi")],
  ["lt", new RegExp(String.raw`(?:before|prior\s+to|earlier\s+than|lower\s+than|older\s+than|below|<)\s*(?:versions?\s+|release\s+)?(${V})`, "gi")],
  ["lei", new RegExp(String.raw`(?:through|up\s+to\s+and\s+including|up\s+to|<=|until)\s*(?:versions?\s+|release\s+)?(${V})`, "gi")],
  ["fixedin", new RegExp(String.raw`(?:fixed|patched|resolved|addressed)\s+(?:version\s+is|in(?:\s+version)?|versions?)\s*:?\s*(${V})`, "gi")],
  ["exact", new RegExp(`(${V})`, "gi")],
];
const PAT_RANK = new Map(PATS.map(([k], i) => [k, i]));

function parseSeg(seg: string, fixedCtx: FixedCtx): DescItem[] {
  // collect non-overlapping matches, earliest first, pattern priority on ties
  const found: Array<{ kind: string; s: number; e: number; m: RegExpMatchArray }> = [];
  for (const [kind, re] of PATS) {
    for (const m of seg.matchAll(re)) {
      const s = m.index ?? 0;
      found.push({ kind, s, e: s + m[0].length, m });
    }
  }
  found.sort(
    (a, b) => a.s - b.s || (PAT_RANK.get(a.kind) ?? 0) - (PAT_RANK.get(b.kind) ?? 0) || b.e - b.s - (a.e - a.s),
  );
  const taken: Array<[number, number]> = [];
  const items: DescItem[] = [];
  for (const f of found) {
    if (taken.some(([s, e]) => f.s < e && f.e > s)) continue;
    taken.push([f.s, f.e]);
    const m = f.m;
    if (f.kind === "range") {
      let a = toks(m[1]);
      let b = toks(m[2]);
      if (!a || !b) continue;
      if (cmp(a, b) > 0) [a, b] = [b, a];
      if (a.includes("x")) a = trainStart(a);
      items.push({ kind: "range", lo: a, hi: b.includes("x") ? trainEnd(b) : b, hiInclusive: true });
    } else if (f.kind === "all" || f.kind === "allof") {
      const a = toks(m[1]) || (/^\d+$/.test(m[1]) ? [+m[1]] : null);
      if (!a) continue;
      if (a.length === 1) items.push({ kind: "all", lo: [a[0], 0, 0], hi: [a[0], BIG], hiInclusive: true });
      else items.push({ kind: "all", lo: trainStart(a), hi: trainEnd(a), hiInclusive: true });
    } else if (f.kind === "le" || f.kind === "lei") {
      const a = toks(m[1]);
      if (!a) continue;
      items.push({ kind: "le", lo: trainStart(a), hi: a, hiInclusive: true });
    } else if (f.kind === "lt") {
      const a = toks(m[1]);
      if (!a) continue;
      items.push({ kind: "lt", lo: trainStart(a), hi: a, hiInclusive: false });
    } else if (f.kind === "ge") {
      const a = toks(m[1]);
      if (!a) continue;
      if (fixedCtx) items.push({ kind: "fixed", lo: trainStart(a), hi: a, hiInclusive: false });
      else items.push({ kind: "ge", lo: a, hi: null, hiInclusive: false });
    } else if (f.kind === "fixedin") {
      const a = toks(m[1]);
      if (!a) continue;
      items.push({ kind: "fixed", lo: trainStart(a), hi: a, hiInclusive: false });
    } else {
      const a = toks(m[1]);
      if (!a) continue;
      if (a.includes("x")) items.push({ kind: "all", lo: trainStart(a), hi: trainEnd(a), hiInclusive: true });
      else if (
        fixedCtx !== "qnap" &&
        a.filter((x) => typeof x === "number").length < 3 &&
        !/version|release/i.test(seg.slice(Math.max(0, f.s - 12), f.s))
      )
        continue; // "TLS 1.0", "802.1", "7.2" with no version word
      else if (fixedCtx === "qnap") items.push({ kind: "fixed", lo: trainStart(a), hi: a, hiInclusive: false });
      else items.push({ kind: "exact", lo: a, hi: a, hiInclusive: true });
    }
  }
  return items;
}
function testPoints(item: DescItem): VersionTokens[] {
  const pts: Array<VersionTokens | null> = [];
  if (item.kind === "exact") pts.push(item.lo);
  else if (item.kind === "range") pts.push(item.lo, item.hi);
  else if (item.kind === "all") pts.push(item.lo);
  else if (item.kind === "le") pts.push(item.hi, item.lo);
  else if ((item.kind === "lt" || item.kind === "fixed") && item.hi && item.lo) {
    const p = pred(item.hi);
    if (p) pts.push(p);
    if (cmp(item.lo, item.hi) < 0) pts.push(item.lo);
  } else if (item.kind === "ge") pts.push(item.lo);
  return pts.filter((p): p is VersionTokens => !!p && (p[0] as number) < BIG && !p.some((x) => x === BIG));
}

// The analyze.js engDesc clean-up, on a description already cut to DESC_MAX_CHARS.
function engDesc(raw: string): string {
  const s = raw.replace(/<[^>]+>/g, "\n").replace(/&nbsp;/g, " ");
  // drop lines/sentences that state what is NOT affected (e.g. QNAP "QTS 5.x, QuTS hero are not affected.")
  return s
    .split(/\n|(?<=\.)\s+(?=[A-Z])/)
    .filter((l) => !/\bnot\s+(?:be\s+)?affected\b/i.test(l))
    .join("\n")
    .replace(/\s+/g, " ");
}
export function cleanDescription(raw: string): { desc: string; truncated: boolean } {
  const truncated = raw.length > DESC_MAX_CHARS;
  const cut = truncated ? raw.slice(0, DESC_MAX_CHARS) : raw;
  return { desc: engDesc(cut).replace(/CVE-\d{4}-\d+/g, " "), truncated };
}
export function fixedContext(desc: string, vendor: string): FixedCtx {
  if (vendor === "qnap" && /(?:fixed the vulnerability|following versions?:)/i.test(desc)) return "qnap";
  return /\b(?:fixed|update|upgrade|mitigation|patched|resolved)\b/i.test(desc) ? "fix" : null;
}
export function parseDescription(raw: string, vendor: string): ParsedDescription {
  const { desc, truncated } = cleanDescription(raw);
  return { items: parseSeg(desc, fixedContext(desc, vendor)), truncated };
}

// ---------- type A ----------
const STOP =
  /\b(?:may allow|allows?|could allow|might allow|permits?|enables?|which (?:could|may|allows?)|contains?|is vulnerable|are vulnerable|uses|via|when|if exploited)\b/i;
const sortPoints = (pts: VersionTokens[]): string[] => {
  const seen = new Set<string>();
  return [...pts].sort(cmp).flatMap((p) => {
    const s = vstr(p);
    if (seen.has(s)) return [];
    seen.add(s);
    return [s];
  });
};
export function typeAPoints(
  g: { items: CnaItem[]; names: Set<string> },
  occ: readonly Occurrence[],
  desc: string,
  fixedCtx: FixedCtx,
  groupCount: number,
): string[] | "no_items" | "data_unparsed" {
  let segs: string[] = [];
  const mine = occ.filter((o) => g.names.has(o.key));
  for (const o of mine) {
    const next = occ.find((q) => q.s >= o.e);
    let seg = desc.slice(o.e, next ? next.s : desc.length);
    const sm = seg.search(STOP);
    if (sm >= 0) seg = seg.slice(0, sm);
    segs.push(seg);
  }
  if (!mine.length && groupCount === 1 && new Set(occ.map((o) => o.key)).size <= 1) segs = [desc];
  const parsed = segs.flatMap((s) => parseSeg(s, fixedCtx));
  const hasExplicit = parsed.some((i) => i.kind !== "fixed" && i.kind !== "ge");
  // Open-ended upward statements ("ge") are rare and skipped; "fixed in" adds no affected versions next to explicit
  // ones. When every item is skipped nothing was compared: "no_items", never clean.
  const items = parsed.filter((it) => it.kind !== "ge" && !(it.kind === "fixed" && hasExplicit && fixedCtx !== "qnap"));
  if (!items.length) return "no_items";
  const data = buildData(g.items);
  if (data.unparsed && !data.ranges.length) return "data_unparsed";
  const out: VersionTokens[] = [];
  const seen = new Set<string>();
  let tested = false; // some description point was compared with the data
  for (const it of items) {
    const lo = it.lo;
    if (it.kind === "exact" && lo && hasLongerLo(data, lo)) continue; // 7.0.0.0 vs 7.0.0.0-1
    for (const pt of testPoints(it)) {
      // exact-only data: a derived point (a predecessor) of a non-exact item is parser noise
      if (data.exactOnly && it.kind !== "exact" && it.kind !== "range" && pt !== it.hi && pt !== it.lo) continue;
      tested = true;
      if (dataCovers(data, pt) || seen.has(vstr(pt))) continue;
      seen.add(vstr(pt));
      // Every type-A point flags (spec: "flag: one or more type-A points"; panel 2: train-start points are triaged,
      // not filtered). The scan's candidates.js selection is not applied.
      out.push(pt);
    }
  }
  // Items that gave no point to compare (a lone "fixed in 7.2.0", an exact version skipped by the prefix rule)
  // compared nothing: "no_items", never clean.
  if (!tested) return "no_items";
  return sortPoints(out);
}
