// Pure data shaping for the home page's Active Edge Threats feed, 7-vendor snapshot, and checker KEV/EPSS sorting.
// Reuses readCatalog (check.ts), buildCveIndex, readSignalsTable (cve-data.ts), and escapeVisible (templates/escape.ts).
import { readCatalog } from "./check.ts";
import { buildCveIndex, readSignalsTable } from "./cve-data.ts";
import type { SyncResult } from "./sync.ts";
import { escapeVisible, ROUTE_MAX } from "./templates/escape.ts";

type Ok = Extract<SyncResult, { ok: true }>;
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

export type ThreatSignal = {
  kevAdded: string | null;
  kevDue: string | null;
  ransomware: boolean;
  epss: number | null;
  ssvcActive: boolean;
};

export type SignalMapResult = { ok: boolean; byId: Map<string, ThreatSignal>; conflicts: number };

export type ThreatRow = {
  id: string;
  vendorSlug: string;
  vendorName: string;
  products: string[];
  publishedAt: string;
  publishedMs: number;
  signal: ThreatSignal;
};

export type VendorSnapshot = {
  slug: string;
  name: string;
  products: number;
  withPattern: number;
  cves: number;
  kev: number;
  unreadable: boolean;
};

export type ThreatTab = "kev" | "recent" | "high_epss";

export type HomeDataView = {
  threats: ThreatRow[];
  vendors: VendorSnapshot[];
  signalsById: Map<string, ThreatSignal>;
  signalsUnavailable: boolean;
  unreadableVendors: string[];
  kevCount: number;
  highEpssCount: number;
};

const EMPTY_SIGNAL: ThreatSignal = { kevAdded: null, kevDue: null, ransomware: false, epss: null, ssvcActive: false };

const cleanDate = (v: unknown): string | null => (typeof v === "string" && ISO_DATE.test(v) ? v : null);

function parsePublished(v: unknown): { date: string; ms: number } {
  if (typeof v !== "string" || v.length === 0 || v.length > 64) return { date: "", ms: Number.NEGATIVE_INFINITY };
  const ms = Date.parse(v);
  if (!Number.isFinite(ms)) return { date: "", ms: Number.NEGATIVE_INFINITY };
  return { date: new Date(ms).toISOString().slice(0, 10), ms };
}

export function extractSignalMap(signals: unknown): SignalMapResult {
  const byId = new Map<string, ThreatSignal>();
  const table = readSignalsTable(signals);
  if (!table.ok) return { ok: false, byId, conflicts: 0 };
  let conflicts = 0;
  for (const [id, entry] of table.byId) {
    if (entry === "conflict") {
      conflicts++;
      continue;
    }
    const kev = isObj(entry.kev) ? entry.kev : null;
    const epss = isObj(entry.epss) ? entry.epss : null;
    const ssvc = isObj(entry.ssvc) ? entry.ssvc : null;
    const score = epss && typeof epss.score === "number" && Number.isFinite(epss.score) && epss.score >= 0 && epss.score <= 1 ? epss.score : null;
    byId.set(id, {
      kevAdded: cleanDate(kev?.date_added),
      kevDue: cleanDate(kev?.due_date),
      ransomware: kev?.ransomware === true,
      epss: score,
      ssvcActive: ssvc?.exploitation === "active",
    });
  }
  return { ok: true, byId, conflicts };
}

export function buildHomeDataView(result: Ok): HomeDataView {
  const sig = extractSignalMap(result.signals);
  const index = buildCveIndex(result);
  const unreadableSet = new Set<string>([...index.unreadable, ...result.unverifiedVendors.keys()]);
  const catalog = readCatalog(result.catalog) ?? [];
  const vendorNameBySlug = new Map<string, string>();
  const productNameByKey = new Map<string, string>();
  const snapshotBySlug = new Map<string, VendorSnapshot>();

  for (const v of catalog) {
    const safeVendor = escapeVisible(v.name, ROUTE_MAX);
    vendorNameBySlug.set(v.slug, safeVendor);
    let withPattern = 0;
    for (const p of v.products) {
      if (p.pattern !== null && p.pattern.trim() !== "") withPattern++;
      productNameByKey.set(`${v.slug}\0${p.slug}`, escapeVisible(p.name, ROUTE_MAX));
    }
    snapshotBySlug.set(v.slug, {
      slug: v.slug,
      name: safeVendor,
      products: v.products.length,
      withPattern,
      cves: 0,
      kev: 0,
      unreadable: unreadableSet.has(v.slug),
    });
  }

  const threats: ThreatRow[] = [];
  const seen = new Set<string>();

  for (const [id, hits] of index.byId) {
    const signal = sig.byId.get(id) ?? EMPTY_SIGNAL;
    for (const hit of hits) {
      if (hit.cve.state !== "published") continue;
      const key = `${id}\0${hit.vendor}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const products: string[] = [];
      const seenProd = new Set<string>();
      if (Array.isArray(hit.cve.entries)) {
        for (const e of hit.cve.entries) {
          if (!isObj(e) || typeof e.product !== "string" || e.product === "") continue;
          const label = productNameByKey.get(`${hit.vendor}\0${e.product}`) ?? escapeVisible(e.product, ROUTE_MAX);
          if (!seenProd.has(label)) {
            seenProd.add(label);
            products.push(label);
          }
        }
      }

      const pub = parsePublished(hit.cve.published_at);
      threats.push({
        id,
        vendorSlug: hit.vendor,
        vendorName: vendorNameBySlug.get(hit.vendor) ?? escapeVisible(hit.vendor, ROUTE_MAX),
        products,
        publishedAt: pub.date,
        publishedMs: pub.ms,
        signal,
      });

      const snap = snapshotBySlug.get(hit.vendor);
      if (snap) {
        snap.cves++;
        if (signal.kevAdded !== null) snap.kev++;
      }
    }
  }

  const vendors = [...snapshotBySlug.values()].sort((a, b) => a.name.localeCompare(b.name));
  const unreadableVendors = [...unreadableSet].map((s) => vendorNameBySlug.get(s) ?? escapeVisible(s, ROUTE_MAX)).sort((a, b) => a.localeCompare(b));
  let kevCount = 0;
  let highEpssCount = 0;
  for (const t of threats) {
    if (t.signal.kevAdded !== null) kevCount++;
    if (t.signal.epss !== null && t.signal.epss >= 0.5) highEpssCount++;
  }

  return {
    threats,
    vendors,
    signalsById: sig.byId,
    signalsUnavailable: !sig.ok || sig.conflicts > 0,
    unreadableVendors,
    kevCount,
    highEpssCount,
  };
}

export function filterThreats(rows: readonly ThreatRow[], tab: ThreatTab, vendorSlug: string, query: string): ThreatRow[] {
  const q = query.trim().toLowerCase();
  const matched = rows.filter((r) => {
    if (tab === "kev" && r.signal.kevAdded === null) return false;
    if (tab === "high_epss" && (r.signal.epss === null || r.signal.epss < 0.5)) return false;
    if (vendorSlug !== "all" && r.vendorSlug !== vendorSlug) return false;
    if (q !== "") {
      const hit =
        r.id.toLowerCase().includes(q) ||
        r.vendorName.toLowerCase().includes(q) ||
        r.products.some((p) => p.toLowerCase().includes(q));
      if (!hit) return false;
    }
    return true;
  });

  return matched.sort((a, b) => {
    if (tab === "kev") {
      const d = (b.signal.kevAdded ?? "").localeCompare(a.signal.kevAdded ?? "");
      if (d !== 0) return d;
      const e = (b.signal.epss ?? -1) - (a.signal.epss ?? -1);
      if (e !== 0) return e;
    } else if (tab === "recent") {
      if (a.publishedMs !== b.publishedMs) return b.publishedMs - a.publishedMs;
    } else {
      const e = (b.signal.epss ?? -1) - (a.signal.epss ?? -1);
      if (e !== 0) return e;
    }
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
}

export function sortAffectedBySignal<T extends { cve: string }>(items: readonly T[], signalsById: ReadonlyMap<string, ThreatSignal>): T[] {
  return [...items].sort((a, b) => {
    const sa = signalsById.get(a.cve);
    const sb = signalsById.get(b.cve);
    const ka = sa?.kevAdded ?? "";
    const kb = sb?.kevAdded ?? "";
    if (ka !== "" && kb === "") return -1;
    if (ka === "" && kb !== "") return 1;
    if (ka !== kb) return kb.localeCompare(ka);
    const ea = sa?.epss ?? -1;
    const eb = sb?.epss ?? -1;
    if (ea !== eb) return eb - ea;
    return a.cve < b.cve ? -1 : a.cve > b.cve ? 1 : 0;
  });
}
