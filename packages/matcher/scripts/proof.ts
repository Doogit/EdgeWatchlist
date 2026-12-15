// Pilot proof: run the matcher over the offline fixtures (or raw NVD API pages).
//   tsx scripts/proof.ts stats   <data> <cohort...>
//   tsx scripts/proof.ts bounds  <data> <cohort...>
//   tsx scripts/proof.ts watch   <data> <watchlist.json> <cohort...>
//   tsx scripts/proof.ts sample  <data> <perVendor> <out.json> <cohort...>
// <data> is fixtures/pilot-cves.json, or a directory of saved NVD API 2.0 pages.
// Cohorts in the fixtures: oct, nov (design set) and jul (held-out set).
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { normalizeEntry } from "../src/normalize.ts";
import { describe, evaluate } from "../src/evaluate.ts";
import { PROFILES } from "../src/profiles.ts";
import { catalogPattern } from "./catalog-pattern.ts";
import type { CnaAffected, NormalizedEntry } from "../src/types.ts";

interface Cve {
  id: string;
  published: string;
  description: string;
  hasNvdCpe: boolean;
  kev: boolean;
  refs: string[];
  entries: NormalizedEntry[];
}

function load(dataDir: string, cohorts: string[]): Cve[] {
  const seen = new Set<string>();
  const out: Cve[] = [];
  if (statSync(dataDir).isFile()) {
    for (const f of JSON.parse(readFileSync(dataDir, "utf8"))) {
      if (!cohorts.includes(f.cohort)) continue;
      out.push({ id: f.id, published: f.published, description: f.description, hasNvdCpe: f.hasNvdCpe, kev: f.kev, refs: f.refs, entries: f.affected.map(normalizeEntry) });
    }
    return out;
  }
  for (const f of readdirSync(dataDir).sort()) {
    if (!cohorts.some((c) => f.startsWith(`${c}_`)) || !f.endsWith(".json")) continue;
    const page = JSON.parse(readFileSync(join(dataDir, f), "utf8"));
    for (const item of page.vulnerabilities) {
      const c = item.cve;
      if (seen.has(c.id) || c.vulnStatus === "Rejected") continue;
      seen.add(c.id);
      const raw: CnaAffected[] = (c.affected ?? []).flatMap((a: { affectedData?: CnaAffected[] }) => a.affectedData ?? []);
      const entries = raw.filter((e) => PROFILES.some((p) => p.vendorPattern.test(e.vendor ?? ""))).map(normalizeEntry);
      if (!entries.length) continue;
      out.push({
        id: c.id,
        published: c.published,
        description: (c.descriptions ?? []).find((d: { lang?: string }) => d.lang === "en")?.value ?? "",
        hasNvdCpe: (c.configurations ?? []).length > 0,
        kev: "cisaExploitAdd" in c,
        refs: (c.references ?? []).map((r: { url: string }) => r.url),
        entries,
      });
    }
  }
  return out;
}

const pct = (a: number, b: number) => (b ? `${((100 * a) / b).toFixed(1)}%` : "-");
const usable = (k: string) => k === "range" || k === "exact" || k === "all";

function stats(cves: Cve[]) {
  type Row = { cves: number; full: number; partial: number; none: number; entries: number; rules: number; ok: number; unspecified: number; unparsed: number; nvd: number; products: Set<string> };
  const rows = new Map<string, Row>();
  const bad = new Map<string, Map<string, number>>();
  for (const c of cves) {
    const byProfile = new Map<string, NormalizedEntry[]>();
    for (const e of c.entries) byProfile.set(e.profile, [...(byProfile.get(e.profile) ?? []), e]);
    for (const [profile, entries] of byProfile) {
      const r = rows.get(profile) ?? { cves: 0, full: 0, partial: 0, none: 0, entries: 0, rules: 0, ok: 0, unspecified: 0, unparsed: 0, nvd: 0, products: new Set<string>() };
      rows.set(profile, r);
      r.cves++;
      r.nvd += c.hasNvdCpe ? 1 : 0;
      let okEntries = 0;
      for (const e of entries) {
        r.entries++;
        r.products.add(e.product);
        let allOk = true;
        for (const rule of e.rules) {
          r.rules++;
          if (usable(rule.kind)) r.ok++;
          else {
            allOk = false;
            if (rule.kind === "unspecified") r.unspecified++;
            else {
              r.unparsed++;
              const m = bad.get(profile) ?? new Map();
              bad.set(profile, m);
              const key = `${rule.raw.version ?? ""}${rule.raw.upper ? ` .. ${rule.raw.upper}` : ""}`;
              m.set(key, (m.get(key) ?? 0) + 1);
            }
          }
        }
        if (allOk) okEntries++;
      }
      if (okEntries === entries.length) r.full++;
      else if (okEntries > 0) r.partial++;
      else r.none++;
    }
  }
  console.log("vendor       CVEs  NVD-CPE  fully-evaluable  partly  not   products  rules  rules-usable");
  const T = { cves: 0, full: 0, partial: 0, none: 0, rules: 0, ok: 0, nvd: 0 };
  for (const [p, r] of [...rows].sort((a, b) => b[1].cves - a[1].cves)) {
    console.log(
      `${p.padEnd(11)} ${String(r.cves).padStart(5)}  ${pct(r.nvd, r.cves).padStart(7)}  ${(`${r.full} (${pct(r.full, r.cves)})`).padStart(15)}  ${String(r.partial).padStart(6)}  ${String(r.none).padStart(3)}  ${String(r.products.size).padStart(9)}  ${String(r.rules).padStart(5)}  ${pct(r.ok, r.rules).padStart(7)}`,
    );
    for (const k of Object.keys(T) as (keyof typeof T)[]) T[k] += r[k];
  }
  console.log(`TOTAL       ${String(T.cves).padStart(5)}  ${pct(T.nvd, T.cves).padStart(7)}  ${(`${T.full} (${pct(T.full, T.cves)})`).padStart(15)}  ${String(T.partial).padStart(6)}  ${String(T.none).padStart(3)}             ${String(T.rules).padStart(5)}  ${pct(T.ok, T.rules).padStart(7)}`);
  for (const [p, m] of bad) {
    console.log(`\nunparsed strings for ${p}:`);
    for (const [k, n] of [...m].sort((a, b) => b[1] - a[1]).slice(0, 12)) console.log(`   ${n}  ${JSON.stringify(k)}`);
  }
}

function bounds(cves: Cve[]) {
  const byProduct = new Map<string, Map<string, number>>();
  for (const c of cves)
    for (const e of c.entries) {
      const key = `${e.profile} | ${e.product}`;
      const m = byProduct.get(key) ?? new Map();
      byProduct.set(key, m);
      for (const r of e.rules) m.set(describe(r), (m.get(describe(r)) ?? 0) + 1);
    }
  for (const [k, m] of [...byProduct].sort()) {
    const total = [...m.values()].reduce((a, b) => a + b, 0);
    if (total < 3) continue;
    console.log(`\n${k}  (${m.size} distinct rules)`);
    for (const [d, n] of [...m].sort((a, b) => b[1] - a[1]).slice(0, 8)) console.log(`    ${n}  ${d}`);
  }
}

function watch(cves: Cve[], file: string) {
  const list: { vendor: string; product: string; version: string; qualifier?: string }[] = JSON.parse(readFileSync(file, "utf8"));
  const results: unknown[] = [];
  console.log("product | installed | CVEs naming product | affected | not affected | not listed | unverified");
  for (const w of list) {
    const tally: Record<string, string[]> = { affected: [], not_affected: [], not_listed: [], unverified: [] };
    const detail: unknown[] = [];
    for (const c of cves) {
      const entries = c.entries.filter((e) => e.product.toLowerCase() === w.product.toLowerCase());
      if (!entries.length) continue;
      const v = evaluate(entries, { version: w.version, qualifier: w.qualifier, versionPattern: catalogPattern(w.vendor, w.product) });
      tally[v.status].push(c.id);
      detail.push({ cve: c.id, kev: c.kev, status: v.status, reason: v.reason });
    }
    const n = detail.length;
    console.log(`${w.product} | ${w.version} | ${n} | ${tally.affected.length} | ${tally.not_affected.length} | ${tally.not_listed.length} | ${tally.unverified.length}`);
    results.push({ ...w, total: n, detail });
  }
  writeFileSync(file.replace(/\.json$/, ".results.json"), JSON.stringify(results, null, 1));
}

function mulberry32(a: number) {
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function sample(cves: Cve[], perVendor: number, out: string) {
  const rand = mulberry32(20261124);
  const picked: unknown[] = [];
  for (const p of PROFILES) {
    const pool = cves.filter((c) => c.entries.some((e) => e.profile === p.id));
    const shuffled = pool.map((c) => [rand(), c] as const).sort((a, b) => a[0] - b[0]).map((x) => x[1]);
    const seenProducts = new Set<string>();
    const chosen: Cve[] = [];
    // first pass: one CVE per distinct product, second pass: fill up
    for (const c of shuffled) {
      const prod = c.entries.find((e) => e.profile === p.id)?.product;
      if (prod === undefined) throw new Error("unreachable: pool holds only CVEs with a matching entry");
      if (chosen.length < perVendor && !seenProducts.has(prod)) {
        seenProducts.add(prod);
        chosen.push(c);
      }
    }
    for (const c of shuffled) if (chosen.length < perVendor && !chosen.includes(c)) chosen.push(c);
    for (const c of chosen)
      picked.push({
        vendor: p.id,
        id: c.id,
        published: c.published.slice(0, 10),
        refs: c.refs,
        description: c.description.slice(0, 400),
        products: c.entries
          .filter((e) => e.profile === p.id)
          .map((e) => ({ product: e.product, defaultStatus: e.defaultStatus, nRules: e.rules.length, rules: [...new Set(e.rules.map(describe))].slice(0, 10) })),
      });
  }
  writeFileSync(out, JSON.stringify(picked, null, 1));
  console.log(`wrote ${picked.length} CVEs to ${out}`);
}

const [mode, dataDir, ...rest] = process.argv.slice(2);
if (mode === "stats") stats(load(dataDir, rest));
else if (mode === "bounds") bounds(load(dataDir, rest));
else if (mode === "watch") watch(load(dataDir, rest.slice(1)), rest[0]);
else if (mode === "sample") sample(load(dataDir, rest.slice(2)), Number(rest[0]), rest[1]);
else console.error("usage: proof.ts stats|bounds|watch|sample ...");
