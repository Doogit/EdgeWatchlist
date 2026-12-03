// Test-only adapter: frozen priority corpus (raw CVE JSON 5 records, EPSS and KEV files) -> the
// priority input type. The corpus is fetched data (rule 5): parsed, never executed.
// SSVC and the CISA-ADP rule follow docs/research/2026-12-02-priority-table-recheck.md section 1;
// the CVSS pick is src/cvss.ts, the same one U3.5 will use for cvss_cna and cvss_adp.
import { readdirSync, readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { pickContainerCvss } from "../src/cvss.ts";
import type { CveSignals, SsvcSignal } from "../src/priority.ts";

export const CORPUS_DIR = new URL("../../../docs/research/data/priority-corpus-2026-12-02/", import.meta.url);

export interface CorpusRecord {
  id: string;
  signals: CveSignals;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

function loadKev(): Map<string, { due_date: string; ransomware: boolean }> {
  const raw = JSON.parse(readFileSync(new URL("known_exploited_vulnerabilities.json", CORPUS_DIR), "utf8")) as Obj;
  const out = new Map<string, { due_date: string; ransomware: boolean }>();
  for (const v of arr(raw.vulnerabilities)) {
    if (!isObj(v) || typeof v.cveID !== "string" || typeof v.dueDate !== "string") continue;
    out.set(v.cveID, { due_date: v.dueDate, ransomware: v.knownRansomwareCampaignUse === "Known" });
  }
  return out;
}

function loadEpss(): Map<string, number> {
  const text = gunzipSync(readFileSync(new URL("epss_scores-current.csv.gz", CORPUS_DIR))).toString("utf8");
  const out = new Map<string, number>();
  for (const line of text.split(/\r?\n/)) {
    if (!line || line.startsWith("#") || line.startsWith("cve,")) continue;
    const [cve, epss] = line.split(",");
    const n = Number(epss);
    if (cve && Number.isFinite(n)) out.set(cve, n);
  }
  return out;
}

function cisaAdps(record: Obj): Obj[] {
  const containers = isObj(record.containers) ? record.containers : {};
  return arr(containers.adp)
    .filter(isObj)
    .filter((a) => isObj(a.providerMetadata) && a.providerMetadata.shortName === "CISA-ADP");
}

function pick<T extends string>(value: unknown, allowed: readonly T[]): T | null {
  return typeof value === "string" && (allowed as readonly string[]).includes(value) ? (value as T) : null;
}

function ssvcOf(adps: Obj[]): SsvcSignal {
  for (const a of adps) {
    for (const m of arr(a.metrics)) {
      if (!isObj(m) || !isObj(m.other) || m.other.type !== "ssvc" || !isObj(m.other.content)) continue;
      const o: Obj = {};
      for (const opt of arr(m.other.content.options)) if (isObj(opt)) Object.assign(o, opt);
      return {
        exploitation: pick(o.Exploitation, ["none", "poc", "active"] as const),
        automatable: pick(o.Automatable, ["yes", "no"] as const),
        technical_impact: pick(o["Technical Impact"], ["partial", "total"] as const),
      };
    }
  }
  return { exploitation: null, automatable: null, technical_impact: null };
}

/** Every record in the corpus, sorted by ID, as priority input. */
export function loadCorpus(): CorpusRecord[] {
  const kev = loadKev();
  const epss = loadEpss();
  const files = readdirSync(new URL("cve/", CORPUS_DIR))
    .filter((f) => /^CVE-\d{4}-\d+\.json$/.test(f))
    .sort();
  return files.map((file) => {
    const record = JSON.parse(readFileSync(new URL(`cve/${file}`, CORPUS_DIR), "utf8")) as Obj;
    const id = file.slice(0, -".json".length);
    const containers = isObj(record.containers) ? record.containers : {};
    const cna = isObj(containers.cna) ? containers.cna : {};
    const adps = cisaAdps(record);
    let cvssAdp = null;
    for (const a of adps) {
      cvssAdp = pickContainerCvss(a.metrics);
      if (cvssAdp) break;
    }
    return {
      id,
      signals: {
        status: "ok",
        kev: kev.get(id) ?? null,
        epss: epss.get(id) ?? null,
        cvss_cna: pickContainerCvss(cna.metrics),
        cvss_adp: cvssAdp,
        ssvc: ssvcOf(adps),
      },
    };
  });
}
