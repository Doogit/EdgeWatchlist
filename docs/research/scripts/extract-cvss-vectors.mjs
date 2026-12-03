// Extract every CVSS vector from the frozen priority corpus. Dependency-free, Node 22+.
// Usage (from the repo root): node docs/research/scripts/extract-cvss-vectors.mjs
// Output is deterministic: no timestamp, sorted, so two runs are byte-identical.
import fs from "node:fs";

const CORPUS = "docs/research/data/priority-corpus-2026-12-02";
const OUT = "docs/research/data/cvss-vectors-2026-12-02.json";
const KEYS = { cvssV3_1: "3.1", cvssV3_0: "3.0", cvssV4_0: "4.0", cvssV2_0: "2.0" };

const out = [];
for (const f of fs.readdirSync(`${CORPUS}/cve`).filter((n) => /^CVE-.*\.json$/.test(n))) {
  const rec = JSON.parse(fs.readFileSync(`${CORPUS}/cve/${f}`, "utf8"));
  const cveId = rec.cveMetadata?.cveId ?? f.replace(/\.json$/, "");
  const containers = [["cna", rec.containers?.cna]];
  for (const a of rec.containers?.adp ?? []) {
    const pm = a.providerMetadata ?? {};
    containers.push([`adp:${pm.shortName ?? pm.orgId ?? "unknown"}`, a]);
  }
  for (const [name, c] of containers) {
    for (const m of c?.metrics ?? []) {
      for (const [key, version] of Object.entries(KEYS)) {
        const v = m[key]?.vectorString;
        if (typeof v === "string") out.push({ cve_id: cveId, container: name, version, vector: v });
      }
    }
  }
}
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
out.sort(
  (a, b) =>
    cmp(a.cve_id, b.cve_id) || cmp(a.container, b.container) || cmp(a.version, b.version) || cmp(a.vector, b.vector),
);
const doc = { generated_from: CORPUS, count: out.length, vectors: out };
fs.writeFileSync(OUT, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${OUT}: ${out.length} vectors`);
