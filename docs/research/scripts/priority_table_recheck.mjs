// Independent re-computation of priority table measurements. Dependency-free, Node 22+.
// Usage: node recheck.mjs <cacheDir> <pilot-cves.json>
import fs from "node:fs";
import zlib from "node:zlib";

const [cache, pilotPath] = process.argv.slice(2);
const pilot = JSON.parse(fs.readFileSync(pilotPath, "utf8"));
const kevSet = new Set(
  JSON.parse(fs.readFileSync(`${cache}/known_exploited_vulnerabilities.json`, "utf8")).vulnerabilities.map((v) => v.cveID),
);
const epssMap = new Map();
for (const line of zlib.gunzipSync(fs.readFileSync(`${cache}/epss_scores-current.csv.gz`)).toString("utf8").split(/\r?\n/)) {
  if (!line || line.startsWith("#") || line.startsWith("cve,")) continue;
  const [c, e] = line.split(",");
  epssMap.set(c, Number(e));
}

const PREF = ["cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"];
function cvssOf(container) {
  const ms = (container && container.metrics) || [];
  for (const key of PREF) {
    for (const m of ms) {
      const o = m[key];
      if (o && typeof o.baseScore === "number" && typeof o.vectorString === "string") {
        const v = o.vectorString;
        const get = (k) => (v.match(new RegExp(`(?:^|/)${k}:([A-Z])`)) || [])[1] || null;
        return {
          score: o.baseScore, vector: v, ver: key,
          av: get("AV"),
          // v2 has no PR metric; it stays null (never matches "privileges none")
          pr: key === "cvssV2_0" ? null : get("PR"),
        };
      }
    }
  }
  return null;
}
function ssvcOf(adps) {
  for (const a of adps) {
    const name = a.providerMetadata && a.providerMetadata.shortName;
    if (name !== "CISA-ADP") continue;
    for (const m of a.metrics || []) {
      if (m.other && m.other.type === "ssvc") {
        const o = {};
        for (const opt of m.other.content.options || []) Object.assign(o, opt);
        return { exploitation: o["Exploitation"] ?? null, automatable: o["Automatable"] ?? null, impact: o["Technical Impact"] ?? null };
      }
    }
  }
  return { exploitation: null, automatable: null, impact: null };
}
function adpCvss(adps) {
  for (const a of adps) {
    if ((a.providerMetadata && a.providerMetadata.shortName) !== "CISA-ADP") continue;
    const c = cvssOf(a);
    if (c) return c;
  }
  return null;
}

const recs = pilot.map((p) => {
  const rec = JSON.parse(fs.readFileSync(`${cache}/cve/${p.id}.json`, "utf8"));
  const adps = rec.containers.adp || [];
  const cna = cvssOf(rec.containers.cna);
  const adp = adpCvss(adps);
  const ssvc = ssvcOf(adps);
  // proposed CVSS: more severe of CNA and ADP; tie goes to CNA; vector follows the chosen one
  let best = cna;
  if (adp && (!cna || adp.score > cna.score)) best = adp;
  const cur = cna || adp;
  const epss = epssMap.has(p.id) ? epssMap.get(p.id) : null;
  return {
    id: p.id, vendor: (p.affected && p.affected[0] && p.affected[0].vendor) || "(none)",
    kev: kevSet.has(p.id), epss, cna, adp, ssvc,
    curScore: cur ? cur.score : null,
    bestScore: best ? best.score : null, best,
  };
});

const L = ["act", "schedule", "track"];
const ge = (x, t) => x !== null && x !== undefined && x >= t;
function current(r, inet, crit) {
  if (r.kev) return [0, 1];
  if (inet && (ge(r.epss, 0.1) || ge(r.curScore, 9))) return [0, 2];
  if (crit && ge(r.curScore, 9)) return [0, 3];
  if (ge(r.curScore, 7) || ge(r.epss, 0.1)) return [1, 4];
  return [2, 5];
}
function proposed(r, inet, ssvc = r.ssvc) {
  if (r.kev || ssvc.exploitation === "active") return [0, 1];
  if (inet && ssvc.automatable === "yes" && ssvc.impact === "total") return [0, 2];
  if (inet && ge(r.epss, 0.1)) return [0, 3];
  if (ssvc.automatable === "yes" || ssvc.exploitation === "poc" || ge(r.epss, 0.04) ||
      (ge(r.bestScore, 9) && r.best && r.best.av === "N" && r.best.pr === "N")) return [1, 4];
  return [2, 5];
}
const NOSSVC = { exploitation: null, automatable: null, impact: null };
const hasAll = (s) => s.exploitation && s.automatable && s.impact;

const out = [];
const P = (s = "") => out.push(s);
const table = (head, rows) => { P("| " + head.join(" | ") + " |"); P("|" + head.map(() => "---").join("|") + "|"); for (const r of rows) P("| " + r.join(" | ") + " |"); P(); };
const settings = [[1, 1], [1, 0], [0, 1], [0, 0]];
const sname = ([i, c]) => `internet=${i ? "yes" : "no"}, criticality=${c ? "high" : "not high"}`;
const count = (arr) => { const c = [0, 0, 0]; for (const l of arr) c[l]++; return c; };

P(`N records: ${recs.length}`);
P(`EPSS found for: ${recs.filter((r) => r.epss !== null).length}`);
P(`CNA CVSS present: ${recs.filter((r) => r.cna).length}; ADP CVSS present: ${recs.filter((r) => r.adp).length}; neither: ${recs.filter((r) => !r.cna && !r.adp).length}`);
const vers = {}; for (const r of recs) for (const c of [r.cna, r.adp]) if (c) vers[c.ver] = (vers[c.ver] || 0) + 1;
P(`CVSS versions used (CNA+ADP): ${JSON.stringify(vers)}`);
P(`SSVC full coverage (all three fields): ${recs.filter((r) => hasAll(r.ssvc)).length}`);
P(`SSVC partial (some but not all): ${recs.filter((r) => !hasAll(r.ssvc) && (r.ssvc.exploitation || r.ssvc.automatable || r.ssvc.impact)).length}`);
const tally = (f) => { const m = {}; for (const r of recs) { const k = f(r) ?? "(missing)"; m[k] = (m[k] || 0) + 1; } return JSON.stringify(m); };
P(`Exploitation: ${tally((r) => r.ssvc.exploitation)}`);
P(`Automatable: ${tally((r) => r.ssvc.automatable)}`);
P(`Technical Impact: ${tally((r) => r.ssvc.impact)}`);
const kevRecs = recs.filter((r) => r.kev);
P(`KEV in corpus: ${kevRecs.length} (${kevRecs.map((r) => r.id).join(", ")})`);
P(`Exploitation=active: ${recs.filter((r) => r.ssvc.exploitation === "active").length}; active and not KEV: ${recs.filter((r) => r.ssvc.exploitation === "active" && !r.kev).map((r) => r.id).join(", ") || "none"}`);
const both = recs.filter((r) => r.cna && r.adp);
const differ = both.filter((r) => r.cna.score !== r.adp.score);
P(`CVSS in both CNA and ADP: ${both.length}; scores differ: ${differ.length}; ADP higher: ${differ.filter((r) => r.adp.score > r.cna.score).length}; CNA higher: ${differ.filter((r) => r.cna.score > r.adp.score).length}`);
P(`Differing IDs: ${differ.map((r) => `${r.id}(${r.cna.score}/${r.adp.score})`).join(", ")}`);
P();

// EPSS
const ep = recs.map((r) => r.epss).filter((x) => x !== null).sort((a, b) => a - b);
const med = ep.length % 2 ? ep[(ep.length - 1) / 2] : (ep[ep.length / 2 - 1] + ep[ep.length / 2]) / 2;
P("## EPSS");
table(["threshold", "count >="], [0.01, 0.04, 0.1, 0.36, 0.5].map((t) => [t, ep.filter((x) => x >= t).length]));
P(`EPSS median: ${med}`); P();

// Levels per setting
P("## Counts per level");
const lv = {};
for (const s of settings) {
  const cu = recs.map((r) => current(r, s[0], s[1])[0]);
  const pr = recs.map((r) => proposed(r, s[0])[0]);
  lv[sname(s)] = { cu, pr };
}
table(["setting", "current act/sched/track", "proposed act/sched/track", "total cur", "total prop"],
  settings.map((s) => { const { cu, pr } = lv[sname(s)]; const a = count(cu), b = count(pr); return [sname(s), a.join(" / "), b.join(" / "), a.reduce((x, y) => x + y), b.reduce((x, y) => x + y)]; }));

P("## Movement matrix (rows current, columns proposed)");
for (const s of settings) {
  const { cu, pr } = lv[sname(s)];
  const m = [[0, 0, 0], [0, 0, 0], [0, 0, 0]];
  cu.forEach((c, i) => m[c][pr[i]]++);
  P(`### ${sname(s)}`);
  table(["current \\ proposed", ...L], m.map((row, i) => [L[i], ...row]));
  const down = recs.filter((r, i) => (r.kev || r.ssvc.exploitation === "active") && pr[i] > cu[i]);
  const kevAct = recs.filter((r, i) => (r.kev || r.ssvc.exploitation === "active") && pr[i] !== 0);
  P(`schedule to track: ${m[1][2]}. KEV or Exploitation=active moved down: ${down.length}; not at act under proposed: ${kevAct.length}`);
  P();
}

// KEV recall without row 1
P("## KEV recall with row 1 removed");
const cur2 = (r, i, c) => { if (i && (ge(r.epss, 0.1) || ge(r.curScore, 9))) return 0; if (c && ge(r.curScore, 9)) return 0; if (ge(r.curScore, 7) || ge(r.epss, 0.1)) return 1; return 2; };
const prop2 = (r, i) => { const s = r.ssvc; if (i && s.automatable === "yes" && s.impact === "total") return 0; if (i && ge(r.epss, 0.1)) return 0; if (s.automatable === "yes" || s.exploitation === "poc" || ge(r.epss, 0.04) || (ge(r.bestScore, 9) && r.best && r.best.av === "N" && r.best.pr === "N")) return 1; return 2; };
const rrows = [];
for (const i of [1, 0]) {
  for (const [name, f] of [["current (crit not high)", (r) => cur2(r, i, 0)], ["proposed (row 1 removed: KEV and Exploitation=active)", (r) => prop2(r, i)]]) {
    const lv2 = kevRecs.map(f);
    rrows.push([`internet=${i ? "yes" : "no"}`, name, kevRecs.length, lv2.filter((x) => x === 0).length, lv2.filter((x) => x <= 1).length]);
  }
}
table(["setting", "table", "KEV CVEs", "reach act", "reach >= schedule"], rrows);
P("Per KEV CVE (internet=no; levels 0=act 1=schedule 2=track):");
for (const r of kevRecs) P(`- ${r.id} cvss=${r.curScore}/${r.bestScore} epss=${r.epss} ssvc=${JSON.stringify(r.ssvc)} cur=${cur2(r, 0, 0)} prop=${prop2(r, 0)}`);
P();

// A
P("## Analysis A: no SSVC");
const Arows = [];
for (const s of settings) {
  const cu = recs.map((r) => current(r, s[0], s[1])[0]);
  const i1 = recs.map((r) => proposed(r, s[0], NOSSVC)[0]);
  const i2 = recs.map((r, k) => Math.min(i1[k], cu[k])); // all SSVC fields missing, so the floor applies to every record
  const a = count(cu), b = count(i1), c = count(i2);
  Arows.push([sname(s), a.join(" / "), b.join(" / "), c.join(" / "), i1.filter((x, k) => x > cu[k]).length, i2.filter((x, k) => x > cu[k]).length]);
}
table(["setting", "current", "(i) missing never matches", "(ii) floor", "lower than current under (i)", "lower under (ii)"], Arows);
{
  const k = recs.map((r) => proposed(r, 0, NOSSVC)[0]); const cu = recs.map((r) => current(r, 0, 0)[0]);
  const m = [[0, 0, 0], [0, 0, 0], [0, 0, 0]]; cu.forEach((c, i) => m[c][k[i]]++);
  P("Movement matrix for (i), internet=no, not high:");
  table(["current \\ no-SSVC proposed", ...L], m.map((row, i) => [L[i], ...row]));
}

// B
P("## Analysis B: internet yes vs no under the proposed table");
{
  const ch = {};
  let n = 0;
  for (const r of recs) {
    const y = proposed(r, 1), no = proposed(r, 0);
    if (y[0] !== no[0]) { n++; const k = `${L[no[0]]} -> ${L[y[0]]} via row ${y[1]}`; (ch[k] = ch[k] || []).push(r.id); }
  }
  P(`CVEs changing level: ${n}`);
  table(["change (no -> yes)", "count"], Object.entries(ch).map(([k, v]) => [k, v.length]));
  P(`Matching row 2 (internet=yes): ${recs.filter((r) => proposed(r, 1)[1] === 2).length}; row 3: ${recs.filter((r) => proposed(r, 1)[1] === 3).length}`);
  P();
}

// C
P("## Analysis C: schedule to track");
const bandOf = (x) => (x === null ? "none" : x >= 9 ? "9.0+" : x >= 8 ? "8.0-8.9" : x >= 7 ? "7.0-7.9" : "below 7");
const cnt = (arr, f) => { const m = {}; for (const r of arr) { const k = f(r); m[k] = (m[k] || 0) + 1; } return Object.entries(m).sort((a, b) => b[1] - a[1]); };
for (const s of settings) {
  P(`${sname(s)}: ${recs.filter((r) => current(r, s[0], s[1])[0] === 1 && proposed(r, s[0])[0] === 2).length} CVEs move schedule to track`);
}
P();
const base = recs.filter((r) => current(r, 0, 0)[0] === 1 && proposed(r, 0)[0] === 2);
const baseYes = recs.filter((r) => current(r, 1, 0)[0] === 1 && proposed(r, 1)[0] === 2);
P(`Set used below: internet=no, criticality=not high (${base.length} CVEs). Internet=yes differs by ${base.filter((r) => !baseYes.includes(r)).length} removed and ${baseYes.filter((r) => !base.includes(r)).length} added.`);
P();
P("Current-table row that held them: " + JSON.stringify(cnt(base, (r) => current(r, 0, 0)[1])));
P("By vendor (affected[0].vendor):"); table(["vendor", "count"], cnt(base, (r) => r.vendor));
P("By CVSS band (current-table CVSS, CNA else ADP):"); table(["band", "count"], cnt(base, (r) => bandOf(r.curScore)));
P("By CVSS band (more severe of CNA/ADP):"); table(["band", "count"], cnt(base, (r) => bandOf(r.bestScore)));
P("By attack vector / privileges required (more severe CVSS):"); table(["AV / PR", "count"], cnt(base, (r) => `AV:${r.best ? r.best.av : "?"} PR:${r.best ? r.best.pr : "?"}`));
P("By SSVC (Exploitation / Automatable / Technical Impact):"); table(["SSVC", "count"], cnt(base, (r) => `${r.ssvc.exploitation ?? "-"} / ${r.ssvc.automatable ?? "-"} / ${r.ssvc.impact ?? "-"}`));
P("By EPSS band:"); table(["EPSS", "count"], cnt(base, (r) => (r.epss === null ? "missing" : r.epss >= 0.1 ? ">=0.10" : r.epss >= 0.04 ? "0.04-0.099" : r.epss >= 0.01 ? "0.01-0.039" : "<0.01")));
const s149 = base.filter((r) => !ge(r.curScore, 9));
P(`Subset that moves in all four settings (CVSS below 9.0): ${s149.length}; AV:N and PR:N within it: ${s149.filter((r) => r.best && r.best.av === "N" && r.best.pr === "N").length}`);
P(`The 9.0+ band (internet=no, not high only): ${base.length - s149.length}; AV:N and PR:N within it: ${base.filter((r) => ge(r.curScore, 9) && r.best.av === "N" && r.best.pr === "N").length}`);
P();
const nopr = base.filter((r) => r.best && r.best.av === "N" && r.best.pr === "N");
P(`AV:N and PR:N among them: ${nopr.length}`);
table(["id", "vendor", "CVSS (best)", "EPSS", "SSVC E/A/TI"], nopr.map((r) => [r.id, r.vendor, r.bestScore, r.epss, `${r.ssvc.exploitation ?? "-"}/${r.ssvc.automatable ?? "-"}/${r.ssvc.impact ?? "-"}`]));

console.log(out.join("\n"));
