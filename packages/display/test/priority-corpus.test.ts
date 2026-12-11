// Oracle for the priority table over the frozen corpus (C-02). Expected numbers come from
// docs/research/2026-12-02-priority-table-measurements.md and -recheck.md (section 2 rows 5 and 8,
// section 5), not from this code. If the build disagrees, find out why; never edit the numbers.
import assert from "node:assert/strict";
import { test } from "node:test";
import { type CveSignals, type PriorityDevice, priority, type TableLevel } from "../src/priority.ts";
import { type CorpusRecord, loadCorpus } from "./corpus-adapter.ts";

// Recheck section 5: AV:N, PR:N, CVSS 7.0 to 8.9, track at threshold 9.0.
const RECHECK_21 = [
  "CVE-2026-54409",
  "CVE-2026-55110",
  "CVE-2026-55113",
  "CVE-2026-20156",
  "CVE-2026-121637",
  "CVE-2026-86126",
  "CVE-2026-107154",
  "CVE-2026-107155",
  "CVE-2026-26248",
  "CVE-2026-121528",
  "CVE-2026-126162",
  "CVE-2026-126163",
  "CVE-2026-126176",
  "CVE-2026-126177",
  "CVE-2026-126242",
  "CVE-2026-126245",
  "CVE-2026-126255",
  "CVE-2026-126256",
  "CVE-2026-116838",
  "CVE-2026-116839",
  "CVE-2026-110455",
];

const INTERNET: PriorityDevice = { internet_facing: true };
const INTERNAL: PriorityDevice = { internet_facing: false };

let corpus: CorpusRecord[] | undefined;
function records(): CorpusRecord[] {
  corpus ??= loadCorpus();
  assert.equal(corpus.length, 402, "frozen corpus has 402 records");
  return corpus;
}

function levels(device: PriorityDevice, opts?: { row4Cvss?: number }): Map<string, string> {
  const out = new Map<string, string>();
  for (const r of records()) out.set(r.id, priority({ cve_id: r.id, status: "affected" }, device, r.signals, opts).level);
  return out;
}

function tally(m: Map<string, string>): [number, number, number] {
  const t: Record<TableLevel, number> = { act: 0, schedule: 0, track: 0 };
  for (const level of m.values()) {
    assert.ok(level === "act" || level === "schedule" || level === "track", `unexpected level ${level}`);
    t[level]++;
  }
  return [t.act, t.schedule, t.track];
}

function moves(from: Map<string, string>, to: Map<string, string>): string[] {
  const out: string[] = [];
  for (const [id, level] of from) if (to.get(id) !== level) out.push(`${id} ${level}->${to.get(id)}`);
  return out.sort();
}

// Recheck section 1 adapter sanity figures: every record has an EPSS score; each record's CVSS
// comes from exactly one container; 8 records are in KEV.
test("adapter sanity: 402 EPSS; 385 CNA only, 17 ADP only, 0 both; 8 KEV", () => {
  const all = records();
  const count = (f: (s: CveSignals) => boolean) => all.filter((r) => f(r.signals)).length;
  assert.equal(count((s) => s.epss !== null), 402);
  assert.equal(count((s) => s.cvss_cna !== null && s.cvss_adp === null), 385);
  assert.equal(count((s) => s.cvss_cna === null && s.cvss_adp !== null), 17);
  assert.equal(count((s) => s.cvss_cna !== null && s.cvss_adp !== null), 0);
  assert.equal(count((s) => s.kev !== null), 8);
});

test("corpus at row-4 CVSS 9.0, internet-facing device: 53 / 115 / 234 (act / schedule / track)", () => {
  assert.deepEqual(tally(levels(INTERNET, { row4Cvss: 9.0 })), [53, 115, 234]);
});

test("corpus at row-4 CVSS 9.0, device tagged not internet-facing: 8 / 160 / 234", () => {
  assert.deepEqual(tally(levels(INTERNAL, { row4Cvss: 9.0 })), [8, 160, 234]);
});

for (const [name, device] of [
  ["internet-facing", INTERNET],
  ["not internet-facing", INTERNAL],
] as const) {
  test(`corpus at the default 7.0, ${name}: exactly the 21 recheck IDs move from track to schedule`, () => {
    const expected = RECHECK_21.map((id) => `${id} track->schedule`).sort();
    assert.equal(new Set(RECHECK_21).size, 21);
    assert.deepEqual(moves(levels(device, { row4Cvss: 9.0 }), levels(device)), expected);
  });
}

// Recheck section 3, column "(ii) floor": every SSVC value removed, so every record takes the
// higher of the adopted table and the 2026-11-24 table. The corpus itself has no record with
// missing SSVC, so this is the only corpus run of the floor.
for (const [name, device, expected] of [
  ["internet yes, criticality high", { internet_facing: true, criticality: 3 }, [83, 227, 92]],
  ["internet yes, criticality not high", { internet_facing: true, criticality: 1 }, [83, 227, 92]],
  ["internet no, criticality high", { internet_facing: false, criticality: 3 }, [81, 229, 92]],
  ["internet no, criticality not high", { internet_facing: false, criticality: 1 }, [8, 302, 92]],
] as const) {
  test(`corpus with all SSVC removed (the floor), ${name}: ${expected.join(" / ")}`, () => {
    const out = new Map<string, string>();
    for (const r of records()) {
      const signals = { ...r.signals, ssvc: { exploitation: null, automatable: null, technical_impact: null } };
      out.set(r.id, priority({ cve_id: r.id, status: "affected" }, device, signals as CveSignals).level);
    }
    assert.deepEqual(tally(out), [...expected]);
  });
}
