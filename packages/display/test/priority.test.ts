// Expected behaviour of the adopted priority table (D-34; ARCHITECTURE section 6; site pivot
// plan U4.18 and P1). Synthetic fixtures; the corpus oracle is priority-corpus.test.ts.
import assert from "node:assert/strict";
import { test } from "node:test";
import { type CvssMetric, chooseCvss, pickContainerCvss } from "../src/cvss.ts";
import {
  type CveSignals,
  comparePriority,
  type PriorityDevice,
  type PriorityItem,
  type PriorityReason,
  priority,
} from "../src/priority.ts";

const AFFECTED: PriorityItem = { cve_id: "CVE-2099-0001", status: "affected" };
const INTERNET: PriorityDevice = { internet_facing: true };
const INTERNAL: PriorityDevice = { internet_facing: false };

function v31(score: number, av: string, pr: string): CvssMetric {
  return { version: "3.1", score, vector: `CVSS:3.1/AV:${av}/AC:L/PR:${pr}/UI:N/S:U/C:H/I:H/A:H`, av, pr };
}

// A record that matches no row: SSVC fully assessed and quiet, low EPSS, local CVSS.
function quiet(overrides: Partial<CveSignals> = {}): CveSignals {
  return {
    status: "ok",
    kev: null,
    epss: 0.001,
    cvss_cna: v31(5.5, "L", "L"),
    cvss_adp: null,
    ssvc: { exploitation: "none", automatable: "no", technical_impact: "partial" },
    ...overrides,
  };
}

function ssvc(
  exploitation: "none" | "poc" | "active" | null,
  automatable: "yes" | "no" | null,
  technical_impact: "partial" | "total" | null,
) {
  return { exploitation, automatable, technical_impact };
}

const ROW1_REASONS: PriorityReason[] = ["kev", "ssvc_active"];
const ROW23_REASONS: PriorityReason[] = ["kev", "ssvc_active", "epss_0.10"];

function hasNone(reasons: PriorityReason[], banned: PriorityReason[]): void {
  for (const r of banned) assert.ok(!reasons.includes(r), `unexpected reason ${r} in ${JSON.stringify(reasons)}`);
}

// ---- one fixture per row; each matches its row and no row above ----

test("row 1: a KEV record is act with reason kev", () => {
  const r = priority(AFFECTED, INTERNAL, quiet({ kev: { due_date: "2026-12-15", ransomware: false } }));
  assert.equal(r.level, "act");
  assert.ok(r.priority_reasons.includes("kev"));
});

test("row 1: SSVC Exploitation = active (not in KEV) is act with reason ssvc_active", () => {
  const r = priority(AFFECTED, INTERNAL, quiet({ ssvc: ssvc("active", "no", "partial") }));
  assert.equal(r.level, "act");
  assert.ok(r.priority_reasons.includes("ssvc_active"));
  hasNone(r.priority_reasons, ["kev"]);
});

test("row 2: internet-facing, Automatable = yes and Technical Impact = total is act, not row 1", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ ssvc: ssvc("none", "yes", "total") }));
  assert.equal(r.level, "act");
  for (const want of ["internet_facing", "automatable", "total_impact"] as PriorityReason[])
    assert.ok(r.priority_reasons.includes(want), `missing ${want}`);
  hasNone(r.priority_reasons, ROW1_REASONS);
  assert.equal(r.urgent, false, "urgent is a row 1 badge only");
});

test("row 3: internet-facing and EPSS 0.10 exactly is act, not rows 1 or 2", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ epss: 0.1 }));
  assert.equal(r.level, "act");
  assert.ok(r.priority_reasons.includes("epss_0.10"));
  hasNone(r.priority_reasons, ROW1_REASONS);
  assert.equal(r.urgent, false);
});

test("row 4: Automatable = yes on a device tagged not internet-facing is schedule", () => {
  const r = priority(AFFECTED, INTERNAL, quiet({ ssvc: ssvc("none", "yes", "total") }));
  assert.equal(r.level, "schedule");
  assert.ok(r.priority_reasons.includes("automatable"));
  hasNone(r.priority_reasons, ROW23_REASONS);
});

test("row 4: Exploitation = poc is schedule with reason ssvc_poc", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ ssvc: ssvc("poc", "no", "partial") }));
  assert.equal(r.level, "schedule");
  assert.ok(r.priority_reasons.includes("ssvc_poc"));
  hasNone(r.priority_reasons, ROW23_REASONS);
});

test("row 4: EPSS 0.04 exactly on an internet-facing device is schedule (below row 3)", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ epss: 0.04 }));
  assert.equal(r.level, "schedule");
  assert.ok(r.priority_reasons.includes("epss_0.04"));
  hasNone(r.priority_reasons, ROW23_REASONS);
});

test("row 4: AV:N, PR:N and CVSS 7.0 exactly is schedule at the default threshold", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: v31(7.0, "N", "N") }));
  assert.equal(r.level, "schedule");
  assert.ok(r.priority_reasons.includes("network_no_login_cvss_7"));
  hasNone(r.priority_reasons, ROW23_REASONS);
});

test("row 4: opts.row4Cvss = 9.0 turns off the no-login clause for CVSS 8.8 (track)", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: v31(8.8, "N", "N") }), { row4Cvss: 9.0 });
  assert.equal(r.level, "track");
});

test("row 4: AV:N with PR:L at CVSS 9.8 does not meet the no-login clause (track)", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: v31(9.8, "N", "L") }));
  assert.equal(r.level, "track");
});

test("row 5: a record that matches no row is track", () => {
  const r = priority(AFFECTED, INTERNET, quiet());
  assert.equal(r.level, "track");
  assert.equal(r.urgent, false);
  assert.equal(r.ssvc_note, null);
});

// ---- missing SSVC: not assessed, floor at the 2026-11-24 table ----

test("missing SSVC: CVSS 8.8 AV:N PR:L EPSS 0.001 shows not assessed and is schedule via the floor", () => {
  const r = priority(
    AFFECTED,
    INTERNAL,
    quiet({ cvss_cna: v31(8.8, "N", "L"), epss: 0.001, ssvc: ssvc(null, null, null) }),
  );
  assert.equal(r.level, "schedule");
  assert.equal(r.ssvc_note, "not assessed");
  assert.ok(r.priority_reasons.includes("ssvc_not_assessed"));
  assert.ok(r.priority_reasons.includes("floor_2026_11_24"));
});

test("missing SSVC: one missing field is enough for not assessed and the floor", () => {
  const r = priority(AFFECTED, INTERNAL, quiet({ cvss_cna: v31(7.5, "L", "L"), ssvc: ssvc("none", null, "partial") }));
  assert.equal(r.level, "schedule");
  assert.equal(r.ssvc_note, "not assessed");
});

test("missing SSVC: the floor never lowers a level the new table gives (EPSS 0.05, CVSS 5.5: schedule)", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ epss: 0.05, ssvc: ssvc(null, null, null) }));
  assert.equal(r.level, "schedule");
  assert.equal(r.ssvc_note, "not assessed");
  hasNone(r.priority_reasons, ["floor_2026_11_24"]);
});

test("missing SSVC: floor row 2, untagged device and CVSS 9.5 AV:L, is act", () => {
  const r = priority(AFFECTED, {}, quiet({ cvss_cna: v31(9.5, "L", "L"), ssvc: ssvc(null, null, null) }));
  assert.equal(r.level, "act");
  assert.ok(r.priority_reasons.includes("floor_2026_11_24"));
});

test("missing SSVC: floor row 3, criticality 3, not internet-facing, CVSS 9.1 AV:L, is act", () => {
  const r = priority(
    AFFECTED,
    { internet_facing: false, criticality: 3 },
    quiet({ cvss_cna: v31(9.1, "L", "L"), ssvc: ssvc(null, null, null) }),
  );
  assert.equal(r.level, "act");
  assert.ok(r.priority_reasons.includes("floor_2026_11_24"));
});

test("missing SSVC: criticality 3 with full SSVC does not use the floor (CVSS 9.1 AV:L: track)", () => {
  const r = priority(AFFECTED, { internet_facing: false, criticality: 3 }, quiet({ cvss_cna: v31(9.1, "L", "L") }));
  assert.equal(r.level, "track");
  assert.equal(r.ssvc_note, null);
});

// ---- internet-facing tag ----

test("untagged device ranks as internet-facing with reason internet_facing_assumed", () => {
  const r = priority(AFFECTED, {}, quiet({ ssvc: ssvc("none", "yes", "total") }));
  assert.equal(r.level, "act");
  assert.ok(r.priority_reasons.includes("internet_facing_assumed"));
});

test("untagged device reaches row 3 on EPSS 0.10", () => {
  const r = priority(AFFECTED, {}, quiet({ epss: 0.2 }));
  assert.equal(r.level, "act");
  assert.ok(r.priority_reasons.includes("internet_facing_assumed"));
});

test("device tagged not internet-facing never reaches rows 2 and 3", () => {
  const r2 = priority(AFFECTED, INTERNAL, quiet({ ssvc: ssvc("none", "yes", "total"), epss: 0.9 }));
  assert.equal(r2.level, "schedule");
  hasNone(r2.priority_reasons, ["internet_facing", "internet_facing_assumed"]);
});

test("explicitly tagged internet-facing device does not carry internet_facing_assumed", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ ssvc: ssvc("none", "yes", "total") }));
  hasNone(r.priority_reasons, ["internet_facing_assumed"]);
});

// ---- urgent badge ----

test("urgent: row 1 item on an internet-facing device has the badge; level stays act", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ kev: { due_date: "2026-12-15", ransomware: false } }));
  assert.equal(r.level, "act");
  assert.equal(r.urgent, true);
});

test("urgent: row 1 item on an untagged device has the badge", () => {
  const r = priority(AFFECTED, {}, quiet({ ssvc: ssvc("active", "no", "partial") }));
  assert.equal(r.urgent, true);
});

test("urgent: row 1 item with Automatable = yes on a not internet-facing device has the badge", () => {
  const r = priority(AFFECTED, INTERNAL, quiet({ ssvc: ssvc("active", "yes", "partial") }));
  assert.equal(r.level, "act");
  assert.equal(r.urgent, true);
});

test("urgent: row 1 item with Technical Impact = total on a not internet-facing device has the badge", () => {
  const r = priority(AFFECTED, INTERNAL, quiet({ ssvc: ssvc("active", "no", "total") }));
  assert.equal(r.level, "act");
  assert.equal(r.urgent, true);
});

test("urgent: row 1, not internet-facing, Automatable = no, Technical Impact = partial has no badge", () => {
  const r = priority(AFFECTED, INTERNAL, quiet({ kev: { due_date: "2026-12-15", ransomware: true } }));
  assert.equal(r.level, "act");
  assert.equal(r.urgent, false);
});

test("urgent is never a level", () => {
  const cases: CveSignals[] = [
    quiet({ kev: { due_date: "2026-12-15", ransomware: true }, ssvc: ssvc("active", "yes", "total") }),
    quiet({ ssvc: ssvc("none", "yes", "total") }),
    quiet({ epss: 0.5 }),
  ];
  for (const s of cases) {
    const r = priority(AFFECTED, INTERNET, s);
    assert.notEqual(r.level as string, "urgent");
    assert.equal(r.level, "act");
  }
});

// ---- KEV sort and ransomware flag ----

test("KEV items carry the due date and the ransomware flag", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ kev: { due_date: "2026-07-17", ransomware: true } }));
  assert.equal(r.kev_due_date, "2026-07-17");
  assert.equal(r.kev_ransomware, true);
  const n = priority(AFFECTED, INTERNET, quiet({ kev: { due_date: "2026-11-23", ransomware: false } }));
  assert.equal(n.kev_ransomware, false);
});

test("KEV items sort by KEV due date, earliest first", () => {
  const mk = (id: string, due: string) =>
    priority({ cve_id: id, status: "affected" }, INTERNET, quiet({ kev: { due_date: due, ransomware: false } }));
  const items = [mk("CVE-A", "2026-11-23"), mk("CVE-B", "2026-07-17"), mk("CVE-C", "2026-10-04")];
  assert.deepEqual(
    [...items].sort(comparePriority).map((r) => r.cve_id),
    ["CVE-B", "CVE-C", "CVE-A"],
  );
});

test("KEV due date sorts before device criticality", () => {
  const early = priority(
    { cve_id: "CVE-EARLY", status: "affected" },
    { internet_facing: true, criticality: 1 },
    quiet({ kev: { due_date: "2026-07-17", ransomware: false } }),
  );
  const late = priority(
    { cve_id: "CVE-LATE", status: "affected" },
    { internet_facing: true, criticality: 3 },
    quiet({ kev: { due_date: "2026-11-23", ransomware: false } }),
  );
  assert.deepEqual(
    [late, early].sort(comparePriority).map((r) => r.cve_id),
    ["CVE-EARLY", "CVE-LATE"],
  );
});

test("within a level, device criticality high sorts first (a sort key, not a row)", () => {
  const s = quiet({ ssvc: ssvc("none", "yes", "total") });
  const low = priority({ cve_id: "CVE-LOW", status: "affected" }, { internet_facing: true, criticality: 1 }, s);
  const high = priority({ cve_id: "CVE-HIGH", status: "affected" }, { internet_facing: true, criticality: 3 }, s);
  assert.equal(low.level, high.level, "criticality never changes the level");
  assert.deepEqual(
    [low, high].sort(comparePriority).map((r) => r.cve_id),
    ["CVE-HIGH", "CVE-LOW"],
  );
});

// ---- CVSS choice ----

test("CNA and ADP differ: the more severe ADP score and its vector are used (reason cvss_adp)", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: v31(7.5, "L", "N"), cvss_adp: v31(8.1, "N", "N") }));
  assert.equal(r.level, "schedule");
  assert.ok(r.priority_reasons.includes("network_no_login_cvss_7"));
  assert.ok(r.priority_reasons.includes("cvss_adp"));
  assert.equal(r.cvss?.source, "adp");
  assert.equal(r.cvss?.score, 8.1);
});

test("CNA and ADP differ: the more severe CNA score and its vector are used", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: v31(9.1, "L", "N"), cvss_adp: v31(8.1, "N", "N") }));
  assert.equal(r.level, "track", "the CNA vector is AV:L, so no-login does not apply");
  hasNone(r.priority_reasons, ["cvss_adp"]);
  assert.equal(r.cvss?.source, "cna");
});

test("CNA and ADP equal: CNA and its vector are used", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: v31(7.5, "L", "N"), cvss_adp: v31(7.5, "N", "N") }));
  assert.equal(r.level, "track");
  hasNone(r.priority_reasons, ["cvss_adp"]);
  assert.equal(r.cvss?.source, "cna");
});

test("chooseCvss: higher score wins with its own vector; tie goes to CNA; one alone is used", () => {
  const cna = v31(7.5, "L", "N");
  const adp = v31(8.1, "N", "N");
  assert.deepEqual(chooseCvss(cna, adp), { ...adp, source: "adp" });
  assert.deepEqual(chooseCvss(adp, cna), { ...adp, source: "cna" });
  const tie = v31(7.5, "N", "N");
  assert.deepEqual(chooseCvss(cna, tie), { ...cna, source: "cna" });
  assert.deepEqual(chooseCvss(null, adp), { ...adp, source: "adp" });
  assert.deepEqual(chooseCvss(cna, null), { ...cna, source: "cna" });
  assert.equal(chooseCvss(null, null), null);
});

test("pickContainerCvss: one container with v3.1 and v4.0 uses v3.1", () => {
  const m = pickContainerCvss([
    { format: "CVSS", cvssV4_0: { version: "4.0", baseScore: 9.3, vectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N" } },
    { format: "CVSS", cvssV3_1: { version: "3.1", baseScore: 8.8, vectorString: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" } },
  ]);
  assert.deepEqual(m, {
    version: "3.1",
    score: 8.8,
    vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    av: "N",
    pr: "L",
  });
});

test("pickContainerCvss: order is v3.1, v3.0, v4.0, v2.0", () => {
  const v30 = { cvssV3_0: { baseScore: 7.2, vectorString: "CVSS:3.0/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" } };
  const v40 = { cvssV4_0: { baseScore: 9.3, vectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N" } };
  const v20 = { cvssV2_0: { baseScore: 10.0, vectorString: "AV:N/AC:L/Au:N/C:C/I:C/A:C" } };
  assert.equal(pickContainerCvss([v40, v20, v30])?.version, "3.0");
  assert.equal(pickContainerCvss([v20, v40])?.version, "4.0");
  assert.equal(pickContainerCvss([v20])?.version, "2.0");
  assert.equal(pickContainerCvss([]), null);
  assert.equal(pickContainerCvss(undefined), null);
});

test("pickContainerCvss: a v2.0 vector has no PR (pr is null)", () => {
  const m = pickContainerCvss([{ cvssV2_0: { baseScore: 10.0, vectorString: "AV:N/AC:L/Au:N/C:C/I:C/A:C" } }]);
  assert.equal(m?.av, "N");
  assert.equal(m?.pr, null);
});

test("a v2.0-only AV:N record never meets row 4's no-login clause", () => {
  const v2: CvssMetric = { version: "2.0", score: 10.0, vector: "AV:N/AC:L/Au:N/C:C/I:C/A:C", av: "N", pr: null };
  const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: v2 }));
  assert.equal(r.level, "track");
  hasNone(r.priority_reasons, ["network_no_login_cvss_7"]);
});

// ---- signals unavailable ----

for (const status of ["missing", "stale", "hash_failed"] as const) {
  test(`signals ${status}: unknown (signals unavailable), never a lower level`, () => {
    const r = priority(AFFECTED, INTERNET, { status });
    assert.equal(r.level, "unknown");
    assert.equal(r.label, "unknown (signals unavailable)");
    assert.equal(r.urgent, false);
  });
}

// ---- unverified ----

test("unverified item gives check with the would-be level in priority_reasons", () => {
  const item: PriorityItem = { cve_id: "CVE-2099-0002", status: "unverified" };
  const act = priority(item, INTERNET, quiet({ kev: { due_date: "2026-12-15", ransomware: false } }));
  assert.equal(act.level, "check");
  assert.equal(act.would_be, "act");
  assert.ok(act.priority_reasons.includes("would_be_act"));
  const track = priority(item, INTERNET, quiet());
  assert.equal(track.level, "check");
  assert.equal(track.would_be, "track");
  assert.ok(track.priority_reasons.includes("would_be_track"));
});

test("affected item has no would-be level", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ epss: 0.05 }));
  assert.equal(r.would_be, null);
  hasNone(r.priority_reasons, ["would_be_act", "would_be_schedule", "would_be_track"]);
});
