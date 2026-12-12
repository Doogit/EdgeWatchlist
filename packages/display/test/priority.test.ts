// Expected behaviour of the adopted priority table (D-34; ARCHITECTURE section 6; site pivot
// plan U4.18 and P1). Synthetic fixtures; the corpus oracle is priority-corpus.test.ts.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { type CvssMetric, chooseCvss, isValidCvssMetric, pickContainerCvss } from "../src/cvss.ts";
import {
  type CveSignals,
  comparePriority,
  type PriorityDevice,
  type PriorityItem,
  type PriorityReason,
  priority,
  ROW4_CVSS_DEFAULT,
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

test("urgent: an unverified row 1 item keeps the badge of its would-be level; level stays check", () => {
  const item: PriorityItem = { cve_id: "CVE-2099-0004", status: "unverified" };
  const r = priority(item, INTERNET, quiet({ kev: { due_date: "2026-12-15", ransomware: false } }));
  assert.equal(r.level, "check");
  assert.equal(r.would_be, "act");
  assert.equal(r.urgent, true);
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

// ---- fetched signals are untrusted (rule 5): malformed input surfaces, never a silent lower level ----

// Builds signals that break the type, as a JSON file with odd values would.
const raw = (s: Record<string, unknown>): CveSignals => s as unknown as CveSignals;

test("M1: an unknown SSVC value counts as not assessed and takes the floor", () => {
  const base = quiet({ cvss_cna: v31(9.8, "L", "L") });
  for (const bad of [
    { exploitation: "public poc", automatable: "no", technical_impact: "partial" },
    { exploitation: "none", automatable: "Yes", technical_impact: "partial" },
    {},
  ]) {
    const r = priority(AFFECTED, {}, raw({ ...base, ssvc: bad }));
    assert.equal(r.ssvc_note, "not assessed", JSON.stringify(bad));
    assert.equal(r.level, "act", JSON.stringify(bad));
    assert.ok(r.priority_reasons.includes("floor_2026_11_24"));
  }
  const none = priority(AFFECTED, {}, raw({ ...base, ssvc: undefined }));
  assert.equal(none.ssvc_note, "not assessed");
  assert.equal(none.level, "act");
});

test("S1: a NaN CNA score gives unknown (signals invalid), not a silent pick", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: { ...v31(9.8, "N", "N"), score: Number.NaN }, cvss_adp: v31(9.8, "N", "N") }));
  assert.equal(r.level, "unknown");
  assert.ok(r.priority_reasons.includes("signals_invalid"));
});

test("S1: a NaN or string EPSS gives unknown (signals invalid)", () => {
  for (const epss of [Number.NaN, "0.5", undefined, 1.5, -0.1]) {
    const r = priority(AFFECTED, INTERNET, raw({ ...quiet(), epss }));
    assert.equal(r.level, "unknown", String(epss));
    assert.ok(r.priority_reasons.includes("signals_invalid"));
  }
});

test("S1: a non-finite row4Cvss option throws RangeError", () => {
  assert.throws(() => priority(AFFECTED, INTERNET, quiet(), { row4Cvss: Number.NaN }), RangeError);
});

test("S1: chooseCvss throws RangeError on a metric with a non-finite score", () => {
  assert.throws(() => chooseCvss({ ...v31(9.8, "N", "N"), score: Number.NaN }, v31(9.8, "N", "N")), RangeError);
});

test("S2: an unparseable CVSS vector gives unknown (signals invalid)", () => {
  for (const vectorString of ["", "cvss:3.1/av:n/ac:l/pr:n", "CVSS:3.1/MAV:N/MPR:N"]) {
    const m = pickContainerCvss([{ cvssV3_1: { baseScore: 9.8, vectorString } }]);
    const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: m }));
    assert.equal(r.level, "unknown", vectorString);
    assert.ok(r.priority_reasons.includes("signals_invalid"));
  }
});

test("S3: kev undefined gives unknown (signals invalid), never urgent and never reason kev", () => {
  const a = priority(AFFECTED, INTERNET, raw({ ...quiet(), kev: undefined }));
  assert.equal(a.level, "unknown");
  assert.equal(a.urgent, false);
  const b = priority(AFFECTED, INTERNAL, raw({ ...quiet({ ssvc: ssvc(null, null, null) }), kev: undefined }));
  assert.equal(b.level, "unknown");
  hasNone(b.priority_reasons, ["kev"]);
  assert.ok(b.priority_reasons.includes("signals_invalid"));
});

test("S4: unverified item with signals unavailable is check with reason signals_unavailable", () => {
  const r = priority({ cve_id: "CVE-2099-0003", status: "unverified" }, {}, { status: "missing" });
  assert.equal(r.level, "check");
  assert.equal(r.would_be, null);
  assert.ok(r.priority_reasons.includes("signals_unavailable"));
  const a = priority(AFFECTED, {}, { status: "stale" });
  assert.ok(a.priority_reasons.includes("signals_unavailable"));
});

test("S5: an untagged device always carries internet_facing_assumed, even at row 5", () => {
  const r = priority(AFFECTED, {}, quiet());
  assert.equal(r.level, "track");
  assert.ok(r.priority_reasons.includes("internet_facing_assumed"));
});

test("S6: a malformed KEV due date gives unknown (signals invalid)", () => {
  // null is "no due date" (valid); a missing key, a non-string or a non-ISO string stays invalid.
  for (const due_date of ["2026-7-17", "", "garbage", "2026-13-01", "null", undefined, 20261215]) {
    const r = priority(AFFECTED, INTERNET, quiet({ kev: { due_date, ransomware: false } as unknown as CveSignals["kev"] }));
    assert.equal(r.level, "unknown", String(due_date));
    assert.ok(r.priority_reasons.includes("signals_invalid"));
    assert.equal(r.kev_due_date, null);
  }
});

test("S6: a KEV ransomware value that is not boolean or null gives unknown (signals invalid)", () => {
  // A missing key, a string and a number stay invalid even with a valid due date.
  for (const ransomware of [undefined, "Known", 1]) {
    const r = priority(AFFECTED, INTERNET, quiet({ kev: { due_date: "2026-12-15", ransomware } as unknown as CveSignals["kev"] }));
    assert.equal(r.level, "unknown", String(ransomware));
    assert.ok(r.priority_reasons.includes("signals_invalid"), String(ransomware));
  }
});

// A schema-allowed KEV entry (signals.1.0: due_date and ransomware may be null).
const kevEntry = (due_date: string | null, ransomware: boolean | null): CveSignals["kev"] =>
  ({ due_date, ransomware }) as unknown as CveSignals["kev"];

test("KEV no due date: due_date null ranks act exactly as a dated entry, plus reason kev_no_due_date; no date is derived", () => {
  const signalSets = [quiet(), quiet({ ssvc: ssvc(null, null, null) }), quiet({ ssvc: ssvc("none", "yes", "total") })];
  for (const device of [INTERNET, INTERNAL, {}]) {
    for (const s of signalSets) {
      const dated = priority(AFFECTED, device, { ...s, kev: kevEntry("2026-12-15", false) });
      const undated = priority(AFFECTED, device, { ...s, kev: kevEntry(null, false) });
      const ctx = JSON.stringify({ device, ssvc: s.ssvc });
      assert.equal(undated.level, "act", ctx);
      assert.equal(undated.level, dated.level, ctx);
      assert.equal(undated.label, dated.label, ctx);
      assert.equal(undated.urgent, dated.urgent, ctx);
      assert.equal(undated.ssvc_note, dated.ssvc_note, ctx);
      assert.equal(undated.kev_due_date, null, ctx);
      assert.deepEqual([...undated.priority_reasons].sort(), [...dated.priority_reasons, "kev_no_due_date"].sort(), ctx);
      assert.ok(!(dated.priority_reasons as string[]).includes("kev_no_due_date"), ctx);
    }
  }
  const check = priority({ cve_id: "CVE-2099-0005", status: "unverified" }, INTERNET, quiet({ kev: kevEntry(null, true) }));
  assert.equal(check.level, "check");
  assert.equal(check.would_be, "act");
  assert.ok((check.priority_reasons as string[]).includes("kev_no_due_date"));
  assert.equal(check.kev_ransomware, true);
  assert.equal(check.kev_due_date, null);
  const datedCheck = priority({ cve_id: "CVE-2099-0006", status: "unverified" }, INTERNET, quiet({ kev: kevEntry("2026-12-15", true) }));
  for (const items of [[check, datedCheck], [datedCheck, check]]) {
    assert.deepEqual([...items].sort(comparePriority).map((r) => r.cve_id), ["CVE-2099-0006", "CVE-2099-0005"]);
  }
});

test("KEV no due date: ransomware null is valid and reads as not known ransomware (level unchanged)", () => {
  for (const due_date of ["2026-12-15", null]) {
    const r = priority(AFFECTED, INTERNAL, quiet({ kev: kevEntry(due_date, null) }));
    const known = priority(AFFECTED, INTERNAL, quiet({ kev: kevEntry(due_date, false) }));
    assert.equal(r.level, "act", String(due_date));
    assert.equal(r.kev_ransomware, false, String(due_date));
    assert.deepEqual(r.priority_reasons, known.priority_reasons, String(due_date));
    hasNone(r.priority_reasons, ["signals_invalid"]);
  }
});

test("KEV no due date: sorts after dated KEV items and before non-KEV items at the same level; criticality breaks ties", () => {
  const mk = (id: string, criticality: 1 | 2 | 3, kev: CveSignals["kev"], s = quiet()) =>
    priority({ cve_id: id, status: "affected" }, { internet_facing: true, criticality }, { ...s, kev });
  const datedLate = mk("CVE-DATED", 1, kevEntry("2026-12-30", false));
  const undatedLow = mk("CVE-UNDATED-LOW", 1, kevEntry(null, false));
  const undatedHigh = mk("CVE-UNDATED-HIGH", 3, kevEntry(null, false));
  const active = mk("CVE-ACTIVE", 3, null, quiet({ ssvc: ssvc("active", "no", "partial") }));
  const all = [active, undatedLow, undatedHigh, datedLate];
  for (const r of all) assert.equal(r.level, "act", r.cve_id);
  for (const items of [all, [...all].reverse()]) {
    assert.deepEqual(
      [...items].sort(comparePriority).map((r) => r.cve_id),
      ["CVE-DATED", "CVE-UNDATED-HIGH", "CVE-UNDATED-LOW", "CVE-ACTIVE"],
    );
  }
});

test("S6: comparePriority throws RangeError on a malformed KEV due date", () => {
  const good = priority(AFFECTED, INTERNET, quiet({ kev: { due_date: "2026-11-23", ransomware: false } }));
  const bad = { ...good, cve_id: "CVE-BAD", kev_due_date: "2026-7-17" };
  assert.throws(() => comparePriority(good, bad), RangeError);
  assert.throws(() => comparePriority(bad, good), RangeError);
});

// ---- second review: unknown status, device tags and CVSS metrics surface, never a lower level ----

test("R2-1: a status other than exactly affected or unverified gives check with reason status_unrecognised", () => {
  const kev = quiet({ kev: { due_date: "2026-12-15", ransomware: false } });
  for (const status of ["Unverified", "AFFECTED", "not_affected", undefined, null, 1]) {
    const item = { cve_id: "CVE-2099-0004", status } as unknown as PriorityItem;
    for (const s of [kev, quiet()]) {
      const r = priority(item, INTERNET, s);
      assert.equal(r.level, "check", String(status));
      assert.ok(r.priority_reasons.includes("status_unrecognised"), String(status));
    }
    const u = priority(item, INTERNET, { status: "missing" });
    assert.equal(u.level, "check", String(status));
    assert.ok(u.priority_reasons.includes("status_unrecognised"), String(status));
  }
});

test("R2-2: internet_facing that is not a boolean ranks as untagged (internet_facing_assumed)", () => {
  for (const internet_facing of [null, "no", "false", 0]) {
    const device = { internet_facing } as unknown as PriorityDevice;
    const r = priority(AFFECTED, device, quiet({ ssvc: ssvc("none", "yes", "total") }));
    assert.equal(r.level, "act", String(internet_facing));
    assert.ok(r.priority_reasons.includes("internet_facing_assumed"), String(internet_facing));
    hasNone(r.priority_reasons, ["internet_facing"]);
  }
});

test("R2-2: an invalid criticality ranks the device as untagged with reason device_tag_invalid, never lower", () => {
  const s = quiet({ cvss_cna: v31(9.1, "L", "L"), ssvc: ssvc(null, null, null) });
  const valid = priority(AFFECTED, { internet_facing: false, criticality: 3 }, s);
  assert.equal(valid.level, "act");
  for (const criticality of ["3", 0, 4, 2.5, null]) {
    const device = { internet_facing: false, criticality } as unknown as PriorityDevice;
    const r = priority(AFFECTED, device, s);
    assert.equal(r.level, "act", String(criticality));
    assert.ok(r.priority_reasons.includes("device_tag_invalid"), String(criticality));
    assert.ok(r.priority_reasons.includes("internet_facing_assumed"), String(criticality));
    assert.equal(r.device_criticality, null);
  }
});

test("R2-3: pickContainerCvss surfaces a malformed preferred metric, never a lower version or null", () => {
  const v20 = { cvssV2_0: { baseScore: 5.0, vectorString: "AV:N/AC:L/Au:N/C:P/I:P/A:P" } };
  const vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
  for (const metrics of [
    [{ cvssV3_1: { baseScore: "9.8", vectorString: vec } }, v20],
    [{ cvssV3_1: { baseScore: 11, vectorString: vec } }],
    [{ cvssV3_1: "junk" }, v20],
    [{ cvssV3_1: { baseScore: 9.8 } }, v20],
  ]) {
    const m = pickContainerCvss(metrics);
    assert.notEqual(m, null, JSON.stringify(metrics));
    assert.equal(m?.version, "3.1", JSON.stringify(metrics));
    assert.equal(isValidCvssMetric(m), false, JSON.stringify(metrics));
    const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: m }));
    assert.equal(r.level, "unknown", JSON.stringify(metrics));
    assert.ok(r.priority_reasons.includes("signals_invalid"));
  }
});

test("R2-4: a metric whose av/pr fields disagree with its vector is invalid", () => {
  const a: CvssMetric = { ...v31(8.0, "L", "H"), av: "N", pr: "N" };
  const b: CvssMetric = { ...v31(8.0, "N", "N"), av: "L", pr: "H" };
  for (const m of [a, b]) {
    assert.equal(isValidCvssMetric(m), false, m.vector);
    const r = priority(AFFECTED, INTERNET, quiet({ cvss_cna: m }));
    assert.equal(r.level, "unknown", m.vector);
    assert.ok(r.priority_reasons.includes("signals_invalid"));
  }
});

test("R2-4: a vector that does not parse for its version is invalid", () => {
  const bad: CvssMetric[] = [
    { version: "3.1", score: 9.8, vector: "garbage", av: "N", pr: "N" },
    { version: "3.1", score: 9.8, vector: "CVSS:3.1/AV:N/PR:N", av: "N", pr: "N" },
    { version: "3.0", score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", av: "N", pr: "N" },
    { version: "3.1", score: 9.8, vector: "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", av: "N", pr: "N" },
    { version: "4.0", score: 9.3, vector: "garbage AV:N PR:N", av: "N", pr: "N" },
    { version: "2.0", score: 10, vector: "garbage", av: "N", pr: null },
    { version: "2.0", score: 10, vector: "AV:P/AC:L/Au:N/C:C/I:C/A:C", av: "P", pr: null },
  ];
  for (const m of bad) assert.equal(isValidCvssMetric(m), false, `${m.version} ${m.vector}`);
});

test("R2-4: well-formed vectors of each version are valid", () => {
  const good: CvssMetric[] = [
    { version: "2.0", score: 10, vector: "AV:N/AC:L/Au:N/C:C/I:C/A:C", av: "N", pr: null },
    { version: "3.0", score: 7.2, vector: "CVSS:3.0/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", av: "A", pr: "H" },
    { version: "3.1", score: 9.8, vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", av: "N", pr: "N" },
    {
      version: "4.0",
      score: 9.3,
      vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
      av: "N",
      pr: "N",
    },
  ];
  for (const m of good) assert.equal(isValidCvssMetric(m), true, `${m.version} ${m.vector}`);
});

test("S7: src/ reads no file, network or clock (only relative ./name.ts imports)", () => {
  const dir = new URL("../src/", import.meta.url);
  const files = readdirSync(dir).filter((f) => f.endsWith(".ts"));
  assert.ok(files.length > 0);
  for (const f of files) {
    const text = readFileSync(new URL(f, dir), "utf8");
    for (const m of text.matchAll(/\bfrom\s+["']([^"']+)["']|\bimport\s*\(\s*["']?([^"')]*)|\bimport\s+["']([^"']+)["']/g)) {
      const spec = m[1] ?? m[2] ?? m[3] ?? "";
      assert.match(spec, /^\.\/[\w-]+\.ts$/, `${f}: import "${spec}" is not a relative ./name.ts`);
    }
    for (const banned of [/\brequire\s*\(/, /\bfetch\s*\(/, /\bDate\b/, /\bperformance\b/, /\bprocess\./, /\bDeno\./]) {
      assert.doesNotMatch(text, banned, `${f} uses ${banned}`);
    }
  }
});

// ---- review round 3: order cases that a wrong implementation would have passed ----

test("R3-1: pickContainerCvss: one container with v3.0 and v3.1 uses v3.1, in either array order", () => {
  const v30 = { cvssV3_0: { baseScore: 7.2, vectorString: "CVSS:3.0/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" } };
  const v31m = { cvssV3_1: { baseScore: 9.8, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } };
  for (const metrics of [[v30, v31m], [v31m, v30], [{ ...v30, ...v31m }]]) {
    const m = pickContainerCvss(metrics);
    assert.equal(m?.version, "3.1");
    assert.equal(m?.score, 9.8);
  }
});

test("R3-2: within a level, a KEV item sorts before a non-KEV item whatever their criticality", () => {
  const kev = priority(
    { cve_id: "CVE-KEV", status: "affected" },
    { internet_facing: true, criticality: 1 },
    quiet({ kev: { due_date: "2026-12-15", ransomware: false } }),
  );
  const active = priority(
    { cve_id: "CVE-ACTIVE", status: "affected" },
    { internet_facing: true, criticality: 3 },
    quiet({ ssvc: ssvc("active", "no", "partial") }),
  );
  assert.equal(kev.level, "act");
  assert.equal(active.level, "act");
  for (const items of [
    [kev, active],
    [active, kev],
  ]) {
    assert.deepEqual(
      items.sort(comparePriority).map((r) => r.cve_id),
      ["CVE-KEV", "CVE-ACTIVE"],
    );
  }
});

test("R3-2: within a level, a device with no criticality tag sorts after a tagged one", () => {
  const s = quiet({ ssvc: ssvc("none", "yes", "total") });
  const tagged = priority({ cve_id: "CVE-TAGGED", status: "affected" }, { internet_facing: true, criticality: 1 }, s);
  const untagged = priority({ cve_id: "CVE-UNTAGGED", status: "affected" }, { internet_facing: true }, s);
  assert.equal(tagged.level, untagged.level);
  for (const items of [
    [tagged, untagged],
    [untagged, tagged],
  ]) {
    assert.deepEqual(
      items.sort(comparePriority).map((r) => r.cve_id),
      ["CVE-TAGGED", "CVE-UNTAGGED"],
    );
  }
});

// ---- review round 4: the 2026-11-24 floor's CVSS choice and boundaries ----

const NO_SSVC = ssvc(null, null, null);
const floorLevel = (device: PriorityDevice, score: number) =>
  priority(AFFECTED, device, quiet({ cvss_cna: v31(score, "L", "L"), ssvc: NO_SSVC })).level;

test("R4-1: the floor uses the chosen (more severe) CVSS score, here ADP", () => {
  const r = priority(
    AFFECTED,
    { internet_facing: false, criticality: 3 },
    quiet({ cvss_cna: v31(6.0, "L", "L"), cvss_adp: v31(9.5, "L", "L"), ssvc: NO_SSVC }),
  );
  assert.equal(r.level, "act");
  assert.ok(r.priority_reasons.includes("floor_2026_11_24"));
  assert.ok(r.priority_reasons.includes("cvss_adp"));
});

test("R4-2: floor row 2 fires at CVSS 9.0 exactly on an internet-facing device, not at 8.9", () => {
  assert.equal(floorLevel(INTERNET, 9.0), "act");
  assert.equal(floorLevel(INTERNET, 8.9), "schedule");
});

test("R4-2: floor row 3 needs criticality 3 and CVSS 9.0 or more", () => {
  assert.equal(floorLevel({ internet_facing: false, criticality: 3 }, 9.0), "act");
  assert.equal(floorLevel({ internet_facing: false, criticality: 3 }, 8.9), "schedule");
  assert.equal(floorLevel({ internet_facing: false, criticality: 2 }, 9.5), "schedule");
  assert.equal(floorLevel({ internet_facing: false }, 9.5), "schedule");
});

test("R4-2: floor row 4 fires at CVSS 7.0 exactly; 6.9 is track; EPSS 0.10 alone gives schedule", () => {
  assert.equal(floorLevel(INTERNAL, 7.0), "schedule");
  assert.equal(floorLevel(INTERNAL, 6.9), "track");
  const epssOnly = priority(AFFECTED, INTERNAL, quiet({ epss: 0.1, ssvc: NO_SSVC }));
  assert.equal(epssOnly.level, "schedule");
});

test("ROW4_CVSS_DEFAULT is 7.0 and is what priority() uses without opts", () => {
  assert.equal(ROW4_CVSS_DEFAULT, 7.0);
  const at = (score: number) =>
    priority(AFFECTED, INTERNAL, quiet({ cvss_cna: v31(score, "N", "N") })).level;
  assert.equal(at(ROW4_CVSS_DEFAULT), "schedule");
  assert.equal(at(6.9), "track");
});

test("a missing SSVC field never matches a row on its own (quiet record stays track)", () => {
  const cases = [
    ssvc(null, null, null),
    ssvc(null, "no", "partial"),
    ssvc("none", null, "partial"),
    ssvc("none", "no", null),
  ];
  for (const s of cases) {
    const r = priority(AFFECTED, INTERNET, quiet({ ssvc: s }));
    assert.equal(r.level, "track", JSON.stringify(s));
    assert.equal(r.ssvc_note, "not assessed");
    hasNone(r.priority_reasons, ["ssvc_active", "ssvc_poc", "automatable", "total_impact"]);
  }
});

test("a missing SSVC field does not complete row 2 (Automatable yes, Technical Impact missing)", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ ssvc: ssvc("none", "yes", null) }));
  assert.notEqual(r.level, "act");
  hasNone(r.priority_reasons, ["total_impact"]);
  const r2 = priority(AFFECTED, INTERNET, quiet({ ssvc: ssvc("none", null, "total") }));
  assert.notEqual(r2.level, "act");
  hasNone(r2.priority_reasons, ["automatable"]);
});

test("floor row 4 uses a fixed 7.0: opts.row4Cvss does not move it", () => {
  const run = (score: number, row4Cvss: number) =>
    priority(AFFECTED, INTERNAL, quiet({ cvss_cna: v31(score, "L", "L"), ssvc: NO_SSVC }), { row4Cvss }).level;
  for (const t of [0, 7.0, 9.0, 10]) {
    assert.equal(run(7.0, t), "schedule", `7.0 at row4Cvss ${t}`);
    assert.equal(run(6.9, t), "track", `6.9 at row4Cvss ${t}`);
  }
});

test("nit: an impossible KEV due date (2026-02-31) is signals_invalid", () => {
  const r = priority(AFFECTED, INTERNET, quiet({ kev: { due_date: "2026-02-31", ransomware: false } }));
  assert.equal(r.level, "unknown");
  assert.ok(r.priority_reasons.includes("signals_invalid"));
});

test("nit: signals_invalid does not read as a missing signals file", () => {
  const r = priority(AFFECTED, INTERNET, raw({ ...quiet(), epss: "0.5" }));
  assert.ok(r.priority_reasons.includes("signals_invalid"));
  assert.notEqual(r.label, "unknown (signals unavailable)");
});
