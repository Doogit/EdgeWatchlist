// U2.17: expected behaviour, written before the change (rule 2: never not_affected or not_listed by mistake).
//   Cisco's ASA and FTD records list exact affected releases (9.20.4) and interim builds (9.20.4.7, .10, .14) but
//   leave hot-fix builds out: CVE-2026-20154's advisory names 9.20.4.235 as affected, its record does not. In a Cisco
//   entry whose product names ASA or FTD, an installed 4-part build (a.b.c.d) that matches no rule, and whose 3-part
//   base (a.b.c) is listed as an affected exact, gives unverified on the paths that would give a clear verdict from
//   "outside every stated version" (default unaffected, and not_listed). An explicit unaffected listing stays
//   not_affected; an affected hit stays affected. Evaluation only: rules do not change (no NORMALIZER_VERSION bump).
// Labels: (+) asserts new behaviour and failed by assertion before the change (the snapshot now includes it, so it is
// checked against the snapshot as well); (-) behaviour that must not change, checked against the snapshot of
// origin/main (fixtures/nv7-matcher) as well as by status.
// Fixture: the real CVE-2026-20154 record in fixtures/labelled-cves.json, through the real normaliser, with the
// catalog version_pattern of the ASA and FTD products.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, CnaVersion, Verdict } from "../src/types.ts";
import { evaluate as evaluateBefore } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as normalizeBefore } from "./fixtures/nv7-matcher/normalize.ts";

const PATTERN = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$`;
const ASA = "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software";
const FTD = "Cisco Secure Firewall Threat Defense (FTD) Software";

interface LabelRecord {
  id: string;
  affected: CnaAffected[];
}
const records: LabelRecord[] = JSON.parse(readFileSync(new URL("../fixtures/labelled-cves.json", import.meta.url), "utf8"));
const record = records.find((r) => r.id === "CVE-2026-20154");
assert.ok(record, "CVE-2026-20154 is in fixtures/labelled-cves.json");
const cna = (product: string): CnaAffected => {
  const a = record.affected.find((e) => e.product === product);
  assert.ok(a, `CVE-2026-20154 has the product ${product}`);
  return a;
};

const reason = (base: string, v: string) => `the record lists ${base} but not build ${v}; Cisco leaves ASA and FTD hot-fix builds out of these lists. Check the advisory.`;

const run = (entries: CnaAffected[], version: string, versionPattern = PATTERN): { now: Verdict; before: Verdict } => {
  const now = evaluate(
    entries.map((e) => normalizeEntry(e, { filedByVendor: true })),
    { version, versionPattern },
  );
  const before = evaluateBefore(
    entries.map((e) => normalizeBefore(e, { filedByVendor: true })),
    { version, versionPattern },
  );
  return { now, before };
};

const hotFix = (entries: CnaAffected[], version: string, base: string) => {
  const { now, before } = run(entries, version);
  assert.equal(now.status, "unverified", `${version}: ${now.reason}`);
  assert.equal(now.reason, reason(base, version));
  assert.equal(now.rule?.kind, "exact");
  assert.equal(now.rule?.status, "affected");
  assert.equal(now.rule?.value, base);
  // The snapshot holds U2.17 since its refresh: a later change leaves the hot-fix verdict as origin/main gives it.
  assert.deepEqual(now, before, `${version}: unchanged from origin/main`);
};

// Negative: same verdict as origin/main, never the new reason.
const unchanged = (entries: CnaAffected[], version: string, status?: Verdict["status"], versionPattern = PATTERN) => {
  const { now, before } = run(entries, version, versionPattern);
  assert.deepEqual(now, before, `${version}: unchanged from origin/main`);
  assert.ok(!now.reason.includes("hot-fix"), `${version}: ${now.reason}`);
  if (status) assert.equal(now.status, status, `${version}: ${now.reason}`);
};

// ---- Positive ----

// The snapshot in fixtures/nv7-matcher was origin/main before U2.17 when these tests were written (Red: not_listed, or
// not_affected under default unaffected; the "(was ...)" in the names). A later refresh takes in U2.17, so hotFix now
// checks that src/ gives the same verdict as the snapshot; the src/ assertions in hotFix are unchanged.
test("(+) P1 CVE-2026-20154 ASA exact list (default unknown, 3-part 9.20.4 and its interim builds listed): hot fix 9.20.4.235 is unverified", () => {
  hotFix([cna(ASA)], "9.20.4.235", "9.20.4");
  // The whole record (ASA and FTD entries) gives the same answer.
  const { now } = run(record.affected, "9.20.4.235");
  assert.equal(now.status, "unverified");
  assert.equal(now.reason, reason("9.20.4", "9.20.4.235"));
});

test("(+) P2 CVE-2026-20154 ASA exact list: unlisted first-fixed build 9.20.4.49 is unverified (was not_listed)", () => {
  hotFix([cna(ASA)], "9.20.4.49", "9.20.4");
});

test("(+) P3 CVE-2026-20154 FTD exact list: an unlisted build of a listed base at its train's end (7.4.4.1, 7.7.11.2) is unverified", () => {
  // 7.4.4 and 7.7.11 are the highest listed releases of the 7.4 and 7.7 trains, so no skipped-release pair covers them.
  hotFix([cna(FTD)], "7.4.4.1", "7.4.4");
  hotFix([cna(FTD)], "7.7.11.2", "7.7.11");
  // 7.4.2.5 lies between listed 7.4.2 and 7.4.3: already unverified as a skipped release, and stays so.
  unchanged([cna(FTD)], "7.4.2.5", "unverified");
});

test("(+) P4 other catalog spellings of ASA and FTD with the real record's values: unlisted 4-part build is unverified", () => {
  for (const product of [
    "Cisco Adaptive Security Appliance (ASA) Software",
    "Cisco Adaptive Security Appliance unknown",
    "Cisco Firepower Threat Defense Software",
  ]) {
    const asa = { ...cna(ASA), product };
    hotFix([asa], "9.20.4.235", "9.20.4");
    const ftd = { ...cna(FTD), product };
    hotFix([ftd], "7.4.4.1", "7.4.4");
  }
});

test("(+) P5 published entries name the catalog slug as product (the CLI evaluates them so): unlisted 4-part build is unverified", () => {
  // The vendor file's entry `product` is the catalog slug, not the CNA string (worker publish.ts; CLI check.ts).
  for (const [product, slug, version, base] of [
    [ASA, "cisco-secure-firewall-adaptive-security-appliance-asa-software", "9.20.4.235", "9.20.4"],
    [FTD, "cisco-secure-firewall-threat-defense-ftd-software", "7.4.4.1", "7.4.4"],
  ]) {
    const entries = [{ ...normalizeEntry(cna(product), { filedByVendor: true }), product: slug }];
    const now = evaluate(entries, { version, versionPattern: PATTERN });
    assert.equal(now.status, "unverified", `${slug} ${version}: ${now.reason}`);
    assert.equal(now.reason, reason(base, version));
  }
  // The FMC slug has the same profile and is not ASA or FTD.
  const fmc = [{ ...normalizeEntry(cna(ASA), { filedByVendor: true }), product: "cisco-secure-firewall-management-center-fmc" }];
  assert.equal(evaluate(fmc, { version: "9.20.4.235", versionPattern: PATTERN }).status, "not_listed");
});

test("(+) default unaffected: an unlisted 4-part build of a listed affected 3-part base is unverified, not not_affected", () => {
  const entry: CnaAffected = { ...cna(ASA), defaultStatus: "unaffected" };
  hotFix([entry], "9.20.4.235", "9.20.4");
});

// ---- Negative ----

test("(-) N1 N2 CVE-2026-20154 ASA: listed 9.20.4 and listed build 9.20.4.14 stay affected", () => {
  unchanged([cna(ASA)], "9.20.4", "affected");
  unchanged([cna(ASA)], "9.20.4.14", "affected");
  unchanged([cna(FTD)], "7.4.2.4", "affected");
});

test("(-) N3 CVE-2026-20154 ASA: a 4-part build whose 3-part base is not listed stays not_listed (9.20.5.10, 9.21.1.3)", () => {
  unchanged([cna(ASA)], "9.20.5.10", "not_listed");
  unchanged([cna(ASA)], "9.21.1.3", "not_listed");
});

test("(-) N4 CVE-2026-20154 ASA: an unlisted 3-part version (9.20.5) is unchanged", () => {
  unchanged([cna(ASA)], "9.20.5", "not_listed");
});

test("(-) N5 Cisco products other than ASA and FTD with the same values (IOS XE, FMC) are unchanged", () => {
  for (const product of ["Cisco IOS XE Software", "Cisco Secure Firewall Management Center"]) {
    unchanged([{ ...cna(ASA), product }], "9.20.4.235", "not_listed");
  }
});

test("(-) N6 a non-Cisco vendor with an ASA-like product string is unchanged", () => {
  unchanged([{ ...cna(ASA), vendor: "Acme", product: "Acme Adaptive Security Appliance" }], "9.20.4.235", "not_listed");
  unchanged([{ ...cna(FTD), vendor: "Acme", product: "Acme Threat Defense" }], "7.4.2.5", "unverified");
});

test("(-) N7 a 3-part base listed only as unaffected is unchanged", () => {
  const versions: CnaVersion[] = [
    { version: "9.20.4", status: "unaffected" },
    { version: "9.20.3", status: "affected" },
    { version: "9.20.3.7", status: "affected" },
  ];
  unchanged([{ vendor: "Cisco", product: ASA, defaultStatus: "unknown", versions }], "9.20.4.235", "not_listed");
  unchanged([{ vendor: "Cisco", product: ASA, defaultStatus: "unaffected", versions }], "9.20.4.235", "not_affected");
});

test("(-) N8 a 4-part build listed as unaffected stays not_affected beside its affected base", () => {
  const versions: CnaVersion[] = [
    { version: "9.20.4", status: "affected" },
    { version: "9.20.4.235", status: "unaffected" },
  ];
  unchanged([{ vendor: "Cisco", product: ASA, defaultStatus: "unknown", versions }], "9.20.4.235", "not_affected");
});

// The Cisco clean sets no qualifier, so this shape is built as a published entry: a base rule for another platform
// says nothing about the installed one, as in withinTrainSkip.
test("(-) a 3-part base on another platform (qualifier) does not count; on the same platform it does", () => {
  const entry = (qualifier: string) => ({
    vendor: "Cisco",
    product: "cisco-secure-firewall-adaptive-security-appliance-asa-software",
    defaultStatus: "unknown" as const,
    profile: "cisco",
    rules: [{ kind: "exact" as const, status: "affected" as const, value: "9.20.4", qualifier, parser: "exact", raw: { version: "9.20.4" } }],
  });
  const installed = { version: "9.20.4.235", qualifier: "Firepower 2100", versionPattern: PATTERN };
  assert.equal(evaluate([entry("Firepower 1000")], installed).status, "not_listed");
  assert.equal(evaluateBefore([entry("Firepower 1000")], installed).status, "not_listed");
  const same = evaluate([entry("Firepower 2100")], installed);
  assert.equal(same.status, "unverified");
  assert.equal(same.reason, reason("9.20.4", "9.20.4.235"));
});

test("(-) N9 5-part and 2-part installed versions are unchanged (catalog pattern and any pattern)", () => {
  for (const pattern of [PATTERN, "^.+$"]) {
    // The catalog pattern rejects a 5-part build; any pattern lets it through, outside every listed value.
    unchanged([cna(ASA)], "9.20.4.235.1", pattern === PATTERN ? "unverified" : "not_listed", pattern);
    unchanged([cna(ASA)], "9.20", "unverified", pattern);
  }
});
