// U2.17: expected behaviour, written before the change (rule 2: never not_affected or not_listed by mistake).
//   Cisco's ASA and FTD records list exact affected releases (9.20.4) and interim builds (9.20.4.7, .10, .14) but
//   leave hot-fix builds out: CVE-2026-20154's advisory names 9.20.4.235 as affected, its record does not. In a Cisco
//   entry whose product names ASA or FTD, an installed 4-part build (a.b.c.d) that matches no rule, and whose 3-part
//   base (a.b.c) is listed as an affected exact, gives unverified on the paths that would give a clear verdict from
//   "outside every stated version" (default unaffected, and not_listed). An explicit unaffected listing stays
//   not_affected; an affected hit stays affected. Evaluation only: rules do not change (no NORMALIZER_VERSION bump).
// Labels: (+) asserts new behaviour and fails by assertion before the change; (-) behaviour that must not change,
// checked against the snapshot of origin/main (fixtures/nv7-matcher) as well as by status.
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


// Negative: same verdict as origin/main, never the new reason.
const unchanged = (entries: CnaAffected[], version: string, status?: Verdict["status"], versionPattern = PATTERN) => {
  const { now, before } = run(entries, version, versionPattern);
  assert.deepEqual(now, before, `${version}: unchanged from origin/main`);
  assert.ok(!now.reason.includes("hot-fix"), `${version}: ${now.reason}`);
  if (status) assert.equal(now.status, status, `${version}: ${now.reason}`);
};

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
  unchanged([{ ...cna(ASA), vendor: "Acme", product: "Acme Adaptive Security Appliance" }], "9.20.4.235");
  unchanged([{ ...cna(FTD), vendor: "Acme", product: "Acme Threat Defense" }], "7.4.2.5");
});

test("(-) N7 a 3-part base listed only as unaffected is unchanged", () => {
  const versions: CnaVersion[] = [
    { version: "9.20.4", status: "unaffected" },
    { version: "9.20.3", status: "affected" },
    { version: "9.20.3.7", status: "affected" },
  ];
  unchanged([{ vendor: "Cisco", product: ASA, defaultStatus: "unknown", versions }], "9.20.4.235");
  unchanged([{ vendor: "Cisco", product: ASA, defaultStatus: "unaffected", versions }], "9.20.4.235");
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
test("(-) a 3-part base on another platform (qualifier) does not count", () => {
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
});

test("(-) N9 5-part and 2-part installed versions are unchanged (catalog pattern and any pattern)", () => {
  for (const pattern of [PATTERN, "^.+$"]) {
    unchanged([cna(ASA)], "9.20.4.235.1", undefined, pattern);
    unchanged([cna(ASA)], "9.20", undefined, pattern);
  }
});
