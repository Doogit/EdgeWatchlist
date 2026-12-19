// U3.6 / D-39 (1): the safe-version table, one row per product and release train (ARCHITECTURE 4.2). Tests written
// before the change. A wrong "clear" version is a silent miss (CLAUDE.md rule 2): whenever a cause is in doubt the
// row gives no version. Status precedence (first wins): unmapped, pattern_not_set, no_data_in_window, unparsed,
// no_fix, enumerated_only, then clear_from. Before a version is given, the matcher's own evaluate() checks it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compareVersions } from "../src/compare.ts";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { buildSafeVersionTable } from "../src/safe-versions.ts";
import type { SafeVersionInput, SafeVersionRow } from "../src/safe-versions.ts";
import { trainOf } from "../src/train.ts";
import type { CnaAffected, CnaVersion, NormalizedEntry } from "../src/types.ts";
import { catalogPattern } from "../scripts/catalog-pattern.ts";

const FORTI = String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`; // the catalog's FortiOS pattern
const PLUS = String.raw`^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$`; // the catalog's pfSense Plus pattern
const ASA = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$`; // the catalog's Cisco ASA pattern
const SONIC = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,2})?-\d{1,5}$`; // SonicOS-shaped test pattern (none in the catalog yet)
const AS_OF = "2026-12-08";
const COV = { since: "2026-01-01", plus_kev: true };
const FORTIOS = { id: "fortios", vendor: "Fortinet", versionPattern: FORTI };

const lt = (lo: string, hi: string, status = "affected"): CnaVersion => ({ version: lo, lessThan: hi, status, versionType: "semver" });
const lte = (lo: string, hi: string): CnaVersion => ({ version: lo, lessThanOrEqual: hi, status: "affected", versionType: "semver" });
const exact = (v: string): CnaVersion => ({ version: v, status: "affected" });
const fortiOS = (versions: CnaVersion[], defaultStatus = "unaffected"): NormalizedEntry =>
  normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus, versions });

const input = (cves: NormalizedEntry[][], over: Partial<SafeVersionInput> = {}): SafeVersionInput => ({
  product: FORTIOS,
  cves: cves.map((entries, i) => ({ id: `CVE-2026-${1000 + i}`, entries })),
  unmappedCount: 0,
  asOf: AS_OF,
  coverage: COV,
  ...over,
});
const build = (cves: NormalizedEntry[][], over: Partial<SafeVersionInput> = {}) => buildSafeVersionTable(input(cves, over));
const rowOf = (rows: SafeVersionRow[], train: string): SafeVersionRow => {
  const r = rows.find((x) => x.train === train);
  assert.ok(r, `no row for train ${train}; trains: ${rows.map((x) => x.train).join(", ")}`);
  return r;
};
// Short assertions first (a long deepEqual diff makes the tests-first gate inconclusive).
const expectRow = (r: SafeVersionRow, status: string, lowest: string | null, kind: string | null, cves?: number, notListed?: number) => {
  assert.equal(r.status, status, `train ${r.train} status`);
  assert.equal(r.lowest_clear, lowest, `train ${r.train} lowest_clear`);
  assert.equal(r.lowest_clear_kind, kind, `train ${r.train} lowest_clear_kind`);
  if (cves !== undefined) assert.equal(r.cves, cves, `train ${r.train} cves`);
  if (notListed !== undefined) assert.equal(r.not_listed, notListed, `train ${r.train} not_listed`);
};

// succ(V): V with its last digit run plus one, zero-padded to its width ("7.4.3" -> "7.4.4", "7.0.1-5145" -> "7.0.1-5146").
const succ = (v: string): string =>
  v.replace(/(\d+)(?!.*\d)/, (d) => String(Number(d) + 1).padStart(d.length, "0"));

// The platforms a device may report: none, every platform an entry names, and one no entry names.
function platformsOf(inp: SafeVersionInput): (string | undefined)[] {
  const named = new Set<string>();
  for (const c of inp.cves) for (const e of c.entries) for (const p of e.platforms ?? []) for (const n of p.split(/[/,]/)) if (n.trim()) named.add(n.trim());
  let other = "model-no-entry-names";
  while ([...named].some((n) => n.toLowerCase() === other)) other += "-x";
  return [undefined, ...[...named].sort(), other];
}

// The checks every row must pass, whatever the input (the property). Independent of how the builder works.
function checkRows(inp: SafeVersionInput, rows: SafeVersionRow[], label: string): void {
  const vp = inp.product.versionPattern;
  const noPattern = typeof vp !== "string" || vp === "";
  const platforms = platformsOf(inp);
  const named = new Set<string>();
  for (const c of inp.cves) for (const e of c.entries) for (const rule of e.rules) if (rule.qualifier) named.add(rule.qualifier);
  const qualifiers = [undefined, ...[...named].sort(), ...(named.size ? ["qualifier-no-rule-names"] : [])];
  for (let i = 1; i < rows.length; i++) {
    const c = compareVersions(rows[i - 1].train, rows[i].train) || (rows[i - 1].train < rows[i].train ? -1 : rows[i - 1].train > rows[i].train ? 1 : 0);
    assert.ok(c < 0, `${label}: rows not sorted or duplicated at ${rows[i - 1].train}, ${rows[i].train}`);
  }
  for (const r of rows) {
    const at = `${label} train ${r.train}`;
    assert.equal(r.product, inp.product.id, at);
    assert.equal(r.as_of, inp.asOf, at);
    assert.deepEqual(r.coverage, inp.coverage, at);
    assert.equal(r.cves + r.not_listed, inp.cves.length, `${at}: cves + not_listed`);
    assert.equal(r.lowest_clear !== null, r.status === "clear_from", `${at}: a version is given exactly when clear_from`);
    assert.equal(r.lowest_clear_kind !== null, r.lowest_clear !== null, `${at}: a kind exactly when a version`);
    if (inp.unmappedCount !== 0 || noPattern) assert.equal(r.lowest_clear, null, `${at}: unmapped or no pattern gives no version`);
    if (r.lowest_clear === null) continue;
    const v = r.lowest_clear;
    assert.ok(r.lowest_clear_kind === "first_fixed" || r.lowest_clear_kind === "later_than", `${at}: kind`);
    assert.equal(trainOf(inp.product, v), r.train, `${at}: trainOf(${v})`);
    // Safety net: V (first_fixed) or the next version (later_than), and every rule bound above V in this train.
    const probes = [r.lowest_clear_kind === "first_fixed" ? v : succ(v)];
    for (const c of inp.cves)
      for (const e of c.entries)
        for (const rule of e.rules)
          for (const b of [rule.lo, rule.hi, rule.value])
            if (b !== undefined && trainOf(inp.product, b) === r.train && compareVersions(b, v) > 0) probes.push(b);
    // D-21: when every CVE mentions the train (not_listed 0), none may leave a version at or above V not listed.
    const mentionedByAll = r.not_listed === 0;
    for (const p of probes)
      for (const c of inp.cves) {
        const verdict = evaluate(c.entries, { version: p, versionPattern: vp }).status;
        assert.ok(verdict !== "affected" && verdict !== "unverified", `${at}: ${p} is ${verdict} for ${c.id}, but ${v} was given`);
        assert.ok(!mentionedByAll || verdict !== "not_listed", `${at}: ${p} is not_listed for ${c.id}, which mentions the train, but ${v} was given`);
      }
    if (r.lowest_clear_kind === "later_than") {
      const covered = inp.cves.some((c) => evaluate(c.entries, { version: v, versionPattern: vp }).status === "affected");
      assert.ok(covered, `${at}: later_than ${v}, but no CVE's inclusive bound covers ${v}`);
    }
    // Independent scan, not built from the rules' bounds: every installed version ma.mi.p[.q] in this train that
    // passes the pattern, from V (first_fixed) or above V (later_than), must not be affected or unverified, with
    // no platform, any platform an entry names, or a platform no entry names, and with no qualifier, each
    // qualifier a rule names, or one no rule names.
    for (const p of scanVersions(r.train)) {
      if (trainOf(inp.product, p) !== r.train) continue;
      const c = compareVersions(p, v);
      if (r.lowest_clear_kind === "first_fixed" ? c < 0 : c <= 0) continue;
      for (const cve of inp.cves)
        for (const platform of platforms)
          for (const qualifier of qualifiers) {
            const verdict = evaluate(cve.entries, { version: p, versionPattern: vp, platform, qualifier }).status;
            assert.ok(
              verdict !== "affected" && verdict !== "unverified",
              `${at}: scan: ${p} on ${platform ?? "no platform"}, qualifier ${qualifier ?? "none"}, is ${verdict} for ${cve.id}, but ${v} was given`,
            );
            assert.ok(
              !mentionedByAll || verdict !== "not_listed",
              `${at}: scan: ${p} on ${platform ?? "no platform"}, qualifier ${qualifier ?? "none"}, is not_listed for ${cve.id}, which mentions the train, but ${v} was given`,
            );
          }
    }
  }
}

// Candidate installed versions of a train "ma.mi": patch 0 to 40 (also zero-padded) with an optional fourth part,
// dotted or with a dashed build ("ma.mi.p-b", "ma.mi.p.q-b"), and the decorated forms catalog patterns admit
// ("v7.4.3", "26.07.2-RELEASE").
function scanVersions(train: string): string[] {
  const out: string[] = [];
  for (let p = 0; p <= 40; p++)
    for (const pp of p < 10 ? [String(p), `0${p}`] : [String(p)]) {
      out.push(`${train}.${pp}`, `${train}.${pp}-1`, `${train}.${pp}-9999`, `v${train}.${pp}`, `${train}.${pp}-RELEASE`);
      for (let q = 0; q <= 3; q++) out.push(`${train}.${pp}.${q}`, `${train}.${pp}.${q}-1`);
    }
  return out;
}

test("clear_from first_fixed: an exclusive bound gives this exact version", () => {
  const rows = build([[fortiOS([lt("7.0.0", "7.0.5")])]]);
  assert.equal(rows.length, 1);
  expectRow(rows[0], "clear_from", "7.0.5", "first_fixed", 1, 0);
  assert.equal(rows[0].train, "7.0");
  assert.equal(rows[0].product, "fortios");
  assert.equal(rows[0].as_of, AS_OF);
  assert.deepEqual(rows[0].coverage, COV);
  // pfSense Plus shape: "0 .. < 26.07.1".
  const plus = { id: "pfsense-plus", vendor: "Netgate", versionPattern: PLUS };
  const e = normalizeEntry({ vendor: "Netgate", product: "pfSense Plus", defaultStatus: "unaffected", versions: [{ version: "0", lessThan: "26.07.1", status: "affected" }] });
  const p = build([[e]], { product: plus });
  assert.equal(p.length, 1);
  assert.equal(p[0].train, "26.07");
  expectRow(p[0], "clear_from", "26.07.1", "first_fixed", 1, 0);
});

test("clear_from later_than: an inclusive bound gives any version after it; a bound that is the train itself does not", () => {
  const rows = build([[fortiOS([lte("7.4.0", "7.4.3")])]]);
  assert.equal(rows.length, 1);
  expectRow(rows[0], "clear_from", "7.4.3", "later_than", 1, 0);
  assert.equal(rows[0].train, "7.4");
  // "<= 26.07" may mean the whole 26.07 line as written: no version.
  const plus = { id: "pfsense-plus", vendor: "Netgate", versionPattern: PLUS };
  const e = normalizeEntry({ vendor: "Netgate", product: "pfSense Plus", defaultStatus: "unaffected", versions: [{ version: "0", lessThanOrEqual: "26.07", status: "affected" }] });
  const p = build([[e]], { product: plus });
  assert.equal(p.length, 1);
  assert.equal(p[0].train, "26.07");
  expectRow(p[0], "no_fix", null, null, 1, 0);
});

test("lowest is the max of the per-CVE fixes in a train, not the min", () => {
  const rows = build([[fortiOS([lt("7.0.0", "7.0.5")])], [fortiOS([lt("7.0.0", "7.0.9")])]]);
  assert.equal(rows.length, 1);
  assert.notEqual(rows[0].lowest_clear, "7.0.5");
  expectRow(rows[0], "clear_from", "7.0.9", "first_fixed", 2, 0);
  // Either order.
  const rev = build([[fortiOS([lt("7.0.0", "7.0.9")])], [fortiOS([lt("7.0.0", "7.0.5")])]]);
  expectRow(rowOf(rev, "7.0"), "clear_from", "7.0.9", "first_fixed", 2, 0);
  // At an equal version, "<= 7.0.9" (7.0.9 itself affected) beats "< 7.0.9".
  const tie = build([[fortiOS([lt("7.0.0", "7.0.9")])], [fortiOS([lte("7.0.0", "7.0.9")])]]);
  expectRow(rowOf(tie, "7.0"), "clear_from", "7.0.9", "later_than", 2, 0);
  // One CVE with two ranges in the train: its own fix is its highest bound.
  const two = build([[fortiOS([lt("7.0.0", "7.0.3"), lt("7.0.6", "7.0.8")])]]);
  expectRow(rowOf(two, "7.0"), "clear_from", "7.0.8", "first_fixed", 1, 0);
});

test("a fix in a neighbouring train never leaks: 7.10.2 never makes 7.1 clear", () => {
  const a = fortiOS([lt("7.10.0", "7.10.2")]);
  const rows = build([[a], [fortiOS([lte("7.1.0", "7.1.3")])]]);
  assert.equal(rows.length, 2);
  assert.deepEqual(rows.map((r) => r.train), ["7.1", "7.10"]);
  expectRow(rowOf(rows, "7.1"), "clear_from", "7.1.3", "later_than", 1, 1);
  expectRow(rowOf(rows, "7.10"), "clear_from", "7.10.2", "first_fixed", 1, 1);
  // 7.1 listed only by exact versions stays enumerated_only, whatever 7.10's fix.
  const ex = build([[a], [fortiOS([exact("7.1.3")])]]);
  expectRow(rowOf(ex, "7.1"), "enumerated_only", null, null, 1, 1);
  expectRow(rowOf(ex, "7.10"), "clear_from", "7.10.2", "first_fixed", 1, 1);
  // A known train 7.1 with only 7.10 data: not mentioned, so no version.
  const known = build([[a]], { knownTrains: ["7.1"] });
  expectRow(rowOf(known, "7.1"), "no_data_in_window", null, null, 0, 1);
  // And the other way: a 7.1 fix never makes 7.10 clear.
  const other = build([[fortiOS([lt("7.1.0", "7.1.5")])]], { knownTrains: ["7.10"] });
  expectRow(rowOf(other, "7.1"), "clear_from", "7.1.5", "first_fixed", 1, 0);
  expectRow(rowOf(other, "7.10"), "no_data_in_window", null, null, 0, 1);
});

test("no_fix: open-ended range, range ending in a later train, vendor default affected", () => {
  // Positive first: the range's own end train has a fix.
  const later = build([[fortiOS([lt("7.0.0", "7.4.3")])]], { knownTrains: ["7.2"] });
  expectRow(rowOf(later, "7.4"), "clear_from", "7.4.3", "first_fixed", 1, 0);
  assert.deepEqual(later.map((r) => r.train), ["7.0", "7.2", "7.4"]);
  expectRow(rowOf(later, "7.0"), "no_fix", null, null, 1, 0);
  expectRow(rowOf(later, "7.2"), "no_fix", null, null, 1, 0);
  // "7.2.0 and later": nothing in 7.2 is fixed.
  const open = build([[fortiOS([lt("7.2.0", "*")])]]);
  assert.equal(open.length, 1);
  expectRow(rowOf(open, "7.2"), "no_fix", null, null, 1, 0);
  // Vendor default affected: every version outside a listed unaffected rule is affected.
  const dflt = build([[fortiOS([lt("7.0.0", "7.0.5")], "affected")]]);
  expectRow(rowOf(dflt, "7.0"), "no_fix", null, null, 1, 0);
  // no_fix beats another CVE's fix in the same train.
  const mixed = build([[fortiOS([lt("7.0.0", "7.0.5")])], [fortiOS([lt("7.0.2", "*")])]]);
  expectRow(rowOf(mixed, "7.0"), "no_fix", null, null, 2, 0);
});

test("enumerated_only: a train listed only by exact versions gives no version", () => {
  const asa = { id: "cisco-asa", vendor: "Cisco", versionPattern: ASA };
  const cisco = (versions: CnaVersion[]): NormalizedEntry =>
    normalizeEntry({ vendor: "Cisco", product: "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software", versions });
  // Positive first: a range in the train with a default-unaffected record gives a version.
  const unaffected = normalizeEntry({ vendor: "Cisco", product: "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software", defaultStatus: "unaffected", versions: [lt("9.18.0", "9.18.4.30")] });
  expectRow(rowOf(build([[unaffected]], { product: asa }), "9.18"), "clear_from", "9.18.4.30", "first_fixed", 1, 0);
  // With no default, 9.18.4.30 and later are not listed, not safe (D-21): no version.
  const fixed = build([[cisco([lt("9.18.0", "9.18.4.30")])]], { product: asa });
  expectRow(rowOf(fixed, "9.18"), "no_fix", null, null, 1, 0);
  const rows = build([[cisco([exact("9.18.4.22"), exact("9.18.4.24"), exact("9.20.1")])]], { product: asa });
  assert.equal(rows.length, 2);
  expectRow(rowOf(rows, "9.18"), "enumerated_only", null, null, 1, 0);
  expectRow(rowOf(rows, "9.20"), "enumerated_only", null, null, 1, 0);
  // Beside another CVE's range fix in the same train, the exact-only CVE still blocks it.
  const both = build([[cisco([exact("9.18.4.22"), exact("9.20.1")])], [cisco([lt("9.18.0", "9.18.4.30")])]], { product: asa });
  expectRow(rowOf(both, "9.18"), "enumerated_only", null, null, 2, 0);
  expectRow(rowOf(both, "9.20"), "enumerated_only", null, null, 1, 1);
});

test("enumerated_only: a non-vendor exact-only record (D-26) blocks every train, also one it does not list", () => {
  const vendorFix = fortiOS([lt("7.2.0", "7.2.5")]);
  // Positive control first: the vendor's fix alone gives a version.
  expectRow(rowOf(build([[vendorFix]]), "7.2"), "clear_from", "7.2.5", "first_fixed", 1, 0);
  const exactOnly = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unknown", versions: [exact("7.4.1")] }, { filedByVendor: false });
  // evaluate() makes every version the record does not list unverified, in any train.
  assert.equal(evaluate([exactOnly], { version: "7.2.8", versionPattern: FORTI }).status, "unverified");
  const rows = build([[vendorFix], [exactOnly]]);
  expectRow(rowOf(rows, "7.2"), "enumerated_only", null, null, 2, 0);
  expectRow(rowOf(rows, "7.4"), "enumerated_only", null, null, 1, 1);
  // In one CVE beside an entry with a fix in the train, the exact-only entry still names the cause.
  expectRow(rowOf(build([[vendorFix, exactOnly]]), "7.2"), "enumerated_only", null, null, 1, 0);
  // Negative: a status-unknown catch-all from any other parser is data we could not read.
  const other: NormalizedEntry = { ...vendorFix, rules: [...vendorFix.rules, { kind: "all", status: "unknown", parser: "generic", raw: {} }] };
  assert.equal(evaluate([other], { version: "7.2.8", versionPattern: FORTI }).status, "unverified");
  expectRow(rowOf(build([[other]]), "7.2"), "unparsed", null, null, 1, 0);
});

test("safety net: a bound with too many parts to list its shorter forms gives no version", () => {
  // 20 parts would give over 2^18 shorter forms; past MAX_FORMS the row is unparsed without listing them.
  const long = `7.2.6${".1".repeat(17)}`;
  const entry = fortiOS([lt("7.2.0", "7.2.5"), { version: long, status: "unaffected" }]);
  expectRow(rowOf(build([[fortiOS([lt("7.2.0", "7.2.5")])]]), "7.2"), "clear_from", "7.2.5", "first_fixed", 1, 0);
  expectRow(rowOf(build([[entry]]), "7.2"), "unparsed", null, null, 1, 0);
});

test("unparsed: data we could not read, an empty entries list, a status-unknown range, a version failing the pattern", () => {
  const a = fortiOS([lt("7.0.0", "7.0.5")]);
  // Positive control first.
  expectRow(rowOf(build([[a]]), "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  // An unknown versionType is an unparsed rule: it could cover any train.
  const git = fortiOS([{ version: "7.0.0", lessThan: "7.0.9", status: "affected", versionType: "git" }]);
  const rows = build([[a], [git]]);
  assert.equal(rows.length, 1);
  expectRow(rowOf(rows, "7.0"), "unparsed", null, null, 2, 0);
  // A "changes" array flips status partway: not read.
  const changes = fortiOS([{ version: "7.0.0", lessThan: "7.0.9", status: "affected", changes: [{ at: "7.0.3", status: "unaffected" }] }]);
  expectRow(rowOf(build([[a], [changes]]), "7.0"), "unparsed", null, null, 2, 0);
  // A CVE with no entries is never dropped silently.
  expectRow(rowOf(build([[a], []]), "7.0"), "unparsed", null, null, 2, 0);
  // The vendor says "unknown" for versions in this train.
  const unknown = fortiOS([lt("7.0.0", "7.0.9", "unknown")]);
  expectRow(rowOf(build([[a], [unknown]]), "7.0"), "unparsed", null, null, 2, 0);
  // The candidate 7.0.5.1 fails the FortiOS pattern (three components): it cannot be given.
  const four = build([[fortiOS([lt("7.0.0", "7.0.5.1")])]]);
  expectRow(rowOf(four, "7.0"), "unparsed", null, null, 1, 0);
});

test("unparsed: a QNAP fix with a build ('< 5.5.6.5000 build 20240101') gives no version, since earlier builds of that release are affected", () => {
  const product = { id: "file-station-5", vendor: "QNAP", versionPattern: String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$` };
  const fs = (upper: string) =>
    normalizeEntry({ vendor: "QNAP", product: "File Station 5", defaultStatus: "unaffected", versions: [{ version: "5.5.0", lessThan: upper, status: "affected" }] });
  // Positive control first: the same bound with no build is a first fix.
  expectRow(rowOf(build([[fs("5.5.6.5000")]], { product }), "5.5"), "clear_from", "5.5.6.5000", "first_fixed", 1, 0);
  expectRow(rowOf(build([[fs("5.5.6.5000 build 20240101")]], { product }), "5.5"), "unparsed", null, null, 1, 0);
});

test("unmapped: a vendor with unmapped product strings gives no version, ahead of every other cause", () => {
  const a = fortiOS([lt("7.0.0", "7.0.5")]);
  // Positive first: zero unmapped strings.
  expectRow(rowOf(build([[a]], { unmappedCount: 0 }), "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  expectRow(rowOf(build([[a]], { unmappedCount: 3 }), "7.0"), "unmapped", null, null, 1, 0);
  expectRow(rowOf(build([[a]], { unmappedCount: Number.NaN }), "7.0"), "unmapped", null, null, 1, 0);
  expectRow(rowOf(build([[a]], { unmappedCount: -1 }), "7.0"), "unmapped", null, null, 1, 0);
  const noPattern = { ...FORTIOS, versionPattern: null };
  expectRow(rowOf(build([[a]], { unmappedCount: 3, product: noPattern }), "7.0"), "unmapped", null, null, 1, 0);
  expectRow(rowOf(build([[fortiOS([lt("7.0.0", "7.0.5")], "affected")]], { unmappedCount: 3 }), "7.0"), "unmapped", null, null, 1, 0);
  expectRow(rowOf(build([[a]], { unmappedCount: 3, knownTrains: ["7.6"] }), "7.6"), "unmapped", null, null, 0, 1);
});

test("no_data_in_window: a known train no CVE mentions gives no version", () => {
  const a = fortiOS([lt("7.0.0", "7.0.5")]);
  const rows = build([[a]], { knownTrains: ["7.6", "7.0"] });
  assert.equal(rows.length, 2);
  expectRow(rowOf(rows, "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  expectRow(rowOf(rows, "7.6"), "no_data_in_window", null, null, 0, 1);
  assert.deepEqual(rows.map((r) => r.train), ["7.0", "7.6"]);
  // No CVEs at all.
  const none = build([], { knownTrains: ["7.6"] });
  assert.equal(none.length, 1);
  expectRow(none[0], "no_data_in_window", null, null, 0, 0);
  // Nothing to say: no rows.
  assert.deepEqual(build([]), []);
});

test("pattern_not_set: a product with no version pattern gives no version in any train", () => {
  const a = fortiOS([lt("7.0.0", "7.0.5")]);
  const b = fortiOS([lte("7.4.0", "7.4.3")]);
  // Positive first: with the pattern.
  expectRow(rowOf(build([[a], [b]]), "7.4"), "clear_from", "7.4.3", "later_than", 1, 1);
  const git = fortiOS([{ version: "7.0.0", lessThan: "7.0.9", status: "affected", versionType: "git" }]);
  for (const versionPattern of [null, undefined, ""]) {
    const product = { id: "fortios", vendor: "Fortinet", versionPattern };
    const rows = build([[a], [b]], { product, knownTrains: ["7.6"] });
    assert.equal(rows.length, 3, String(versionPattern));
    for (const r of rows) expectRow(r, "pattern_not_set", null, null);
    // Ahead of unparsed.
    expectRow(rowOf(build([[a], [git]], { product }), "7.0"), "pattern_not_set", null, null, 2, 0);
  }
  // No versionPattern key at all.
  const bare = build([[a]], { product: { id: "fortios", vendor: "Fortinet" } });
  expectRow(rowOf(bare, "7.0"), "pattern_not_set", null, null, 1, 0);
});

test("safety net: an affected version above the candidate in the train makes the row no_fix", () => {
  const a = fortiOS([lt("7.0.0", "7.0.5")]);
  // Positive first.
  expectRow(rowOf(build([[a]]), "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  // The second CVE's own fix is 7.0.3, but it also lists 7.0.7 as affected: 7.0.5 cannot be given.
  const b = fortiOS([lt("7.0.0", "7.0.3"), exact("7.0.7")]);
  expectRow(rowOf(build([[a], [b]]), "7.0"), "no_fix", null, null, 2, 0);
  // later_than: the next version, 7.4.4, is listed as affected by another CVE.
  const c = fortiOS([lte("7.4.0", "7.4.3")]);
  const d = fortiOS([lt("7.4.0", "7.4.2"), exact("7.4.4")]);
  expectRow(rowOf(build([[c]]), "7.4"), "clear_from", "7.4.3", "later_than", 1, 0);
  expectRow(rowOf(build([[c], [d]]), "7.4"), "no_fix", null, null, 2, 0);
});

test("safety net: a listed version above the fix that fails the pattern still blocks the train", () => {
  // A listed exact version can fail the pattern yet equal an installed version that passes it (trailing or
  // leading zeros). evaluate() then calls that installed version affected, so no version may be given.
  const fix = lt("7.0.0", "7.0.5");
  // Positive control: the fix alone.
  expectRow(rowOf(build([[fortiOS([fix])]]), "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  // FortiOS: exact "7.0.7.0" (four parts) equals 7.0.7.
  const a1 = build([[fortiOS([fix, exact("7.0.7.0")])]]);
  expectRow(rowOf(a1, "7.0"), "unparsed", null, null, 1, 0);
  // pfSense Plus: exact "26.7.3" (no leading zero) equals 26.07.3.
  const plus = { id: "pfsense-plus", vendor: "Netgate", versionPattern: PLUS };
  const netgate = (versions: CnaVersion[]) => normalizeEntry({ vendor: "Netgate", product: "pfSense Plus", defaultStatus: "unaffected", versions });
  const a2 = build([[netgate([{ version: "0", lessThan: "26.07.1", status: "affected" }, exact("26.7.3")])]], { product: plus });
  expectRow(rowOf(a2, "26.07"), "unparsed", null, null, 1, 0);
  // UniFi: exact "4.3.22.0" equals 4.3.22.
  const unifi = { id: "unifi-dream-machines", vendor: "Ubiquiti Inc", versionPattern: String.raw`^\d{1,2}\.\d{1,2}\.\d{1,3}$` };
  const ui = (versions: CnaVersion[]) => normalizeEntry({ vendor: "Ubiquiti Inc", product: "Dream Machines", defaultStatus: "unaffected", versions });
  expectRow(rowOf(build([[ui([{ version: "0", lessThan: "4.3.20", status: "affected" }])]], { product: unifi }), "4.3"), "clear_from", "4.3.20", "first_fixed", 1, 0);
  const a4 = build([[ui([{ version: "0", lessThan: "4.3.20", status: "affected" }, exact("4.3.22.0")])]], { product: unifi });
  expectRow(rowOf(a4, "4.3"), "unparsed", null, null, 1, 0);
});

test("later_than: an inclusive bound that does not cover its own version gives no version", () => {
  // Positive control: "7.4.0 <= x <= 7.4.3" covers 7.4.3.
  expectRow(rowOf(build([[fortiOS([lte("7.4.0", "7.4.3")])]]), "7.4"), "clear_from", "7.4.3", "later_than", 1, 0);
  // An inverted range "7.4.5 <= x <= 7.4.3": evaluate() finds 7.4.3, 7.4.4 and 7.4.5 not affected, so
  // "any version after 7.4.3" would rest on a bound that covers nothing. Since U2.10b the normalizer reads the
  // inverted range as unparsed with no bounds, so no bound names train 7.4 and it gets no row (unknown, never
  // clear); a 7.4 row from knownTrains is unparsed.
  const inverted = [[fortiOS([lte("7.4.5", "7.4.3")])]];
  assert.equal(build(inverted).find((r) => r.train === "7.4"), undefined, "no 7.4 row from an unparsed range");
  expectRow(rowOf(build(inverted, { knownTrains: ["7.4"] }), "7.4"), "unparsed", null, null, 1, 0);
  // QNAP: "<= QuTS hero h5.1.8" only covers 5.1.8 on QuTS hero, so 5.1.8 with no platform is unverified.
  const qts = { id: "qts", vendor: "QNAP Systems Inc.", versionPattern: String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}$` };
  const e = normalizeEntry({ vendor: "QNAP Systems Inc.", product: "QTS", defaultStatus: "unaffected", versions: [{ version: "5.1.0", lessThanOrEqual: "QuTS hero h5.1.8", status: "affected" }] });
  expectRow(rowOf(build([[e]], { product: qts }), "5.1"), "unparsed", null, null, 1, 0);
});

test("SonicWall train-scoped statements: each train gets its own bound, an earlier train no fix", () => {
  const sonic = { id: "sonicos", vendor: "SonicWall", versionPattern: SONIC };
  const sw = (defaultStatus?: string): NormalizedEntry =>
    normalizeEntry({
      vendor: "SonicWall",
      product: "SonicOS",
      ...(defaultStatus ? { defaultStatus } : {}),
      versions: [
        { version: "7.3.3-7015 and older versions", status: "affected" },
        { version: "8.2.2-8015 and older versions", status: "affected" },
      ],
    });
  const e = sw();
  const rows = build([[e]], { product: sonic, knownTrains: ["7.0"] });
  assert.equal(rows.length, 3);
  // With no default, the builds after each statement are not listed, not safe (D-21): no version.
  assert.equal(evaluate([e], { version: "7.3.3-7016", versionPattern: SONIC }).status, "not_listed");
  expectRow(rowOf(rows, "7.3"), "no_fix", null, null, 1, 0);
  expectRow(rowOf(rows, "8.2"), "no_fix", null, null, 1, 0);
  // With default unaffected, each train gets its own bound.
  const unaffected = build([[sw("unaffected")]], { product: sonic, knownTrains: ["7.0"] });
  expectRow(rowOf(unaffected, "7.3"), "clear_from", "7.3.3-7015", "later_than", 1, 0);
  expectRow(rowOf(unaffected, "8.2"), "clear_from", "8.2.2-8015", "later_than", 1, 0);
  expectRow(rowOf(unaffected, "7.0"), "no_fix", null, null, 1, 0);
  // Negative: the 7.x statement covers every 7.0 build.
  expectRow(rowOf(rows, "7.0"), "no_fix", null, null, 1, 0);
  assert.deepEqual(rows.map((r) => r.train), ["7.0", "7.3", "8.2"]);
  // A train below every statement (6.5) is literally covered by "7.3.3-7015 and older", but no statement names
  // its train, so evaluate() is unverified there: no version, unparsed.
  assert.equal(evaluate([e], { version: "6.5.1-100", versionPattern: SONIC }).status, "unverified");
  const below = build([[e]], { product: sonic, knownTrains: ["6.5"] });
  expectRow(rowOf(below, "6.5"), "unparsed", null, null, 1, 0);
  expectRow(rowOf(below, "7.3"), "no_fix", null, null, 1, 0);
  // The same with default unaffected: 6.5 stays unparsed and 7.3 keeps its bound.
  assert.equal(evaluate([sw("unaffected")], { version: "6.5.1-100", versionPattern: SONIC }).status, "unverified");
  const belowUnaffected = build([[sw("unaffected")]], { product: sonic, knownTrains: ["6.5"] });
  expectRow(rowOf(belowUnaffected, "6.5"), "unparsed", null, null, 1, 0);
  expectRow(rowOf(belowUnaffected, "7.3"), "clear_from", "7.3.3-7015", "later_than", 1, 0);
});

test("SonicWall soft-mode statements: a train outside a statement's assumed train is unparsed, as evaluate says unverified", () => {
  const sonic = { id: "sonicos", vendor: "SonicWall", versionPattern: SONIC };
  // "6.5" is no full build, so the entry is scoped in soft mode (D-24): "7.3.3-7015 and older" assumes train 7.
  const e = normalizeEntry({
    vendor: "SonicWall",
    product: "SonicOS",
    defaultStatus: "unaffected",
    versions: [
      { version: "6.5 and older versions", status: "affected" },
      { version: "7.3.3-7015 and older versions", status: "affected" },
    ],
  });
  assert.equal(evaluate([e], { version: "6.5.4.1-100", versionPattern: SONIC }).status, "unverified");
  const rows = build([[e]], { product: sonic, knownTrains: ["6.5", "7.0"] });
  expectRow(rowOf(rows, "6.5"), "unparsed", null, null, 1, 0);
  // Negative: inside the assumed train the statement covers every 7.0 build.
  assert.equal(evaluate([e], { version: "7.0.1-100", versionPattern: SONIC }).status, "affected");
  expectRow(rowOf(rows, "7.0"), "no_fix", null, null, 1, 0);
  expectRow(rowOf(rows, "7.3"), "clear_from", "7.3.3-7015", "later_than", 1, 0);
});

test("safety net: a more precise bound above the fix makes a shorter installed version unverified, so no version", () => {
  const asa = { id: "cisco-asa", vendor: "Cisco", versionPattern: ASA };
  const cisco = (versions: CnaVersion[]): NormalizedEntry =>
    normalizeEntry({ vendor: "Cisco", product: "ASA", defaultStatus: "unaffected", versions });
  const fix = lt("9.18.0", "9.18.5");
  // Positive controls: the fix alone, and a four-part bound whose extra part is zero (9.18.6.0 equals 9.18.6).
  expectRow(rowOf(build([[cisco([fix])]], { product: asa }), "9.18"), "clear_from", "9.18.5", "first_fixed", 1, 0);
  const zero = cisco([fix, { version: "9.18.6.0", status: "unaffected" }]);
  expectRow(rowOf(build([[zero]], { product: asa }), "9.18"), "clear_from", "9.18.5", "first_fixed", 1, 0);
  // "9.18.6.2 unaffected": evaluate() calls an installed 9.18.6 unverified (less precise than the bound).
  const e = cisco([fix, { version: "9.18.6.2", status: "unaffected" }]);
  assert.equal(evaluate([e], { version: "9.18.6", versionPattern: ASA }).status, "unverified");
  expectRow(rowOf(build([[e]], { product: asa }), "9.18"), "unparsed", null, null, 1, 0);
  // The same from another CVE's bound.
  expectRow(rowOf(build([[cisco([fix])], [cisco([lt("9.18.0", "9.18.3"), { version: "9.18.7.1", status: "unaffected" }])]], { product: asa }), "9.18"), "unparsed", null, null, 2, 0);
  // The fix written with a trailing zero, "9.18.5.0", equals an installed 9.18.5, which "9.18.5.2" makes unverified.
  const zeroFix = cisco([lt("9.18.0", "9.18.5.0"), { version: "9.18.5.2", status: "unaffected" }]);
  assert.equal(evaluate([zeroFix], { version: "9.18.5", versionPattern: ASA }).status, "unverified");
  expectRow(rowOf(build([[zeroFix]], { product: asa }), "9.18"), "unparsed", null, null, 1, 0);
});

test("safety net: a shorter form written with another separator or zero-padding is unverified too, so no version", () => {
  // evaluate() compares tokens, not strings: "7.0.6-1" (7,0,6,1) is less precise than "7.0.6.1-100" (7,0,6,1,100),
  // and "26.07.9" (26,7,9) than "26.7.9.5". Neither is a slice of the bound as written.
  const sonic = { id: "sonicos", vendor: "SonicWall", versionPattern: SONIC };
  const sw = (versions: CnaVersion[]): NormalizedEntry => normalizeEntry({ vendor: "SonicWall", product: "SonicOS", defaultStatus: "unaffected", versions });
  const fix = lt("7.0.0-1", "7.0.5-2296");
  // Positive control: the fix alone gives its build.
  expectRow(rowOf(build([[sw([fix])]], { product: sonic }), "7.0"), "clear_from", "7.0.5-2296", "first_fixed", 1, 0);
  // One CVE: the fixed build listed unaffected in a four-part form.
  const one = sw([fix, { version: "7.0.6.1-100", status: "unaffected" }]);
  assert.equal(evaluate([one], { version: "7.0.6-1", versionPattern: SONIC }).status, "unverified");
  expectRow(rowOf(build([[one]], { product: sonic }), "7.0"), "unparsed", null, null, 1, 0);
  // Two CVEs: the four-part listing is in the other one (an unaffected listing in the train mentions it, D-21).
  const other = sw([{ version: "7.0.10.1-1801", status: "unaffected" }]);
  assert.equal(evaluate([other], { version: "7.0.10-1", versionPattern: SONIC }).status, "unverified");
  expectRow(rowOf(build([[sw([fix])], [other]], { product: sonic }), "7.0"), "unparsed", null, null, 2, 0);
  // pfSense Plus: a bound written without the minor's zero; the installed "26.07.9" is less precise than it (the
  // bound itself fails the pattern, which also blocks the train).
  const plus = { id: "pfsense-plus", vendor: "Netgate", versionPattern: PLUS };
  const netgate = (versions: CnaVersion[]) => normalizeEntry({ vendor: "Netgate", product: "pfSense Plus", defaultStatus: "unaffected", versions });
  const plusFix: CnaVersion = { version: "0", lessThan: "26.07.1", status: "affected" };
  expectRow(rowOf(build([[netgate([plusFix])]], { product: plus }), "26.07"), "clear_from", "26.07.1", "first_fixed", 1, 0);
  const padded = netgate([plusFix, { version: "26.7.9.5", status: "unaffected" }]);
  assert.equal(evaluate([padded], { version: "26.07.9", versionPattern: PLUS }).status, "unverified");
  expectRow(rowOf(build([[padded]], { product: plus }), "26.07"), "unparsed", null, null, 1, 0);
});

test("safety net: platform-split entries whose answers differ give no version", () => {
  const split = (platforms: string[], defaultStatus: string): NormalizedEntry =>
    normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus, platforms, versions: [lt("7.0.0", "7.0.5")] });
  // Positive control: both models' entries agree above the fix, for a model no entry names too.
  const same = build([[split(["T15"], "unaffected"), split(["T35"], "unaffected")]]);
  expectRow(rowOf(same, "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  // Default unaffected vs unknown: a T55 (named by no entry) on 7.0.6 is unverified, so no version.
  const a = split(["T15"], "unaffected");
  const b = split(["T35"], "unknown");
  assert.equal(evaluate([a, b], { version: "7.0.6", versionPattern: FORTI, platform: "T55" }).status, "unverified");
  expectRow(rowOf(build([[a, b]]), "7.0"), "unparsed", null, null, 1, 0);
  // The answers differ only above a bound: T15 lists "<= 7.0.6" unaffected with default unknown, T35 has
  // default unaffected. At 7.0.5 and 7.0.6 both say not affected; from 7.0.7 a T55 is unverified.
  const fix = fortiOS([lt("7.0.0", "7.0.5")]);
  const t15 = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unknown", platforms: ["T15"], versions: [{ version: "7.0.0", lessThanOrEqual: "7.0.6", status: "unaffected", versionType: "semver" }] });
  const t35 = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", platforms: ["T35"], versions: [lt("7.0.0", "7.0.3")] });
  assert.equal(evaluate([t15, t35], { version: "7.0.6", versionPattern: FORTI, platform: "T55" }).status, "not_affected");
  assert.equal(evaluate([t15, t35], { version: "7.0.7", versionPattern: FORTI, platform: "T55" }).status, "unverified");
  expectRow(rowOf(build([[fix], [t15, t35]]), "7.0"), "unparsed", null, null, 2, 0);
  // The same with a later_than fix, "<= 7.0.5": the bound 7.0.6 is the next version, and the gap above it is probed too.
  const fixIncl = fortiOS([lte("7.0.0", "7.0.5")]);
  expectRow(rowOf(build([[fixIncl]]), "7.0"), "clear_from", "7.0.5", "later_than", 1, 0);
  expectRow(rowOf(build([[fixIncl], [t15, t35]]), "7.0"), "unparsed", null, null, 2, 0);
});

test("safety net: a wildcard listing's region ends at a point that is not a rule bound, and the gap above it is probed", () => {
  // "9.18.3.x" holds a version only while it starts with 9.18.3, so the entry's answer changes at 9.18.4.
  const asa = { id: "asa", vendor: "Cisco", versionPattern: ASA };
  const cisco = (platforms: string[], defaultStatus: string, versions: CnaVersion[]) =>
    normalizeEntry({ vendor: "Cisco", product: "Adaptive Security Appliance (ASA) Software", defaultStatus, platforms, versions });
  const fix = normalizeEntry({ vendor: "Cisco", product: "Adaptive Security Appliance (ASA) Software", defaultStatus: "unaffected", versions: [{ version: "9.18.0", lessThan: "9.18.3.5", status: "affected", versionType: "custom" }] });
  const x = cisco(["ASA 5500-X"], "unknown", [{ version: "9.18.3.x", status: "unaffected" }]);
  const fp = cisco(["Firepower 2100"], "unaffected", [{ version: "9.16.0", lessThan: "9.16.2", status: "affected", versionType: "custom" }]);
  assert.equal(evaluate([x, fp], { version: "9.18.3.6", versionPattern: ASA, platform: "/" }).status, "not_affected");
  assert.equal(evaluate([x, fp], { version: "9.18.4", versionPattern: ASA, platform: "/" }).status, "unverified");
  // The split CVE lists 9.18 only as unaffected; that still mentions the train (D-21), so it counts in cves.
  expectRow(rowOf(build([[fix], [x, fp]], { product: asa }), "9.18"), "unparsed", null, null, 2, 0);
});

test("safety net: the gap above a bound at a part's digit limit is probed at the next version of an earlier part", () => {
  // Above "9.18.4.999" no form of the bound passes \d{1,3}; the next version the pattern admits is 9.18.5.
  const asa = { id: "asa", vendor: "Cisco", versionPattern: ASA };
  const cisco = (platforms: string[] | undefined, defaultStatus: string, versions: CnaVersion[]) =>
    normalizeEntry({ vendor: "Cisco", product: "ASA", defaultStatus, versions, ...(platforms ? { platforms } : {}) });
  const fix = cisco(undefined, "unaffected", [{ version: "9.18.0", lessThan: "9.18.4.5", status: "affected", versionType: "custom" }]);
  const t15 = cisco(["T15"], "unknown", [{ version: "9.18.0", lessThanOrEqual: "9.18.4.999", status: "unaffected", versionType: "custom" }]);
  const t35 = cisco(["T35"], "unaffected", [{ version: "9.0.0", lessThan: "9.1.0", status: "affected", versionType: "custom" }]);
  // Positive control: without the split CVE the fix is given.
  expectRow(rowOf(build([[fix]], { product: asa }), "9.18"), "clear_from", "9.18.4.5", "first_fixed", 1, 0);
  assert.equal(evaluate([t15, t35], { version: "9.18.5", versionPattern: ASA, platform: "/" }).status, "unverified");
  expectRow(rowOf(build([[fix], [t15, t35]], { product: asa }), "9.18"), "unparsed", null, null, 2, 0);
});

test("safety net: a bound in the train by value but spelled with a padded minor gives no version", () => {
  // "7.04.6" is 7.4.6 by value, but its forms keep "7.04", which is another train's spelling.
  const t15 = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unknown", platforms: ["T15"], versions: [{ version: "7.4.0", lessThanOrEqual: "7.04.6", status: "unaffected", versionType: "semver" }] });
  const t35 = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", platforms: ["T35"], versions: [lt("6.0.0", "6.0.5")] });
  assert.equal(evaluate([t15, t35], { version: "7.4.7", versionPattern: FORTI, platform: "/" }).status, "unverified");
  expectRow(rowOf(build([[fortiOS([lt("7.4.0", "7.4.3")])], [t15, t35]]), "7.4"), "unparsed", null, null, 2, 0);
  // The precision guard, no platforms: "9.8.6" is less precise than "9.08.6.2".
  const asa = { id: "asa", vendor: "Cisco", versionPattern: ASA };
  const cisco = (versions: CnaVersion[]) => normalizeEntry({ vendor: "Cisco", product: "ASA", defaultStatus: "unaffected", versions });
  const f1 = cisco([{ version: "9.8.0", lessThan: "9.8.3", status: "affected", versionType: "custom" }]);
  const f2 = cisco([{ version: "9.08.6.2", status: "unaffected" }, { version: "9.6.0", lessThan: "9.6.2", status: "affected", versionType: "custom" }]);
  assert.equal(evaluate([f2], { version: "9.8.6", versionPattern: ASA }).status, "unverified");
  // f2's unaffected "9.08.6.2" is in 9.8 by value, so it mentions the train (D-21) and counts in cves.
  expectRow(rowOf(build([[f1], [f2]], { product: asa }), "9.8"), "unparsed", null, null, 2, 0);
});

test("safety net: a device that states its qualifier is probed too", () => {
  // With no qualifier stated, a QNAP rule affected only for "QTS" is a blocker; the "QuTS hero" unaffected listing
  // no longer outranks it (D-26 2026-12-18: it applies only to QuTS hero). A device whose version names QTS gets the
  // affected rule.
  const QTS = String.raw`^(QTS |QuTS hero h)?\d\.\d\.\d\.\d{4}$`;
  const qts = { id: "qts", vendor: "QNAP Systems Inc.", versionPattern: QTS };
  const qnap = (versions: CnaVersion[]) => normalizeEntry({ vendor: "QNAP Systems Inc.", product: "QTS", defaultStatus: "unaffected", versions });
  const fix: CnaVersion = { version: "5.1.0.0000", lessThan: "5.1.5.2000", status: "affected", versionType: "custom" };
  const hero: CnaVersion = { version: "QuTS hero h5.1.7.3000", status: "unaffected" };
  // Positive control: an unaffected listing for one flavour alone does not block the train.
  expectRow(rowOf(build([[qnap([fix, hero])]], { product: qts }), "5.1"), "clear_from", "5.1.5.2000", "first_fixed", 1, 0);
  const mixed = qnap([fix, { version: "QTS 5.1.7.3000", status: "affected" }, hero]);
  assert.equal(evaluate([mixed], { version: "5.1.7.3000", versionPattern: QTS }).status, "unverified");
  assert.equal(evaluate([mixed], { version: "QTS 5.1.7.3000", versionPattern: QTS }).status, "affected");
  // The no-qualifier probe is now unverified, which ranks first: the row gives no version either way.
  expectRow(rowOf(build([[mixed]], { product: qts }), "5.1"), "unparsed", null, null, 1, 0);
  // Live guard for qualifierProbes: SonicWall hard train-scoping with two platform qualifiers where the
  // no-qualifier probe is not_affected (inside NSa train) and only qualifier "TZ" hits off-train (unverified).
  const SW = String.raw`^\d\.\d\.\d-\d{4}n?$`;
  const swProd = { id: "sonicos", vendor: "SonicWall", versionPattern: SW };
  const swBase: CnaVersion[] = [
    { version: "7.0.1-5000n (NSa) and older versions", status: "affected" },
    { version: "7.3.3-7015n (NSa) and older versions", status: "affected" },
    { version: "7.0.1-5000n (TZ) and older versions", status: "affected" },
    { version: "7.3.4-1000n", lessThan: "7.3.5-1000n", status: "affected", versionType: "custom" },
  ];
  const swOk = normalizeEntry({ vendor: "SonicWall", product: "SonicOS", defaultStatus: "unaffected", versions: swBase });
  // Positive control: without the 8.0.0-1000n (TZ) rule, 7.3.5-1000 is clear for every qualifier.
  expectRow(rowOf(build([[swOk]], { product: swProd }), "7.3"), "clear_from", "7.3.5-1000", "first_fixed", 1, 0);
  const sw = normalizeEntry({
    vendor: "SonicWall",
    product: "SonicOS",
    defaultStatus: "unaffected",
    versions: [...swBase, { version: "8.0.0-1000n (TZ) and older versions", status: "affected" }],
  });
  assert.equal(evaluate([sw], { version: "7.3.5-1000", versionPattern: SW }).status, "not_affected");
  assert.equal(evaluate([sw], { version: "7.3.5-1000", versionPattern: SW, qualifier: "TZ" }).status, "unverified");
  expectRow(rowOf(build([[sw]], { product: swProd }), "7.3"), "unparsed", null, null, 1, 0);
});

test("safety net: an entry read with another vendor profile than the product's gives no version", () => {
  // The pfSense Plus pattern admits "-RELEASE"; an entry with the generic profile cannot order that form.
  const plus = { id: "pfsense-plus", vendor: "Netgate", versionPattern: PLUS };
  const other = normalizeEntry({ vendor: "Example Vendor", product: "pfSense Plus", defaultStatus: "unaffected", versions: [{ version: "0", lessThan: "26.07.1", status: "affected" }] });
  assert.equal(other.profile, "generic");
  assert.equal(evaluate([other], { version: "26.07.2-RELEASE", versionPattern: PLUS }).status, "unverified");
  expectRow(rowOf(build([[other]], { product: plus }), "26.07"), "unparsed", null, null, 1, 0);
});

test("D-21: a version above the fix that a CVE mentioning the train leaves not_listed gives no version (no_fix)", () => {
  // Default unknown: the record states 7.0.0 to 7.0.4 affected and nothing about 7.0.5 or later. Not listed is
  // "not mentioned", not safe (D-21), so the row gives no version.
  const unknownFix = fortiOS([lt("7.0.0", "7.0.5")], "unknown");
  assert.equal(evaluate([unknownFix], { version: "7.0.5", versionPattern: FORTI }).status, "not_listed");
  expectRow(rowOf(build([[unknownFix]]), "7.0"), "no_fix", null, null, 1, 0);
  // An inclusive bound: 7.0.6, the version after "<= 7.0.5", is not listed either.
  const unknownIncl = fortiOS([lte("7.0.0", "7.0.5")], "unknown");
  assert.equal(evaluate([unknownIncl], { version: "7.0.6", versionPattern: FORTI }).status, "not_listed");
  expectRow(rowOf(build([[unknownIncl]]), "7.0"), "no_fix", null, null, 1, 0);
  // No default at all reads as unknown.
  const noDefault = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", versions: [lt("7.0.0", "7.0.5")] });
  expectRow(rowOf(build([[noDefault]]), "7.0"), "no_fix", null, null, 1, 0);
  // A default-unaffected fix beside it does not hide it, whichever fix is higher.
  expectRow(rowOf(build([[fortiOS([lt("7.0.0", "7.0.3")])], [unknownFix]]), "7.0"), "no_fix", null, null, 2, 0);
  expectRow(rowOf(build([[fortiOS([lt("7.0.0", "7.0.8")])], [unknownFix]]), "7.0"), "no_fix", null, null, 2, 0);
  // Two product-wide entries of one CVE, one default unknown: with no platform the worst answer, not listed, stands.
  const wide = fortiOS([lt("7.0.0", "7.0.5")]);
  assert.equal(evaluate([wide, unknownFix], { version: "7.0.5", versionPattern: FORTI }).status, "not_listed");
  expectRow(rowOf(build([[wide, unknownFix]]), "7.0"), "no_fix", null, null, 1, 0);
  // One entry per platform, one default unknown: a model no entry names is unverified (D-25), which ranks first.
  const t15 = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", platforms: ["T15"], versions: [lt("7.0.0", "7.0.5")] });
  const t35 = normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unknown", platforms: ["T35"], versions: [lt("7.0.0", "7.0.5")] });
  assert.equal(evaluate([t15, t35], { version: "7.0.5", versionPattern: FORTI, platform: "T35" }).status, "not_listed");
  expectRow(rowOf(build([[t15, t35]]), "7.0"), "unparsed", null, null, 1, 0);
});

test("D-21: a CVE that does not mention the train does not block it, and a record that states the versions above the fix unaffected gives a version", () => {
  // Positive control: a Fortinet-style default-unaffected "< 7.0.5" gives 7.0.5.
  const fix = fortiOS([lt("7.0.0", "7.0.5")]);
  expectRow(rowOf(build([[fix]]), "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  expectRow(rowOf(build([[fortiOS([lte("7.0.0", "7.0.5")])]]), "7.0"), "clear_from", "7.0.5", "later_than", 1, 0);
  // A default-unknown CVE about train 7.2 only: 7.0 is counted not_listed for it and keeps its version.
  const other = fortiOS([lt("7.2.0", "7.2.3")], "unknown");
  assert.equal(evaluate([other], { version: "7.0.5", versionPattern: FORTI }).status, "not_listed");
  const rows = build([[fix], [other]]);
  expectRow(rowOf(rows, "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 1);
  expectRow(rowOf(rows, "7.2"), "no_fix", null, null, 1, 1);
  // Default unknown, but the record lists the rest of the train as unaffected: every probe is not_affected.
  const stated = fortiOS([lt("7.0.0", "7.0.5"), { version: "7.0.5", lessThan: "7.1.0", status: "unaffected", versionType: "semver" }], "unknown");
  assert.equal(evaluate([stated], { version: "7.0.9", versionPattern: FORTI }).status, "not_affected");
  expectRow(rowOf(build([[stated]]), "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  checkRows(input([[fix], [other], [stated]]), build([[fix], [other], [stated]]), "not mentioned");
});

test("D-21: the platform and qualifier probes do not turn a default-unaffected train into no_fix", () => {
  // Default unaffected: a platform no entry names and a qualifier no rule names are not_affected, never not_listed.
  const split = (platforms: string[]): NormalizedEntry =>
    normalizeEntry({ vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", platforms, versions: [lt("7.0.0", "7.0.5")] });
  const entries = [split(["T15"]), split(["T35"])];
  for (const platform of [undefined, "T15", "T35", "/", "T55"]) {
    assert.equal(evaluate(entries, { version: "7.0.5", versionPattern: FORTI, platform }).status, "not_affected", `platform ${platform}`);
  }
  expectRow(rowOf(build([entries]), "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  const QTS = String.raw`^(QTS |QuTS hero h)?\d\.\d\.\d\.\d{4}$`;
  const qts = { id: "qts", vendor: "QNAP Systems Inc.", versionPattern: QTS };
  const qnap = normalizeEntry({
    vendor: "QNAP Systems Inc.",
    product: "QTS",
    defaultStatus: "unaffected",
    versions: [{ version: "5.1.0.0000", lessThan: "5.1.5.2000", status: "affected", versionType: "custom" }, { version: "QuTS hero h5.1.7.3000", status: "unaffected" }],
  });
  for (const qualifier of [undefined, "QuTS hero", "/"]) {
    assert.equal(evaluate([qnap], { version: "5.1.6.0000", versionPattern: QTS, qualifier }).status, "not_affected", `qualifier ${qualifier}`);
  }
  expectRow(rowOf(build([[qnap]], { product: qts }), "5.1"), "clear_from", "5.1.5.2000", "first_fixed", 1, 0);
});

test("D-21: a CVE whose only statement in the train is unaffected mentions the train, so its not_listed blocks it", () => {
  // Default unknown: 7.0.2 is stated unaffected, the affected range is in 7.2 only. 7.0.5 is not listed for it.
  const mentionsByUnaffected = fortiOS([{ version: "7.0.2", status: "unaffected" }, lt("7.2.0", "7.2.3")], "unknown");
  assert.equal(evaluate([mentionsByUnaffected], { version: "7.0.5", versionPattern: FORTI }).status, "not_listed");
  const rows = build([[fortiOS([lt("7.0.0", "7.0.5")])], [mentionsByUnaffected]]);
  expectRow(rowOf(rows, "7.0"), "no_fix", null, null, 2, 0);
  expectRow(rowOf(rows, "7.2"), "no_fix", null, null, 1, 1);
});

test("D-21: a CVE that names the train only in an unaffected range's lower or upper bound mentions it, so its not_listed blocks it", () => {
  const fix = fortiOS([lt("7.0.0", "7.0.3")]);
  // Lower bound only: "7.0.5 to before 7.1.0" unaffected, affected range in 7.2. 7.0.3 is not listed for it.
  const loOnly = fortiOS([lt("7.0.5", "7.1.0", "unaffected"), lt("7.2.0", "7.2.3")], "unknown");
  assert.equal(evaluate([loOnly], { version: "7.0.3", versionPattern: FORTI }).status, "not_listed");
  expectRow(rowOf(build([[fix], [loOnly]]), "7.0"), "no_fix", null, null, 2, 0);
  // Upper bound only: "6.4.0 to 7.0.1" unaffected, affected range in 7.2. 7.0.3 is not listed for it.
  const hiOnly = fortiOS([{ version: "6.4.0", lessThanOrEqual: "7.0.1", status: "unaffected", versionType: "semver" }, lt("7.2.0", "7.2.3")], "unknown");
  assert.equal(evaluate([hiOnly], { version: "7.0.3", versionPattern: FORTI }).status, "not_listed");
  expectRow(rowOf(build([[fix], [hiOnly]]), "7.0"), "no_fix", null, null, 2, 0);
  // Control: a default-unknown CVE naming 7.0 nowhere leaves the version.
  expectRow(rowOf(build([[fix], [fortiOS([lt("7.2.0", "7.2.3")], "unknown")]]), "7.0"), "clear_from", "7.0.3", "first_fixed", 1, 1);
});

test("D-21: not_listed at a later probe only (above a further bound) gives no version", () => {
  // Default unknown: affected below 7.0.5, stated unaffected from 7.0.5 to before 7.0.8, nothing from 7.0.8 on.
  const e = fortiOS([lt("7.0.0", "7.0.5"), lt("7.0.5", "7.0.8", "unaffected")], "unknown");
  assert.equal(evaluate([e], { version: "7.0.5", versionPattern: FORTI }).status, "not_affected");
  assert.equal(evaluate([e], { version: "7.0.8", versionPattern: FORTI }).status, "not_listed");
  expectRow(rowOf(build([[e]]), "7.0"), "no_fix", null, null, 1, 0);
});

test("D-21: not_listed at unqualified and other-qualifier probes gives no version", () => {
  // Default unknown: from 5.1.5.2000 only QTS is stated unaffected. QTS is not_affected; no qualifier, QuTS hero and
  // a qualifier no rule names are not listed (D-26 2026-12-18: the QTS statement does not apply to a version that
  // states no qualifier).
  const QTS = String.raw`^(QTS |QuTS hero h)?\d\.\d\.\d\.\d{4}$`;
  const qts = { id: "qts", vendor: "QNAP Systems Inc.", versionPattern: QTS };
  const qnap = normalizeEntry({
    vendor: "QNAP Systems Inc.",
    product: "QTS",
    defaultStatus: "unknown",
    versions: [
      { version: "5.1.0.0000", lessThan: "5.1.5.2000", status: "affected", versionType: "custom" },
      { version: "QTS 5.1.5.2000", lessThan: "QTS 5.2.0.0000", status: "unaffected", versionType: "custom" },
    ],
  });
  assert.equal(evaluate([qnap], { version: "5.1.5.2000", versionPattern: QTS, qualifier: "QTS" }).status, "not_affected", "qualifier QTS");
  for (const qualifier of [undefined, "QuTS hero", "/"]) {
    assert.equal(evaluate([qnap], { version: "5.1.5.2000", versionPattern: QTS, qualifier }).status, "not_listed", `qualifier ${qualifier}`);
  }
  expectRow(rowOf(build([[qnap]], { product: qts }), "5.1"), "no_fix", null, null, 1, 0);
});

test("a train no bound names gets no row; the caller's known trains give it one, and it is not clear", () => {
  // pfSense Plus shape "0 .. < 26.07.1" also covers 25.07, which no bound names.
  const plus = { id: "pfsense-plus", vendor: "Netgate", versionPattern: PLUS };
  const e = normalizeEntry({ vendor: "Netgate", product: "pfSense Plus", defaultStatus: "unaffected", versions: [{ version: "0", lessThan: "26.07.1", status: "affected" }] });
  assert.equal(evaluate([e], { version: "25.07.2", versionPattern: PLUS }).status, "affected");
  assert.deepEqual(build([[e]], { product: plus }).map((r) => r.train), ["26.07"]);
  const known = build([[e]], { product: plus, knownTrains: ["25.07"] });
  assert.deepEqual(known.map((r) => r.train), ["25.07", "26.07"]);
  expectRow(rowOf(known, "25.07"), "no_fix", null, null, 1, 0);
});

test("a known train no bound names never gets a version: a covering fix in a later train, or spelled as another train", () => {
  // U3.11 passes every catalog train key as a known train. Such a row is covered either by a range whose fix lies in
  // a later train (no_fix) or by one whose bound is the train by value but spelled as another ("7.08.3" against key
  // "7.8"): evaluate() reads the train from the spelling, so the row is unparsed, never clear_from.
  const later = build([[fortiOS([lt("7.6.0", "7.10.2")])]], { knownTrains: ["7.8"] });
  expectRow(rowOf(later, "7.8"), "no_fix", null, null, 1, 0);
  const padded = build([[fortiOS([lt("7.08.0", "7.08.3")])]], { knownTrains: ["7.8"] });
  assert.ok(!padded.some((r) => r.train === "7.8" && r.lowest_clear !== null), "no version for 7.8");
  expectRow(rowOf(padded, "7.8"), "unparsed", null, null);
  for (const r of [...later, ...padded]) if (r.lowest_clear === null) assert.equal(r.lowest_clear_kind, null);
});

test("a caller-supplied train that is not two numeric components gives no version", () => {
  const a = fortiOS([lt("7.0.0", "7.0.5")]);
  const rows = build([[a]], { knownTrains: ["7", "7.x", "7.0.1", "seven"] });
  for (const t of ["7", "7.x", "7.0.1", "seven"]) expectRow(rowOf(rows, t), "unparsed", null, null, 1, 0);
  expectRow(rowOf(rows, "7.0"), "clear_from", "7.0.5", "first_fixed", 1, 0);
  assert.equal(rows.length, 5);
});

test("every row has its own coverage object", () => {
  const rows = build([[fortiOS([lt("7.0.0", "7.0.5")])]], { knownTrains: ["7.4"] });
  assert.equal(rows.length, 2);
  assert.notEqual(rows[0].coverage, rows[1].coverage);
  assert.notEqual(rows[0].coverage, COV);
  assert.deepEqual(rows[1].coverage, COV);
});

test("deterministic: the same rows for the same input and for CVEs in another order", () => {
  const cves = [
    [fortiOS([lt("7.10.0", "7.10.2")])],
    [fortiOS([lte("7.1.0", "7.1.3")])],
    [fortiOS([lt("7.0.0", "7.0.5"), lte("7.4.0", "7.4.3")])],
    [fortiOS([exact("7.2.1")])],
  ];
  const one = build(cves, { knownTrains: ["7.6", "7.2"] });
  assert.equal(one.length, 6);
  assert.deepEqual(one.map((r) => r.train), ["7.0", "7.1", "7.2", "7.4", "7.6", "7.10"]);
  assert.deepEqual(build(cves, { knownTrains: ["7.6", "7.2"] }), one);
  const shuffled = build([cves[3], cves[1], cves[0], cves[2]], { knownTrains: ["7.2", "7.6"] });
  assert.deepEqual(shuffled.map((r) => [r.train, r.status, r.lowest_clear, r.lowest_clear_kind, r.cves, r.not_listed]), one.map((r) => [r.train, r.status, r.lowest_clear, r.lowest_clear_kind, r.cves, r.not_listed]));
});

// ---------------------------------------------------------------------------------------------
// Generated property: inputs built from shapes whose effect on each train is known by construction.

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const TRAINS = ["7.0", "7.1", "7.10"]; // 7.1 and 7.10 are the neighbour trap
const EXTRA = ["7.2", "7.5"];
type Shape = "fixedIn" | "belowTo" | "openFrom" | "exact" | "unparsed" | "all";
type Cause = "unparsed" | "no_fix" | "fix" | "enumerated";
// Row precedence across CVEs (first wins): unparsed, no_fix, enumerated_only, then a fix.
const RANK: Record<Cause, number> = { unparsed: 0, no_fix: 1, enumerated: 2, fix: 3 };
const cmpTrain = (a: string, b: string) => compareVersions(a, b) || (a < b ? -1 : a > b ? 1 : 0);

interface GenCve {
  version: CnaVersion;
  shape: Shape;
  train: string;
  hi: string;
  incl: boolean;
  defaultStatus: string;
}

function genCve(rnd: () => number): GenCve {
  const pick = <T>(xs: T[]) => xs[Math.floor(rnd() * xs.length)];
  const shape = pick<Shape>(["fixedIn", "fixedIn", "fixedIn", "belowTo", "belowTo", "openFrom", "exact", "unparsed", "all"]);
  const train = pick(TRAINS);
  const n = 1 + Math.floor(rnd() * 12);
  const incl = rnd() < 0.5;
  const hi = `${train}.${n}`;
  const defaultStatus = pick(["unaffected", "unaffected", "unaffected", "unknown", "unknown", "affected"]);
  const bound = (lo: string): CnaVersion => (incl ? { version: lo, lessThanOrEqual: hi, status: "affected" } : { version: lo, lessThan: hi, status: "affected" });
  const version: CnaVersion =
    shape === "fixedIn" ? bound(`${train}.0`)
    : shape === "belowTo" ? bound("0")
    : shape === "openFrom" ? { version: hi, lessThan: "*", status: "affected" }
    : shape === "exact" ? { version: hi, status: "affected" }
    : shape === "unparsed" ? { version: `${train}.0`, lessThan: hi, status: "affected", versionType: "git" }
    : { version: "0", lessThan: "*", status: "affected" };
  return { version, shape, train, hi, incl, defaultStatus };
}

// The cause one generated CVE gives train t, or undefined when it does not mention t.
function causeOf(c: GenCve, t: string): Cause | undefined {
  const k = cmpTrain(t, c.train);
  let cause: Cause | undefined;
  if (c.shape === "fixedIn") cause = k === 0 ? "fix" : undefined;
  else if (c.shape === "belowTo") cause = k < 0 ? "no_fix" : k === 0 ? "fix" : undefined;
  else if (c.shape === "openFrom") cause = k >= 0 ? "no_fix" : undefined;
  else if (c.shape === "exact") cause = k === 0 ? "enumerated" : undefined;
  else if (c.shape === "unparsed") cause = "unparsed";
  else cause = "no_fix";
  if (c.defaultStatus === "affected" && (cause === undefined || RANK[cause] > RANK.no_fix)) cause = "no_fix";
  return cause;
}

test("property: generated inputs give the expected row for every train and pass every row check", () => {
  const rnd = mulberry32(20261208);
  let clear = 0;
  for (let run = 0; run < 300; run++) {
    const gen = Array.from({ length: 1 + Math.floor(rnd() * 4) }, () => genCve(rnd));
    const known = [...TRAINS, ...EXTRA].filter(() => rnd() < 0.25);
    const unmappedCount = rnd() < 0.1 ? 1 + Math.floor(rnd() * 5) : 0;
    const versionPattern = rnd() < 0.1 ? null : FORTI;
    const inp = input(
      gen.map((g) => [fortiOS([g.version], g.defaultStatus)]),
      { unmappedCount, knownTrains: known, product: { ...FORTIOS, versionPattern } },
    );
    const label = `run ${run}`;
    const rows = buildSafeVersionTable(inp);
    // Rows: every train a bound names, plus the known trains.
    const bounded = gen.filter((g) => g.shape !== "unparsed" && g.shape !== "all").map((g) => g.train);
    const trains = [...new Set([...bounded, ...known])].sort(cmpTrain);
    assert.equal(rows.length, trains.length, `${label}: row count`);
    assert.deepEqual(rows.map((r) => r.train), trains, `${label}: trains`);
    for (const r of rows) {
      const causes = gen.map((g) => causeOf(g, r.train));
      const mentioned = causes.filter((c): c is Cause => c !== undefined);
      const at = `${label} train ${r.train}`;
      assert.equal(r.cves, mentioned.length, `${at}: cves`);
      assert.equal(r.not_listed, gen.length - mentioned.length, `${at}: not_listed`);
      const worst = mentioned.length ? mentioned.reduce((a, b) => (RANK[a] <= RANK[b] ? a : b)) : undefined;
      // Any blocking cause: no version.
      if (unmappedCount !== 0 || versionPattern === null || worst !== "fix") assert.equal(r.lowest_clear, null, `${at}: blocked but given ${r.lowest_clear}`);
      let status: string;
      let lowest: string | null = null;
      let kind: string | null = null;
      if (unmappedCount !== 0) status = "unmapped";
      else if (versionPattern === null) status = "pattern_not_set";
      else if (worst === undefined) status = "no_data_in_window";
      else if (worst === "unparsed") status = "unparsed";
      else if (worst === "no_fix") status = "no_fix";
      else if (worst === "enumerated") status = "enumerated_only";
      // D-21: a default-unknown CVE with a fix in this train leaves every version above its fix not listed.
      else if (gen.some((g) => causeOf(g, r.train) === "fix" && g.defaultStatus === "unknown")) status = "no_fix";
      else {
        status = "clear_from";
        // Max of the fixes; at an equal version later_than wins.
        for (const g of gen) {
          if (causeOf(g, r.train) !== "fix") continue;
          const c = lowest === null ? 1 : compareVersions(g.hi, lowest);
          if (c > 0 || (c === 0 && g.incl)) {
            lowest = g.hi;
            kind = g.incl ? "later_than" : "first_fixed";
          }
        }
        clear++;
      }
      expectRow(r, status, lowest, kind);
    }
    checkRows(inp, rows, label);
  }
  assert.ok(clear > 20, `only ${clear} clear_from rows were generated`);
});

test("property: CVEs with one to three versions, some listed in a form that fails the pattern, pass every row check", () => {
  const rnd = mulberry32(20261209);
  let clear = 0;
  let mixed = 0;
  for (let run = 0; run < 400; run++) {
    const cves = Array.from({ length: 1 + Math.floor(rnd() * 3) }, () => {
      const gens = Array.from({ length: 1 + Math.floor(rnd() * 3) }, () => genCve(rnd));
      const versions = gens.map((g) => g.version);
      // Sometimes an exact listing with a trailing ".0", which fails the FortiOS pattern but equals x.y.z.
      if (rnd() < 0.4) {
        const g = gens[0];
        versions.push({ version: `${g.train}.${1 + Math.floor(rnd() * 12)}.0`, status: "affected" });
      }
      if (gens.some((g) => g.shape === "fixedIn" || g.shape === "belowTo") && versions.some((v) => v.lessThan === undefined && v.lessThanOrEqual === undefined)) mixed++;
      return { gens, entry: fortiOS(versions, gens[0].defaultStatus) };
    });
    const unmappedCount = rnd() < 0.05 ? 1 : 0;
    const versionPattern = rnd() < 0.05 ? null : FORTI;
    const inp = input(cves.map((c) => [c.entry]), { unmappedCount, product: { ...FORTIOS, versionPattern } });
    const label = `multi run ${run}`;
    const rows = buildSafeVersionTable(inp);
    const anyUnparsed = cves.some((c) => c.gens.some((g) => g.shape === "unparsed"));
    for (const r of rows) {
      const at = `${label} train ${r.train}`;
      if (unmappedCount !== 0) assert.equal(r.status, "unmapped", at);
      else if (versionPattern === null) assert.equal(r.status, "pattern_not_set", at);
      else if (anyUnparsed) assert.equal(r.status, "unparsed", at);
      if (r.status === "clear_from") clear++;
    }
    checkRows(inp, rows, label);
  }
  assert.ok(clear > 20, `only ${clear} clear_from rows were generated`);
  assert.ok(mixed > 50, `only ${mixed} CVEs mixed a fix with an exact listing`);
});

test("property: platform-split entries, unaffected and unknown rules and four-part versions pass every row check", () => {
  const rnd = mulberry32(20261210);
  const pick = <T>(xs: T[]) => xs[Math.floor(rnd() * xs.length)];
  const asa = { id: "cisco-asa", vendor: "Cisco", versionPattern: ASA };
  const trains = ["9.1", "9.18", "9.20"];
  // Three or four parts: "9.18.4" or "9.18.4.2".
  const ver = (t: string) => `${t}.${1 + Math.floor(rnd() * 8)}${rnd() < 0.4 ? `.${Math.floor(rnd() * 4)}` : ""}`;
  const status = () => pick(["affected", "affected", "affected", "unaffected", "unknown"]);
  const version = (): CnaVersion => {
    const t = pick(trains);
    const hi = ver(t);
    const shape = pick(["lt", "lt", "lte", "below", "exact", "exact"]);
    if (shape === "lt") return { version: `${t}.0`, lessThan: hi, status: status(), versionType: "semver" };
    if (shape === "lte") return { version: `${t}.0`, lessThanOrEqual: hi, status: status(), versionType: "semver" };
    if (shape === "below") return { version: "0", lessThan: hi, status: "affected" };
    return { version: hi, status: status() };
  };
  const entry = (): NormalizedEntry =>
    normalizeEntry({
      vendor: "Cisco",
      product: "ASA",
      defaultStatus: pick(["unaffected", "unaffected", "unknown", "affected"]),
      platforms: pick([undefined, undefined, ["T15"], ["T35"], ["T15", "T35"]]),
      versions: Array.from({ length: 1 + Math.floor(rnd() * 3) }, version),
    });
  let clear = 0;
  let split = 0;
  for (let run = 0; run < 400; run++) {
    const cves = Array.from({ length: 1 + Math.floor(rnd() * 3) }, () => Array.from({ length: 1 + Math.floor(rnd() * 2) }, entry));
    split += cves.filter((es) => es.some((e) => e.platforms !== undefined)).length;
    const inp = input(cves, { product: asa });
    const rows = buildSafeVersionTable(inp);
    for (const r of rows) if (r.status === "clear_from") clear++;
    checkRows(inp, rows, `platform run ${run}`);
  }
  assert.ok(clear > 20, `only ${clear} clear_from rows were generated`);
  assert.ok(split > 100, `only ${split} CVEs had a platform-specific entry`);
});

test("property: SonicOS-shaped builds, three- and four-part, pass every row check", () => {
  const rnd = mulberry32(20261211);
  const pick = <T>(xs: T[]) => xs[Math.floor(rnd() * xs.length)];
  const sonic = { id: "sonicos", vendor: "SonicWall", versionPattern: SONIC };
  // "7.0.4-100" or "7.0.4.1-100".
  const ver = (t: string) => `${t}.${1 + Math.floor(rnd() * 8)}${rnd() < 0.4 ? `.${Math.floor(rnd() * 3)}` : ""}-${pick(["1", "100", "2296"])}`;
  const version = (): CnaVersion => {
    const t = pick(TRAINS);
    const hi = ver(t);
    const shape = pick(["lt", "lt", "lte", "below", "exact", "unaffected"]);
    if (shape === "lt") return lt(`${t}.0-1`, hi);
    if (shape === "lte") return lte(`${t}.0-1`, hi);
    if (shape === "below") return { version: "0", lessThan: hi, status: "affected" };
    return { version: hi, status: shape === "exact" ? "affected" : "unaffected" };
  };
  const entry = (): NormalizedEntry =>
    normalizeEntry({
      vendor: "SonicWall",
      product: "SonicOS",
      defaultStatus: pick(["unaffected", "unaffected", "unknown", "affected"]),
      versions: Array.from({ length: 1 + Math.floor(rnd() * 3) }, version),
    });
  let clear = 0;
  for (let run = 0; run < 300; run++) {
    const inp = input(Array.from({ length: 1 + Math.floor(rnd() * 3) }, () => [entry()]), { product: sonic });
    const rows = buildSafeVersionTable(inp);
    for (const r of rows) if (r.status === "clear_from") clear++;
    checkRows(inp, rows, `sonic run ${run}`);
  }
  assert.ok(clear > 20, `only ${clear} clear_from rows were generated`);
});

// ---------------------------------------------------------------------------------------------
// Real records: 402 CVE records, grouped by CNA vendor and product, with the catalog's version patterns.

interface Fixture { id: string; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));

test("real records: every row of every product passes the row checks", () => {
  const groups = new Map<string, { vendor: string; product: string; cves: { id: string; entries: NormalizedEntry[] }[] }>();
  for (const f of fixtures) {
    const byKey = new Map<string, NormalizedEntry[]>();
    for (const e of f.affected.map(normalizeEntry)) {
      const key = `${e.vendor}\0${e.product}`;
      byKey.set(key, [...(byKey.get(key) ?? []), e]);
    }
    for (const [key, entries] of byKey) {
      const [vendor, product] = key.split("\0");
      const g = groups.get(key) ?? { vendor, product, cves: [] };
      g.cves.push({ id: f.id, entries });
      groups.set(key, g);
    }
  }
  const seen = new Map<string, number>();
  let rowsSeen = 0;
  for (const g of groups.values()) {
    const inp: SafeVersionInput = {
      product: { id: g.product, vendor: g.vendor, versionPattern: catalogPattern(g.vendor, g.product) },
      cves: g.cves,
      unmappedCount: 0,
      asOf: AS_OF,
      coverage: COV,
    };
    const rows = buildSafeVersionTable(inp);
    rowsSeen += rows.length;
    for (const r of rows) seen.set(r.status, (seen.get(r.status) ?? 0) + 1);
    checkRows(inp, rows, `${g.vendor} / ${g.product}`);
  }
  assert.ok(rowsSeen > 0, "no rows built from real records");
  // Not vacuous: real data gives both a version and a refusal (no counts pinned).
  assert.ok((seen.get("clear_from") ?? 0) > 0, `no clear_from row: ${JSON.stringify([...seen])}`);
  assert.ok((seen.get("pattern_not_set") ?? 0) > 0, `no pattern_not_set row: ${JSON.stringify([...seen])}`);
});

test("real record CVE-2026-15409 (SonicWall SMA1000, default unknown, two inclusive bounds): no version in either train", () => {
  const f = fixtures.find((x) => x.id === "CVE-2026-15409");
  assert.ok(f, "CVE-2026-15409 is in the fixtures");
  const versionPattern = catalogPattern("SonicWall", "SMA1000");
  assert.equal(versionPattern, String.raw`^\d{2}\.\d\.\d-\d{5}$`);
  const entries = f.affected.map(normalizeEntry);
  assert.equal(entries[0].defaultStatus, "unknown");
  // Above each inclusive bound the record says nothing: not listed, not safe (D-21).
  assert.equal(evaluate(entries, { version: "12.4.3-03435", versionPattern }).status, "not_listed");
  assert.equal(evaluate(entries, { version: "12.5.0-02801", versionPattern }).status, "not_listed");
  const inp: SafeVersionInput = {
    product: { id: "sonicwall-sma1000", vendor: "SonicWall", versionPattern },
    cves: [{ id: f.id, entries }],
    unmappedCount: 0,
    asOf: AS_OF,
    coverage: COV,
  };
  const rows = buildSafeVersionTable(inp);
  expectRow(rowOf(rows, "12.4"), "no_fix", null, null, 1, 0);
  expectRow(rowOf(rows, "12.5"), "no_fix", null, null, 1, 0);
  checkRows(inp, rows, "CVE-2026-15409");
});
