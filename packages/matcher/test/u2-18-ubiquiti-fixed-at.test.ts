// U2.18 group 4 (shape H, panel 2026-12-20): Ubiquiti writes an affected statement as "X .. < X", where X is the
// fixed version ("Update UniFi Access Points to Version 6.6.55 or later", CVE-2024-22054). In the Ubiquiti profile,
// an affected one reads as affected "< X" plus unknown ">= X": the versions below X are affected, and X and above
// are unverified, because only some records say X is the fix. Other statuses, other vendors and other empty
// ranges stay unparsed. No verdict moves to not_affected or not_listed (the differential check, nv7-diff.test.ts).
//
// Entries are trimmed from cvelistV5 (github.com/CVEProject/cvelistV5, main, fetched 2026-12-21) to the fields the
// matcher reads: CVE-2024-22054 (dateUpdated 2025-03-27, two of four entries), CVE-2026-22557 (2026-03-19, the one
// entry) and CVE-2024-29207 (2024-08-02, one of five entries; its text says "Version 3.7.9 and earlier" affected).
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate } from "./any-version.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { buildSafeVersionTable } from "../src/safe-versions.ts";
import type { CnaAffected, CnaVersion, VerdictStatus } from "../src/types.ts";

const fixedAt = (x: string, status = "affected"): CnaVersion => ({ version: x, status, lessThan: x, versionType: "semver" });
const ui = (product: string, versions: CnaVersion[], defaultStatus: string | undefined = "unaffected"): CnaAffected => ({
  vendor: "Ubiquiti Inc",
  product,
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const verdictOf = (e: CnaAffected, version: string, filedByVendor?: boolean): VerdictStatus =>
  evaluate([normalizeEntry(e, filedByVendor === undefined ? undefined : { filedByVendor })], { version }).status;
const CLEAR = new Set<VerdictStatus>(["not_affected", "not_listed"]);

const AP = ui("UniFi Access Points", [fixedAt("6.6.55")]); // CVE-2024-22054
const EXPRESS = ui("UniFi Express ", [fixedAt("3.2.5")]); // CVE-2024-22054
const NETWORK = ui("UniFi Network Application", [fixedAt("10.1.89"), fixedAt("10.2.97"), fixedAt("9.0.118")]); // CVE-2026-22557
const CONNECT = ui("UniFi Connect Application", [fixedAt("3.10.7")]); // CVE-2024-29207

test("(+/-) CVE-2024-22054 UniFi Access Points 6.6.55 .. < 6.6.55: affected < 6.6.55 plus unknown >= 6.6.55; unaffected and unknown X .. < X, a reversed range, < 0 and other vendors stay unparsed", () => {
  // Negative cases first, so a red run still checks them.
  for (const status of ["unaffected", "unknown"]) {
    const e = normalizeEntry(ui("UniFi Access Points", [fixedAt("6.6.55", status)]));
    assert.deepEqual(e.rules.map((r) => r.kind), ["unparsed"], status);
  }
  assert.deepEqual(normalizeEntry(ui("UDM", [{ version: "4.2.0", status: "affected", lessThan: "4.1.0" }])).rules.map((r) => r.kind), ["unparsed"]);
  assert.deepEqual(normalizeEntry(ui("UDM", [fixedAt("0.0")])).rules.map((r) => r.kind), ["unparsed"]);
  // A wildcard lower bound is no equal-bound statement.
  assert.deepEqual(normalizeEntry(ui("UDM", [{ version: "6.6.55.x", status: "affected", lessThan: "6.6.55" }])).rules.map((r) => r.kind), ["unparsed"]);
  for (const vendor of ["Fortinet", "SonicWall", "QNAP Systems Inc.", "Netgate", "Cisco", "WatchGuard", "ExampleCo"]) {
    const e = normalizeEntry({ vendor, product: "Widget", defaultStatus: "unaffected", versions: [fixedAt("6.6.55")] });
    assert.deepEqual(e.rules.map((r) => r.kind), ["unparsed"], vendor);
  }
  // Ubiquiti "X .. <= X" keeps the single-point reading (U2.10e item 4).
  const point = normalizeEntry(ui("UDM", [{ version: "4.1.13", status: "affected", lessThanOrEqual: "4.1.13" }]));
  assert.deepEqual(point.rules.map((r) => r.parser), ["generic:range", "generic:single-point"]);

  const e = normalizeEntry(AP);
  assert.deepEqual(
    e.rules.map((r) => [r.kind, r.status, r.lo, r.hi, r.hiInclusive]),
    [
      ["range", "affected", undefined, "6.6.55", false],
      ["range", "unknown", "6.6.55", undefined, undefined],
    ],
  );
  assert.ok(e.rules.every((r) => r.raw.version === "6.6.55" && r.raw.upper === "6.6.55"));
  assert.equal(verdictOf(AP, "6.6.54"), "affected");
  assert.equal(verdictOf(AP, "6.5.28"), "affected");
  assert.equal(verdictOf(AP, "6.6.55"), "unverified");
  assert.equal(verdictOf(AP, "6.6.55.0"), "unverified");
  assert.equal(verdictOf(AP, "6.6.77"), "unverified");
  assert.equal(verdictOf(AP, "7.0.1"), "unverified");
  assert.equal(verdictOf(EXPRESS, "3.2.4"), "affected");
  assert.equal(verdictOf(EXPRESS, "3.2.5"), "unverified");
  // Bounds equal by comparison but not by text take the same reading (review r1).
  for (const [lo, hi] of [["4.1.13", "4.1.13.0"], ["4.1.13.0", "4.1.13"]]) {
    const s = ui("UDM", [{ version: lo, status: "affected", lessThan: hi }]);
    assert.deepEqual(normalizeEntry(s).rules.map((r) => [r.parser, r.status]), [["ubiquiti:fixed-at", "affected"], ["ubiquiti:fixed-at", "unknown"]], `${lo} .. < ${hi}`);
    assert.equal(verdictOf(s, "4.1.12"), "affected");
    assert.equal(verdictOf(s, "4.1.13"), "unverified");
  }
});

test("(+) CVE-2026-22557 three trains: the affected ranges union to < 10.2.97 (over-reports, never clears)", () => {
  assert.equal(verdictOf(NETWORK, "9.0.117"), "affected");
  assert.equal(verdictOf(NETWORK, "9.0.118"), "affected");
  assert.equal(verdictOf(NETWORK, "10.1.88"), "affected");
  assert.equal(verdictOf(NETWORK, "10.2.96"), "affected");
  assert.equal(verdictOf(NETWORK, "10.2.97"), "unverified");
  assert.equal(verdictOf(NETWORK, "10.3.0"), "unverified");
});

test("(+) CVE-2024-29207: 3.7.9 (the text's last affected) is affected; 3.10.7 and later are unverified", () => {
  assert.equal(verdictOf(CONNECT, "3.7.9"), "affected");
  assert.equal(verdictOf(CONNECT, "3.10.6"), "affected");
  assert.equal(verdictOf(CONNECT, "3.10.7"), "unverified");
});

test("(+) every default and filer: below X affected, X and above never clear", () => {
  for (const d of [undefined, "unknown", "unaffected", "affected"]) {
    for (const filedByVendor of [undefined, true, false]) {
      const e = ui("UniFi Access Points", [fixedAt("6.6.55")], d);
      const why = `default ${d ?? "none"}, filedByVendor ${filedByVendor}`;
      assert.equal(verdictOf(e, "6.6.54", filedByVendor), "affected", why);
      for (const v of ["6.6.55", "6.6.56", "6.7", "7.0.0", "6.6.55a", "x"]) assert.ok(!CLEAR.has(verdictOf(e, v, filedByVendor)), `${why} ${v}`);
    }
  }
  // Beside an unaffected range that names X and above, the unknown rule still blocks the clear verdict.
  const beside = ui("UniFi Access Points", [fixedAt("6.6.55"), { version: "6.6.55", status: "unaffected", lessThan: "7.0.0", versionType: "semver" }]);
  assert.equal(verdictOf(beside, "6.6.60"), "unverified");
  assert.equal(verdictOf(beside, "6.6.54"), "affected");
});

test("(+) safe-version table: the train holding X gets no clear row, a train below X is no_fix", () => {
  const rows = buildSafeVersionTable({
    product: { id: "unifi-access-points", vendor: "Ubiquiti Inc", versionPattern: String.raw`^\d{1,2}\.\d{1,2}\.\d{1,3}$` },
    cves: [{ id: "CVE-2024-22054", entries: [normalizeEntry(AP)] }],
    unmappedCount: 0,
    knownTrains: ["6.5", "6.6", "6.7"],
    asOf: "2026-12-21T00:00:00Z",
    coverage: { since: "2026-01-01", plus_kev: true },
  });
  const row = (t: string) => rows.find((r) => r.train === t);
  assert.equal(row("6.6")?.status, "unparsed");
  assert.equal(row("6.6")?.lowest_clear, null);
  assert.equal(row("6.7")?.status, "unparsed");
  assert.equal(row("6.5")?.status, "no_fix");
  assert.ok(rows.every((r) => r.lowest_clear === null), JSON.stringify(rows));
});
