// Every fixture string below is taken from real CVE records (Oct-Nov 2026).
import { test } from "node:test";
import assert from "node:assert/strict";
import { compareVersions, isOrderable } from "../src/compare.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import type { CnaAffected } from "../src/types.ts";

const verdict = (entry: CnaAffected, version: string, qualifier?: string) =>
  evaluate([normalizeEntry(entry)], { version, qualifier }).status;

test("ordering", () => {
  assert.equal(compareVersions("7.4.8", "7.4.10"), -1);
  assert.equal(compareVersions("12.0", "12.0.0"), 0);
  assert.equal(compareVersions("12.0", "12.0.0.1"), -1);
  assert.equal(compareVersions("12.0.0.1", "12.0"), 1);
  assert.equal(compareVersions("2.8.0", "2.8.0-rc1"), 1);
  assert.equal(compareVersions("7.3.3-7015", "7.3.3-7013"), 1);
  assert.equal(compareVersions("8.00.26.0011", "8.0.26.11"), 0);
  assert.equal(compareVersions("2025.1.3", "12.12.4"), 1);
  assert.equal(isOrderable("14SU1"), false);
  assert.equal(isOrderable("2.0.2_1"), true);
  assert.equal(compareVersions("11.12.4+541730", "11.12.4"), 1);
  assert.equal(isOrderable("11.12.4+541730"), true);
});

test("Fortinet: inclusive semver ranges, default unaffected", () => {
  const e: CnaAffected = {
    vendor: "Fortinet", product: "FortiMail", defaultStatus: "unaffected",
    versions: [
      { version: "7.6.0", lessThanOrEqual: "7.6.6", versionType: "semver", status: "affected" },
      { version: "7.4.0", lessThanOrEqual: "7.4.8", versionType: "semver", status: "affected" },
    ],
  };
  assert.equal(verdict(e, "7.4.8"), "affected");
  assert.equal(verdict(e, "7.4.9"), "not_affected");
  assert.equal(verdict(e, "v7.6.3"), "affected");
  assert.equal(verdict(e, "7.2.5"), "not_affected");
});

test("SonicWall: prose upper bounds, no declared default", () => {
  const e: CnaAffected = {
    vendor: "SonicWall", product: "SonicOS", defaultStatus: "unknown",
    versions: [{ version: "7.3.3-7015 and older versions", status: "affected" }],
  };
  assert.equal(verdict(e, "7.3.3-7015"), "affected");
  assert.equal(verdict(e, "7.1.1-7058"), "affected");
  assert.equal(verdict(e, "7.3.4-7020"), "not_listed");
  const hotfix: CnaAffected = {
    vendor: "SonicWall", product: "SMA1000",
    versions: [{ version: "12.4.3-03526 (platform-hotfix) and older versions", status: "affected" }],
  };
  assert.equal(verdict(hotfix, "12.4.3-03093"), "affected");
  // U2.10c: "(platform-hotfix)" names a build type, not a platform, so it is not a qualifier.
  assert.equal(normalizeEntry(hotfix).rules[0].qualifier, undefined);
  // Two statements in one entry: assumed to be one per train; the gap is unverified, not asserted.
  const two: CnaAffected = {
    vendor: "SonicWall", product: "SonicOS", defaultStatus: "unknown",
    versions: [
      { version: "7.3.3-7015 and older versions", status: "affected" },
      { version: "8.2.2-8015 and older versions", status: "affected" },
    ],
  };
  assert.equal(verdict(two, "7.1.1-7058"), "affected");
  assert.equal(verdict(two, "8.1.0-8017"), "affected");
  assert.equal(verdict(two, "7.3.4-7013"), "not_listed"); // the Gen7 fix; must not fall under the Gen8 statement
  assert.equal(verdict(two, "8.2.3-8015"), "not_listed");
  // D-24 (U2.9): Gen6 is below the lowest stated train; the vendor did not mention it, so unverified.
  assert.equal(verdict(two, "6.5.5.1-6n"), "unverified");
  const sma: CnaAffected = {
    vendor: "SonicWall", product: "SMA1000",
    versions: [
      { version: "12.4.3-03526 (platform-hotfix) and older versions", status: "affected" },
      { version: "12.5.0-02952 (platform-hotfix) and older versions", status: "affected" },
    ],
  };
  assert.equal(verdict(sma, "12.4.3-03670"), "not_listed"); // the 12.4 fix
  assert.equal(verdict(sma, "12.5.0-02000"), "affected");
});

test("Cisco: enumerated versions match by equality only", () => {
  const e: CnaAffected = {
    vendor: "Cisco", product: "Cisco Unified Communications Manager", defaultStatus: "unknown",
    versions: [
      { version: "14", status: "affected" },
      { version: "14SU1", status: "affected" },
      { version: "15.0.1.13010-1", status: "affected" },
      { version: "3.3 Patch 2", status: "affected" },
      { version: "7.3(5)D1(1)", status: "affected" },
    ],
  };
  assert.equal(verdict(e, "14SU1"), "affected");
  assert.equal(verdict(e, "14su1"), "affected");
  assert.equal(verdict(e, "14SU2"), "not_listed");
  assert.equal(verdict(e, "3.3 patch 2"), "affected");
  assert.equal(verdict(e, "7.3(5)D1(1)"), "affected");
  assert.equal(verdict(e, "15.0.1.13010-1"), "affected");
});

test("Ubiquiti: zero lower bound means from the first release", () => {
  const e: CnaAffected = {
    vendor: "Ubiquiti Inc", product: "UniFi Access Application", defaultStatus: "unaffected",
    versions: [{ version: "0", lessThan: "4.3.24", versionType: "semver", status: "affected" }],
  };
  assert.equal(verdict(e, "4.3.23"), "affected");
  assert.equal(verdict(e, "4.3.24"), "not_affected");
});

test("WatchGuard: two release trains in one record", () => {
  const e: CnaAffected = {
    vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected",
    versions: [
      { version: "12.0", lessThan: "12.12.4", versionType: "custom", status: "affected" },
      { version: "2025.1", lessThan: "2026.4", versionType: "custom", status: "affected" },
    ],
  };
  assert.equal(verdict(e, "12.11.2"), "affected");
  assert.equal(verdict(e, "12.12.4"), "not_affected");
  assert.equal(verdict(e, "2025.1.3"), "affected");
  assert.equal(verdict(e, "2026.4"), "not_affected");
  assert.equal(verdict(e, "11.12.4"), "not_affected");
});

test("WatchGuard: model-specific entries", () => {
  const entries = [
    normalizeEntry({ vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", platforms: ["Default"],
      versions: [{ version: "12.0", lessThan: "12.12.4", status: "affected" }] }),
    normalizeEntry({ vendor: "WatchGuard", product: "Fireware OS", defaultStatus: "unaffected", platforms: ["T15/T35"],
      versions: [{ version: "12.0", lessThan: "12.5.22", status: "affected" }] }),
  ];
  assert.equal(evaluate(entries, { version: "12.5.22", platform: "T35" }).status, "not_affected");
  // M370 matches no entry and the two entries differ: unverified, not the Default entry's answer (review C3, U2.11).
  assert.equal(evaluate(entries, { version: "12.5.22", platform: "M370" }).status, "unverified");
  assert.equal(evaluate(entries, { version: "12.5.22", platform: "Default" }).status, "affected");
  const blind = evaluate(entries, { version: "12.5.22" });
  assert.equal(blind.status, "affected");
  assert.match(blind.note ?? "", /depends on the model/);
});

test("QNAP: .x trains, build suffixes, OS flavours", () => {
  const app: CnaAffected = {
    vendor: "QNAP Systems Inc.", product: "Hybrid Backup Sync", defaultStatus: "unaffected",
    versions: [{ version: "26.4.x", lessThan: "26.4.0.521", versionType: "custom", status: "affected" }],
  };
  assert.equal(verdict(app, "26.4.0.300"), "affected");
  assert.equal(verdict(app, "26.4.0.521"), "not_affected");
  assert.equal(verdict(app, "25.1.4.999"), "not_affected"); // a different train
  const os: CnaAffected = {
    vendor: "QNAP Systems Inc.", product: "Network & Virtual Switch", defaultStatus: "unaffected",
    versions: [
      { version: "QTS 5.1.x", lessThan: "QTS 5.1.8.2823 build 20240712", versionType: "custom", status: "affected" },
      { version: "QuTS cloud c5.2.x", lessThan: "QuTS cloud c5.2.4.3041 build 20250211", versionType: "custom", status: "affected" },
    ],
  };
  assert.equal(verdict(os, "5.1.7.2770", "QTS"), "affected");
  assert.equal(verdict(os, "QTS 5.1.8.2823 build 20240712"), "not_affected");
  assert.equal(verdict(os, "5.2.3.3006", "QTS"), "not_affected"); // only QuTS cloud 5.2 is listed
  assert.equal(verdict(os, "5.1.7.2770"), "unverified"); // flavour not stated
});

test("pfSense: CE and Plus editions, package versions", () => {
  const ce: CnaAffected = {
    vendor: "Netgate", product: "pfSense CE", defaultStatus: "unaffected",
    versions: [{ version: "2.7.0", lessThan: "2.9.1", versionType: "semver", status: "affected" }],
  };
  assert.equal(verdict(ce, "2.8.1"), "affected");
  assert.equal(verdict(ce, "2.8.1-RELEASE"), "affected");
  assert.equal(verdict(ce, "2.9.1"), "not_affected");
  const pkg: CnaAffected = { vendor: "Netgate", product: "pfSense-pkg-frr", versions: [{ version: "2.0.2_1", versionType: "custom", status: "affected" }] };
  assert.equal(verdict(pkg, "2.0.2_1"), "affected");
});

test("unusable data lands in unverified, never silently dropped", () => {
  assert.equal(verdict({ vendor: "Fortinet", product: "X", versions: [{ version: "n/a", status: "affected" }] }, "1.0"), "unverified");
  assert.equal(verdict({ vendor: "Cisco", product: "X", versions: [{ version: "all versions prior to 9", status: "affected" }] }, "8.0"), "unverified");
  assert.equal(verdict({ vendor: "Fortinet", product: "X" }, "1.0"), "unverified");
  assert.equal(verdict({ vendor: "Fortinet", product: "X", versions: [{ version: "0", lessThan: "*", status: "affected" }] }, "1.0"), "affected");
});

test("vendor-declared unaffected versions under an affected default", () => {
  const e: CnaAffected = {
    vendor: "Fortinet", product: "X", defaultStatus: "affected",
    versions: [{ version: "22.7.2", status: "unaffected" }],
  };
  assert.equal(verdict(e, "22.7.2"), "not_affected");
  assert.equal(verdict(e, "22.7.1"), "affected");
});
