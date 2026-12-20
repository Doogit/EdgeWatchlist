// An unknown single point ("X .. <= X") of one or two parts opens a head under default unaffected, as a plain
// unknown exact of one or two parts does (D-26, 2026-12-16): "8.4" may be the whole 8.4 line, so versions above it
// that no other rule decides are unverified, not not_affected. Three or more parts are read as written.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate } from "./any-version.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, CnaVersion, VerdictStatus } from "../src/types.ts";

const entry = (versions: CnaVersion[], defaultStatus: string): CnaAffected => ({ vendor: "ExampleCo", product: "Widget", defaultStatus, versions });
const point = (x: string, status = "unknown"): CnaVersion => ({ version: x, lessThanOrEqual: x, status, versionType: "semver" });
const verdictOf = (e: CnaAffected, version: string): VerdictStatus => evaluate([normalizeEntry(e)], { version }).status;

test("unknown two-part single point 8.4 .. <= 8.4 under default unaffected: 8.4.5 is unverified; three-part 8.4.62 is unchanged", () => {
  const e = entry([point("8.4")], "unaffected");
  assert.equal(verdictOf(e, "8.4"), "unverified");
  assert.equal(verdictOf(e, "8.3"), "unverified");
  // Negative case first, so a red run still checks it: versions above a three-part point follow the default.
  const three = entry([point("8.4.62")], "unaffected");
  assert.equal(verdictOf(three, "8.4.63"), "not_affected");
  assert.equal(verdictOf(three, "8.5"), "not_affected");
  assert.equal(verdictOf(three, "8.4.62"), "unverified");
  assert.equal(verdictOf(e, "8.4.5"), "unverified");
});

test("unknown one-part single point 8 .. <= 8 under default unaffected: 8.1 is unverified", () => {
  assert.equal(verdictOf(entry([point("8")], "unaffected"), "8.1"), "unverified");
});

test("unknown two-part single point under an every-version unaffected row (default unknown): 8.4.5 is unverified", () => {
  const row: CnaVersion = { version: "0", lessThan: "*", status: "unaffected", versionType: "semver" };
  assert.equal(verdictOf(entry([point("8.4"), row], "unknown"), "8.4.5"), "unverified");
});

test("(-) unknown two-part single point opens no head without default unaffected or an every-version row: 8.4.5 is unchanged", () => {
  assert.equal(verdictOf(entry([point("8.4")], "affected"), "8.4.5"), "affected");
  assert.equal(verdictOf({ vendor: "ExampleCo", product: "Widget", versions: [point("8.4")] }, "8.4.5"), "not_listed");
});

test("(-) unknown 'CE' single point beside an every-version unaffected row for 'Plus' (default unknown) opens no head: 2.9 CE is not_listed", () => {
  const e: CnaAffected = {
    vendor: "Netgate",
    product: "pfSense",
    defaultStatus: "unknown",
    versions: [
      { version: "2.8 CE", lessThanOrEqual: "2.8 CE", status: "unknown", versionType: "custom" },
      { version: "0.0.0 Plus", lessThan: "*", status: "unaffected", versionType: "custom" },
      { version: "24.11 Plus", status: "affected", versionType: "custom" },
    ],
  };
  assert.equal(verdictOf(e, "2.9 CE"), "not_listed");
  assert.equal(verdictOf(e, "2.8.1 CE"), "not_listed");
});
