// Open head for unknown and one-part exacts under default unaffected (D-26 open head, NORMALIZER_VERSION 9).
// Expected behaviour, written before the change (rule 2: never not_affected by mistake):
//   1. Under default `unaffected`, an `unknown` exact with one or two numeric parts ("2025.1") does not say where it
//      ends, as an affected one does not: versions above it that no other rule decides are unverified
//      (parser "generic:open-head").
//   2. An affected exact with one numeric part ("3", "24") opens its head too, as a two-part one does.
//   3. Unchanged: three or more parts are read as written; an unaffected range still clears; an unaffected exact opens
//      nothing; another default opens nothing; the lossy pfSense unaffected rewrite ("unaffected 26.07-RELEASE-p2",
//      read as an unknown exact with parser "pfsense:exact") opens no head; versions below the head keep the default.
// SYNTHETIC: no hosted entry had either shape on a patterned product (read-only count 2026-12-17 02:09:11Z: 0 and 0).
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import { OPEN_HEAD_PARSER, type CnaAffected } from "../src/types.ts";

const VENDOR = { filedByVendor: true } as const;
const wg = (versions: CnaAffected["versions"], defaultStatus = "unaffected"): CnaAffected => ({ vendor: "WatchGuard", product: "Fireware OS", defaultStatus, versions });
const pf = (versions: CnaAffected["versions"], defaultStatus = "unaffected"): CnaAffected => ({ vendor: "Netgate", product: "pfSense", defaultStatus, versions });
const status = (e: CnaAffected, version: string) => evaluate([normalizeEntry(e, VENDOR)], { version }).status;
const heads = (e: CnaAffected) => normalizeEntry(e, VENDOR).rules.filter((r) => r.parser === OPEN_HEAD_PARSER);

test("(-) a three-part affected or unknown exact under default unaffected opens no head", () => {
  for (const s of ["affected", "unknown"]) {
    const e = wg([{ version: "3.0.0", status: s }]);
    assert.equal(heads(e).length, 0, s);
    assert.equal(status(e, "3.0.1"), "not_affected", s);
    assert.equal(status(e, "3.1"), "not_affected", s);
  }
});

test("(-) an unaffected one-part or two-part exact opens no head", () => {
  for (const v of ["3", "2025.1"]) {
    const e = wg([{ version: v, status: "unaffected" }]);
    assert.equal(heads(e).length, 0, v);
    assert.equal(status(e, `${v}.5`), "not_affected", v);
  }
});

test("(-) an unknown two-part exact under default unknown opens no head", () => {
  const e = wg([{ version: "2025.1", status: "unknown" }], "unknown");
  assert.equal(heads(e).length, 0);
  assert.equal(status(e, "2025.1.2"), "not_listed");
});

test("(-) the lossy pfSense unaffected rewrite opens no head", () => {
  const e = pf([{ version: "26.07-RELEASE-p2", status: "unaffected" }]);
  const rules = normalizeEntry(e, VENDOR).rules;
  assert.ok(rules.some((r) => r.kind === "exact" && r.status === "unknown" && r.parser === "pfsense:exact"));
  assert.equal(heads(e).length, 0);
  assert.equal(status(e, "26.08-RELEASE"), "not_affected");
  assert.equal(status(e, "26.07-RELEASE-p2"), "unverified");
});

test("(-) an unaffected range above a one-part affected exact still clears", () => {
  const e = wg([{ version: "3", status: "affected" }, { version: "3.1", status: "unaffected", lessThan: "4", versionType: "custom" }]);
  assert.equal(status(e, "3.5"), "not_affected");
  assert.equal(status(e, "3"), "affected");
});

test("(-) versions below a one-part or unknown two-part exact keep the default", () => {
  assert.equal(status(wg([{ version: "3", status: "affected" }]), "2.9"), "not_affected");
  assert.equal(status(wg([{ version: "3", status: "affected" }]), "3.0"), "affected");
  assert.equal(status(wg([{ version: "2025.1", status: "unknown" }]), "2024.9"), "not_affected");
  assert.equal(status(wg([{ version: "2025.1", status: "unknown" }]), "2025.1"), "unverified");
});
