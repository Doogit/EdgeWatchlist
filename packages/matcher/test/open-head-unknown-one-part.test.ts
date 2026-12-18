// Open head for unknown and one-part exacts under default unaffected (D-26 open head, NORMALIZER_VERSION 9).
// Expected behaviour, written before the change (rule 2: never not_affected by mistake):
//   1. Under default `unaffected`, an `unknown` exact with one or two numeric parts ("2025.1") does not say where it
//      ends, as an affected one does not: versions above it that no other rule decides are unverified
//      (parser "generic:open-head").
//   2. An affected exact with one numeric part ("3", "24") opens its head too, as a two-part one does.
//   3. Unchanged: three or more parts are read as written; an unaffected range still clears; an unaffected exact opens
//      nothing; another default opens nothing; the lossy pfSense unaffected rewrite ("unaffected 26.07-RELEASE-p2",
//      read as an unknown exact with parser "pfsense:exact") opens no head; versions below the head keep the default.
//   4. Beside an every-version unaffected row with no stated default, the head makes the row inert as in version 7:
//      versions below the head go from not_affected to not_listed, and an unknown value itself to unverified (with
//      default unaffected it goes to unverified too; below the head keeps the default). An affected value stays affected.
//   5. A head on one platform ("QTS 5", "2.8 CE") leaves an every-version row with no qualifier in place, so other
//      platforms keep the row's verdict (not_affected, or unverified for a version the row cannot order). On the
//      head's platform the row clears nothing the head covers: versions above the head are unverified, as under
//      default unaffected with no row (review r2 S1); below the head the row still clears. A two-part affected head
//      keeps the version 7 reading (the row is inert for every platform).
// SYNTHETIC: no hosted entry had either shape under default unaffected on a patterned product (Supabase MCP
// execute_sql, read-only, 2026-12-17 02:09:11Z: 0 and 0; the query is in the PR's test evidence). The every-version
// row variant was not counted.
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import { OPEN_HEAD_PARSER, type CnaAffected } from "../src/types.ts";
import { evaluate as evaluateBefore } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as normalizeBefore } from "./fixtures/nv7-matcher/normalize.ts";

const VENDOR = { filedByVendor: true } as const;
const wg = (versions: CnaAffected["versions"], defaultStatus = "unaffected"): CnaAffected => ({ vendor: "WatchGuard", product: "Fireware OS", defaultStatus, versions });
const pf = (versions: CnaAffected["versions"], defaultStatus = "unaffected"): CnaAffected => ({ vendor: "Netgate", product: "pfSense", defaultStatus, versions });
const status = (e: CnaAffected, version: string) => evaluate([normalizeEntry(e, VENDOR)], { version }).status;
const heads = (e: CnaAffected) => normalizeEntry(e, VENDOR).rules.filter((r) => r.parser === OPEN_HEAD_PARSER);
const headLos = (e: CnaAffected) => heads(e).map((r) => (r.kind === "range" ? r.lo : undefined));

test("(+) an unknown two-part exact under default unaffected opens its head: 2025.1.2 and 2026.1 are unverified", () => {
  const e = wg([{ version: "2025.1", status: "unknown" }]);
  for (const v of ["2025.1.2", "2026.1"]) {
    const r = evaluate([normalizeEntry(e, VENDOR)], { version: v });
    assert.equal(r.status, "unverified", v);
    assert.equal(r.rule?.parser, OPEN_HEAD_PARSER, v);
    assert.match(r.reason, /2025\.1 alone; where it ends is not stated/, v);
  }
  assert.deepEqual(headLos(e), ["2025.1"]);
});

test("(+) an unknown one-part exact under default unaffected opens its head: 8.1 is unverified", () => {
  const e = wg([{ version: "8", status: "unknown" }]);
  assert.equal(status(e, "8.1"), "unverified");
  assert.equal(heads(e).length, 1);
});

test("(+) an affected one-part exact under default unaffected opens its head: 3.5 and 4.1 are unverified", () => {
  const e = wg([{ version: "3", status: "affected" }]);
  assert.equal(status(e, "3.5"), "unverified");
  assert.equal(status(e, "4.1"), "unverified");
  assert.deepEqual(headLos(e), ["3"]);
});

test("(+) a one-part affected exact beside an every-version unaffected row, no default: 3.5 is unverified, not not_affected", () => {
  const e: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", versions: [{ version: "3", status: "affected" }, { version: "0", status: "unaffected", lessThan: "*", versionType: "custom" }] };
  assert.equal(status(e, "3.5"), "unverified");
});

test("(+) above an unaffected range, a one-part affected exact's head still blocks: 4.1 is unverified", () => {
  const e = wg([{ version: "3", status: "affected" }, { version: "3.1", status: "unaffected", lessThan: "4", versionType: "custom" }]);
  assert.equal(status(e, "4.1"), "unverified");
});

test("(+) a pfSense unknown exact the CNA wrote with -RELEASE-pN opens its head: 26.08-RELEASE is unverified", () => {
  const e = pf([{ version: "26.07-RELEASE-p2", status: "unknown" }]);
  assert.equal(heads(e).length, 1);
  assert.equal(status(e, "26.08-RELEASE"), "unverified");
});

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

const ROW = { version: "0", status: "unaffected", lessThan: "*", versionType: "custom" };
const QROW = { version: "0.0.0", status: "unaffected", lessThan: "*", versionType: "custom" };

test("(+/-) beside an every-version row, no default: below an unknown head is not_listed, the value unverified", () => {
  const e: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", versions: [{ version: "2025.1", status: "unknown" }, ROW] };
  assert.equal(status(e, "2024.9"), "not_listed");
  assert.equal(status(e, "2025.1"), "unverified");
  assert.equal(status(e, "2025.2"), "unverified");
});

test("(+/-) beside an every-version row, no default: below a one-part affected head is not_listed, the value affected", () => {
  const e: CnaAffected = { vendor: "WatchGuard", product: "Fireware OS", versions: [{ version: "3", status: "affected" }, ROW] };
  assert.equal(status(e, "2.9"), "not_listed");
  assert.equal(status(e, "3"), "affected");
});

test("(+/-) beside an every-version row, default unaffected: an unknown value is unverified, below it not_affected", () => {
  const e = wg([{ version: "2025.1", status: "unknown" }, ROW]);
  assert.equal(status(e, "2025.1"), "unverified");
  assert.equal(status(e, "2024.9"), "not_affected");
});

test("(-) a QNAP 'QTS 5' head leaves an unqualified row in place: a QuTS hero build stays not_affected", () => {
  for (const d of [undefined, "unaffected"]) {
    const e: CnaAffected = { vendor: "QNAP Systems Inc.", product: "QTS", ...(d ? { defaultStatus: d } : {}), versions: [{ version: "QTS 5", status: "affected" }, QROW] };
    assert.equal(status(e, "QuTS hero h5.2.0.2800 build 20240101"), "not_affected", String(d));
    assert.equal(evaluate([normalizeEntry(e, VENDOR)], { version: "9a", qualifier: "CE" }).status, "unverified", String(d));
  }
});

test("(-) a pfSense '2.8 CE' unknown head leaves an unqualified row in place: Plus versions keep the row's verdict", () => {
  for (const d of [undefined, "unaffected"]) {
    const e: CnaAffected = { vendor: "Netgate", product: "pfSense", ...(d ? { defaultStatus: d } : {}), versions: [{ version: "2.8 CE", status: "unknown" }, QROW] };
    assert.equal(status(e, "2.8.1 Plus"), "not_affected", String(d));
    assert.equal(status(e, "9a Plus"), "unverified", String(d));
  }
});

const qnap = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected => ({
  vendor: "QNAP Systems Inc.",
  product: "QTS",
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});

// Both spellings of the every-version row: "0.0.0 .. < *" is a range, "0 .. < *" (the D-26 example) is kind "all".
const ROWS = [QROW, ROW];
const rowName = (row: typeof ROW) => `${row.version} .. < *`;

test("(+) on its own platform a 'QTS 5' or 'QTS 5.2' unknown head stops an unqualified row clearing above it: QTS 5.3.1.2930 is unverified", () => {
  for (const row of ROWS) {
    for (const d of [undefined, "unaffected"]) {
      for (const head of [
        { version: "QTS 5", status: "affected" },
        { version: "QTS 5.2", status: "unknown" },
      ]) {
        const at = `${head.version} ${rowName(row)} ${d}`;
        const e = qnap([head, row], d);
        const r = evaluate([normalizeEntry(e, VENDOR)], { version: "QTS 5.3.1.2930" });
        assert.equal(r.status, "unverified", at);
        assert.equal(r.rule?.parser, OPEN_HEAD_PARSER, at);
        // With no qualifier stated, the head may be the user's platform.
        assert.equal(status(e, "5.3.1.2930"), "unverified", at);
        // Below the head the row still clears.
        assert.equal(status(e, "QTS 4.5.4.2790"), "not_affected", at);
      }
    }
  }
});

test("(+) on its own platform a pfSense '2.8 CE' unknown head stops an unqualified row clearing above it: 2.8.1 CE is unverified", () => {
  for (const row of ROWS) {
    for (const d of [undefined, "unaffected"]) {
      const e = pf([{ version: "2.8 CE", status: "unknown" }, row], d);
      if (d === undefined) delete e.defaultStatus;
      assert.equal(status(e, "2.8.1 CE"), "unverified", `${rowName(row)} ${d}`);
      assert.equal(status(e, "2.8.1 Plus"), "not_affected", `${rowName(row)} ${d}`);
    }
  }
});

// A version on the head's platform that the head cannot order ("9a") is unverified beside either row spelling: the
// "0 .. < *" row (kind all) would clear it, the "0.0.0 .. < *" row cannot order it either (review r3 S1).
test("(+) on its own platform a version the head cannot order is unverified beside either row spelling: QTS 9a, 2.8a CE", () => {
  for (const row of ROWS) {
    for (const d of [undefined, "unaffected"]) {
      assert.equal(status(qnap([{ version: "QTS 5", status: "affected" }, row], d), "QTS 9a"), "unverified", `QTS 5 ${rowName(row)} ${d}`);
      const e = pf([{ version: "2.8 CE", status: "unknown" }, row], d);
      if (d === undefined) delete e.defaultStatus;
      assert.equal(status(e, "2.8a CE"), "unverified", `2.8 CE ${rowName(row)} ${d}`);
    }
  }
});

test("(+) a 'QTS 5' head beside a QTS every-version row makes the row inert: QTS 5.3.1.1000 is unverified", () => {
  for (const d of [undefined, "unaffected"]) {
    const e = qnap([{ version: "QTS 5", status: "affected" }, { version: "QTS 0.0.0", status: "unaffected", lessThan: "*", versionType: "custom" }], d);
    assert.equal(status(e, "QTS 5.3.1.1000"), "unverified", String(d));
  }
});

// Review r3 N1: the guard stops only an every-version row with no qualifier. A row qualified for another platform
// ("QuTS hero h0.0.0 .. < *") still clears an installed version that states no qualifier, even above a 'QTS 5' head:
// that is the general rule for qualified rows (contains lets a qualified rule hit a version with no qualifier), the
// same as the snapshot and the version 7 'QTS 5.2' head. Changing it is outside this change.
test("(-) a 'QTS 5' head beside a row qualified for another platform, default unaffected: 5.3.1.2930 with no qualifier stays not_affected", () => {
  for (const head of ["QTS 5", "QTS 5.2"]) {
    const e = qnap([{ version: head, status: "affected" }, { version: "QuTS hero h0.0.0", status: "unaffected", lessThan: "*", versionType: "custom" }], "unaffected");
    assert.equal(status(e, "5.3.1.2930"), "not_affected", head);
    assert.equal(evaluateBefore([normalizeBefore(e, VENDOR)], { version: "5.3.1.2930", versionPattern: "^.+$" }).status, "not_affected", `${head} in the snapshot`);
  }
});

test("(-) a two-part affected 'QTS 5.2' head keeps the version 7 reading: the unqualified row is inert for every platform", () => {
  const e = qnap([{ version: "QTS 5.2", status: "affected" }, QROW]);
  assert.equal(status(e, "QTS 5.3.1.1000"), "unverified");
  // The row no longer clears another platform's version, and no default is stated.
  assert.equal(status(e, "QuTS hero h5.2.0.2800 build 20240101"), "not_listed");
});
