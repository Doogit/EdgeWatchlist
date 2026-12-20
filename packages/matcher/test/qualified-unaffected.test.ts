// A qualified unaffected rule and an unqualified install; an unknown rule beside a listed unaffected one (D-26, 2026-12-18).
// Expected behaviour, written before the change (rule 2: never not_affected by mistake):
//   1. A rule with status `unaffected` and a qualifier ("2.8.1 Plus") does not apply to an installed version that
//      states no qualifier ("2.8.1"): it is another platform's statement. The entry falls back to its other rules,
//      its open heads and its default. Affected and unknown qualified rules keep applying (the safe direction).
//   2. An `unknown` rule that contains the installed version outranks a listed `unaffected` match: `unverified`, as
//      an unparsed or incomparable unknown rule already does (D-26 2026-12-14, review r10).
// SYNTHETIC: entries built here in the CNA shape the normaliser reads; no hosted record has either shape.
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import type { CnaAffected } from "../src/types.ts";

const VENDOR = { filedByVendor: true } as const;
type Versions = NonNullable<CnaAffected["versions"]>;
const pf = (versions: Versions, defaultStatus?: string): CnaAffected => ({ vendor: "Netgate", product: "pfSense", ...(defaultStatus ? { defaultStatus } : {}), versions });
const wg = (versions: Versions, defaultStatus?: string): CnaAffected => ({ vendor: "WatchGuard", product: "Fireware OS", ...(defaultStatus ? { defaultStatus } : {}), versions });
const verdict = (e: CnaAffected, version: string) => evaluate([normalizeEntry(e, VENDOR)], { version });
const PLUS_UNAFFECTED = { version: "2.8.1 Plus", status: "unaffected" };

test("(+) 1894: unaffected '2.8.1 Plus' beside a CE open head does not clear an installed 2.8.1: unverified", () => {
  const e = pf([{ version: "2.8 CE", status: "unknown" }, PLUS_UNAFFECTED], "unaffected");
  const r = verdict(e, "2.8.1");
  assert.equal(r.status, "unverified", r.reason);
});

test("(+) 1894: unaffected '2.8.1 Plus' beside unknown '2.8.1 CE' does not clear an installed 2.8.1: unverified", () => {
  const e = pf([{ version: "2.8.1 CE", status: "unknown" }, PLUS_UNAFFECTED], "unaffected");
  const r = verdict(e, "2.8.1");
  assert.equal(r.status, "unverified", r.reason);
});

test("(+) 1894: unaffected '2.8.1 Plus' under default affected does not clear an installed 2.8.1: affected", () => {
  const e = pf([PLUS_UNAFFECTED], "affected");
  const r = verdict(e, "2.8.1");
  assert.equal(r.status, "affected", r.reason);
});

test("(+) N1: unaffected 7.4.2 beside unknown 7.4.2 is unverified, not not_affected", () => {
  for (const d of ["affected", "unaffected", undefined]) {
    const e = wg(
      [
        { version: "7.4.2", status: "unaffected" },
        { version: "7.4.2", status: "unknown" },
      ],
      d,
    );
    const r = verdict(e, "7.4.2");
    assert.equal(r.status, "unverified", `default ${d ?? "none"}: ${r.reason}`);
  }
});

test("(-) 1894: unaffected '2.8.1 Plus' still clears an installed '2.8.1 Plus'", () => {
  const r = verdict(pf([PLUS_UNAFFECTED], "affected"), "2.8.1 Plus");
  assert.equal(r.status, "not_affected", r.reason);
});

test("(-) 1894: a qualified affected rule still applies to an installed version with no qualifier", () => {
  const r = verdict(pf([{ version: "2.8.1 CE", status: "affected" }], "unaffected"), "2.8.1");
  assert.equal(r.status, "affected", r.reason);
});

test("(-) 1894: a qualified unaffected rule that cannot place an unqualified install still blocks a clear verdict", () => {
  const qnap: CnaAffected = {
    vendor: "QNAP Systems Inc.",
    product: "QTS",
    defaultStatus: "unaffected",
    versions: [{ version: "0", status: "unaffected", lessThan: "QuTS hero h5.1.0.2424 build 20230609", versionType: "custom" }],
  };
  const r = verdict(qnap, "5.1.0.2424");
  assert.equal(r.status, "unverified", r.reason);
});

test("(+) N1: the reason says the record lists the version as unaffected but another statement could not be read as unaffected", () => {
  const r = verdict(wg([{ version: "7.4.2", status: "unaffected" }, { version: "7.4.2", status: "unknown" }], "unaffected"), "7.4.2");
  assert.equal(r.status, "unverified", r.reason);
  assert.match(r.reason, /^the record lists this version as unaffected, but another of its statements could not be read as unaffected: /);
});

test("(-) N1: an unaffected exact with no unknown rule for the version still clears", () => {
  const r = verdict(wg([{ version: "7.4.2", status: "unaffected" }, { version: "7.4.3", status: "unknown" }], "affected"), "7.4.2");
  assert.equal(r.status, "not_affected", r.reason);
});

test("(+) N1: unaffected 7.4.2 inside an unknown range 7.4.0 .. < 7.5.0 is unverified, not not_affected", () => {
  const e = wg(
    [
      { version: "7.4.0", status: "unknown", lessThan: "7.5.0", versionType: "custom" },
      { version: "7.4.2", status: "unaffected" },
    ],
    "unaffected",
  );
  const r = verdict(e, "7.4.2");
  assert.equal(r.status, "unverified", r.reason);
});

test("(+) F1: QNAP qualified affected rule beside unqualified unaffected gives unverified for unqualified install", () => {
  const qnap = (versions: Versions): CnaAffected => ({ vendor: "QNAP Systems Inc.", product: "QTS", defaultStatus: "unaffected", versions });
  for (const unaf of [{ version: "5.1.7.3000", status: "unaffected" }, { version: "0", lessThan: "*", status: "unaffected", versionType: "custom" }]) {
    const r = verdict(qnap([{ version: "QTS 5.1.7.3000", status: "affected" }, unaf]), "5.1.7.3000");
    assert.equal(r.status, "unverified", r.reason);
  }
});

test("(+) F4: CNA unknown rule beside listed unaffected blames the CNA unknown rule even after a single-point rule", () => {
  const e: CnaAffected = {
    vendor: "Ubiquiti Inc.",
    product: "UniFi Network",
    defaultStatus: "unaffected",
    versions: [
      { version: "8.4.62", lessThanOrEqual: "8.4.62", status: "affected", versionType: "custom" },
      { version: "7.4.2", status: "unaffected" },
      { version: "7.4.2", status: "unknown" },
    ],
  };
  const r = verdict(e, "7.4.2");
  assert.equal(r.status, "unverified", r.reason);
  assert.equal(r.rule?.parser, "generic:exact");
});

test("(-) F3: normaliser-added unknown rules still let a listed unaffected rule clear", () => {
  // Open head: listed unaffected exact clears above the head.
  assert.equal(verdict(pf([{ version: "2.8", status: "affected" }, { version: "2.9.0", status: "unaffected" }], "unaffected"), "2.9.0").status, "not_affected");
  // Single-point < X (Ubiquiti): listed unaffected below X clears.
  const ub = (versions: Versions): CnaAffected => ({ vendor: "Ubiquiti Inc.", product: "UniFi Network", defaultStatus: "unaffected", versions });
  assert.equal(verdict(ub([{ version: "8.4.62", lessThanOrEqual: "8.4.62", status: "affected", versionType: "custom" }, { version: "7.4.2", status: "unaffected" }]), "7.4.2").status, "not_affected");
  // D-26 catch-all (non-vendor exact-only and vendor partial-list): listed unaffected clears.
  const nonVendor = normalizeEntry(wg([{ version: "7.4.1", status: "affected" }, { version: "7.4.2", status: "unaffected" }], "unaffected"), { filedByVendor: false });
  assert.equal(evaluate([nonVendor], { version: "7.4.2" }).status, "not_affected");
  const partialList = normalizeEntry(wg([{ version: "7.4.1", status: "affected" }, { version: "7.4.2", status: "unaffected" }], "unaffected"), { filedByVendor: true, partialList: true });
  assert.equal(evaluate([partialList], { version: "7.4.2" }).status, "not_affected");
  assert.equal(evaluate([partialList], { version: "7.4.3" }).rule?.parser, "d26:partial-list");
  // IOS XR maintenance band: listed unaffected exact inside the >= 7.3.10 band clears while unlisted 7.3.13 is unverified.
  const xr: CnaAffected = {
    vendor: "Cisco",
    product: "Cisco IOS XR Software",
    defaultStatus: "unaffected",
    versions: [
      { version: "7.3.0", lessThan: "7.3.2", status: "affected", versionType: "custom" },
      { version: "7.3.12", status: "unaffected" },
    ],
  };
  assert.equal(verdict(xr, "7.3.13").status, "unverified");
  assert.equal(verdict(xr, "7.3.12").status, "not_affected");
});

test("(+) N1: CNA unaffected rules rewritten to unknown (pfsense:exact, IOS XR range) outrank a listed unaffected match", () => {
  const pfLossy = pf([{ version: "2.7.2-RELEASE-p1", status: "unaffected" }, { version: "2.7.2", status: "unaffected" }], "unaffected");
  const rPf = verdict(pfLossy, "2.7.2");
  assert.equal(rPf.status, "unverified", rPf.reason);
  assert.equal(rPf.rule?.parser, "pfsense:exact");
  const xrRange: CnaAffected = {
    vendor: "Cisco",
    product: "Cisco IOS XR Software",
    defaultStatus: "unaffected",
    versions: [
      { version: "7.3.0", lessThan: "7.3.5", status: "unaffected", versionType: "custom" },
      { version: "7.3.2", status: "unaffected" },
    ],
  };
  const rXr = verdict(xrRange, "7.3.2");
  assert.equal(rXr.status, "unverified", rXr.reason);
  assert.equal(rXr.rule?.parser, "generic:range");
  // The unknown rule was a CNA unaffected statement the normaliser rewrote: the reason must be true on that path too.
  assert.match(rXr.reason, /^the record lists this version as unaffected, but another of its statements could not be read as unaffected: /);
  assert.match(rPf.reason, /^the record lists this version as unaffected, but another of its statements could not be read as unaffected: /);
});

test("(-) F3/F6: qualified unaffected under default unknown gives not_listed; mismatched or blank qualifiers; QNAP build range blocks", () => {
  assert.equal(verdict(pf([PLUS_UNAFFECTED], "unknown"), "2.8.1").status, "not_listed");
  assert.equal(verdict(pf([PLUS_UNAFFECTED], "affected"), "2.8.1 CE").status, "affected");
  const qnap: CnaAffected = {
    vendor: "QNAP Systems Inc.",
    product: "QTS",
    defaultStatus: "unaffected",
    versions: [{ version: "0", status: "unaffected", lessThan: "QuTS hero h5.1.0.2424 build 20230609", versionType: "custom" }],
  };
  assert.equal(verdict(qnap, "5.1.0.2424 build 20230101").status, "unverified");
});

// Review r3 (owner, 2026-12-19): two edge cases moved to a clearer verdict than origin/main; both are unverified instead.
test("(+) r3 (a): a blank or whitespace-only installed qualifier is unverified, never a clearer verdict", () => {
  const pfEntry = normalizeEntry(pf([PLUS_UNAFFECTED], "affected"), VENDOR);
  for (const qualifier of ["", "   "]) {
    for (const version of ["2.8.1", "2.8.1 Plus"]) {
      const r = evaluate([pfEntry], { version, qualifier });
      assert.equal(r.status, "unverified", `${version} / ${JSON.stringify(qualifier)}: ${r.reason}`);
    }
  }
});

test("(+) r3 (b): a platform no entry names stays unverified when the qualified-unaffected rule turns one entry's not_affected into not_listed", () => {
  const modelX = normalizeEntry({ ...pf([PLUS_UNAFFECTED]), platforms: ["ModelX"] }, VENDOR);
  const modelY = normalizeEntry({ ...pf([{ version: "3.0", status: "affected" }]), platforms: ["ModelY"] }, VENDOR);
  const r = evaluate([modelX, modelY], { version: "2.8.1", platform: "ModelZ" });
  assert.equal(r.status, "unverified", r.reason);
});

test("(-) r3 (b): entries that both give not_listed without the qualified-unaffected rule still agree", () => {
  const modelX = normalizeEntry({ ...pf([{ version: "2.9.0", status: "affected" }]), platforms: ["ModelX"] }, VENDOR);
  const modelY = normalizeEntry({ ...pf([{ version: "3.0", status: "affected" }]), platforms: ["ModelY"] }, VENDOR);
  assert.equal(evaluate([modelX, modelY], { version: "2.8.1", platform: "ModelZ" }).status, "not_listed");
});
