// U2.10 / D-26: a record filed by someone other than the vendor that lists only exact versions must
// not say not_listed for the other versions; they are unverified. Tests written before the change.
//
// defaultStatus check (U2.10, 2026-12-08): CVE-2026-92182 (filed by ZDI) lists only pfSense "2.8.1 CE"
// and its CNA entry has defaultStatus "unknown". Today the matcher falls through to "outside every
// stated version; vendor declared no default" and returns not_listed for 2.8.0 / 2.9.0 although
// Netgate's advisory covers CE up to 2.9.0 and Plus up to 26.07. That is the bug.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as N from "../src/normalize.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { evaluate } from "./any-version.ts";
import type { CnaAffected, NormalizedEntry, Rule } from "../src/types.ts";

interface Fixture { id: string; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));
const record = (id: string): CnaAffected[] => {
  const f = fixtures.find((x) => x.id === id);
  assert.ok(f, `${id} is in the pilot fixtures`);
  return f.affected;
};

const norm = (e: CnaAffected, o?: { filedByVendor?: boolean }): NormalizedEntry => normalizeEntry(e, o);

const D26 = { kind: "all", status: "unknown", parser: "d26:exact-only", raw: {} };
const REASON_A = /filed by someone other than the vendor/i;
const REASON_B = /check the vendor's advisory/i;
const PF = { qualifier: "CE" };
const ev = (entries: NormalizedEntry[], version: string) => evaluate(entries, { version, ...PF });

const pf = record("CVE-2026-92182");
const isD26 = (r: { parser: string }) => r.parser === "d26:exact-only";

const entry = (versions: CnaAffected["versions"], defaultStatus?: string): CnaAffected =>
  ({ vendor: "Netgate", product: "pfSense", versions, ...(defaultStatus === undefined ? {} : { defaultStatus }) }) as CnaAffected;
const hasD26 = (e: NormalizedEntry) => e.rules.some(isD26);

test("EXACT_ONLY_PARSER is d26:exact-only", () => {
  assert.equal((N as Record<string, unknown>).EXACT_ONLY_PARSER, "d26:exact-only");
});

test("(+/-) real record CVE-2026-92182: filedByVendor false gives unverified with the D-26 reason; true or omitted stays not_listed", () => {
  // Positive first: it fails on origin/main source by assertion; the negative cases follow.
  const e = norm(pf[0], { filedByVendor: false });
  assert.equal(ev([e], "2.8.1").status, "affected");
  for (const v of ["2.8.0", "2.9.0", "2.7.2"]) {
    const verdict = ev([e], v);
    assert.equal(verdict.status, "unverified", v);
    assert.match(verdict.reason, REASON_A, v);
    assert.match(verdict.reason, REASON_B, v);
  }
  // The premise: the record is exact-only with default unknown.
  assert.equal(pf.length, 1);
  assert.equal(pf[0].defaultStatus, "unknown");
  assert.ok(normalizeEntry(pf[0]).rules.every((r) => r.kind === "exact"));
  // filedByVendor true: the vendor's own exact list is trusted.
  const own = norm(pf[0], { filedByVendor: true });
  assert.equal(hasD26(own), false);
  assert.equal(ev([own], "2.8.0").status, "not_listed");
  // opts omitted: unchanged behaviour.
  const plain = norm(pf[0]);
  assert.equal(hasD26(plain), false);
  assert.equal(ev([plain], "2.8.0").status, "not_listed");
});

test("(+) filedByVendor false appends exactly one rule, after the exact rules; idempotent and deterministic", () => {
  const e = norm(pf[0], { filedByVendor: false });
  const base = norm(pf[0]);
  assert.equal(e.rules.length, base.rules.length + 1);
  assert.deepEqual(e.rules.slice(0, -1), base.rules);
  assert.deepEqual(e.rules.at(-1), D26);
  assert.deepEqual(Object.keys(e.rules.at(-1) as object).sort(), ["kind", "parser", "raw", "status"]);
  // Idempotent and deterministic.
  assert.deepEqual(e, norm(pf[0], { filedByVendor: false }));
  assert.deepEqual(norm(pf[0]), norm(pf[0]));
});

test("d26 rule only for exact-only entries whose default is not affected: positive and negative shapes", () => {
  // Positive first: two exact versions still get exactly one d26 rule.
  const two = norm(entry([{ version: "2.8.0", status: "affected" }, { version: "2.8.1", status: "affected" }], "unknown"), { filedByVendor: false });
  assert.equal(two.rules.filter(isD26).length, 1);
  assert.deepEqual(two.rules.at(-1), D26);

  // No extra rule for a range entry.
  const range = norm(entry([{ version: "2.0.0", lessThan: "2.8.1", status: "affected" }], "unknown"), { filedByVendor: false });
  assert.equal(hasD26(range), false);

  // No extra rule for a mixed exact + range entry.
  const mixed = norm(
    entry([{ version: "2.8.1", status: "affected" }, { version: "2.0.0", lessThan: "2.5.0", status: "affected" }], "unknown"),
    { filedByVendor: false },
  );
  assert.equal(hasD26(mixed), false);

  // No extra rule for an entry with an unparsed version.
  const unparsed = norm(entry([{ version: "2.8.1", status: "affected" }, { version: "see advisory for details", status: "affected" }], "unknown"), { filedByVendor: false });
  assert.ok(unparsed.rules.some((r) => r.kind === "unparsed"));
  assert.equal(hasD26(unparsed), false);

  // defaultStatus unaffected (D-26, 2026-12-09 dated line): the filer's default no longer clears other
  // versions. One d26 rule, 2.8.0 is unverified with the D-26 reason; the entry keeps its default.
  const unaff = norm(entry([{ version: "2.8.1", status: "affected" }], "unaffected"), { filedByVendor: false });
  assert.deepEqual(unaff.rules.at(-1), D26);
  assert.equal(unaff.defaultStatus, "unaffected");
  assert.equal(evaluate([unaff], { version: "2.8.0" }).status, "unverified");
  assert.match(evaluate([unaff], { version: "2.8.0" }).reason, REASON_A);

  // defaultStatus affected: no extra rule, 2.8.0 is affected (a catch-all unknown would weaken it to unverified).
  const aff = norm(entry([{ version: "2.8.1", status: "affected" }], "affected"), { filedByVendor: false });
  assert.equal(hasD26(aff), false);
  assert.equal(evaluate([aff], { version: "2.8.0" }).status, "affected");

  // An entry with no versions gets no d26 rule (it stays one unspecified rule).
  for (const versions of [undefined, []] as CnaAffected["versions"][]) {
    const e = norm(entry(versions, "unknown"), { filedByVendor: false });
    assert.equal(hasD26(e), false);
    assert.deepEqual(e.rules.map((r) => r.kind), ["unspecified"]);
  }
});

test("(+) a missing defaultStatus counts as unknown", () => {
  const e = norm(entry([{ version: "2.8.1", status: "affected" }]), { filedByVendor: false });
  assert.deepEqual(e.rules.at(-1), D26);
});

test("(+) an unrecognised defaultStatus counts as unknown", () => {
  const e = norm(entry([{ version: "2.8.1", status: "affected" }], "maybe"), { filedByVendor: false });
  assert.equal(e.defaultStatus, "unknown");
  assert.deepEqual(e.rules.at(-1), D26);
});

test("(+) an exact unaffected listing in an exact-only non-vendor entry: that version not_affected, another unverified", () => {
  const e = norm(
    entry([{ version: "2.8.1", status: "affected" }, { version: "2.7.0", status: "unaffected" }], "unknown"),
    { filedByVendor: false },
  );
  assert.equal(evaluate([e], { version: "2.7.0" }).status, "not_affected");
  assert.equal(evaluate([e], { version: "2.8.1" }).status, "affected");
  const other = evaluate([e], { version: "2.6.0" });
  assert.equal(other.status, "unverified");
  assert.match(other.reason, REASON_A);
});

// A published d26 rule passes this evaluator's published-data checks without 'update the CLI' and gives unverified.
// Run at the end of the property test below, so that test fails by assertion on origin/main source.
const publishedD26Checks = (): void => {
  // Plain JSON, as a CLI reads it from a published file: no new kind, status, field or profile id.
  // Review round 1 also ran origin/main's evaluator on this shape: unverified, reason "could not evaluate: all versions".
  const published = JSON.parse(
    JSON.stringify({
      vendor: "Netgate",
      product: "pfSense",
      defaultStatus: "unknown",
      rules: [
        { kind: "exact", status: "affected", value: "2.8.1", qualifier: "CE", parser: "generic:exact", raw: { version: "2.8.1 CE" } },
        { kind: "all", status: "unknown", parser: "d26:exact-only", raw: {} },
      ],
      profile: "generic",
    }),
  ) as NormalizedEntry;
  const verdict = evaluate([published], { version: "2.8.0" });
  assert.equal(verdict.status, "unverified");
  assert.doesNotMatch(verdict.reason, /update the CLI/);
  assert.equal(evaluate([published], { version: "2.8.1", qualifier: "CE" }).status, "affected");
};

// D-26, 2026-12-09 dated line: a filer default of "unaffected" no longer clears other versions, so an
// exact-only non-vendor entry gets the d26 rule unless its default is "affected".
test("(+) property over the pilot records: exact-only + default not affected + non-vendor never yields not_listed or a default not_affected; other entries are unchanged; published d26 rule evaluates", () => {
  const probes = ["0.0.1", "1.0", "2.7.2", "2.8.0", "2.9.0", "3.0.0", "9.9.9"];
  let exactOnly = 0;
  let other = 0;
  for (const f of fixtures) {
    for (const raw of f.affected) {
      const plain = norm(raw);
      const flagged = norm(raw, { filedByVendor: false });
      // Same test as the source's D-26 rule: an unaffected unparsed or unspecified rule is inert beside the exacts.
      const inert = (r: Rule) => (r.kind === "unparsed" || r.kind === "unspecified") && r.status === "unaffected";
      // The IOS XR maintenance band is a profile rule added after the D-26 rule, not a CNA statement (U2.10e): it is
      // left out of the exact-only test and checked apart.
      const band = (rules: Rule[]) => rules.filter((r) => r.parser === "cisco:xr-maintenance");
      const stated = (rules: Rule[]) => rules.filter((r) => r.parser !== "cisco:xr-maintenance");
      const isExactOnly =
        (raw.versions?.length ?? 0) > 0 &&
        stated(plain.rules).some((r) => r.kind === "exact") &&
        stated(plain.rules).every((r) => r.kind === "exact" || inert(r)) &&
        plain.defaultStatus !== "affected";
      if (!isExactOnly) {
        other++;
        assert.deepEqual(flagged, plain, `${f.id} ${raw.product} is not exact-only: rules must not change`);
        continue;
      }
      exactOnly++;
      assert.deepEqual(band(flagged.rules), band(plain.rules), `${f.id} ${raw.product}: the same band`);
      const s = stated(flagged.rules);
      assert.equal(s.length, stated(plain.rules).length + 1, `${f.id} ${raw.product}: one rule appended`);
      assert.deepEqual(s.slice(0, -1), stated(plain.rules), `${f.id} ${raw.product}`);
      assert.deepEqual(s.at(-1), D26, `${f.id} ${raw.product}`);
      for (const v of probes) {
        const before = evaluate([plain], { version: v });
        const after = evaluate([flagged], { version: v });
        assert.notEqual(after.status, "not_listed", `${f.id} ${raw.product} ${v}`);
        // A not_affected with no rule came from the filer's default; one with a rule is the filer's own exact unaffected listing.
        const fromDefault = before.status === "not_listed" || (before.status === "not_affected" && before.rule === undefined);
        if (fromDefault) assert.equal(after.status, "unverified", `${f.id} ${raw.product} ${v}`);
        else assert.equal(after.status, before.status, `${f.id} ${raw.product} ${v}`);
      }
    }
  }
  assert.ok(exactOnly > 0, "the pilot set has exact-only entries");
  assert.ok(other > 0);
  publishedD26Checks();
});
