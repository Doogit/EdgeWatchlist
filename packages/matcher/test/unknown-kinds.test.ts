// U3.3: a value the matcher does not know, in a published rule, makes the entry `unverified`
// with a reason that says "update the CLI" (D-47). Unknown data never throws and never gives
// affected, not_affected or not_listed from that entry.
import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { evaluate, evaluateEntry } from "./any-version.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { GENERIC, PROFILES } from "../src/profiles.ts";
import { RULE_KINDS, STATUSES } from "../src/types.ts";
import type { CnaAffected, NormalizedEntry, Rule, Verdict } from "../src/types.ts";

const rule = (over: Record<string, unknown> = {}): Rule =>
  ({ kind: "range", status: "affected", parser: "test", raw: {}, ...over }) as unknown as Rule;

const entry = (over: Record<string, unknown> = {}): NormalizedEntry =>
  ({ vendor: "acme", product: "gate", defaultStatus: "unknown", rules: [], profile: "generic", ...over }) as unknown as NormalizedEntry;

// A throw becomes a verdict the assertions can reject (an assertion failure, not a crash).
function safeRun(fn: () => Verdict): Verdict {
  try {
    return fn();
  } catch (e) {
    return { status: "not_listed", reason: `THREW: ${String(e)}` };
  }
}

function assertUpdateCli(v: Verdict): void {
  assert.equal(v.status, "unverified", `got ${v.status}: ${v.reason}`);
  assert.match(v.reason, /update the CLI/);
}

const ev = (e: NormalizedEntry, version = "5.0") => safeRun(() => evaluateEntry(e, { version }));

test("T1 unknown rule kind with status affected is unverified", () => {
  assertUpdateCli(ev(entry({ rules: [rule({ kind: "regex" })] })));
});

test("T2 unknown rule kind with status unaffected is unverified", () => {
  assertUpdateCli(ev(entry({ rules: [rule({ kind: "regex", status: "unaffected" })] })));
});

test("T3 unknown rule status inside a matching range is unverified", () => {
  assertUpdateCli(ev(entry({ rules: [rule({ status: "fixed", lo: "1.0", hi: "9.0" })] })));
});

test("T4 unknown defaultStatus with the version outside every rule is unverified", () => {
  assertUpdateCli(ev(entry({ defaultStatus: "fixed", rules: [rule({ lo: "1.0", hi: "2.0" })] })));
});

test("T5 unknown profile id is unverified, not a fallback to generic", () => {
  assertUpdateCli(ev(entry({ profile: "fortinet-v2", rules: [rule({ lo: "1.0", hi: "9.0" })] })));
});

test("T6 non-boolean hiInclusive is unverified", () => {
  assertUpdateCli(ev(entry({ rules: [rule({ lo: "1.0", hi: "5.0", hiInclusive: "yes" })] }), "5.0"));
});

test("T7 non-string hi is unverified and does not throw", () => {
  assertUpdateCli(ev(entry({ rules: [rule({ lo: "1.0", hi: 5 })] })));
});

test("T8 rules that is not an array is unverified and does not throw", () => {
  assertUpdateCli(ev(entry({ rules: "all" })));
});

test("T9 an unknown entry outranks a not_affected entry; checked before the digit check", () => {
  const unknown = entry({ rules: [rule({ kind: "regex", status: "unaffected" })] });
  const notAffected = entry({ rules: [rule({ kind: "all", status: "unaffected" })] });
  assertUpdateCli(safeRun(() => evaluate([notAffected, unknown], { version: "5.0" })));
  assertUpdateCli(safeRun(() => evaluateEntry(unknown, { version: "n/a" })));
});

test("T10 a hostile unknown value is sanitised in the reason", () => {
  const hostile = `bad\nkind‮"${"x".repeat(500)}`;
  const v = ev(entry({ rules: [rule({ kind: hostile })] }));
  assertUpdateCli(v);
  assert.doesNotMatch(v.reason, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
  const quoted = /"([^"]*)"/.exec(v.reason);
  assert.ok(quoted, `no quoted value in: ${v.reason}`);
  assert.ok(Array.from(quoted[1]).length <= 120);
  assert.equal((v.reason.match(/"/g) ?? []).length, 2);
});

// Review round 1: shapes the matcher cannot read are unverified and never throw.
test("R1 malformed platforms, entries and rules are unverified and do not throw (M-1, M-2, S-1, S-3, N-4)", () => {
  const ok = rule({ lo: "1.0", hi: "9.0" });
  const cases: [string, unknown][] = [
    ["platforms not an array", entry({ platforms: "T35", rules: [ok] })],
    ["platforms object", entry({ platforms: {}, rules: [rule({ kind: "unparsed", status: "unaffected" })] })],
    ["platform not a string", entry({ platforms: [5], rules: [ok] })],
    ["exact with no value", entry({ rules: [rule({ kind: "exact" })] })],
    ["exact value empty", entry({ defaultStatus: "unaffected", rules: [rule({ kind: "exact", value: "" })] })],
    ["exact value with no digit", entry({ defaultStatus: "unaffected", rules: [rule({ kind: "exact", value: "abc" })] })],
    ["empty rules list", entry({ defaultStatus: "unaffected", rules: [] })],
    ["range hi not orderable", entry({ defaultStatus: "unaffected", rules: [rule({ lo: "1.0", hi: "abc" })] })],
    ["range hi empty", entry({ defaultStatus: "unaffected", rules: [rule({ lo: "1.0", hi: "" })] })],
    ["range lo not orderable", entry({ defaultStatus: "affected", rules: [rule({ status: "unaffected", lo: "zzz" })] })],
    ["range with no bound", entry({ rules: [rule({ status: "unaffected" })] })],
    ["rule not an object", entry({ rules: [5] })],
    ["raw missing", entry({ rules: [rule({ kind: "all", raw: undefined })] })],
    ["raw.version not a string", entry({ rules: [rule({ kind: "all", raw: { version: 5 } })] })],
    ["raw.upper not a string", entry({ rules: [rule({ kind: "all", raw: { upper: [] } })] })],
    ["value not a string", entry({ rules: [rule({ kind: "exact", value: 5 })] })],
    ["qualifier not a string", entry({ rules: [rule({ kind: "all", qualifier: 5 })] })],
    ["prefix not a string", entry({ rules: [rule({ lo: "1.0", prefix: 5 })] })],
    ["softPrefix not a string", entry({ rules: [rule({ hi: "9.0", softPrefix: 5 })] })],
    ["profile not a string", entry({ profile: 5, rules: [ok] })],
    ["unknown defaultStatus with a matching rule", entry({ defaultStatus: "fixed", rules: [rule({ status: "unaffected", lo: "1.0", hi: "9.0" })] })],
    ["null entry", null],
  ];
  for (const [name, e] of cases) {
    for (const platform of [undefined, "T35"]) {
      const other = entry({ platforms: ["X"], rules: [rule({ kind: "all", status: "unaffected" })] });
      const v = safeRun(() => evaluate([e as NormalizedEntry, other], { version: "5.0", platform }));
      assert.equal(v.status, "unverified", `${name} (platform ${platform}): ${v.reason}`);
      assert.match(v.reason, /update the CLI/, name);
    }
    if (e !== null && typeof (e as NormalizedEntry).platforms === "undefined") assertUpdateCli(ev(e as NormalizedEntry));
  }
});

test("an exact rule whose value is prose is unverified, not compared by equality (r3 R3-2)", () => {
  // The normaliser turns such a value into an unparsed rule; read as an exact value it would fall to the default.
  assertUpdateCli(ev(entry({ defaultStatus: "affected", rules: [rule({ kind: "exact", status: "unaffected", value: "before 5.0" })] }), "4.0"));
  assertUpdateCli(ev(entry({ defaultStatus: "unaffected", rules: [rule({ kind: "exact", value: "5.0 and earlier" })] }), "4.0"));
  assertUpdateCli(ev(entry({ defaultStatus: "unaffected", rules: [rule({ kind: "exact", value: "<= 5.0" })] }), "4.0"));
  // Negative: real exact values, including Cisco's letter builds, are still read.
  assert.equal(ev(entry({ defaultStatus: "unaffected", rules: [rule({ kind: "exact", value: "9.3(7a)" })] }), "9.3(7a)").status, "affected");
  assert.equal(ev(entry({ defaultStatus: "unaffected", rules: [rule({ kind: "exact", value: "7.0.1-5145" })] }), "7.0.1-5146").status, "not_affected");
});

test("R3 an unreadable Default entry still takes part in platform selection (r3 R3-1)", () => {
  const t35 = entry({ platforms: ["T35"], defaultStatus: "unaffected", rules: [rule({ hi: "7.0" })] });
  const def = entry({ platforms: ["Default"], defaultStatus: "unaffected", rules: [rule({ hi: "7.0", loExclusive: true })] });
  const v = safeRun(() => evaluate([t35, def], { version: "6.5", platform: "T15" }));
  assertUpdateCli(v);
});

test("R4 an unreadable platforms list makes the product unverified, whatever other entries say (r4 R4-1)", () => {
  const own = entry({ platforms: ["T15", 7], defaultStatus: "unaffected", rules: [rule({ status: "unaffected", lo: "0", hi: "9" })] });
  const def = entry({ platforms: ["Default"], rules: [rule({ hi: "7.0" })] });
  assertUpdateCli(safeRun(() => evaluate([own, def], { version: "6.5", platform: "T15" })));
  // r5 R5-1: a readable entry that certainly applies (no platform given, or it names the device's
  // platform) and says affected still wins; otherwise the product stays unverified.
  assert.equal(safeRun(() => evaluate([null as unknown as NormalizedEntry, def], { version: "6.5" })).status, "affected");
  const t15 = entry({ platforms: ["T15"], rules: [rule({ hi: "7.0" })] });
  assert.equal(safeRun(() => evaluate([own, t15], { version: "6.5", platform: "T15" })).status, "affected");
  assertUpdateCli(safeRun(() => evaluate([null as unknown as NormalizedEntry, def], { version: "8.0" })));
});

test("R6 beside an unreadable entry, an affected answer with no platform given says it depends on the model (r6 S-1)", () => {
  const t15 = entry({ platforms: ["T15"], rules: [rule({ hi: "7.0" })] });
  const badPlatforms = entry({ platforms: ["T35", 7], rules: [rule({ hi: "7.0" })] });
  for (const other of [null, badPlatforms]) {
    const v = safeRun(() => evaluate([t15, other as unknown as NormalizedEntry], { version: "6.5" }));
    assert.equal(v.status, "affected", v.reason);
    assert.match(v.note ?? "", /answer depends on the model: T15 vs an entry this version cannot read/);
  }
});

test("R6 an empty platform reads as no platform beside an unreadable entry (r6 N-1)", () => {
  const any = entry({ rules: [rule({ hi: "7.0" })] });
  const v = safeRun(() => evaluate([null as unknown as NormalizedEntry, any], { version: "6.5", platform: "" }));
  assert.equal(v.status, "affected", v.reason);
});

test("R2 an entry list that is not an array is unverified and does not throw (r2 N-2)", () => {
  assertUpdateCli(safeRun(() => evaluate(null as unknown as NormalizedEntry[], { version: "5.0" })));
});

test("R1 an unknown key in a rule is an unknown comparison (S-2)", () => {
  assertUpdateCli(ev(entry({ rules: [rule({ lo: "5.0", loExclusive: true, hi: "6.0" })] }), "5.0"));
  assertUpdateCli(ev(entry({ rules: [rule({ lo: "1.0", hi: "9.0", versionType: "git" })] })));
});

// Guards that already held before the build (added after the tests commit).
test("G1 an affected entry still beats an unknown entry", () => {
  const unknown = entry({ rules: [rule({ kind: "regex" })] });
  const affected = entry({ rules: [rule({ kind: "all", status: "affected" })] });
  assert.equal(evaluate([unknown, affected], { version: "5.0" }).status, "affected");
});

test("G2 normalizer output over the 402 records never trips the unknown check", () => {
  const fixtures: { id: string; affected: CnaAffected[] }[] = JSON.parse(
    readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"),
  );
  assert.equal(fixtures.length, 402);
  const known = new Set<string>([...PROFILES.map((p) => p.id), GENERIC.id]);
  const hits: string[] = [];
  for (const f of fixtures)
    for (const e of f.affected.map(normalizeEntry)) {
      assert.ok(known.has(e.profile));
      for (const r of e.rules) assert.ok((RULE_KINDS as readonly string[]).includes(r.kind) && (STATUSES as readonly string[]).includes(r.status));
      for (const version of ["1.0", "n/a"]) {
        const v = evaluateEntry(e, { version });
        if (/update the CLI/.test(v.reason)) hits.push(`${f.id} ${e.product}: ${v.reason}`);
      }
    }
  assert.deepEqual(hits, []);
});

test("G3 the generic profile id is known", () => {
  assert.equal(ev(entry({ profile: "generic", rules: [rule({ kind: "all" })] })).status, "affected");
});

test("T11 the platform note is sanitised", () => {
  const a = entry({ platforms: ["T35‮\u0007"], rules: [rule({ kind: "all", status: "affected" })] });
  const b = entry({ platforms: ["X\nY"], rules: [rule({ kind: "all", status: "unaffected" })] });
  const v = safeRun(() => evaluate([a, b], { version: "5.0" }));
  assert.ok(v.note, "expected a platform note");
  assert.doesNotMatch(v.note, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
});
