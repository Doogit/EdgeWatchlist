// U3.3: a value the matcher does not know, in a published rule, makes the entry `unverified`
// with a reason that says "update the CLI" (D-47). Unknown data never throws and never gives
// affected, not_affected or not_listed from that entry.
import assert from "node:assert/strict";
import { test } from "node:test";
import { evaluate, evaluateEntry } from "../src/evaluate.ts";
import type { NormalizedEntry, Rule, Verdict } from "../src/types.ts";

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

test("T11 the platform note is sanitised", () => {
  const a = entry({ platforms: ["T35‮\u0007"], rules: [rule({ kind: "all", status: "affected" })] });
  const b = entry({ platforms: ["X\nY"], rules: [rule({ kind: "all", status: "unaffected" })] });
  const v = safeRun(() => evaluate([a, b], { version: "5.0" }));
  assert.ok(v.note, "expected a platform note");
  assert.doesNotMatch(v.note, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
});
