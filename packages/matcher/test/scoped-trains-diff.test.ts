// Differential cases for train-scoped statements (scopeTrains in src/normalize.ts; the train check in contains() in
// src/evaluate.ts). Generated SonicWall-style entries ("X and older versions", "0 .. <= X", "0 .. < X") with hard, soft,
// deep, equal-comparing and exclusive bounds must normalise to the same rules as the snapshot (fixtures/nv7-matcher,
// origin/main; its README names the commit), and every installed version must get the snapshot's verdict. Hand-built
// published entries with train-scoped rules (any prefix spelling a fetched file can hold) must too. Pairs must reach
// the hard-scoped train check: a version inside a statement's bound but outside its train.
import { test } from "node:test";
import assert from "node:assert/strict";
import { isOrderable, startsWithTokens, compareVersions } from "../src/compare.ts";
import { evaluate as e8 } from "../src/evaluate.ts";
import { normalizeEntry as n8 } from "../src/normalize.ts";
import type { CnaAffected, CnaVersion, NormalizedEntry, Rule } from "../src/types.ts";
import { evaluate as e7 } from "./fixtures/nv7-matcher/evaluate.ts";
import { normalizeEntry as n7 } from "./fixtures/nv7-matcher/normalize.ts";
import { installedFor, prng } from "./nv7-diff.ts";

const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)];
const int = (r: () => number, n: number) => Math.floor(r() * n);

// A bound in one of the shapes scopeTrains sorts: a full build (hard), a shorter value (soft), a padded or zero-led
// spelling of another bound (compares equal), or a sibling build in the same major.minor train (deep).
function bound(r: () => number, made: string[]): string {
  const roll = r();
  if (made.length && roll < 0.1) {
    const b = pick(r, made);
    return pick(r, [`${b}.0`, `${b}.00`, b.replace(/^(\d+)/, "0$1"), b]);
  }
  if (made.length && roll < 0.14) return pick(r, made).replace(/-(\d+)$/, (_, n) => `-${Number(n) + 1 + int(r, 5)}`);
  if (roll < 0.18) return pick(r, [`${1 + int(r, 9)}`, `${1 + int(r, 9)}.${int(r, 6)}`, `${1 + int(r, 9)}.${int(r, 6)}.${int(r, 5)}`]);
  return `${1 + int(r, 9)}.${int(r, 6)}.${int(r, 5)}-${1000 + int(r, 9000)}`;
}

function statementFor(r: () => number, b: string): CnaVersion {
  switch (int(r, 6)) {
    case 0:
    case 1:
      return { version: `${b} and older versions`, status: "affected" };
    case 2:
      return { version: "0", lessThanOrEqual: b, status: "affected", versionType: "custom" };
    case 3:
      return { version: `SonicOS ${b} and earlier versions`, status: "affected" };
    case 4:
      return { version: "0", lessThan: b, status: "affected", versionType: "custom" };
    default:
      return pick(r, [
        { version: b, status: "affected" },
        { version: b, status: "unaffected" },
        { version: `${b.split("-")[0]}.x`, status: "unaffected" },
        { version: "0", lessThan: b, status: "unknown", versionType: "custom" },
      ]);
  }
}

function scopedRecord(r: () => number): { entry: CnaAffected; filedByVendor: boolean } {
  const made: string[] = [];
  const versions: CnaVersion[] = [];
  const n = 2 + int(r, 8);
  for (let i = 0; i < n; i++) {
    const b = bound(r, made);
    made.push(b);
    versions.push(statementFor(r, b));
  }
  const d = pick(r, [undefined, "unknown", "unknown", "unaffected", "affected"] as const);
  return { entry: { vendor: "SonicWall", product: "SonicOS", ...(d ? { defaultStatus: d } : {}), versions }, filedByVendor: r() < 0.8 };
}

// Installed versions: installedFor's neighbours, plus releases below, between and above the stated trains.
function versionsFor(entry: CnaAffected, r: () => number): string[] {
  const out = new Set(installedFor({ entries: [entry], filedByVendor: true, partialList: false }));
  for (let i = 0; i < 12; i++) out.add(`${int(r, 11)}.${int(r, 7)}.${int(r, 6)}-${int(r, 10000)}`);
  for (const v of ["0.1.0-1", "1", "6.5.4.4-44v", "7.0.1-5035", "7.3.4-7020", "8.0.0-8001"]) out.add(v);
  return [...out];
}

const isTrainScoped = (x: Rule) => x.kind === "range" && x.lo === undefined && x.prefix !== undefined;
// A hard-scoped statement places v inside its bound but outside its train: contains() asks whether v sits in another
// stated train (the path this check must reach).
const reachesTrainCheck = (e: NormalizedEntry, v: string): boolean =>
  isOrderable(v) &&
  e.rules.some((x) => isTrainScoped(x) && x.hi !== undefined && (x.hiInclusive ? compareVersions(v, x.hi) <= 0 : compareVersions(v, x.hi) < 0) && !startsWithTokens(v, x.prefix ?? ""));

const SEEDS = [41, 42, 43, 44, 45, 46, 47, 48];
test("(+) train-scoped SonicWall records: rules equal the snapshot's, every verdict equals it, and pairs reach the train check", () => {
  let hard = 0;
  let soft = 0;
  let pairs = 0;
  let reach = 0;
  const moved: string[] = [];
  for (const seed of SEEDS) {
    const r = prng(seed);
    for (let i = 0; i < 100; i++) {
      const { entry, filedByVendor } = scopedRecord(r);
      const old = n7(entry, { filedByVendor });
      const now = n8(entry, { filedByVendor });
      assert.deepEqual(now, old, `seed ${seed} record ${i}: rules differ from the snapshot's for ${JSON.stringify(entry)}`);
      if (now.rules.some(isTrainScoped)) hard++;
      if (now.rules.some((x) => x.softPrefix !== undefined)) soft++;
      for (const version of versionsFor(entry, r)) {
        const installed = { version, versionPattern: "^.+$" };
        const [a, b] = [e7([old], installed), e8([now], installed)];
        pairs++;
        if (reachesTrainCheck(now, version)) reach++;
        if (JSON.stringify(a) !== JSON.stringify(b)) moved.push(`${JSON.stringify(entry)} ${version}: ${a.status} -> ${b.status}`);
      }
    }
  }
  assert.deepEqual(moved.slice(0, 5), [], `${moved.length} of ${pairs} verdicts differ from the snapshot's`);
  assert.ok(hard > 100, `only ${hard} records are hard-scoped`);
  assert.ok(soft > 100, `only ${soft} records are soft-scoped`);
  assert.ok(reach > 1000, `only ${reach} of ${pairs} pairs reach the train check`);
});

// Long bounds beside short ones: trains are worked out on bounds padded with zeros to the longest one, so a short bound
// can share a long run of padding with a long bound ("7.3" beside "7.3.0.0.0.0.0.0.5"), and long bounds can share long
// prefixes with each other. Rules and verdicts must equal the snapshot's. Bounds stay mostly within 64 characters:
// since R2-1 (NORMALIZER_VERSION 10) a longer bound is unparsed before it reaches scopeTrains.
function longBound(r: () => number, made: string[]): string {
  const zeros = (n: number) => Array(n).fill("0").join(".");
  const roll = r();
  if (made.length && roll < 0.4) return `${pick(r, made).split("-")[0]}.${zeros(1 + int(r, 27))}.${1 + int(r, 3)}`;
  if (made.length && roll < 0.55) return `${pick(r, made)}.${zeros(int(r, 3))}`;
  if (roll < 0.75) return pick(r, [`${1 + int(r, 3)}`, `${1 + int(r, 3)}.${int(r, 3)}`, `${1 + int(r, 3)}.${int(r, 3)}.${int(r, 2)}-${1 + int(r, 3)}`]);
  return Array.from({ length: 4 + int(r, 29) }, () => int(r, 2)).join(".");
}

test("(+) train-scoped records with long and zero-padded bounds: rules and every verdict equal the snapshot's", () => {
  let pairs = 0;
  let long = 0;
  const moved: string[] = [];
  const r = prng(4343);
  for (let i = 0; i < 150; i++) {
    const made: string[] = [];
    const versions: CnaVersion[] = [];
    for (let k = 0, n = 2 + int(r, 8); k < n; k++) {
      const b = longBound(r, made);
      made.push(b);
      versions.push(statementFor(r, b));
    }
    const entry: CnaAffected = { vendor: "SonicWall", product: "SonicOS", defaultStatus: pick(r, ["unknown", "unaffected", "affected"]), versions };
    const filedByVendor = r() < 0.8;
    const old = n7(entry, { filedByVendor });
    const now = n8(entry, { filedByVendor });
    assert.deepEqual(now, old, `record ${i}: rules differ from the snapshot's for ${JSON.stringify(entry)}`);
    if (now.rules.some((x) => (x.prefix ?? x.softPrefix ?? "").split(".").length > 8)) long++;
    for (const version of [...versionsFor(entry, r), ...made]) {
      const installed = { version, versionPattern: "^.+$" };
      const [a, b] = [e7([old], installed), e8([now], installed)];
      pairs++;
      if (JSON.stringify(a) !== JSON.stringify(b)) moved.push(`${JSON.stringify(entry)} ${version}: ${a.status} -> ${b.status}`);
    }
  }
  assert.deepEqual(moved.slice(0, 5), [], `${moved.length} of ${pairs} verdicts differ from the snapshot's`);
  assert.ok(long > 75, `only ${long} records have a train longer than 8 components`);
});

// Published entries hold any bytes: train-scoped rules with prefixes of any length and spelling ("7", "07", "7.0",
// "7-0", "7.0.0"), some sharing a train, some qualified.
test("(+) hand-built train-scoped published entries: every verdict equals the snapshot's, and pairs reach the train check", () => {
  let reach = 0;
  let pairs = 0;
  const moved: string[] = [];
  const r = prng(4242);
  for (let i = 0; i < 300; i++) {
    const rules = Array.from({ length: 1 + int(r, 10) }, () => {
      const major = int(r, 9);
      const minor = int(r, 4);
      const prefix = pick(r, [`${major}`, `0${major}`, `${major}.${minor}`, `${major}-${minor}`, `${major}.${minor}.0`, `${major}.${minor}.${int(r, 3)}`]);
      return {
        kind: "range",
        status: pick(r, ["affected", "affected", "unknown", "unaffected"]),
        hi: `${major}.${minor}.${int(r, 5)}-${int(r, 9000)}`,
        ...(r() < 0.7 ? { hiInclusive: true } : {}),
        prefix,
        ...(r() < 0.15 ? { qualifier: pick(r, ["TZ", "NSa"]) } : {}),
        parser: "generic:range",
        raw: {},
      };
    });
    const entry = { vendor: "SonicWall", product: "SonicOS", defaultStatus: pick(r, ["unknown", "unaffected", "affected"]), profile: pick(r, ["sonicwall", "generic"]), rules } as unknown as NormalizedEntry;
    for (let j = 0; j < 20; j++) {
      const version = pick(r, [`${int(r, 9)}.${int(r, 4)}.${int(r, 5)}-${int(r, 9000)}`, `${int(r, 9)}`, `${int(r, 9)}.${int(r, 4)}`, `0${int(r, 9)}.${int(r, 4)}.1-1`]);
      const qualifier = r() < 0.2 ? pick(r, ["TZ", "NSa"]) : undefined;
      const installed = { version, versionPattern: "^.+$", ...(qualifier ? { qualifier } : {}) };
      const [a, b] = [e7([entry], installed), e8([entry], installed)];
      pairs++;
      if (reachesTrainCheck(entry, version)) reach++;
      if (JSON.stringify(a) !== JSON.stringify(b)) moved.push(`${JSON.stringify(entry)} ${JSON.stringify(installed)}: ${a.status} -> ${b.status}`);
    }
  }
  assert.deepEqual(moved.slice(0, 5), [], `${moved.length} of ${pairs} verdicts differ from the snapshot's`);
  assert.ok(reach > 500, `only ${reach} of ${pairs} pairs reach the train check`);
});
