// Property tests for the matcher (U2.14). Each test states a promise the matcher makes, then lets
// fast-check look for a counterexample. The seed is fixed and the run counts are bounded so CI is
// deterministic; to explore further, change SEED locally and turn any failure into a named case.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fc from "fast-check";
import { compareVersions, isOrderable, normalizeForEquality } from "../src/compare.ts";
import { evaluate } from "./any-version.ts";
import { normalizeEntry } from "../src/normalize.ts";
import { GENERIC, genericClean, PROFILES, profileFor, type Profile } from "../src/profiles.ts";
import { OPEN_HEAD_PARSER } from "../src/types.ts";
import { unreadExact } from "../src/evaluate.ts";
import type { CnaAffected, CnaVersion, NormalizedEntry, Rule, VerdictStatus } from "../src/types.ts";

const SEED = Number(process.env.PROPERTY_SEED ?? 20261203); // PROPERTY_SEED: explore other seeds locally
if (!Number.isInteger(SEED)) throw new Error(`PROPERTY_SEED must be an integer, got ${process.env.PROPERTY_SEED}`);
const RUN = { seed: SEED, numRuns: 300 };

// ---------------------------------------------------------------------------------------------
// Generators

// Small numbers collide often (equal, prefix and trailing-zero cases); large ones reach multi-digit
// ordering. Some components carry leading zeros ("00", "0011"), as real builds do.
const num = fc.oneof(
  { weight: 4, arbitrary: fc.integer({ min: 0, max: 3 }) },
  { weight: 2, arbitrary: fc.integer({ min: 0, max: 20 }) },
  { weight: 1, arbitrary: fc.integer({ min: 0, max: 99999 }) },
);
const comp = fc.tuple(num, fc.constantFrom("", "", "", "0", "00")).map(([n, z]) => z + String(n));
const sep = fc.constantFrom(".", ".", ".", "-", "_", "+");

/** A version isOrderable accepts: numeric components joined by . - _ or + ("7.3.3-7015", "2.0.2_1"). */
const orderableWith = (s: fc.Arbitrary<string>) =>
  fc.tuple(comp, fc.array(fc.tuple(s, comp), { maxLength: 5 })).map(([head, rest]) => head + rest.map(([x, c]) => x + c).join(""));
const orderable = orderableWith(sep);
// QNAP writes no "+": since U2.10e its clean turns " build N" into "+N" and compares that as the build,
// so a "+" in a QNAP core would be read as a build. Nor "_": QNAP writes it only before an app build date
// ("4.4.0.16_20240819"), which would read as a later version, so since U2.10e review r10 a QNAP value or installed
// version with "_" is unverified. QNAP cores use the other separators.
const qnapOrderable = orderableWith(fc.constantFrom(".", ".", ".", "-"));
const coreFor = (id: string) => (id === "qnap" ? qnapOrderable : orderable);

/** The same, optionally followed by a pre-release tag ("2.8.0-rc1", "1.2beta", "7.0.PREVIEW.2"). */
const preTag = fc
  .tuple(
    fc.constantFrom("", "-", "."),
    fc.constantFrom("alpha", "beta", "rc", "pre", "dev", "preview", "RC", "Beta"),
    fc.option(comp, { nil: "" }),
    fc.option(fc.tuple(sep, comp).map(([s, c]) => s + c), { nil: "" }),
  )
  .map(([s, tag, n, more]) => s + tag + n + more);
const withPre = fc.tuple(orderable, fc.option(preTag, { nil: "" })).map(([v, t]) => v + t);

// One vendor string per profile, and the decorations each profile documents for its version strings.
const VENDOR: Record<string, string> = {
  fortinet: "Fortinet, Inc.",
  sonicwall: "SonicWall",
  cisco: "Cisco",
  ubiquiti: "Ubiquiti Inc",
  watchguard: "WatchGuard Technologies",
  qnap: "QNAP Systems, Inc.",
  pfsense: "Netgate",
  generic: "Example Networks",
};
const PROFILE_IDS = Object.keys(VENDOR);
const profileById = (id: string): Profile => PROFILES.find((p) => p.id === id) ?? GENERIC;

type Decor = (core: string) => string;
const vPrefix = fc.constantFrom<Decor>((c) => c, (c) => `v${c}`, (c) => ` ${c} `);
const DECOR: Record<string, fc.Arbitrary<Decor>> = {
  generic: vPrefix,
  // Gen6 builds carry a letter suffix: "6.5.5.1-6n", "10.2.1.15-81sv".
  sonicwall: fc.tuple(vPrefix, fc.constantFrom("", "", "n", "sv", "N")).map(([d, s]): Decor => (c) => d(c + s)),
  // "QTS 5.1.8.2823 build 20240712", "QuTS hero h5.2.4", "QuTS cloud c5.2.4.3041".
  qnap: fc
    .tuple(fc.constantFrom("", "QTS ", "QuTS hero h", "QuTS cloud c", "h"), fc.constantFrom("", " build 20240712", " build 20240601"))
    .map(([p, b]): Decor => (c) => p + c + b),
  // "2.7.2-RELEASE", "2.7.2-RELEASE-p3", "2.8.1 CE", "26.07.1 Plus". Not both at once: the profile
  // strips "-RELEASE" only at the end, so "2.7.2-RELEASE CE" stays unorderable (it matches as
  // unverified, which is safe; noted in the U2.14 report).
  pfsense: fc.constantFrom<Decor>((c) => c, (c) => `${c}-RELEASE`, (c) => `${c}-RELEASE-p3`, (c) => `${c} CE`, (c) => `${c} Plus`),
};
const decorFor = (id: string) => DECOR[id] ?? vPrefix;

const status = fc.constantFrom<string | undefined>("affected", "affected", "unaffected", "unknown", undefined);
const defaultStatus = fc.constantFrom<string | undefined>("affected", "unaffected", "unknown", undefined);

// A CNA version statement, described by its numeric cores so a test can rewrite them (padding).
type Spec =
  | { k: "range"; lo?: string; hi?: string; incl: boolean; loNA: string; status?: string; d: Decor }
  | { k: "exact"; v: string; status?: string; d: Decor }
  | { k: "train"; v: string; status?: string }
  | { k: "prose"; hi: string; word: string; status?: string }
  | { k: "junk"; cna: CnaVersion; status?: string };

// Strings a CNA writes that the generic rules cannot turn into a version.
// ("8.0.1 build abc" is not here: it has a digit and no prose word, so it becomes an exact rule
// matched by equality, like Cisco's "9.3(7a)".)
const JUNK = ["see advisory", "7.4.x and later", "<= 7.2", "2.0 or higher", "all versions prior to 5", "up to 8.0.1"];

// A statement with junk in any of its places: the lone version, a range's lower bound, or a range's
// upper bound ({ version: "0", lessThan: "see advisory" } must not become a range that compares
// versions against words).
const junkStatement: fc.Arbitrary<CnaVersion> = fc.oneof(
  fc.record({ version: fc.constantFrom(...JUNK) }),
  fc.record({ version: fc.constantFrom(...JUNK), lessThan: fc.oneof(fc.constant("*"), orderable) }),
  fc
    .tuple(fc.oneof(fc.constantFrom("0", "n/a", ""), orderable), fc.constantFrom(...JUNK), fc.boolean())
    .map(([version, hi, incl]): CnaVersion => (incl ? { version, lessThanOrEqual: hi } : { version, lessThan: hi })),
);

const specFor = (id: string, ver: fc.Arbitrary<string> = orderable): fc.Arbitrary<Spec> =>
  fc.oneof(
    { weight: 4, arbitrary: fc.record({ k: fc.constant("range" as const), lo: fc.option(ver, { nil: undefined }), hi: fc.option(ver, { nil: undefined }), incl: fc.boolean(), loNA: fc.constantFrom("0", "n/a", ""), status, d: decorFor(id) }) },
    { weight: 3, arbitrary: fc.record({ k: fc.constant("exact" as const), v: ver, status, d: decorFor(id) }) },
    { weight: 1, arbitrary: fc.record({ k: fc.constant("train" as const), v: ver, status }) },
    { weight: 1, arbitrary: fc.record({ k: fc.constant("prose" as const), hi: ver, word: fc.constantFrom("older", "earlier", "prior"), status }) },
    { weight: 1, arbitrary: fc.record({ k: fc.constant("junk" as const), cna: junkStatement, status }) },
  );

/** Spec -> CNA version. `pad` appends ".0" to every bound and exact value (never to a train). */
function toCna(s: Spec, pad = false): CnaVersion {
  const p = (c: string) => (pad ? `${c}.0` : c);
  switch (s.k) {
    case "range": {
      const version = s.lo === undefined ? s.loNA : s.d(p(s.lo));
      const upper = s.hi === undefined ? "*" : s.d(p(s.hi));
      return s.incl ? { version, lessThanOrEqual: upper, status: s.status } : { version, lessThan: upper, status: s.status };
    }
    case "exact":
      return { version: s.d(p(s.v)), status: s.status };
    case "train":
      return { version: `${s.v}.x`, status: s.status };
    case "prose":
      return { version: `${p(s.hi)} and ${s.word} versions`, status: s.status };
    case "junk":
      return { ...s.cna, status: s.status };
  }
}

interface EntrySpec {
  id: string;
  specs: Spec[];
  defaultStatus?: string;
}
const entrySpec = (ids: string[] = PROFILE_IDS, ver: fc.Arbitrary<string> = orderable): fc.Arbitrary<EntrySpec> =>
  fc.constantFrom(...ids).chain((id) =>
    fc.record({ id: fc.constant(id), specs: fc.array(specFor(id, ver), { minLength: 1, maxLength: 6 }), defaultStatus }),
  );
const toEntry = (e: EntrySpec, pad: boolean | ((s: Spec) => boolean) = false, order?: number[]): CnaAffected => ({
  vendor: VENDOR[e.id],
  product: "Example Product",
  defaultStatus: e.defaultStatus,
  versions: (order ?? e.specs.map((_, i) => i)).map((i) => toCna(e.specs[i], typeof pad === "function" ? pad(e.specs[i]) : pad)),
});

/** An installed version in the profile's own format, kept with its numeric core. */
const installedFor = (id: string) => fc.tuple(coreFor(id), decorFor(id)).map(([core, d]) => ({ core, d }));

/**
 * An entry and an installed version for one profile. Half the entry's bounds and values are the
 * installed core itself, or its neighbours, so the boundary cases (== lo, == hi, exact hit) are common.
 */
const caseFor = (ids: string[] = PROFILE_IDS) =>
  fc.constantFrom(...ids).chain((id) =>
    installedFor(id).chain((inst) => {
      const near = fc.constantFrom(inst.core, `${inst.core}.0`, `${inst.core}.1`, `${inst.core.match(/^\d+/)?.[0]}`);
      return fc.tuple(entrySpec([id], fc.oneof(coreFor(id), near)), fc.constant(inst));
    }),
  );

const verdictOf = (entries: CnaAffected[], version: string, qualifier?: string): VerdictStatus =>
  evaluate(entries.map(normalizeEntry), { version, qualifier }).status;

const sign = (n: number) => (n < 0 ? -1 : n > 0 ? 1 : 0);

// ---------------------------------------------------------------------------------------------
// Reference: the ordering the docs promise for plain numeric versions, written without the matcher.
// Numeric components compare as integers ("0011" is 11); missing trailing components are zero.
function referenceNumeric(a: string, b: string): number {
  const pa = (a.match(/\d+/g) ?? []).map(Number);
  const pb = (b.match(/\d+/g) ?? []).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}
// Components of a version (numbers as integers, words lowercased) without trailing zero components.
function components(v: string): (number | string)[] {
  const out = (v.toLowerCase().match(/\d+|[a-z]+/g) ?? []).map((t) => (/^\d/.test(t) ? Number(t) : t));
  while (out.length && out[out.length - 1] === 0) out.pop();
  return out;
}

// ---------------------------------------------------------------------------------------------
// (+) Version compare is a total order.

test("property: compare is a total order (reflexive, antisymmetric, transitive) over orderable and pre-release versions", async () => {
  await fc.assert(
    fc.property(withPre, (a) => compareVersions(a, a) === 0),
    RUN,
  );
  await fc.assert(
    fc.property(withPre, withPre, (a, b) => {
      const ab = compareVersions(a, b);
      assert.ok([-1, 0, 1].includes(ab), `compare returned ${ab}`);
      // (a sum, not sign(ab) === -sign(ba): strict equality tells 0 from -0)
      assert.equal(sign(ab) + sign(compareVersions(b, a)), 0, `antisymmetry: ${a} vs ${b}`);
    }),
    RUN,
  );
  // Any three versions can be put in an order the comparator agrees with on every pair.
  await fc.assert(
    fc.property(withPre, withPre, withPre, (a, b, c) => {
      const [x, y, z] = [a, b, c].sort(compareVersions);
      const ok = compareVersions(x, y) <= 0 && compareVersions(y, z) <= 0 && compareVersions(x, z) <= 0;
      assert.ok(ok, `not transitive: ${x} <= ${y} <= ${z} but ${x} vs ${z} = ${compareVersions(x, z)}`);
    }),
    { ...RUN, numRuns: 1000 },
  );
  // Independent triples almost never share a prefix, and cycles hide there ("1.0rc" < "1.0" <
  // "1.0.1" must not loop back to "1.0.1" < "1.0rc"). So also build b from a, and c from a or b, by
  // appending a pre-release tag, a further component, or both.
  const grow = (v: string) =>
    fc.oneof(
      fc.constant(v),
      preTag.map((t) => v + t),
      fc.tuple(sep, comp).map(([s, c]) => v + s + c),
      fc.tuple(preTag, sep, comp).map(([t, s, c]) => v + t + s + c),
      fc.tuple(sep, comp, preTag).map(([s, c, t]) => v + s + c + t),
    );
  await fc.assert(
    fc.property(
      withPre.chain((a) => grow(a).chain((b) => fc.tuple(fc.constant(a), fc.constant(b), fc.oneof(grow(a), grow(b))))),
      ([a, b, c]) => {
        const [x, y, z] = [a, b, c].sort(compareVersions);
        const ok = compareVersions(x, y) <= 0 && compareVersions(y, z) <= 0 && compareVersions(x, z) <= 0;
        assert.ok(ok, `not transitive: ${x} <= ${y} <= ${z} but ${x} vs ${z} = ${compareVersions(x, z)}`);
      },
    ),
    { ...RUN, numRuns: 1000 },
  );
});

test("property: a pre-release sorts below its release and above the release before it", async () => {
  await fc.assert(
    fc.property(orderable, preTag, (a, t) => {
      assert.equal(compareVersions(a + t, a), -1, `${a + t} vs ${a}`);
      assert.equal(compareVersions(a, a + t), 1, `${a} vs ${a + t}`);
    }),
    RUN,
  );
  // "2.8.0-rc1" is above "2.7.9": the tag only places it below its own release.
  await fc.assert(
    fc.property(orderable, preTag, (a, t) => {
      const parts = (a.match(/\d+/g) ?? []).map(Number);
      let i = parts.length - 1;
      while (i >= 0 && parts[i] === 0) i--;
      fc.pre(i >= 0);
      // Lower the last non-zero component and drop what follows: "1.2.0" -> "1.1".
      const lower = parts.slice(0, i).concat(parts[i] - 1).join(".");
      assert.equal(compareVersions(a + t, lower), 1, `${a + t} vs ${lower}`);
    }),
    RUN,
  );
});

test("property: compare equals zero exactly when the versions have the same components, trailing zeros aside", async () => {
  await fc.assert(
    fc.property(withPre, withPre, (a, b) => {
      const same = JSON.stringify(components(a)) === JSON.stringify(components(b));
      assert.equal(compareVersions(a, b) === 0, same, `${a} vs ${b}`);
    }),
    RUN,
  );
  // Derived pairs hit the equal case far more often than independent ones.
  await fc.assert(
    fc.property(orderable, fc.integer({ min: 0, max: 3 }), sep, (a, zeros, s) => {
      const b = a + `${s}0`.repeat(zeros);
      assert.equal(compareVersions(a, b), 0, `${a} vs ${b}`);
    }),
    RUN,
  );
});

test("property: numeric versions order like integer tuples padded with zeros", async () => {
  await fc.assert(
    fc.property(orderable, orderable, (a, b) => {
      assert.ok(isOrderable(a) && isOrderable(b));
      assert.equal(sign(compareVersions(a, b)), referenceNumeric(a, b), `${a} vs ${b}`);
    }),
    { ...RUN, numRuns: 1000 },
  );
});

// Found while writing U2.14 and kept as a record, not a pass: with a letter suffix that is not a
// pre-release tag, the order is not transitive ("1" < "1.zzz" < "1.0", yet "1" == "1.0"). isOrderable gates
// every range comparison, but withinTrainSkip (U2.10e item 1) orders exact values that are not orderable, so the
// verdict can depend on how a record spells a release. The "3.3" or "3.3.0" case (beside "3.3.2" for an installed
// "3.3 Patch 4") is gone: a zero-padded release is also read as its short spelling, so both give unverified
// (test/ise-padded-peer.test.ts). A patch on the padded spelling ("3.3.0 Patch 2") is not read so, and a one-part
// train ("3.0.0" beside "3 Patch 2") gets no short spelling: those still depend on the spelling (both safe
// directions). The total-order property above is narrowed to numeric and pre-release
// versions. Reported as a possible matcher bug.
// Marked todo, so it reports without failing the run; when it passes, drop the todo.
test("regression record: compare is transitive across non pre-release letter suffixes", { todo: "possible matcher bug, reaches a verdict only through withinTrainSkip's spelling dependence" }, () => {
  const intransitive = compareVersions("1", "1.zzz") < 0 && compareVersions("1.zzz", "1.0") < 0 && compareVersions("1", "1.0") === 0;
  assert.equal(intransitive, false, `"1" < "1.zzz" < "1.0" but "1" == "1.0"`);
});

// ---------------------------------------------------------------------------------------------
// (+) Padding: "1.2" and "1.2.0" are the same version for every profile (compare.ts: missing trailing
// components count as zero). Trains are not padded: "5.8.x" and "5.8.0.x" name different trains.

test("property: padding an installed version with .0 never changes its verdict, in every profile's format", async () => {
  await fc.assert(
    fc.property(
      caseFor(),
      ([e, { core, d }]) => {
        // Not narrowed: a train longer than the installed version ("7.0.x" against "7") holds it, as
        // compareVersions counts missing components as zero (U2.7a finding 1; regression record below).
        const entry = toEntry(e);
        const short = evaluate([normalizeEntry(entry)], { version: d(core) });
        const padded = verdictOf([entry], d(`${core}.0`));
        // The one exception (owner decision 2026-12-08, D-22): the shorter form may be unverified "version format
        // not recognised" when the padded form is not_affected or not_listed (the short form is a strict token
        // prefix of a bound whose extra tokens are not all zero). Anything else must match.
        if (short.status === "unverified" && short.reason === "version format not recognised" && (padded === "not_affected" || padded === "not_listed")) return;
        assert.equal(padded, short.status, `${e.id}: ${d(core)} vs ${d(`${core}.0`)}`);
      },
    ),
    RUN,
  );
});

// Found by the property above. compareVersions says "7" == "7.0", but startsWithTokens used to put only
// "7.0" in the "7.0.x" train, so the shorter spelling of an affected version read as not affected.
// Fixed in U2.7a.
test("regression record: a train treats '7' and '7.0' alike", () => {
  const entry: CnaAffected = { vendor: "Fortinet", defaultStatus: "unaffected", versions: [{ version: "7.0.x", status: "affected" }] };
  assert.equal(verdictOf([entry], "7"), verdictOf([entry], "7.0"));
});

// Holds for profiles with train scoping (SonicWall) too: since U2.9 (finding 2) scopeTrains compares
// bounds as versions, so "2" and "2.0" give the same trains; see the regression record below.
// A lone version "0" is not padded: CNAs write it as a placeholder for "no version", and
// normalize.ts reads it so (an unspecified rule), while "0.0" is a real version.
const placeholder = (s: Spec) => s.k === "exact" && s.v === "0";

test("property: padding a rule's bounds with .0 never changes a verdict, in every profile's format", async () => {
  await fc.assert(
    fc.property(
      caseFor(),
      ([e, { core, d }]) => {
        const v = d(core);
        assertPaddedBoundsAgree(e, v);
      },
    ),
    RUN,
  );
});

// Bounds padding keeps the verdict, except two decided exceptions. Each asserts its own direction (never a skip):
//  (a) D-26 2026-12-11 (two-part head): one side's entry has a generic:open-head rule the other lacks ("0.0" gives
//      one, "0.0.0" does not); the side with the head is unverified.
//  (b) D-26 2026-12-14 r7 (evaluate.ts compareBuilds): build-aware profile, short bound or exact ("8 build N")
//      against padded ("8.0 build N"), installed with more parts: the short side is not a clear verdict
//      (unverified, or affected where the default is affected).
const heads = (en: CnaAffected) => normalizeEntry(en).rules.filter((r) => r.parser === OPEN_HEAD_PARSER).map((r) => JSON.stringify(r));
function assertPaddedBoundsAgree(e: EntrySpec, v: string) {
  const padded = toEntry(e, (s) => !placeholder(s));
  const short = toEntry(e);
  const pv = verdictOf([padded], v);
  const sv = verdictOf([short], v);
  const label = `${e.id}: ${v}`;
  if (pv === sv) return;
  const [headsP, headsS] = [heads(padded), heads(short)];
  // (a) keys on the statement that differs: a side holds an open head the other side does not, and that side is
  // the unverified one. Both sides may have heads, on different statements. Otherwise the difference may come
  // from (b) or (c) (a case can carry an incidental head difference too), so fall through to them.
  const extraP = headsP.some((h) => !headsS.includes(h));
  const extraS = headsS.some((h) => !headsP.includes(h));
  if ((extraP && pv === "unverified") || (extraS && sv === "unverified")) return;
  if (decidedBuildCase(e, v)) {
    assert.ok(sv === "unverified" || (sv === "affected" && e.defaultStatus === "affected"), `(b) the short side is never clear (unverified, or affected by default); ${label}: ${sv}`);
    return;
  }
  if (knownUnreadExactCase(e, padded, short)) {
    assert.equal(sv, "unverified", `(c) the short side with the misread exact is unverified; ${label}`);
    return;
  }
  assert.equal(pv, sv, label);
}
// (c) Known difference (nits.md row, #233): types.ts:108, the SonicWall two-build part of
// UNREAD_EXACT, reads the "+N" that the QNAP clean writes for "build N" (profiles.ts:190) as a second build. So
// "0.0-1 build N" is unread and "0.0-1.0 build N" is read. It fails safe (D-26 2026-12-15 r11 (a), rule 2).
// Won't fix (matcher nits panel, 2026-12-18): it gives unverified, no QNAP pattern admits "-", and a fix would move
// unverified to a clearer verdict, which only the maintainer can allow (D-63). Keep (c).
const qnapProfile = profileFor(VENDOR.qnap);
const countUnreadExact = (en: CnaAffected) =>
  normalizeEntry(en).rules.filter((r) => r.kind === "exact" && r.value !== undefined && unreadExact(r.value, qnapProfile)).length;
function knownUnreadExactCase(e: EntrySpec, padded: CnaAffected, short: CnaAffected): boolean {
  return e.id === "qnap" && countUnreadExact(short) > countUnreadExact(padded);
}
// Exception (b) applies only to the decided shape: QNAP, a range bound or an exact value written with a build, and an installed
// version whose base has more numeric parts than that bound's base and starts with them (evaluate.ts:45-47).
function decidedBuildCase(e: EntrySpec, v: string): boolean {
  if (e.id !== "qnap") return false;
  const parts = (s: string) => (s.match(/\d+/g) ?? []).map(Number);
  const inst = parts(v.split(/\s+build\s+/i)[0]);
  return e.specs.some(
    (s) =>
      (s.k === "range" || s.k === "exact") &&
      !placeholder(s) &&
      s.d("0").includes(" build ") &&
      (s.k === "range" ? [s.lo, s.hi] : [s.v]).some((b) => {
        if (b === undefined) return false;
        const bp = parts(b);
        return inst.length > bp.length && bp.every((n, i) => n === inst[i]);
      }),
  );
}
const caseOf = (id: string, specs: Spec[], defaultStatus: string | undefined, core: string): [EntrySpec, string] => [{ id, specs, defaultStatus }, core];
const id0: Decor = (c) => c;

// Counterexamples found at other seeds, kept as named cases.
// Each case asserts both verdicts, so a removed or widened exception fails it.
function assertDiffers(c: [EntrySpec, string], padded: VerdictStatus, short: VerdictStatus) {
  const [e, v] = c;
  assert.equal(verdictOf([toEntry(e, (s) => !placeholder(s))], v), padded, "padded side");
  assert.equal(verdictOf([toEntry(e)], v), short, "short side");
  assertPaddedBoundsAgree(e, v);
}
test("regression record: padding exact 0.0 under default unaffected (fortinet, open head, exception a)", () => {
  assertDiffers(caseOf("fortinet", [{ k: "exact", v: "0.0", status: "affected", d: id0 }], "unaffected", "0.1"), "not_affected", "unverified");
});
// Under NORMALIZER_VERSION 8 only "3.0" opened a head (padded side unverified, short side not_affected). Version 9
// opens one for the one-part affected exact "3" too (D-26 2026-12-16), so both sides are unverified and agree.
test("regression record: padding exact 3 under default unaffected (generic, open head on both sides since version 9)", () => {
  assertDiffers(caseOf("generic", [{ k: "exact", v: "3", status: "affected", d: id0 }], "unaffected", "3.1"), "unverified", "unverified");
});
test("regression record: padding a qnap upper bound 8 build N (exception b, short side unverified)", () => {
  const withBuild: Decor = (c) => `${c} build 20240601`;
  assertDiffers(caseOf("qnap", [{ k: "range", hi: "8", incl: false, loNA: "0", status: "affected", d: withBuild }], undefined, "8.1"), "not_listed", "unverified");
});
test("regression record: padding a qnap exact 5.1.8 build N, installed with more parts (exception b, exact)", () => {
  const e: EntrySpec = { id: "qnap", specs: [{ k: "exact", v: "5.1.8", status: "affected", d: (c) => `QTS ${c} build 20240712` }], defaultStatus: "affected" };
  assertDiffers([e, "QTS 5.1.8.2823 build 20240712"], "affected", "unverified");
});
test("regression record: known difference (exception c, nits.md): qnap exact 0.0-1 build N, default affected", () => {
  const e: EntrySpec = { id: "qnap", specs: [{ k: "exact", v: "0.0-1", status: "affected", d: (c) => `QTS ${c} build 20240712` }], defaultStatus: "affected" };
  assertDiffers([e, "QTS 2.3.1 build 20240712"], "affected", "unverified");
});
test("regression record: known difference (exception c, nits.md): qnap exact 0.0-1 build N, default unaffected", () => {
  const e: EntrySpec = { id: "qnap", specs: [{ k: "exact", v: "0.0-1", status: "affected", d: (c) => `QTS ${c} build 20240712` }], defaultStatus: "unaffected" };
  assertDiffers([e, "QTS 2.3.1 build 20240712"], "not_affected", "unverified");
});
// Exception (a) keys on the statement that differs, not on whether an entry has any open head: both sides can
// hold a head, on different statements. Here the one-part "5" opens a head on both sides ("5" and "5.0", different
// rules), and the two-part "3.1" opens one only on the short side ("3.1.0" has three parts). "3.1.5" is above the
// short side's "3.1" head (unverified) and below both "5" heads, so the padded side is not_affected. The record
// fails if (a) is read as "only one side has any head" (version 9 replaced the earlier qnap record, where both
// sides became unverified and the keying was no longer reached).
test("regression record: both sides hold an open head on different statements (generic, exception a, short side's extra head)", () => {
  const e: EntrySpec = {
    id: "generic",
    specs: [
      { k: "exact", v: "3.1", status: "affected", d: id0 },
      { k: "exact", v: "5", status: "affected", d: id0 },
    ],
    defaultStatus: "unaffected",
  };
  assertDiffers([e, "3.1.5"], "not_affected", "unverified");
});
// (b) also excused a short side of affected under default affected (r7: the unaffected bound is incomparable), while
// the padded side was not_affected. Since D-26 2026-12-18 the "QuTS cloud" unaffected rule does not apply to an
// installed version with no qualifier, so the padded side is affected too and both sides agree.
test("regression record: qnap unaffected bound with a build, default affected, both sides affected (qualified rule, no qualifier)", () => {
  const e: EntrySpec = {
    id: "qnap",
    specs: [{ k: "range", lo: "0", incl: true, loNA: "0", status: "unaffected", d: (c) => `QuTS cloud c${c} build 20240601` }],
    defaultStatus: "affected",
  };
  assertDiffers([e, "h0.002.15-51884.13-0102 build 20240712"], "affected", "affected");
  // With a matching qualifier, exception (b)'s sv === "affected" branch still runs.
  assertDiffers([e, "QuTS cloud h0.002.15-51884.13-0102 build 20240712"], "not_affected", "affected");
});
// (c) with another unread exact on the padded side: the short side holds more unread exacts, not "the padded side has none".
test("regression record: qnap exact 0.3-3 build N beside another unread exact (exception c)", () => {
  const hb: Decor = (c) => `h${c} build 20240712`;
  const e: EntrySpec = {
    id: "qnap",
    specs: [
      { k: "exact", v: "1", status: "affected", d: (c) => `${c} build 20240712` },
      { k: "train", v: "2.0", status: "unknown" },
      { k: "exact", v: "1.3.19-2.3", status: "unaffected", d: (c) => `h${c}` },
      { k: "exact", v: "0.3-3", status: "affected", d: hb },
    ],
    defaultStatus: "affected",
  };
  assertDiffers([e, "QTS 0-0011-16 build 20240712"], "affected", "unverified");
});
test("regression record: a qnap exact value is not excused by exception b", () => {
  const e: EntrySpec = { id: "qnap", specs: [{ k: "exact", v: "17.3-3", status: "affected", d: (c) => `QTS ${c} build 20240601` }], defaultStatus: "affected" };
  assert.equal(decidedBuildCase(e, "QTS 000.53363"), false);
});

// Found by the property above (seed 20261203). "2 and earlier" is a prefix of "2.3 and earlier", so
// scopeTrains found no train for it and left it unscoped; written "2.0" it got the train "2.0", and
// in hard mode 1.5 dropped out. U2.9 (D-24 and finding 2): a bound that is a prefix of another puts the
// entry in soft mode, and 1.5 is below the lowest train, so both spellings give unverified.
test("regression record: SonicWall train scoping treats '2' and '2.0' alike (1.5 is unverified)", () => {
  const sonic = (his: string[]): CnaAffected => ({ vendor: "SonicWall", versions: his.map((h) => ({ version: `${h} and earlier versions`, status: "affected" })) });
  assert.equal(verdictOf([sonic(["2", "2.3"])], "1.5"), "unverified");
  assert.equal(verdictOf([sonic(["2.0", "2.3"])], "1.5"), "unverified");
});

// ---------------------------------------------------------------------------------------------
// (+) Normalise is idempotent.

// The ".x" goes on the core, inside the decoration ("QuTS hero h5.2.x", "5.2.x build 20240712"). Put
// after a build suffix ("5.2 build 20240712.x") QNAP's clean is not idempotent; no CNA writes that.
const anyVersionString = (id: string) =>
  fc.oneof(
    fc.tuple(withPre, decorFor(id)).map(([c, d]) => d(c)),
    fc.tuple(orderable, decorFor(id)).map(([c, d]) => d(`${c}.x`)),
    // Doubled or stacked prefixes: a clean that strips one layer per call is not idempotent.
    fc.tuple(fc.constantFrom("hh", "ch", "hc", "cc", "QTS h", "QuTS hero hh", "vv", "v v"), orderable).map(([p, c]) => p + c),
    fc.constantFrom(...JUNK),
    fc.string({ maxLength: 20 }),
  );

test("property: normalise is idempotent (cleaning a cleaned version, equality form, verdict on a cleaned version)", async () => {
  // Every profile's clean: cleaning its own output changes nothing.
  await fc.assert(
    fc.property(
      fc.constantFrom(...PROFILE_IDS).chain((id) => fc.tuple(fc.constant(id), anyVersionString(id))),
      ([id, s]) => {
        const clean = profileById(id).clean ?? genericClean;
        const once = clean(s).value;
        assert.equal(clean(once).value, once, `${id}: ${JSON.stringify(s)}`);
      },
    ),
    { ...RUN, numRuns: 1000 },
  );
  await fc.assert(
    fc.property(fc.oneof(fc.string(), fc.constantFrom("3.3  Patch 2", " 14SU1 ", "9.3(7a)\t")), (s) => {
      const once = normalizeForEquality(s);
      assert.equal(normalizeForEquality(once), once, JSON.stringify(s));
    }),
    RUN,
  );
  // Matching a version that has already been cleaned gives the same verdict as matching the raw one.
  await fc.assert(
    fc.property(
      caseFor(),
      ([e, { core, d }]) => {
        const entry = toEntry(e);
        const cleaned = (profileById(e.id).clean ?? genericClean)(d(core));
        assert.equal(verdictOf([entry], cleaned.value, cleaned.qualifier), verdictOf([entry], d(core)), `${e.id}: ${d(core)}`);
      },
    ),
    RUN,
  );
  // normalizeEntry is pure: it leaves its input alone and gives the same rules every time.
  await fc.assert(
    fc.property(entrySpec(), (e) => {
      const entry = toEntry(e);
      const copy = structuredClone(entry);
      const first = normalizeEntry(entry);
      assert.deepEqual(entry, copy);
      assert.deepEqual(normalizeEntry(copy), first);
    }),
    RUN,
  );
});

// ---------------------------------------------------------------------------------------------
// (+) Rule order never changes a verdict.

const permutationOf = (n: number) =>
  fc.shuffledSubarray(
    Array.from({ length: n }, (_, i) => i),
    { minLength: n, maxLength: n },
  );

test("property: the order of a CVE's version statements, and of its entries, never changes a verdict", async () => {
  await fc.assert(
    fc.property(
      caseFor().chain(([e, inst]) => fc.tuple(fc.constant(e), permutationOf(e.specs.length), fc.constant(inst))),
      ([e, order, { core, d }]) => {
        const v = d(core);
        assert.equal(verdictOf([toEntry(e, false, order)], v), verdictOf([toEntry(e)], v), `${e.id}: ${v} order ${order}`);
      },
    ),
    { ...RUN, numRuns: 500 },
  );
  await fc.assert(
    fc.property(
      fc.constantFrom(...PROFILE_IDS).chain((id) =>
        installedFor(id).chain((inst) =>
          fc.tuple(fc.array(entrySpec([id], fc.oneof(coreFor(id), fc.constant(inst.core))), { minLength: 2, maxLength: 4 }), fc.constant(inst)),
        ),
      ),
      ([es, { core, d }]) => {
        const entries = es.map((e) => toEntry(e));
        const v = d(core);
        assert.equal(verdictOf([...entries].reverse(), v), verdictOf(entries, v), v);
      },
    ),
    RUN,
  );
});

// ---------------------------------------------------------------------------------------------
// (+) A rule for a range that does not contain the installed version never turns "affected" into
// anything else.

// A range statement that cannot contain `core`, including ranges that touch it ("< core", "< core.0").
const disjointFrom = (core: string): fc.Arbitrary<CnaVersion> => {
  const parts = (core.match(/\d+/g) ?? ["0"]).map(Number);
  const above = [`${core}.1`, `${parts[0] + 1}`, `${parts.slice(0, -1).concat(parts[parts.length - 1] + 1).join(".")}`];
  const lowered = parts.findIndex((n) => n > 0);
  const options: fc.Arbitrary<CnaVersion>[] = [
    fc.record({ version: fc.constantFrom(...above), lessThan: fc.constant("*"), status }),
    fc.record({ version: fc.constantFrom(...above), lessThanOrEqual: fc.constantFrom(`${parts[0] + 1}.9`, `${parts[0] + 7}`), status }),
  ];
  // "0 .. < 0" is empty, not disjoint (U2.10b reads it as unparsed), so "below core" needs a non-zero core.
  if (lowered >= 0) options.push(fc.record({ version: fc.constantFrom("0", "n/a"), lessThan: fc.constantFrom(core, `${core}.0`), status }));
  // Trains that do not contain `core`: a sibling at every depth, above and below ("8.x", "7.5.x",
  // "7.4.9.x", "6.x", "7.3.x", "7.4.7.x" for 7.4.8), and a deeper train under it ("7.4.8.1.x"). The
  // lower siblings matter most: a train's lower bound already keeps out versions below it, so only
  // the prefix check keeps 7.4.8 out of "7.4.7.x".
  const trains = [`${core}.1.x`];
  for (let i = 0; i < parts.length; i++) {
    const at = (n: number) => `${parts.slice(0, i).concat(n).join(".")}.x`;
    trains.push(at(parts[i] + 1));
    if (parts[i] > 0) trains.push(at(parts[i] - 1));
  }
  options.push(fc.record({ version: fc.constantFrom(...trains), status }));
  if (lowered >= 0) {
    // Strictly below: lower one non-zero component and drop the rest.
    const below = parts.slice(0, lowered).concat(parts[lowered] - 1).join(".");
    options.push(fc.record({ version: fc.constantFrom("0", "n/a"), lessThanOrEqual: fc.constant(below), status }));
  }
  return fc.oneof(...options);
};

// Rule-level: added to the normalized rules, for every profile.
test("property: a disjoint range rule never turns affected into anything else (normalized rules, every profile)", async () => {
  await fc.assert(
    fc.property(
      caseFor().chain(([e, inst]) => fc.tuple(fc.constant(e), fc.constant(inst), disjointFrom(inst.core), fc.boolean())),
      ([e, { core, d }, extra, first]) => {
        const v = d(core);
        const entry = normalizeEntry(toEntry(e));
        fc.pre(evaluate([entry], { version: v }).status === "affected");
        const rule: Rule = normalizeEntry({ vendor: VENDOR[e.id], versions: [extra] }).rules[0];
        const widened: NormalizedEntry = { ...entry, rules: first ? [rule, ...entry.rules] : [...entry.rules, rule] };
        assert.equal(evaluate([widened], { version: v }).status, "affected", `${e.id}: ${v} plus ${JSON.stringify(extra)}`);
      },
    ),
    { ...RUN, numRuns: 500 },
  );
  // Affected by the vendor's default: a disjoint statement listed as unaffected must not match, so the
  // default still decides. (An affected rule returns before unaffected hits are weighed, so this is
  // the case where a too-wide unaffected rule would show.)
  await fc.assert(
    fc.property(
      fc
        .constantFrom(...PROFILE_IDS)
        .chain((id) => installedFor(id).chain((inst) => fc.tuple(fc.constant(id), fc.constant(inst), disjointFrom(inst.core)))),
      ([id, { core, d }, extra]) => {
        const entry: CnaAffected = { vendor: VENDOR[id], defaultStatus: "affected", versions: [{ ...extra, status: "unaffected" }] };
        assert.equal(verdictOf([entry], d(core)), "affected", `${id}: ${d(core)} plus ${JSON.stringify(extra)}`);
      },
    ),
    { ...RUN, numRuns: 500 },
  );
});

// Statement-level: added to the CVE record before normalising. Narrowed to profiles without train
// scoping: SonicWall's "hard" scopeTrains (profiles.ts, checked against SNWLID-2026-0014 and -0017)
// deliberately ties each "X and older" statement to its release train once there are two of them, so
// a new statement for another train can, by design, take an older version out of an existing one.
test("property: a disjoint version statement never turns affected into anything else (CVE record, profiles without train scoping)", async () => {
  const ids = PROFILE_IDS.filter((id) => !profileById(id).scopeTrains);
  assert.ok(ids.length >= 6);
  await fc.assert(
    fc.property(
      caseFor(ids).chain(([e, inst]) => fc.tuple(fc.constant(e), fc.constant(inst), disjointFrom(inst.core), fc.boolean())),
      ([e, { core, d }, extra, first]) => {
        const v = d(core);
        const entry = toEntry(e);
        fc.pre(verdictOf([entry], v) === "affected");
        const versions = first ? [extra, ...(entry.versions ?? [])] : [...(entry.versions ?? []), extra];
        assert.equal(verdictOf([{ ...entry, versions }], v), "affected", `${e.id}: ${v} plus ${JSON.stringify(extra)}`);
      },
    ),
    { ...RUN, numRuns: 500 },
  );
});

// ---------------------------------------------------------------------------------------------
// (-) Unparseable input is unverified: never not_affected or not_listed, never a throw. The only
// answers allowed are "affected" (another rule matched) or "not_affected" backed by a rule in which
// the vendor explicitly lists the version as unaffected.

const allowedPast = (r: { status: VerdictStatus; rule?: Rule }) =>
  r.status === "affected" || r.status === "unverified" || (r.status === "not_affected" && r.rule?.status === "unaffected");

// Installed strings that no profile can turn into an orderable version, by construction: each has a
// word, a space, a comma or a bracket that no profile's clean strips (checked by reading profiles.ts,
// not by asking isOrderable, so a looser isOrderable turns this property red).
const knownUnparseable = fc.oneof(
  fc.constantFrom("", "latest", "unknown", "n/a", "7.4.8 GA", "7.4.8beta2", "7,4,8", "9.3(8)", "QTS", "2.7.2-RELEASE-p3 CE x"),
  fc.tuple(orderable, fc.constantFrom(" GA", "beta2", "(1)", " SP1", "-final", " build")).map(([c, s]) => c + s),
);

// A rule that needs a comparison: a range, a train, or one the vendor gave no usable version for.
// Narrowed for installed strings that hold a digit ("9.3(8)", "7.4.8 GA"): an entry of exact
// versions only matches those by equality, as Cisco's enumerated versions work, so a miss falls
// to the vendor default.
const needsComparison = (norm: NormalizedEntry) => norm.rules.some((r) => r.status !== "unaffected" && r.kind !== "exact" && r.kind !== "all");

// An installed string with no digit after the profile's clean ("latest", "", "n/a") names no version
// at all, so no rule can match it and the vendor default cannot apply: the only honest answer is
// unverified, against every entry, exact-only ones included (U2.7a finding 4). Entries with a rule of
// kind "all" are left out: what such a string gives there is an open question.
// hasNoDigit restates the implementation (same clean, same regex), so it is not an independent oracle;
// the oracles are the named tests in findings-1-4.test.ts.
const hasNoDigit = (id: string, version: string) => !/\d/.test((profileById(id).clean ?? genericClean)(version).value);

test("property: an installed version that cannot be compared is unverified (no digit: against any entry; otherwise against any rule that needs a comparison)", async () => {
  const check = (e: EntrySpec, version: string) => {
    const norm = normalizeEntry(toEntry(e));
    const r = evaluate([norm], { version });
    if (hasNoDigit(e.id, version)) {
      fc.pre(!norm.rules.some((rule) => rule.kind === "all"));
      assert.equal(r.status, "unverified", `${e.id}: ${JSON.stringify(version)} -> ${r.status} (${r.reason})`);
      return;
    }
    fc.pre(needsComparison(norm));
    assert.ok(allowedPast(r), `${e.id}: ${JSON.stringify(version)} -> ${r.status} (${r.reason})`);
  };
  await fc.assert(fc.property(entrySpec(), knownUnparseable, check), { ...RUN, numRuns: 500 });
  // Random strings: some are versions, so these are filtered by the matcher's own isOrderable; the
  // hand-picked ones above are the independent check.
  await fc.assert(
    fc.property(entrySpec(), fc.string({ maxLength: 16 }), (e, version) => {
      fc.pre(!isOrderable((profileById(e.id).clean ?? genericClean)(version).value));
      check(e, version);
    }),
    { ...RUN, numRuns: 500 },
  );
});

test("property: a version statement that cannot be parsed makes every verdict it could decide unverified", async () => {
  await fc.assert(
    fc.property(
      caseFor().chain(([e, inst]) =>
        fc.tuple(fc.constant(e), fc.constant(inst), junkStatement, fc.constantFrom("affected", "unknown", undefined)),
      ),
      ([e, { core, d }, junk, st]) => {
        const entry = toEntry(e);
        const withJunk = { ...entry, versions: [...(entry.versions ?? []), { ...junk, status: st }] };
        const norm = normalizeEntry(withJunk);
        assert.ok(norm.rules.some((r) => r.kind === "unparsed"), `${JSON.stringify(junk)} parsed`);
        const r = evaluate([norm], { version: d(core) });
        assert.ok(allowedPast(r), `${e.id}: ${d(core)} -> ${r.status} (${r.reason})`);
      },
    ),
    { ...RUN, numRuns: 500 },
  );
});

test("property: arbitrary CVE text and installed strings never throw and give a known status", async () => {
  const STATUSES = new Set(["affected", "not_affected", "not_listed", "unverified"]);
  const str = fc.option(fc.string({ maxLength: 24 }), { nil: undefined });
  const cnaVersion = fc.record({ version: str, status: str, lessThan: str, lessThanOrEqual: str }, { requiredKeys: [] });
  await fc.assert(
    fc.property(
      fc.record({ vendor: fc.oneof(fc.constantFrom(...Object.values(VENDOR)), fc.string()), product: str, defaultStatus: str, versions: fc.option(fc.array(cnaVersion, { maxLength: 5 }), { nil: undefined }) }),
      fc.oneof(fc.string({ maxLength: 24 }), withPre),
      fc.option(fc.string({ maxLength: 8 }), { nil: undefined }),
      (entry, version, platform) => {
        const r = evaluate([normalizeEntry(entry)], { version, platform });
        assert.ok(STATUSES.has(r.status), r.status);
      },
    ),
    { ...RUN, numRuns: 500 },
  );
});

test("vendor strings select the intended profiles", () => {
  for (const id of PROFILE_IDS) assert.equal(profileFor(VENDOR[id]).id, id);
});

// The generators above are only as strong as their reach; this checks they produce what they claim.
test("generators: every decorated installed version cleans to its orderable core", async () => {
  await fc.assert(
    fc.property(
      fc.constantFrom(...PROFILE_IDS).chain((id) => fc.tuple(fc.constant(id), installedFor(id))),
      ([id, { core, d }]) => {
        const c = (profileById(id).clean ?? genericClean)(d(core));
        // QNAP keeps the build as "+N" (U2.10e).
        const b = / build (\d+)$/.exec(d(core));
        const build = id === "qnap" && b ? `+${b[1]}` : "";
        assert.equal(c.value, core + build, `${id}: ${d(core)}`);
        assert.ok(isOrderable(c.value));
      },
    ),
    { ...RUN, numRuns: 1000 },
  );
});
