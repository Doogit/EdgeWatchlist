// Safe-versions CPU fix: old-versus-new differential check of buildSafeVersionTable, and a bound on its work.
// The baseline is the vendored snapshot in fixtures/sv-matcher (origin/main 95102c2, NORMALIZER_VERSION "9"). The
// CPU fix only cached an exact rule's cause per build, so it moved nothing. The D-21 fix (a probe that a CVE
// mentioning the train leaves not_listed gives no version) moves only the pilot rows SVD-2 names, each from
// clear_from to no_fix, and in SVD-1b's default-unknown tables only from clear_from to no_fix; it also counts in cves
// a CVE that names the train only in an unaffected rule, so a row's cves may rise by as much as its not_listed falls
// (by the exact amount SVD-2 names for the pilot rows). Every other field of every row stays identical, or the same
// error is thrown. No allow-list.
// nv7-diff.test.ts compares evaluate() only and never reaches this builder, hence this check.
//
// Inputs: generated tables (fixed seeds) that repeat exact values across CVEs and reach every status, clear_from
// through check() included; the 402 pilot records per product; and a trimmed real Cisco IOS XE source
// (test/fixtures/cisco-ios-xe-trimmed.json), the shape that hit the 2 s CPU limit. Then hand-built cases for the cache
// key (status, train, vendor, malformed rules) and a call-count bound (no timer).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { profileFor } from "../src/profiles.ts";
import { buildSafeVersionTable as buildNew, MAX_SAFE_VERSION_RULES, overBudgetBuildCount, ruleCauseCallCount } from "../src/safe-versions.ts";
import type { SafeVersionInput, SafeVersionRow } from "../src/safe-versions.ts";
import type { CnaAffected, NormalizedEntry, Rule, Status } from "../src/types.ts";
import { buildSafeVersionTable as buildOld } from "./fixtures/sv-matcher/safe-versions.ts";
import { evaluate as evalOld } from "./fixtures/sv-matcher/evaluate.ts";
import { evaluate as evalNew } from "../src/evaluate.ts";
import { catalogPattern } from "../scripts/catalog-pattern.ts";
import { prng } from "./nv7-diff.ts";
import { compareVersions, startsWithTokens, tokenize } from "../src/compare.ts";

const AS_OF = "2026-12-16";
const COV = { since: "2024-01-01", plus_kev: true };
const FORTI = String.raw`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`; // the catalog's FortiOS pattern
const ASA = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$`; // the catalog's Cisco ASA pattern
const XE = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}[a-zA-Z]{0,2}$`; // IOS XE-like test pattern (the catalog has none)

type Outcome = { rows: SafeVersionRow[] } | { error: string };
const run = (build: (i: SafeVersionInput) => SafeVersionRow[], inp: SafeVersionInput): Outcome => {
  try {
    return { rows: build(inp) };
  } catch (e) {
    return { error: String(e) };
  }
};

// Asserts src gives the baseline's outcome; returns the rows. Short messages first (a long deepEqual diff hides the row).
// `moved` names the trains whose row the D-21 not_listed fix moves from clear_from to no_fix; every one must move
// exactly so, and every other row keeps its status, version and kind. "any-to-no_fix" lets any row make that move
// (and only that one), for generated inputs built to reach it.
// `counts` gives each train's exact cves rise (absent train: none). Without it, a row's cves may rise only up to the
// number of CVEs with an unaffected rule or an empty range ("5.11.0 to before 5.11.0"): the rules the generated
// inputs hold that can name a train without giving a cause there.
function same(
  inp: SafeVersionInput,
  label: string,
  moved: ReadonlySet<string> | "any-to-no_fix" = new Set(),
  counts?: ReadonlyMap<string, number>,
  maxRise?: (train: string) => number,
  onNow?: (rows: SafeVersionRow[]) => void, // src's own rows, so a caller need not build them again
): SafeVersionRow[] {
  const old = run(buildOld, inp);
  const budgetBefore = overBudgetBuildCount();
  const now = run(buildNew, inp);
  if ("rows" in now) onNow?.(now.rows);
  // Over the rule cap, or over the check() work budget (the build reports it), rows take the capped shape.
  if (ruleCount(inp) > MAX_SAFE_VERSION_RULES || overBudgetBuildCount() > budgetBefore) return capped(inp, label, old, now);
  // A range rule whose prefix or softPrefix is not a string threw in the baseline; it now gives unparsed for every
  // train of its CVE, so every row is unparsed (or unmapped / pattern_not_set).
  const badPrefix = inp.cves.some(
    (c) =>
      Array.isArray(c.entries) &&
      c.entries.some((e) => Array.isArray(e?.rules) && e.rules.some((x) => [x?.prefix, x?.softPrefix].some((p) => p !== undefined && typeof p !== "string"))),
  );
  if ("error" in old && !("error" in now) && badPrefix) {
    for (const r of now.rows) assert.deepEqual([r.status, r.lowest_clear], [keepOf(inp), null], `${label}: train ${r.train} (baseline threw)`);
    return [];
  }
  if ("error" in old || "error" in now) {
    assert.deepEqual(now, old, `${label}: thrown error differs`);
    return [];
  }
  assert.equal(now.rows.length, old.rows.length, `${label}: row count`);
  const expected = old.rows.map((r, i) => {
    if (moved === "any-to-no_fix" ? !(r.status === "clear_from" && now.rows[i]?.status === "no_fix") : !moved.has(r.train)) return r;
    assert.equal(r.status, "clear_from", `${label}: train ${r.train} is listed as moved, but the baseline row is ${r.status}`);
    return { ...r, lowest_clear: null, lowest_clear_kind: null, status: "no_fix" as const };
  });
  // D-21 also counts in `cves` a CVE whose only rules in the train give no cause (an unaffected "7.0.2"): a row's
  // cves may only rise, by as much as its not_listed falls. Every other field stays identical.
  const noCause = (r: Rule): boolean => r?.status === "unaffected" || (r?.kind === "range" && r.hiInclusive === false && typeof r.lo === "string" && r.lo === r.hi);
  const withUnaffected = inp.cves.filter((c) => Array.isArray(c.entries) && c.entries.some((e) => Array.isArray(e?.rules) && e.rules.some(noCause))).length;
  for (let i = 0; i < old.rows.length; i++) {
    const at: string = `${label}: row ${i} (train ${old.rows[i].train})`;
    const nowRow: SafeVersionRow = now.rows[i];
    const oldRow: SafeVersionRow = expected[i];
    const { cves, not_listed, ...rest } = nowRow;
    const { cves: oldCves, not_listed: oldNotListed, ...oldRest } = oldRow;
    assert.equal(JSON.stringify(rest), JSON.stringify(oldRest), at);
    if (counts) assert.equal(cves - oldCves, counts.get(old.rows[i].train) ?? 0, `${at}: cves rise`);
    else if (maxRise) {
      const most = maxRise(old.rows[i].train);
      assert.ok(cves >= oldCves && cves - oldCves <= most, `${at}: cves ${oldCves} to ${cves}, ${most} CVEs with a bound in the train`);
    } else
      assert.ok(cves >= oldCves && cves - oldCves <= withUnaffected, `${at}: cves ${oldCves} to ${cves}, ${withUnaffected} CVEs with an unaffected or empty rule`);
    assert.equal(cves + not_listed, oldCves + oldNotListed, `${at}: cves + not_listed`);
  }
  return old.rows;
}

// The rule cap (MAX_SAFE_VERSION_RULES): over it, a row may only move to unparsed with no version (unmapped and
// pattern_not_set stay), with cves every CVE of the input and not_listed 0. Every other field stays identical, and the
// trains are the same. A baseline that threw (a non-string prefix) may now give rows, all of that kind.
// `capMoves` tallies baseline status -> new status over every capped row compared, so a run shows the check reached it.
const capMoves = new Map<string, number>();
const keepOf = (inp: SafeVersionInput): SafeVersionRow["status"] =>
  inp.unmappedCount !== 0 ? "unmapped" : typeof inp.product.versionPattern !== "string" || inp.product.versionPattern === "" ? "pattern_not_set" : "unparsed";
const ruleCount = (inp: SafeVersionInput): number =>
  inp.cves.reduce((n, c) => n + (Array.isArray(c.entries) ? c.entries : [undefined]).reduce((m, e) => m + (Array.isArray(e?.rules) ? e.rules.length : 1), 0), 0);
function capped(inp: SafeVersionInput, label: string, old: Outcome, now: Outcome): SafeVersionRow[] {
  assert.ok(!("error" in now), `${label}: over the cap the build threw ${"error" in now ? now.error : ""}`);
  const keep = keepOf(inp);
  if ("error" in old) {
    for (const r of now.rows) assert.equal(r.status, keep, `${label}: train ${r.train}`);
    capMoves.set(`error -> ${keep}`, (capMoves.get(`error -> ${keep}`) ?? 0) + now.rows.length);
    return [];
  }
  assert.deepEqual(
    now.rows.map((r) => r.train),
    old.rows.map((r) => r.train),
    `${label}: trains`,
  );
  old.rows.forEach((r, i) => {
    const want: SafeVersionRow = { ...r, lowest_clear: null, lowest_clear_kind: null, status: keep, cves: inp.cves.length, not_listed: 0 };
    assert.equal(JSON.stringify(now.rows[i]), JSON.stringify(want), `${label}: capped row ${i} (train ${r.train})`);
    capMoves.set(`${r.status} -> ${keep}`, (capMoves.get(`${r.status} -> ${keep}`) ?? 0) + 1);
  });
  return old.rows;
}

const input = (product: SafeVersionInput["product"], cves: NormalizedEntry[][], over: Partial<SafeVersionInput> = {}): SafeVersionInput => ({
  product,
  cves: cves.map((entries, i) => ({ id: `CVE-2026-${10000 + i}`, entries })),
  unmappedCount: 0,
  asOf: AS_OF,
  coverage: COV,
  ...over,
});
const entry = (vendor: string, rules: Rule[], defaultStatus: Status = "unaffected", platforms?: string[]): NormalizedEntry => ({
  vendor,
  product: "P",
  defaultStatus,
  rules,
  profile: profileFor(vendor).id,
  ...(platforms ? { platforms } : {}),
});
const ex = (value: string, status: Status = "affected"): Rule => ({ kind: "exact", status, value, parser: "generic:exact", raw: { version: value } });
const lt = (lo: string | undefined, hi: string, status: Status = "affected", extra: Partial<Rule> = {}): Rule => ({
  kind: "range",
  status,
  ...(lo !== undefined ? { lo } : {}),
  hi,
  hiInclusive: false,
  parser: "generic:range",
  raw: { version: lo ?? "0", upper: hi },
  ...extra,
});

// ------------------------------------------------------------------ SVD-1 generated differential

interface Gen {
  vendor: string;
  pattern: string;
  majors: number[];
  patch: (r: () => number, train: string) => string;
}
const int = (r: () => number, lo: number, hi: number): number => lo + Math.floor(r() * (hi - lo + 1));
const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)];
const GENS: Gen[] = [
  // FortiOS, with the "7.04.6" spelling: train 7.4 by value, trainKey 7.04.
  {
    vendor: "Fortinet",
    pattern: FORTI,
    majors: [5, 6, 7],
    patch: (r, t) => (r() < 0.05 && /\.\d$/.test(t) ? `${t.replace(".", ".0")}.${int(r, 0, 20)}` : `${t}.${int(r, 0, 20)}`),
  },
  // Cisco IOS XE spellings: "17.9.4a", "3.10.8S", "16.12.10".
  { vendor: "Cisco", pattern: XE, majors: [3, 16, 17], patch: (r, t) => `${t}.${int(r, 1, 12)}${pick(r, ["", "", "", "a", "b", "s", "S", "aS"])}` },
  // Cisco ASA: "9.18.4", "9.18.4.5".
  { vendor: "Cisco", pattern: ASA, majors: [8, 9, 10], patch: (r, t) => `${t}.${int(r, 0, 9)}${r() < 0.4 ? `.${int(r, 1, 60)}` : ""}` },
];
// Real unread exact shapes (U2.10f): a list in one value, a trailing dot, a spaced note.
const UNREAD = (t: string) => [`${t}.3, ${t}.4`, `${t}.4.`, `${t}.0 (LD)`];
const STATUS_MIX: Status[] = ["affected", "affected", "affected", "affected", "unknown", "unaffected"];

// unknownDefault: every table is clean and about half its entries have default unknown, so a probe above a fix can
// be not_listed (the D-21 move). False draws the same numbers as before, so SVD-1's inputs do not change.
function genInput(r: () => number, unknownDefault = false): SafeVersionInput {
  const g = pick(r, GENS);
  const nTrains = int(r, 5, 60);
  const trains = new Set<string>();
  while (trains.size < nTrains) trains.add(`${pick(r, g.majors)}.${int(r, 0, 25)}`);
  const tl = [...trains];
  const pool = Array.from({ length: int(r, 20, 200) }, () => g.patch(r, pick(r, tl)));
  // A "clean" table has range-only CVEs with an unaffected default, so trains reach check() and clear_from.
  const clean = r() < 0.35 || unknownDefault;
  const cves: NormalizedEntry[][] = [];
  for (let c = int(r, 2, 25); c > 0; c--) {
    const entries: NormalizedEntry[] = [];
    for (let k = r() < 0.2 ? 2 : 1; k > 0; k--) {
      const rules: Rule[] = [];
      const ranges = clean || r() < 0.4 ? int(r, 1, 3) : 0;
      for (let i = 0; i < ranges; i++) {
        const t = pick(r, tl);
        const hi = g.patch(r, t);
        const shape = r();
        if (clean || shape < 0.6) rules.push(lt(`${t}.0`, hi, clean ? "affected" : pick(r, STATUS_MIX)));
        else if (shape < 0.75) rules.push(lt(undefined, hi, "affected", { softPrefix: t }));
        else if (shape < 0.85) rules.push(lt(undefined, hi, "affected", { prefix: t }));
        else rules.push({ kind: "range", status: "affected", lo: t, prefix: t, parser: "generic:train", raw: { version: `${t}.x` } });
      }
      if (!clean) {
        // Lists repeat the same pool values across CVEs, as Cisco's per-release lists do.
        for (let i = ranges === 0 ? int(r, 1, 40) : int(r, 0, 10); i > 0; i--) rules.push(ex(pick(r, pool), pick(r, STATUS_MIX)));
        if (r() < 0.08) rules.push(ex(pick(r, UNREAD(pick(r, tl))), pick(r, STATUS_MIX)));
        if (r() < 0.03) rules.push({ kind: "all", status: "unknown", parser: "d26:exact-only", raw: {} });
        if (r() < 0.04) rules.push(pick(r, MALFORMED)(pick(r, pool)));
      }
      if (rules.length === 0) rules.push(ex(pick(r, pool)));
      const def: Status = clean ? (unknownDefault && r() < 0.5 ? "unknown" : "unaffected") : pick(r, ["unaffected", "unaffected", "unknown", "affected"] as const);
      entries.push(entry(g.vendor, rules, def, r() < 0.1 ? ["ASR 1000"] : undefined));
    }
    cves.push(entries);
  }
  const known = r() < 0.2 ? [`${pick(r, g.majors)}.${int(r, 26, 30)}`] : undefined;
  return input({ id: "gen", vendor: g.vendor, versionPattern: r() < 0.9 ? g.pattern : null }, cves, {
    unmappedCount: r() < 0.9 ? 0 : 3,
    ...(known ? { knownTrains: known } : {}),
  });
}

// Malformed exact rules: each must give unparsed, never a cached cause of a well-formed rule with the same value.
const MALFORMED: ((v: string) => Rule)[] = [
  (v) => ({ kind: "exact", status: "affected", value: Number.parseFloat(v), parser: "generic:exact", raw: { version: v } }) as unknown as Rule,
  (v) => ({ kind: "exact", status: ["affected"], value: v, parser: "generic:exact", raw: { version: v } }) as unknown as Rule,
  (v) => ({ kind: "exact", status: "Affected", value: v, parser: "generic:exact", raw: { version: v } }) as unknown as Rule,
  (v) => ({ kind: "exact", value: v, parser: "generic:exact", raw: { version: v } }) as unknown as Rule,
  () => null as unknown as Rule,
  (v) => v as unknown as Rule,
];

const SEEDS = Array.from({ length: 8 }, (_, i) => 20261216 + i);
const INPUTS_PER_SEED = 12;

test(`(+) SVD-1: generated tables (${SEEDS.length} seeds x ${INPUTS_PER_SEED}) give rows identical to the baseline's, and reach clear_from and enumerated_only`, () => {
  const seen = new Map<string, number>();
  for (const seed of SEEDS) {
    const r = prng(seed);
    for (let i = 0; i < INPUTS_PER_SEED; i++) {
      for (const row of same(genInput(r), `seed ${seed} input ${i}`)) seen.set(row.status, (seen.get(row.status) ?? 0) + 1);
    }
  }
  // The pairs must reach the cached path (enumerated_only, unparsed from exacts) and check() (clear_from, no_fix).
  for (const s of ["clear_from", "enumerated_only", "unparsed", "no_fix", "unmapped", "pattern_not_set", "no_data_in_window"]) {
    assert.ok((seen.get(s) ?? 0) > 0, `no generated row is ${s}: ${JSON.stringify([...seen])}`);
  }
});

// VP-5: a qualified unaffected rule at an affected range's fix ("QTS" on a FortiOS or Cisco value, built directly as a
// rule). With no qualifier stated, src/ drops it (the 1894 change in evaluate: another platform's statement clears only
// its own platform) where the baseline cleared through it; under default unaffected both give not_affected there, so
// rows stay identical with no allowed move. Only clean entries with default unaffected and no platforms get one, and
// a separate PRNG draws the additions, so the genInput draws are the same as SVD-1's.
test("(+) SVD-Q: generated clean tables with qualified unaffected rules give rows identical to the baseline's, and reach the 1894 drop", () => {
  let reached = 0;
  let tables = 0;
  for (const seed of SEEDS) {
    const r = prng(seed);
    const add = prng(seed + 500);
    for (let i = 0; i < INPUTS_PER_SEED; i++) {
      const inp = genInput(r);
      let changed = false;
      for (const c of inp.cves) {
        for (const e of c.entries) {
          if (e.defaultStatus !== "unaffected" || e.platforms || !e.rules.every((x) => x.kind === "range" && x.status === "affected" && x.hiInclusive === false && typeof x.lo === "string")) continue;
          const fix = pick(add, e.rules).hi as string;
          const q: Rule = { ...ex(fix, "unaffected"), qualifier: pick(add, ["QTS", "CE"]) };
          e.rules.push(q);
          // Reached: the baseline clears the fix through q, src/ does not (it drops q and falls to the default).
          const installed = { version: fix, versionPattern: "^.+$" };
          const [o, n] = [evalOld([e], installed), evalNew([e], installed)];
          if (o.rule === q && n.rule !== q && o.status === "not_affected" && n.status === "not_affected") reached++;
          changed = true;
        }
      }
      if (!changed) continue;
      tables++;
      same(inp, `SVD-Q seed ${seed} input ${i}`);
    }
  }
  assert.ok(tables > 20, `only ${tables} generated tables hold a qualified unaffected rule`);
  assert.ok(reached > 100, `only ${reached} qualified unaffected rules reach the 1894 drop`);
});

// The other half of the 1894 drop: on a default-unknown entry the baseline clears the fix through the qualified rule
// and src/ gives not_listed. The rows that move from clear_from to no_fix are SVD-1b's D-21 moves; the added rules
// themselves leave a row's status and version in src/ as they were, or move it to unparsed with no version (mostly
// because the added qualifiers take the product over the work budget).
test("(+) SVD-Q2: qualified unaffected rules on default-unknown entries only keep a row or move it to unparsed, and reach the 1894 drop", () => {
  let reached = 0;
  let kept = 0;
  for (const seed of SEEDS) {
    const r = prng(seed + 100);
    const add = prng(seed + 600);
    for (let i = 0; i < INPUTS_PER_SEED; i++) {
      const inp = genInput(r, true);
      const without = buildNew(inp);
      for (const e of inp.cves.flatMap((c) => c.entries)) {
        if (e.defaultStatus !== "unknown" || e.platforms || !e.rules.every((x) => x.kind === "range" && x.status === "affected" && x.hiInclusive === false && typeof x.lo === "string")) continue;
        const fix = pick(add, e.rules).hi as string;
        const q: Rule = { ...ex(fix, "unaffected"), qualifier: pick(add, ["QTS", "CE"]) };
        e.rules.push(q);
        const installed = { version: fix, versionPattern: "^.+$" };
        const [o, n] = [evalOld([e], installed), evalNew([e], installed)];
        if (o.rule === q && o.status === "not_affected" && n.status === "not_listed") reached++;
      }
      let rows: SafeVersionRow[] = [];
      same(inp, `SVD-Q2 seed ${seed} input ${i}`, "any-to-no_fix", undefined, undefined, (now) => {
        rows = now;
      });
      assert.equal(rows.length, without.length, `SVD-Q2 seed ${seed} input ${i}: row count`);
      for (const [k, x] of rows.entries()) {
        const w = without[k];
        const want = x.status === "unparsed" ? [w.train, "unparsed", null, null] : [w.train, w.status, w.lowest_clear, w.lowest_clear_kind];
        assert.deepEqual([x.train, x.status, x.lowest_clear, x.lowest_clear_kind], want, `SVD-Q2 seed ${seed} input ${i}: train ${x.train}`);
        if (x.status === "clear_from") kept++;
      }
    }
  }
  assert.ok(reached > 50, `only ${reached} qualified unaffected rules reach the 1894 drop`);
  assert.ok(kept > 40, `only ${kept} rows keep their safe version`);
});

test("(+) SVD-1b: generated clean tables with default-unknown entries move rows only from clear_from to no_fix, and some do", () => {
  let moves = 0;
  for (const seed of SEEDS) {
    const r = prng(seed + 100);
    for (let i = 0; i < INPUTS_PER_SEED; i++) {
      const inp = genInput(r, true);
      const old = same(inp, `seed ${seed + 100} input ${i}`, "any-to-no_fix");
      const now = run(buildNew, inp);
      if ("rows" in now) moves += old.filter((o, k) => o.status === "clear_from" && now.rows[k].status === "no_fix").length;
    }
  }
  assert.ok(moves > 0, "no generated row moves from clear_from to no_fix");
});

// Train-scoped statements ("X and older", D-24 hard mode): a rule that does not own train t gives no cause there when
// another stated train of its entry holds t, else unparsed. Entries hold many of them: duplicate prefixes, 1-, 2- and
// 3-part prefixes (3-part ones never hold a train), several stated trains holding one train, and rarely a malformed
// non-string prefix. Plain ranges let some rows reach check().
function genScoped(r: () => number): SafeVersionInput {
  const trains = new Set<string>();
  for (let n = int(r, 3, 10); trains.size < n; ) trains.add(`${int(r, 5, 8)}.${int(r, 0, 4)}`);
  const tl = [...trains];
  const cves: NormalizedEntry[][] = [];
  for (let c = int(r, 1, 4); c > 0; c--) {
    const entries: NormalizedEntry[] = [];
    for (let k = r() < 0.3 ? 2 : 1; k > 0; k--) {
      const rules: Rule[] = [];
      const prefixes: unknown[] = [];
      for (let i = int(r, 5, 40); i > 0; i--) {
        const t = pick(r, tl);
        const hi = `${t}.${int(r, 0, 9)}`;
        const shape = r();
        if (shape < 0.15) {
          rules.push(lt(`${t}.0`, hi));
          continue;
        }
        const prefix: unknown =
          shape < 0.4 ? t : shape < 0.6 ? t.split(".")[0] : shape < 0.7 ? `${t}.${int(r, 0, 3)}` : shape < 0.78 ? "9" : shape < 0.98 && prefixes.length > 0 ? pick(r, prefixes) : r() < 0.5 ? 7 : t;
        prefixes.push(prefix);
        rules.push({ ...lt(undefined, hi, r() < 0.9 ? "affected" : "unknown"), hiInclusive: r() < 0.5, prefix } as Rule);
      }
      entries.push(entry("Fortinet", rules, r() < 0.8 ? "unaffected" : "unknown"));
    }
    cves.push(entries);
  }
  return input({ id: "gen-scoped", vendor: "Fortinet", versionPattern: FORTI }, cves);
}

// The baseline predates D-21, so this check allows clear_from -> no_fix and a capped cves rise: it cannot see a wrong
// move inside that tolerance. Exact row identity with the source before this change was checked by a separate fuzz
// of both builds (60,000 inputs, 0 differences), quoted in the PR.
test("(+) SVD-S: generated tables of many train-scoped statements give rows identical to the baseline's, with rows where another stated train holds the train", (t) => {
  // A row is reached when a train-scoped rule overlaps its train without owning it. A reached row that is not
  // unparsed shows another stated train held it. A reached unparsed row may be unparsed for other reasons too.
  const reached = { unparsed: 0, other: 0 };
  for (const seed of SEEDS) {
    const r = prng(seed + 300);
    for (let i = 0; i < INPUTS_PER_SEED; i++) {
      const inp = genScoped(r);
      // D-21 (after the baseline) also counts a CVE that names the train in any bound, such as a rule of another
      // stated train whose bound falls in it and so gives no cause there: a row's cves may rise by at most those.
      const inTrain = (train: string, b: unknown): boolean => {
        const [maj, min] = train.split(".").map(Number);
        return typeof b === "string" && compareVersions(b, train) >= 0 && compareVersions(b, `${maj}.${min + 1}`) < 0;
      };
      const bounded = (train: string): number =>
        inp.cves.filter((c) => c.entries.some((e) => e.rules.some((x) => [x.lo, x.hi, x.prefix].some((b) => inTrain(train, b))))).length;
      const rows = same(inp, `seed ${seed + 300} input ${i}`, "any-to-no_fix", undefined, bounded);
      const rules = inp.cves.flatMap((c) => c.entries.flatMap((e) => e.rules));
      for (const row of rows) {
        const reaches = rules.some((x) => {
          if (typeof x.prefix !== "string" || x.lo !== undefined || typeof x.hi !== "string") return false;
          if (tokenize(x.prefix).length <= 2 && startsWithTokens(row.train, x.prefix)) return false;
          const c = compareVersions(x.hi, row.train);
          return x.hiInclusive ? c >= 0 : c > 0;
        });
        if (reaches) reached[row.status === "unparsed" ? "unparsed" : "other"]++;
      }
    }
  }
  t.diagnostic(`rows reached by a rule of another train: ${JSON.stringify(reached)}`);
  assert.ok(reached.unparsed > 0 && reached.other > 0, `rows reached by a rule of another train: ${JSON.stringify(reached)}`);
});

// ------------------------------------------------------------------ SVD-2 real data

interface PilotCve {
  id: string;
  affected: CnaAffected[];
}

test("(+) SVD-2: the 402 pilot records, per product with its catalog pattern, give rows identical to the baseline's, except the listed D-21 moves", () => {
  const pilot: PilotCve[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));
  assert.equal(pilot.length, 402);
  const byProduct = new Map<string, { vendor: string; product: string; cves: NormalizedEntry[][] }>();
  for (const c of pilot) {
    const mine = new Map<string, NormalizedEntry[]>();
    for (const a of c.affected) {
      const e = normalizeEntry(a);
      const k = `${a.vendor}\0${a.product}`;
      mine.set(k, [...(mine.get(k) ?? []), e]);
    }
    for (const [k, es] of mine) {
      const [vendor, product] = k.split("\0");
      const p = byProduct.get(k) ?? { vendor, product, cves: [] };
      p.cves.push(es);
      byProduct.set(k, p);
    }
  }
  // D-21 (not_listed is not safe): the only rows the fix moves, clear_from to no_fix. Each train's CVEs all mention
  // it and all have default unknown, so the versions above the given one are not listed.
  const MOVED = new Map<string, string[]>([
    ["SonicWall / SonicOS", ["7.3", "8.2"]],
    ["SonicWall / SMA1000", ["12.4", "12.5"]],
    ["SonicWall / Global Management System (GMS)", ["9.5"]],
    ["SonicWall / Network Security Manager (NSM)", ["4.3"]],
  ]);
  // D-21 also counts a CVE that names a train only in an unaffected rule: the only pilot rows whose cves rise, and
  // by how much (not_listed falls as much). Any other count move fails.
  const COUNTED = new Map<string, Map<string, number>>([
    [
      "WatchGuard / Fireware OS",
      new Map([
        ["11.10", 1],
        ["11.12", 1],
        ["12.12", 1],
        ["2026.4", 17],
      ]),
    ],
    ["WatchGuard / Mobile VPN with SSL Client", new Map([["2026.4", 1]])],
    ["WatchGuard / AuthPoint Authentication Gateway", new Map([["7.6", 4]])],
    ["Ubiquiti Inc / WiFiman Desktop", new Map([["1.3", 2]])],
    ["Ubiquiti Inc / WiFiman Desktop for macOS", new Map([["1.3", 1]])],
  ]);
  let rows = 0;
  let clear = 0;
  for (const p of byProduct.values()) {
    const product = { id: p.product, vendor: p.vendor, versionPattern: catalogPattern(p.vendor, p.product) };
    const label = `${p.vendor} / ${p.product}`;
    for (const r of same(input(product, p.cves), label, new Set(MOVED.get(label)), COUNTED.get(label) ?? new Map())) {
      rows++;
      if (r.status === "clear_from") clear++;
    }
  }
  assert.ok(rows > 100, `only ${rows} rows`);
  assert.ok(clear > 0, "no pilot row reaches clear_from");
});

interface Trimmed {
  product: { slug: string; vendor: string; version_pattern: string | null };
  trains: string[];
  cves: { id: string; entries: { default_status: Status; platforms: string[] | null; rules: Rule[] }[] }[];
}

test("(+) SVD-2: a trimmed real Cisco IOS XE source gives rows identical to the baseline's: as published, with no unmapped strings, and with a pattern", () => {
  const src: Trimmed = JSON.parse(readFileSync(new URL("./fixtures/cisco-ios-xe-trimmed.json", import.meta.url), "utf8"));
  assert.equal(src.cves.length, 20);
  // As the worker's toNormalized builds them (vendor_raw "Cisco").
  const cves = src.cves.map((c) =>
    c.entries.map((e): NormalizedEntry => ({
      vendor: "Cisco",
      product: "Cisco IOS XE Software",
      defaultStatus: e.default_status,
      rules: e.rules,
      profile: profileFor("Cisco").id,
      ...(e.platforms?.length ? { platforms: e.platforms } : {}),
    })),
  );
  const exacts = cves.flat().flatMap((e) => e.rules).filter((r) => r.kind === "exact").length;
  assert.ok(exacts > 3000, `only ${exacts} exact rules`);
  const product = { id: src.product.slug, vendor: src.product.vendor, versionPattern: src.product.version_pattern };
  // The worker drops the catalog's "*" row from knownTrains (publish.ts, publish_safe_versions); the database's
  // known_trains is not kept in the fixture. unmappedCount 9 is an arbitrary nonzero value (not recorded in the fixture).
  const knownTrains = src.trains.filter((t) => t !== "*");
  const published = same(input(product, cves, { unmappedCount: 9, knownTrains }), "unmapped 9, no pattern");
  assert.ok(published.length > 20, `only ${published.length} trains`);
  same(input(product, cves, { knownTrains }), "unmapped 0");
  same(input({ ...product, versionPattern: XE }, cves, { knownTrains }), "unmapped 0, pattern");
  // The unspecified and unparsed rules of a few old CVEs make every train unparsed; without them the exact
  // listings decide each train, so the cached causes show in the rows.
  const listsOnly = cves.filter((es) => es.every((e) => e.rules.every((r) => r.kind === "exact")));
  assert.ok(listsOnly.length >= 15, `${listsOnly.length} list-only CVEs`);
  const lists = same(input({ ...product, versionPattern: XE }, listsOnly, { knownTrains }), "list-only CVEs, unmapped 0, pattern");
  assert.ok(lists.some((r) => r.status === "enumerated_only"), "the list-only build reaches enumerated_only");
});

// ------------------------------------------------------------------ cache key and reset

const FORTIOS = { id: "fortios", vendor: "Fortinet", versionPattern: FORTI };

test("(+) SV-memo-status: one value affected in one CVE and unknown in another makes the train unparsed, in either order", () => {
  const XE_P = { id: "ios-xe", vendor: "Cisco", versionPattern: XE };
  const a = [entry("Cisco", [ex("16.9.1", "affected"), ex("16.9.2", "affected")])];
  const b = [entry("Cisco", [ex("16.9.1", "unknown")])];
  for (const [label, cves] of [
    ["affected first", [a, b]],
    ["unknown first", [b, a]],
  ] as const) {
    const rows = same(input(XE_P, [...cves]), label);
    const row = rows.find((x) => x.train === "16.9");
    assert.equal(row?.status, "unparsed", `${label}: 16.9`);
    assert.equal(row?.cves, 2, `${label}: cves`);
  }
  // Only the affected listing: enumerated_only (the key holds the status, not only the value).
  assert.equal(same(input(XE_P, [a]), "affected only").find((x) => x.train === "16.9")?.status, "enumerated_only");
});

test("(+) SV-memo-reset: building one product, then another vendor's with the same values, then the first again gives each its own rows", () => {
  // QNAP reads '_' as unread; Fortinet's profile does not. Same exact values, different causes per vendor.
  const QTS = String.raw`^\d{1,2}\.\d{1,2}\.\d{1,2}\.\d{1,4}$`;
  const fix = (vendor: string) => entry(vendor, [lt("5.2.0.0", "5.2.0.2737")]);
  const listed = (vendor: string) => entry(vendor, [ex("5.2.0.2737_20240101", "unaffected"), ex("5.2.0.100", "affected")]);
  const qnap = input({ id: "qts", vendor: "QNAP Systems Inc.", versionPattern: QTS }, [[fix("QNAP Systems Inc.")], [listed("QNAP Systems Inc.")]]);
  const forti = input({ id: "other", vendor: "Fortinet", versionPattern: QTS }, [[fix("Fortinet")], [listed("Fortinet")]]);
  const first = same(qnap, "qnap first");
  const fresh = buildOld(forti);
  assert.deepEqual(same(forti, "fortinet after qnap"), fresh);
  assert.deepEqual(same(qnap, "qnap again"), first);
  // The two vendors really differ here, so a cache kept across builds would show.
  assert.notDeepEqual(
    first.map((r) => r.status),
    fresh.map((r) => r.status),
    "the vendors give different rows",
  );
  // And within one vendor: a value seen in an earlier build does not carry its train's cause into the next.
  const a = input(FORTIOS, [[entry("Fortinet", [ex("7.4.1")])]]);
  const b = input(FORTIOS, [[entry("Fortinet", [lt("7.4.0", "7.4.5")])], [entry("Fortinet", [ex("7.4.1", "unaffected")])]]);
  same(a, "a");
  assert.equal(same(b, "b after a").find((x) => x.train === "7.4")?.status, "clear_from");
});

// ------------------------------------------------------------------ negative

test("(-) malformed exact rules give unparsed, never the cached cause of a well-formed rule with the same value", () => {
  const good = [entry("Fortinet", [lt("7.4.0", "7.4.5")])];
  const sameValue = [entry("Fortinet", [ex("7.4.2", "unaffected")])];
  const base = same(input(FORTIOS, [good, sameValue]), "well-formed");
  assert.equal(base.find((x) => x.train === "7.4")?.status, "clear_from", "without a malformed rule the train is clear");
  for (const [i, bad] of MALFORMED.entries()) {
    // The malformed rule comes after a well-formed one with the same value, so a value-keyed cache would hit.
    const rows = same(input(FORTIOS, [good, sameValue, [entry("Fortinet", [ex("7.4.3"), bad("7.4.2")])]]), `malformed ${i}`);
    const row = rows.find((x) => x.train === "7.4");
    assert.equal(row?.status, "unparsed", `malformed ${i}: 7.4 status`);
    assert.equal(row?.lowest_clear, null, `malformed ${i}: lowest_clear`);
  }
});

test("(-) a range and an exact with the same bound string in one CVE: the range is read as a range; rows equal the baseline's", () => {
  for (const status of ["affected", "unknown", "unaffected"] as const) {
    const rows = same(
      input(FORTIOS, [[entry("Fortinet", [lt("7.4.0", "7.4.5"), ex("7.4.5", status), ex("7.4.0", status)])], [entry("Fortinet", [lt("7.2.0", "7.2.9")])]]),
      `exact ${status}`,
    );
    assert.equal(rows.find((x) => x.train === "7.2")?.status, "clear_from", `${status}: 7.2`);
    // An affected or unknown listing in the train never leaves it clear.
    if (status !== "unaffected") assert.notEqual(rows.find((x) => x.train === "7.4")?.status, "clear_from", `${status}: 7.4`);
  }
});

// ------------------------------------------------------------------ work bound (no timer)

// At the rule cap (300 rules; over it no rule is examined per train, see safe-versions-cap.test.ts). The cap limits
// this input to 300 rules, so the bound (trains x distinct) sits about 3x below trains x rules, not 40x as before the
// cap: a partial regression to per-rule work could pass. Accepted; the second-build check below still holds.
test("(+) SV-work: 30 trains x 300 exact rules over 30 values runs the per-rule check per distinct value and train, not per rule", () => {
  const r = prng(4242);
  const trains = Array.from({ length: 30 }, (_, i) => `${16 + Math.floor(i / 20)}.${i % 20}`);
  const values = trains.map((t) => `${t}.1${pick(r, ["", "a", "s"])}`);
  const cves = Array.from({ length: 6 }, () => [entry("Cisco", Array.from({ length: 50 }, () => ex(pick(r, values), pick(r, STATUS_MIX))), "unknown")]);
  assert.equal(cves.flat().reduce((n, e) => n + e.rules.length, 0), MAX_SAFE_VERSION_RULES);
  const inp = input({ id: "ios-xe", vendor: "Cisco", versionPattern: null }, cves, { unmappedCount: 9 });
  const distinct = new Set(cves.flat().flatMap((e) => e.rules.map((x) => `${x.status}\0${x.value}`))).size;
  const before = ruleCauseCallCount();
  const rows = buildNew(inp);
  const calls = ruleCauseCallCount() - before;
  assert.equal(rows.length, 30);
  // The counter bounds only ruleCause calls. It does not see work done before the cache lookup (a key or unread()
  // computed ahead of the lookup would not show), nor the per-entry `stated` scan, which is still trains x rules.
  const bound = rows.length * distinct;
  assert.ok(calls <= bound, `ruleCause ran ${calls} times; bound trains x distinct (status, value) = ${bound}; trains x rules = ${rows.length * 300}`);
  // The cache lives for one build: a second build of the same input does the same work, and gives the same rows.
  const again = ruleCauseCallCount();
  assert.deepEqual(buildNew(inp), rows);
  assert.equal(ruleCauseCallCount() - again, calls, "a second build does the same work (nothing kept across builds)");
});

// The tests above add the over-cap inputs they compared to `capMoves`. This test also compares its own over-cap input
// (fixes in trains 7.2 and 7.0, which the baseline gives clear_from, and padding exacts it gives enumerated_only), so
// it passes when run alone, and shows the clear_from -> unparsed move the cap exists to cause.
test("(+) SVD-cap: the differential reached inputs over the rule cap, and their rows moved only to unparsed, unmapped or pattern_not_set", (t) => {
  const pad = Array.from({ length: MAX_SAFE_VERSION_RULES }, (_, i) => ex(`6.${Math.floor(i / 90)}.${i % 90}`));
  const rows = same(input(FORTIOS, [[entry("Fortinet", [lt("7.2.0", "7.2.5")])], [entry("Fortinet", [lt("7.0.0", "7.0.9", "affected", { hiInclusive: true })])], [entry("Fortinet", pad)]]), "SVD-cap own input");
  assert.equal(rows.find((r) => r.train === "7.2")?.status, "clear_from", "baseline 7.2");
  t.diagnostic(`capped rows, baseline -> now: ${JSON.stringify(Object.fromEntries(capMoves))}`);
  assert.ok((capMoves.get("clear_from -> unparsed") ?? 0) > 0, JSON.stringify(Object.fromEntries(capMoves)));
  assert.ok(capMoves.size > 1, JSON.stringify(Object.fromEntries(capMoves)));
  for (const k of capMoves.keys()) assert.match(k, / -> (unparsed|unmapped|pattern_not_set)$/);
});
