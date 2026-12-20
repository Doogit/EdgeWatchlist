// U2.16 step 2 desc-check, record layer (red first): one cvelistV5 record against one published CVE. Build spec: the
// U2.16 step 2 plan ("Product mapping", "Comparison", "Acks", "Bounds", "Decided by panel 2"); rebuild panel 2026-12-18
// (builders; record reader option B; ack key from the CNA container). Logic tests use builders; volume inputs are
// generated here. Real records (fixtures/desc-check, README) are checked against the 2026-12-15 scan's NVD-checked
// table: their expected points are copied from it, never from a run of the code under test.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { LIMITS } from "../../supabase/functions/ingest-cves/parse.ts";
import { AFFECTED_MAX_CHARS, DESC_MAX_CHARS } from "../desc-check-compare.ts";
import { type CatalogVendor, type DescAck, evaluateRecord, findNames, type PairResult, type PublishedCve } from "../desc-check-eval.ts";

// ---------- builders: valid defaults, each test sets only the fields it uses ----------
type Obj = Record<string, unknown>;
const ID = "CVE-2024-0001";
const DATE = "2024-05-01T10:00:00.000Z";
const ver = (version: string, o: Obj = {}): Obj => ({ version, status: "affected", ...o });
const item = (product: string, versions: unknown[] = [ver("7.2.0", { lessThanOrEqual: "7.2.8" })], o: Obj = {}): Obj => ({ product, versions, ...o });
function cnaRecord(o: { id?: string; date?: unknown; desc?: string; affected?: unknown[]; state?: string; cna?: Obj; top?: Obj } = {}): Obj {
  const cna: Obj = {
    providerMetadata: { dateUpdated: o.date === undefined ? DATE : o.date },
    descriptions: [{ lang: "en", value: o.desc ?? "Fortinet FortiOS version 7.2.0 through 7.2.8 allows a remote attacker in." }],
    affected: o.affected ?? [item("FortiOS")],
    ...o.cna,
  };
  return { cveMetadata: { cveId: o.id ?? ID, state: o.state ?? "PUBLISHED" }, containers: { cna }, ...o.top };
}
const cna = (o: Parameters<typeof cnaRecord>[0] = {}): string => JSON.stringify(cnaRecord(o));
const product = (slug: string, alias: string, pattern: string | null = "^\\d+\\.\\d+\\.\\d+$") => ({
  slug,
  version_pattern: pattern,
  aliases: [{ source: "cna", vendor: "Fortinet", product: alias }],
});
function catalog(o: { products?: CatalogVendor["products"]; overrides?: Array<{ cve_id: string; products: string[] }> } = {}): CatalogVendor {
  const products = o.products ?? [product("fortios", "FortiOS"), product("fortiproxy", "FortiProxy"), product("fortiweb", "FortiWeb", null)];
  return { vendor: { slug: "fortinet" }, products, unverified_overrides: o.overrides ?? [] };
}
function published(o: { id?: string; products?: string[]; updated_at?: string | null } = {}): PublishedCve {
  const entries = (o.products ?? ["fortios"]).map((p) => ({ product: p, rules: [] }));
  return { id: o.id ?? ID, state: "published", updated_at: o.updated_at === undefined ? "2024-06-01T00:00:00Z" : o.updated_at, entries };
}
type RunOpts = { catalog?: CatalogVendor; published?: PublishedCve; acks?: DescAck[]; vendor?: string };
const run = (text: string | null, o: RunOpts = {}): PairResult[] =>
  evaluateRecord({ vendor: o.vendor ?? "fortinet", text, catalog: o.catalog ?? catalog(), published: o.published ?? published(), acks: o.acks ?? [] });
const pairOf = (rs: PairResult[], p: string): PairResult => {
  const r = rs.find((x) => x.product === p);
  assert.ok(r, `no result for ${p}`);
  return r;
};
const one = (text: string | null, o: RunOpts = {}): PairResult => pairOf(run(text, o), "fortios");
const outcome = (r: PairResult) => [r.result, r.reason ?? null, r.points];
const narrow = [item("FortiOS", [ver("7.2.0", { lessThanOrEqual: "7.2.4" })])]; // the description's 7.2.8 is not covered
const ack = (o: Partial<DescAck> = {}): DescAck => ({ cve: ID, product: "fortios", reason: "description typo", cna_date: DATE, note: "n", ...o });
function timed<T>(f: () => T): [T, number] {
  const t0 = performance.now();
  const r = f();
  return [r, performance.now() - t0];
}

// ---------- results ----------
test("(+) a description the data covers is clean; one the data misses flags its points, with the record and published dates", () => {
  assert.deepEqual(outcome(one(cna())), ["clean", null, []]);
  const r = one(cna({ affected: narrow }));
  assert.deepEqual(outcome(r), ["flag", null, ["7.2.8"]]);
  assert.deepEqual([r.cve, r.vendor, r.cnaDate, r.publishedUpdatedAt, r.truncated], [ID, "fortinet", DATE, "2024-06-01T00:00:00Z", false]);
});

test("(+) one result per patterned published product: two entries with one product give one, an unpatterned product none", () => {
  const pub = published({ products: ["fortios", "fortios", "fortiweb"] });
  assert.deepEqual(run(cna(), { published: pub }).map((r) => r.product), ["fortios"]);
});

test("(+) an override row gives `override` even when the pair would flag, and keeps the points", () => {
  const cat = catalog({ overrides: [{ cve_id: ID, products: ["fortios"] }] });
  assert.deepEqual(outcome(one(cna({ affected: narrow }), { catalog: cat })), ["override", null, ["7.2.8"]]);
});

// ---------- mapping (C7) ----------
test("(+) mapping trims and lower-cases the CNA product string, as hosted alias resolution does", () => {
  assert.deepEqual(outcome(one(cna({ affected: [item("  fortiOS ", narrow[0].versions as unknown[])] }))), ["flag", null, ["7.2.8"]]);
});

test("(-) mapping: a published product no CNA item maps to is not_covered: mapping, never clean", () => {
  const pub = published({ products: ["fortios", "fortiproxy"] });
  assert.deepEqual(outcome(pairOf(run(cna(), { published: pub }), "fortiproxy")), ["not_covered", "mapping", []]);
  // A CNA item that maps to a slug with no published entry is never used, and adds no result.
  const rs = run(cna({ affected: [item("FortiProxy")] }));
  assert.deepEqual(rs.map(outcome), [["not_covered", "mapping", []]]);
  // An alias of another source does not map.
  const cat = catalog({ products: [{ slug: "fortios", version_pattern: "x", aliases: [{ source: "nvd", product: "FortiOS" }] }] });
  assert.deepEqual(outcome(one(cna(), { catalog: cat })), ["not_covered", "mapping", []]);
});

test("(-) never clean: no version in the description, all-unparsed data, a cut description with no point", () => {
  assert.deepEqual(outcome(one(cna({ desc: "A flaw in FortiOS allows a remote attacker in." }))), ["not_covered", "no_version_in_description", []]);
  const unparsed = [item("FortiOS", [ver("7.2.0", { lessThan: "7.2.*-beta" }), { version: { toString: 1 }, status: "affected" }])];
  assert.deepEqual(outcome(one(cna({ affected: unparsed }))), ["not_covered", "data_unparsed", []]);
  const cut = `FortiOS is used. ${"The quick brown fox jumps. ".repeat(160)} FortiOS 7.4.0 through 7.4.9`;
  assert.ok(cut.length > DESC_MAX_CHARS);
  const r = one(cna({ desc: cut }));
  assert.deepEqual([...outcome(r), r.truncated], ["not_covered", "truncated", [], true]);
});

// ---------- the record reader: every unusable record is not_covered: fetch, never a throw ----------
const deep = (n: number): string => cna().replace('"affected":', `"deep":${"[".repeat(n)}${"]".repeat(n)},"affected":`);
const FETCH_CASES: Array<[string, string | null, RunOpts?]> = [
  ["no text (the fetch failed)", null],
  ["not JSON", "{not json"],
  ["not an object", "[1]"],
  ["REJECTED", cna({ state: "REJECTED" })],
  ["no CNA container", JSON.stringify({ cveMetadata: { cveId: ID, state: "PUBLISHED" }, containers: {} })],
  ["over ingest maxRecordChars", cna({ top: { pad: "a".repeat(LIMITS.maxRecordChars) } })],
  ["CNA over ingest maxCnaChars", cna({ cna: { pad: "a".repeat(LIMITS.maxCnaChars) } })],
  ["more CNA items than ingest maxAffectedEntries", cna({ affected: Array.from({ length: LIMITS.maxAffectedEntries + 1 }, () => item("FortiOS")) })],
  ["a record for another CVE id", cna({ id: "CVE-2024-0002" })],
  ["a CNA container nested too deep to measure", deep(1_000_000)],
];
for (const [name, text] of FETCH_CASES) {
  test(`(-) record reader: ${name} is not_covered: fetch`, () => {
    const rs = run(text, { published: published({ products: ["fortios", "fortiproxy"] }) });
    assert.deepEqual(rs.map(outcome), [["not_covered", "fetch", []], ["not_covered", "fetch", []]]);
    assert.equal(rs[0].cnaDate, null);
  });
}

test("(+) record reader: at ingest's caps the record is read (the caps are not off by one)", () => {
  const items = Array.from({ length: LIMITS.maxAffectedEntries }, () => narrow[0]);
  assert.deepEqual(outcome(one(cna({ affected: items }))), ["flag", null, ["7.2.8"]]);
  const head = cna({ cna: { pad: "" } }).length;
  const atCap = cna({ top: { pad: "a".repeat(LIMITS.maxRecordChars - head) }, affected: narrow });
  assert.equal(atCap.length, LIMITS.maxRecordChars);
  assert.deepEqual(outcome(one(atCap)), ["flag", null, ["7.2.8"]]);
});

test("(-) record reader: non-primitive fields never throw, and results hold only PairResult fields", () => {
  const odd = cna({ desc: undefined, affected: [{ product: { toString: 1 }, versions: { length: 1 } }, item("FortiOS")], cna: { descriptions: { x: 1 } } });
  assert.deepEqual(outcome(one(odd)), ["not_covered", "no_version_in_description", []]);
  const keys = new Set(["cve", "vendor", "product", "result", "reason", "points", "truncated", "ack", "cnaDate", "publishedUpdatedAt"]);
  for (const k of Object.keys(one(cna({ affected: narrow })))) assert.ok(keys.has(k), k);
});

// ---------- acks (C12: the CNA container's providerMetadata.dateUpdated) ----------
test("(+) acks: an ack with the record's CNA date makes the pair `acked`", () => {
  const r = one(cna({ affected: narrow }), { acks: [ack()] });
  assert.deepEqual([...outcome(r), r.ack], ["acked", null, ["7.2.8"], "used"]);
});

test("(-) acks: an ack with another cna_date is void and the pair flags; one for another product does not apply", () => {
  const r = one(cna({ affected: narrow }), { acks: [ack({ cna_date: "2024-05-02T10:00:00.000Z" })] });
  assert.deepEqual([...outcome(r), r.ack], ["flag", null, ["7.2.8"], "void"]);
  const other = one(cna({ affected: narrow }), { acks: [ack({ product: "fortiproxy" })] });
  assert.deepEqual([...outcome(other), other.ack], ["flag", null, ["7.2.8"], undefined]);
});

test("(+) acks: an ADP-only change (cveMetadata.dateUpdated and an ADP container) does not void an ack", () => {
  const rec = cnaRecord({ affected: narrow });
  rec.cveMetadata = { ...(rec.cveMetadata as Obj), dateUpdated: "2026-12-01T00:00:00.000Z" };
  rec.containers = { ...(rec.containers as Obj), adp: [{ providerMetadata: { dateUpdated: "2026-12-01T00:00:00.000Z" } }] };
  assert.equal(one(JSON.stringify(rec), { acks: [ack()] }).result, "acked");
  // ...and cveMetadata.dateUpdated is never the key: an ack with that date is void.
  assert.equal(one(JSON.stringify(rec), { acks: [ack({ cna_date: "2026-12-01T00:00:00.000Z" })] }).ack, "void");
});

test("(-) acks: a non-ISO or missing CNA date never matches, even an ack with the same string", () => {
  for (const date of ["2024-05-01", "yesterday", 1714557600000, null, { x: 1 }]) {
    const r = one(cna({ affected: narrow, date }), { acks: [ack({ cna_date: String(date) })] });
    assert.deepEqual([r.result, r.ack], ["flag", "void"], String(date));
  }
  assert.equal(one(cna({ date: "2024-05-01" })).cnaDate, "invalid-date");
});

test("(-) acks: a CNA date over ingest's 40-character bound is invalid-date and voids an ack, however long", () => {
  const long = `2024-05-01T10:00:00.${"1".repeat(100_000)}Z`;
  const r = one(cna({ affected: narrow, date: long }), { acks: [ack({ cna_date: long })] });
  assert.deepEqual([r.result, r.ack, r.cnaDate], ["flag", "void", "invalid-date"]);
});

// ---------- bounds (review r1-r3) ----------
test("(-) r1: a product name over AFFECTED_MAX_CHARS (a long whitespace run) makes every pair mapping, under 1 s", () => {
  const long = `Forti${" ".repeat(100_000)}OS`;
  const pub = published({ products: ["fortios", "fortiproxy"] });
  const [rs, ms] = timed(() => run(cna({ affected: [item("FortiOS"), item(long)] }), { published: pub }));
  assert.ok(ms < 1000, `took ${ms.toFixed(0)} ms`);
  assert.deepEqual(rs.map(outcome), [["not_covered", "mapping", []], ["not_covered", "mapping", []]]);
  const atCap = item(`FortiProxy${" ".repeat(AFFECTED_MAX_CHARS - 10)}`);
  assert.deepEqual(outcome(one(cna({ affected: [...narrow, atCap] }))), ["flag", null, ["7.2.8"]]);
  const cat = catalog({ overrides: [{ cve_id: ID, products: ["fortios"] }] });
  assert.equal(one(cna({ affected: [item(long)] }), { catalog: cat }).result, "override");
});

test("(-) r2: 1,000 affected items whose names share one pattern evaluate in under 1 s", () => {
  const affected: Obj[] = [item("FortiOS", [ver("7.0.0", { lessThan: "7.0.5" })])];
  for (let i = 0; i < 999; i++) affected.push(item(`aaa${" ".repeat(1 + (i % 100))}${"-".repeat(Math.floor(i / 100))}aaa`.slice(0, 120), []));
  const desc = `FortiOS 7.2.8 and below. ${"aaa aaa ".repeat(480)}`.slice(0, DESC_MAX_CHARS);
  const [r, ms] = timed(() => one(cna({ desc, affected })));
  assert.ok(ms < 1000, `took ${ms.toFixed(0)} ms`);
  // "7.2.8 and below": 7.2.8 and its train start 7.2.0, neither in [7.0.0, 7.0.5).
  assert.deepEqual(outcome(r), ["flag", null, ["7.2.0", "7.2.8"]]);
});

test("(-) r3: 1,000 multi-word similar names over a 4,000-character description evaluate in under 1 s", () => {
  const merged: string[] = []; // the same letters, one or two separators dropped: distinct names
  for (let i = 0; i < 59 && merged.length < 998; i++) {
    for (let j = i; j < 59 && merged.length < 998; j++) merged.push(Array.from({ length: 60 }, (_, k) => (k === 0 || k - 1 === i || k - 1 === j ? "a" : " a")).join(""));
  }
  const nameSets = [Array.from({ length: 999 }, (_, i) => `${"a ".repeat(60)}z${i}`), merged];
  for (const desc of ["a ".repeat(2000), "a".repeat(4000), "a-".repeat(2000)]) {
    for (const names of nameSets) {
      const text = cna({ desc, affected: [item("FortiOS", [ver("7.0.0")]), ...names.map((n) => item(n, []))] });
      const [, ms] = timed(() => run(text));
      assert.ok(ms < 1000, `${desc.slice(0, 4)} with ${names[0].slice(0, 8)}: took ${ms.toFixed(0)} ms`);
    }
  }
});

// The oracle for findNames: one case-insensitive regex per name, as analyze.js ran it through review r2.
function findNamesRef(desc: string, names: readonly string[]): Array<{ name: string; start: number; end: number }> {
  const canon = (ch: string): string => {
    const u = ch.toUpperCase();
    return u.length !== 1 || (ch.charCodeAt(0) >= 128 && u.charCodeAt(0) < 128) ? ch : u;
  };
  const occ: Array<{ name: string; start: number; end: number }> = [];
  const seen = new Set<string>();
  for (const name of names) {
    const words = name
      .trim()
      .split(/[\s-]+/)
      .filter((w) => w !== "");
    if (!words.length) continue;
    const key = words.map((w) => Array.from({ length: w.length }, (_, i) => canon(w[i])).join("")).join(" ");
    if (seen.has(key)) continue;
    seen.add(key);
    const pat = words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[\\s-]*");
    for (const m of desc.matchAll(new RegExp(`(?<![A-Za-z0-9])${pat}(?![A-Za-z0-9-])`, "gi"))) {
      occ.push({ name, start: m.index ?? 0, end: (m.index ?? 0) + m[0].length });
    }
  }
  return occ;
}

test("(+) findNames gives exactly the per-name regex's matches on random descriptions and names", () => {
  let seed = 12345;
  const rnd = (n: number): number => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed % n;
  };
  const ALPHA = ["a", "A", "b", "1", " ", "-", ".", "\u00a0", "ſ", "K", "\u212a", "("];
  const str = (n: number): string => Array.from({ length: n }, () => ALPHA[rnd(ALPHA.length)]).join("");
  for (let t = 0; t < 3000; t++) {
    const desc = str(rnd(40));
    const names = Array.from({ length: 1 + rnd(4) }, () => str(1 + rnd(6)));
    if (desc.length > 4) names.push(desc.slice(rnd(4), 4 + rnd(desc.length - 3)).replace(/ /g, "-")); // names that occur
    assert.deepEqual(findNames(desc, names), findNamesRef(desc, names), JSON.stringify({ desc, names }));
  }
  for (const [desc, names] of [
    ["FortiOS 7.2.0, Forti OS 7.4.0 and forti-os 7.6.0", ["FortiOS", "Forti OS", "FORTI-OS"]],
    ["A flaw in Fortinet FortiOS-6K7 and FortiOS", ["FortiOS", "FortiOS 6K7", "Fortinet FortiOS"]],
    ["xFortiOS FortiOSx FortiOS-x FortiOS.", ["FortiOS"]],
    ["Forti(OS)+ 7.2.0 and Forti(OS)+", ["Forti(OS)+", "[a-z]*"]],
  ] as Array<[string, string[]]>) {
    assert.deepEqual(findNames(desc, names), findNamesRef(desc, names), desc);
  }
  assert.ok(findNames("Forti(OS)+ 7.2.0", ["Forti(OS)+"]).length === 1); // metacharacters are literal
});

// ---------- real records (trimmed cvelistV5 copies; expected points from the scan's NVD-checked table) ----------
const REAL: Array<{ id: string; vendor: string; slug: string; alias: string; nvd: string; points: string[] }> = [
  { id: "CVE-2019-6697", vendor: "fortinet", slug: "fortios", alias: "FortiOS", nvd: "[6.0.0,<6.0.7] [6.2.0,<6.2.2]", points: ["6.0.0", "6.0.6"] },
  { id: "CVE-2023-39300", vendor: "qnap", slug: "qts", alias: "QTS", nvd: "4.3.x/4.2.6 builds; 4.3.0, 4.2.0 not listed", points: ["4.2.0", "4.3.0"] },
  { id: "CVE-2024-35278", vendor: "fortinet", slug: "fortiportal", alias: "FortiPortal", nvd: "[7.0.0,<7.0.9] [7.2.0,<7.2.5]", points: ["7.2.8"] },
];
const realText = (id: string): string => readFileSync(new URL(`fixtures/desc-check/${id}.json`, import.meta.url), "utf8");
for (const x of REAL) {
  test(`(+) real record ${x.id}: ${x.slug} flags the scan's points (NVD ${x.nvd})`, () => {
    const cat = catalog({ products: [product(x.slug, x.alias)] });
    const rs = run(realText(x.id), { vendor: x.vendor, catalog: cat, published: published({ id: x.id, products: [x.slug] }) });
    assert.deepEqual(rs.map(outcome), [["flag", null, x.points]]);
  });
}

test("(+) real record CVE-2024-35278: an ack with its CNA providerMetadata.dateUpdated makes the pair `acked`", () => {
  const id = "CVE-2024-35278";
  const cat = catalog({ products: [product("fortiportal", "FortiPortal")] });
  const acks = [ack({ cve: id, product: "fortiportal", cna_date: "2025-01-14T14:09:45.115Z" })];
  const rs = run(realText(id), { catalog: cat, published: published({ id, products: ["fortiportal"] }), acks });
  assert.deepEqual(rs.map((r) => [r.result, r.ack]), [["acked", "used"]]);
});

// ---------- review-fix cases: names, truncation, CVE pinning, throws, small shapes ----------
const covered = [item("FortiOS", [ver("7.2.0", { lessThanOrEqual: "7.2.4" })])]; // covers 7.2.0 and 7.2.4, not 7.0.x
const SPLIT = "FortiOS 7.2.0 through 7.2.4 and";

test("(+) names: an unmapped name cuts the segment of the name before it (fortinet's Forti* fallback), and not under another vendor", () => {
  const desc = "FortiOS 7.2.0 through 7.2.4 ... FortiGate 7.0.0 through 7.0.9";
  assert.deepEqual(outcome(one(cna({ desc, affected: covered }))), ["clean", null, []]);
  const q = one(cna({ desc, affected: covered }), { vendor: "qnap" });
  assert.equal(q.result, "flag");
  assert.ok(q.points.includes("7.0.0") && q.points.includes("7.0.9"), q.points.join());
});

test("(+) names: nested names and a tie on equal start are all found, in the per-name order", () => {
  const d = "Fortinet FortiOS 7.2.0";
  assert.deepEqual(findNames(d, ["Fortinet FortiOS", "FortiOS"]), [
    { name: "Fortinet FortiOS", start: 0, end: 16 },
    { name: "FortiOS", start: 9, end: 16 },
  ]);
  assert.deepEqual(findNames(d, ["Fortinet", "Fortinet FortiOS"]), [
    { name: "Fortinet", start: 0, end: 8 },
    { name: "Fortinet FortiOS", start: 0, end: 16 },
  ]);
});

test("(+) names: a vendor-prefix name, a Firmware suffix and `pfSense CE` each cut a segment by their short form", () => {
  const cases: Array<[string, string]> = [
    ["Fortinet FortiGate", "FortiGate"],
    ["FortiGate Firmware", "FortiGate"],
    ["pfSense Plus", "Plus"], // `pfSense CE` -> "CE" is dropped by nameVariants' 3-character floor: reported, not tested here
  ];
  for (const [full, short] of cases) {
    const desc = `${SPLIT} ${short} 7.0.0 through 7.0.9`;
    const r = one(cna({ desc, affected: [...covered, item(full, [])] }), { vendor: "qnap" });
    assert.deepEqual(outcome(r), ["clean", null, []], full);
  }
});

test("(+) names: an N/A product does not split the text", () => {
  const desc = "FortiOS 7.2.0 through 7.2.4. N/A 7.0.0 through 7.0.9";
  const r = one(cna({ desc, affected: [...covered, item("N/A", [])] }), { vendor: "qnap" });
  assert.equal(r.result, "flag");
  assert.ok(r.points.includes("7.0.9"), r.points.join());
});

// ---------- truncation ----------
const PAD = "The quick brown fox jumps over the lazy dog. ".repeat(120); // 5,400 characters, no version

test("(-) truncation: a cut description whose in-window point is covered is not_covered: truncated, never clean", () => {
  const r = one(cna({ desc: `FortiOS 7.2.0 through 7.2.8. ${PAD}` }));
  assert.deepEqual([...outcome(r), r.truncated], ["not_covered", "truncated", [], true]);
});

test("(-) truncation: a cut description whose in-window point is not covered flags, marked truncated", () => {
  const r = one(cna({ desc: `FortiOS 7.2.0 through 7.2.8. ${PAD}`, affected: narrow }));
  assert.deepEqual([...outcome(r), r.truncated], ["flag", null, ["7.2.8"], true]);
});

// ---------- CVE pinning ----------
test("(-) acks: an ack for another CVE with the same product and date does not apply", () => {
  const r = one(cna({ affected: narrow }), { acks: [ack({ cve: "CVE-2024-0002" })] });
  assert.deepEqual([...outcome(r), r.ack], ["flag", null, ["7.2.8"], undefined]);
});

test("(-) overrides: a row for another CVE gives no override; a row for a pair with no CNA mapping gives override, not mapping", () => {
  const other = catalog({ overrides: [{ cve_id: "CVE-2024-0002", products: ["fortios"] }] });
  assert.equal(one(cna({ affected: narrow }), { catalog: other }).result, "flag");
  const own = catalog({ overrides: [{ cve_id: ID, products: ["fortiproxy"] }] });
  const rs = run(cna(), { catalog: own, published: published({ products: ["fortios", "fortiproxy"] }) });
  assert.deepEqual(outcome(pairOf(rs, "fortiproxy")), ["override", null, []]);
});

// ---------- a throw while evaluating ----------
test("(-) a record whose evaluation throws is not_covered: fetch for every pair", () => {
  const cat = catalog();
  const products = cat.products;
  let reads = 0;
  Object.defineProperty(cat, "products", {
    get() {
      if (reads++ === 0) throw new Error("boom");
      return products;
    },
  });
  const rs = run(cna(), { catalog: cat, published: published({ products: ["fortios", "fortiproxy"] }) });
  assert.deepEqual(rs.map(outcome), [["not_covered", "fetch", []], ["not_covered", "fetch", []]]);
});

// ---------- small shapes ----------
test("(+) the English description is chosen over one listed before it; a record with only a non-English one still reads it", () => {
  const de = { lang: "de", value: "Ein Fehler in FortiOS 7.0.0." };
  const en = { lang: "en-US", value: "FortiOS 7.2.0 through 7.2.8 allows it." };
  assert.deepEqual(outcome(one(cna({ affected: narrow, cna: { descriptions: [de, en] } }))), ["flag", null, ["7.2.8"]]);
  const only = { lang: "de", value: "FortiOS 7.2.0 through 7.2.8 allows it." };
  assert.deepEqual(outcome(one(cna({ affected: narrow, cna: { descriptions: [only] } }))), ["flag", null, ["7.2.8"]]);
});

test("(+) a CNA container of exactly maxCnaChars is read; one character over is not_covered: fetch", () => {
  const cnaLen = (t: string) => JSON.stringify((JSON.parse(t).containers as Obj).cna).length;
  const base = cnaLen(cna({ affected: narrow, cna: { pad: "" } }));
  const at = (n: number) => cna({ affected: narrow, cna: { pad: "a".repeat(n - base) } });
  assert.equal(cnaLen(at(LIMITS.maxCnaChars)), LIMITS.maxCnaChars);
  assert.equal(one(at(LIMITS.maxCnaChars)).result, "flag");
  assert.equal(cnaLen(at(LIMITS.maxCnaChars + 1)), LIMITS.maxCnaChars + 1);
  assert.equal(one(at(LIMITS.maxCnaChars + 1)).reason, "fetch");
});

test("(+) a product with version_pattern \"\" gives no pair; published products given in reverse order come out sorted", () => {
  const cat = catalog({ products: [product("fortios", "FortiOS", ""), product("fortiproxy", "FortiProxy")] });
  assert.deepEqual(run(cna(), { catalog: cat, published: published({ products: ["fortios", "fortiproxy"] }) }).map((r) => r.product), ["fortiproxy"]);
  const pub = published({ products: ["fortiproxy", "fortios"] });
  assert.deepEqual(run(cna(), { published: pub }).map((r) => r.product), ["fortios", "fortiproxy"]);
});
