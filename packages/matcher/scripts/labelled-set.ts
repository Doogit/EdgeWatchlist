// Labelled-set runner (U2.13b): D-45 false-negative rates and property check, D-63 regression gate.
// Verdicts use the REAL catalog version_pattern of each label's product, so a product with no pattern is
// unverified "version pattern not set" (never an any-version pattern).
//
//   npx tsx packages/matcher/scripts/labelled-set.ts --write                       writes test/labelled-baseline.tsv
//   npx tsx packages/matcher/scripts/labelled-set.ts --accuracy [--today YYYY-MM-DD]  writes docs/labels/accuracy.json
//   npx tsx packages/matcher/scripts/labelled-set.ts --gate [--base <ref>] [--today YYYY-MM-DD]
//
// Importing this file has no side effects, so the test runs it under Node and it loads under Deno with
// read permission only. `git` runs only inside baselineAt, and only when --base is given.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { evaluate } from "../src/evaluate.ts";
import type { Installed } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected, NormalizedEntry } from "../src/types.ts";
import { NORMALIZER_VERSION } from "../src/version.ts";
import { catalogPattern } from "./catalog-pattern.ts";

export type Expected = "affected" | "not_affected";
export type Status = "affected" | "not_affected" | "not_listed" | "unverified";
export interface Label {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  expected: Expected;
  [k: string]: unknown;
}
export interface LabelRecord {
  id: string;
  cohort: string;
  filedBy?: string;
  assignerOrgId?: string;
  affected: CnaAffected[];
}
export interface CatalogFile {
  vendor: { slug: string; vendor_strings?: string[]; own_filer_org_ids?: string[]; [k: string]: unknown };
  products: { slug: string; version_pattern?: string | null; aliases?: { vendor: string; product: string; [k: string]: unknown }[]; [k: string]: unknown }[];
  out_of_scope?: { vendor: string; product: string; [k: string]: unknown }[];
  [k: string]: unknown;
}
export interface Row {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  expected: Expected;
  status: Status;
  reason: string;
}
export interface Exception {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  reason: string;
  approved_on: string;
  approval: string;
  expires: string;
  normalizer_version: string;
}
export interface Move {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  from: Status;
  to: Status;
  exception?: Exception;
}
export interface Dropped {
  cve_id: string;
  vendor: string;
  product: string;
  version: string;
  from: Status;
  what: string;
  exception?: Exception;
}
export interface VendorStats {
  vendor: string;
  labels: number;
  affected_labels: number;
  misses: number;
  fn_rate: number | null;
  fn_interval: [number, number] | null;
  unverified: number;
  agreed: number;
  agreement: number | null;
  unvalidated: boolean;
  skips: number;
}
export interface PropertyCase {
  id: string;
  device: string;
  entries: NormalizedEntry[];
  installed: Installed;
}
export interface GateOptions {
  today: string;
  base?: string;
  labels?: Label[];
  records?: LabelRecord[];
  catalog?: CatalogFile[];
  baselineText?: string;
  baseText?: string | null;
  exceptionsText?: string | null;
  skipsText?: string | null; // null: docs/labels/SKIPS.md is missing
  readAt?: (ref: string, path: string) => string | null; // replaces baselineAt for every file read at the base ref
}

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const BASELINE_PATH = "packages/matcher/test/labelled-baseline.tsv";
const LABELS_PATH = "docs/labels/labelled-set.json";
const RUNNER_PATH = "packages/matcher/scripts/labelled-set.ts";
const BASELINE_URL = new URL("../test/labelled-baseline.tsv", import.meta.url);
const ACCURACY_URL = new URL("../../../docs/labels/accuracy.json", import.meta.url);
const EXCEPTIONS_URL = new URL("../test/labelled-exceptions.json", import.meta.url);
const MIN_AFFECTED_LABELS = 20; // D-45: below this a vendor is "unvalidated"
const BASELINE_HEADER = "cve_id\tvendor\tproduct\tversion\texpected\tstatus\treason";

const norm = (s: string | undefined) => (s ?? "").trim().toLowerCase().replace(/\s+/g, " ");
const pairKey = (vendor: string | undefined, product: string | undefined) => `${norm(vendor)}\0${norm(product)}`;
const lt = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const flatten = (s: string) => s.replace(/\s+/g, " ").trim();

const REASON_MISSING = "record missing from fixtures/labelled-cves.json";
const REASON_D13 = "product name not yet mapped: ";
const REASON_GAP = "no CNA entry matches a catalog alias of ";
const REASON_NO_CATALOG = "label names a vendor or product that is not in the catalog: ";

// ---- Per-label preparation, shared by evaluateLabels and labelCases ----
type Prepared =
  | { kind: "missing" }
  | { kind: "no_catalog"; what: string }
  | { kind: "d13"; strings: string[] }
  | { kind: "gap" }
  | { kind: "ok"; entries: NormalizedEntry[]; installed: Installed };

function prepare(label: Label, records: LabelRecord[], catalog: CatalogFile[]): Prepared {
  const record = records.find((r) => r.id === label.cve_id);
  if (!record) return { kind: "missing" };
  const file = catalog.find((c) => c.vendor.slug === label.vendor);
  const product = file?.products.find((p) => p.slug === label.product);
  if (!file || !product) return { kind: "no_catalog", what: `${label.vendor}/${label.product}` };

  // D-13: an entry of this vendor whose product string is neither an alias nor out of scope blocks every
  // label of the vendor in this record. Another vendor's strings do not count.
  const vendorStrings = new Set((file.vendor.vendor_strings ?? []).map(norm));
  const known = new Set([...file.products.flatMap((p) => p.aliases ?? []), ...(file.out_of_scope ?? [])].map((a) => pairKey(a.vendor, a.product)));
  const unmapped: string[] = [];
  for (const e of record.affected) {
    if (!vendorStrings.has(norm(e.vendor)) || known.has(pairKey(e.vendor, e.product))) continue;
    const s = (e.product ?? "").trim();
    if (!unmapped.includes(s)) unmapped.push(s);
  }
  if (unmapped.length) return { kind: "d13", strings: unmapped };

  const aliases = new Set((product.aliases ?? []).map((a) => pairKey(a.vendor, a.product)));
  const named = record.affected.filter((e) => aliases.has(pairKey(e.vendor, e.product)));
  if (!named.length) return { kind: "gap" };

  // D-26: the vendor's own filer ids decide filedByVendor, as the hosted normaliser does.
  const own = (file.vendor.own_filer_org_ids ?? []).map((s) => s.toLowerCase());
  const filedByVendor = record.assignerOrgId !== undefined && own.includes(record.assignerOrgId.toLowerCase());
  const entries = named.map((e) => normalizeEntry(e, { filedByVendor }));
  return { kind: "ok", entries, installed: { version: label.version, versionPattern: product.version_pattern ?? null } };
}

export function evaluateLabels(labels: Label[], records: LabelRecord[], catalog: CatalogFile[]): Row[] {
  return labels.map((l) => {
    const base = { cve_id: l.cve_id, vendor: l.vendor, product: l.product, version: l.version, expected: l.expected };
    const p = prepare(l, records, catalog);
    if (p.kind === "missing") return { ...base, status: "unverified", reason: REASON_MISSING };
    if (p.kind === "no_catalog") return { ...base, status: "unverified", reason: `${REASON_NO_CATALOG}${p.what}` };
    if (p.kind === "d13") return { ...base, status: "unverified", reason: `${REASON_D13}${p.strings.join(", ")}` };
    if (p.kind === "gap") return { ...base, status: "unverified", reason: `${REASON_GAP}${l.product}` };
    const v = evaluate(p.entries, p.installed);
    return { ...base, status: v.status as Status, reason: v.reason };
  });
}

export function labelCases(labels: Label[], records: LabelRecord[], catalog: CatalogFile[]): PropertyCase[] {
  const out: PropertyCase[] = [];
  for (const l of labels) {
    const p = prepare(l, records, catalog);
    if (p.kind === "ok") out.push({ id: l.cve_id, device: `${l.vendor}|${l.product}|${l.version}`, entries: p.entries, installed: p.installed });
  }
  return out;
}

// ---- D-45: exact two-sided 95% Clopper-Pearson interval ----
export function clopperPearson(k: number, n: number): [number, number] {
  const logFact = [0];
  for (let i = 1; i <= n; i++) logFact.push(logFact[i - 1] + Math.log(i));
  const pmf = (i: number, p: number) => Math.exp(logFact[n] - logFact[i] - logFact[n - i] + i * Math.log(p) + (n - i) * Math.log(1 - p));
  const cdf = (x: number, p: number) => {
    let s = 0;
    for (let i = 0; i <= x; i++) s += pmf(i, p);
    return s;
  };
  const alpha = 0.025;
  // Bisect on p in (0, 1) for a monotone function f(p) crossing alpha.
  const solve = (f: (p: number) => number, increasing: boolean) => {
    let lo = 0;
    let hi = 1;
    for (let i = 0; i < 100; i++) {
      const mid = (lo + hi) / 2;
      if (f(mid) < alpha === increasing) lo = mid;
      else hi = mid;
    }
    return (lo + hi) / 2;
  };
  // P(X >= k | p) rises with p; P(X <= k | p) falls with p.
  const lower = k === 0 ? 0 : solve((p) => 1 - cdf(k - 1, p), true);
  const upper = k === n ? 1 : solve((p) => cdf(k, p), false);
  return [lower, upper];
}

// parseSkips depends on the wording and layout of docs/labels/SKIPS.md: the Vendor column is the 2nd cell and
// a Reason (3rd cell) that starts with "Not reached" or "Not labelled" is not counted as a skip. A change to
// that wording or column order moves the published skip count (README: 28) without any test of the
// matcher failing; the skips test pins the real file's counts.
export function parseSkips(markdown: string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const line of markdown.split("\n")) {
    if (!line.trim().startsWith("|")) continue;
    const cells = line.trim().split("|").slice(1, -1).map((c) => c.trim());
    if (cells.length < 3) continue;
    if (cells[1].toLowerCase() === "vendor" || /^:?-+:?$/.test(cells[0])) continue;
    if (/^Not (reached|labelled)/.test(cells[2])) continue;
    const vendor = cells[1].toLowerCase();
    out[vendor] = (out[vendor] ?? 0) + 1;
  }
  return out;
}

export function vendorReport(rows: Row[], skipsByVendor: Record<string, number>): VendorStats[] {
  const vendors = [...new Set(rows.map((r) => r.vendor))];
  return vendors.map((vendor) => {
    const mine = rows.filter((r) => r.vendor === vendor);
    const affected = mine.filter((r) => r.expected === "affected");
    const misses = affected.filter((r) => r.status === "not_affected" || r.status === "not_listed").length;
    const agreed = mine.filter(
      (r) => (r.expected === "affected" && r.status === "affected") || (r.expected === "not_affected" && (r.status === "not_affected" || r.status === "not_listed")),
    ).length;
    return {
      vendor,
      labels: mine.length,
      affected_labels: affected.length,
      misses,
      fn_rate: affected.length ? misses / affected.length : null,
      fn_interval: affected.length ? clopperPearson(misses, affected.length) : null,
      unverified: mine.filter((r) => r.status === "unverified").length,
      agreed,
      agreement: mine.length ? agreed / mine.length : null,
      unvalidated: affected.length < MIN_AFFECTED_LABELS,
      skips: skipsByVendor[vendor] ?? 0,
    };
  });
}

// ---- D-63 ----
const rowKey = (r: { cve_id: string; vendor: string; product: string; version: string }) => [r.cve_id, r.vendor, r.product, r.version].join("\0");
const isNegative = (s: Status) => s === "not_listed" || s === "not_affected";

export function regressions(
  base: Row[],
  current: Row[],
  exceptions: Exception[],
): { failures: Move[]; reported: Move[]; covered: Move[]; dropped: Dropped[] } {
  const before = new Map(base.map((r) => [rowKey(r), r]));
  const failures: Move[] = [];
  const reported: Move[] = [];
  const covered: Move[] = [];
  const dropped: Dropped[] = [];
  // A base row the advisory called affected, still on its way to a verdict (affected or unverified), whose label
  // is now gone, re-keyed or no longer "affected": its coverage left the gate's view. It fails unless an exception covers it.
  const now = new Map(current.map((r) => [rowKey(r), r]));
  for (const old of base) {
    if (old.expected !== "affected" || (old.status !== "affected" && old.status !== "unverified")) continue;
    const cur = now.get(rowKey(old));
    if (cur && cur.expected === "affected") continue;
    const d: Dropped = {
      cve_id: old.cve_id,
      vendor: old.vendor,
      product: old.product,
      version: old.version,
      from: old.status,
      what: cur ? `label changed to ${cur.expected}` : "label removed or its key changed",
    };
    const ex = exceptions.find((e) => rowKey(e) === rowKey(old));
    dropped.push(ex ? { ...d, exception: ex } : d);
  }
  for (const cur of current) {
    if (cur.expected !== "affected") continue;
    const old = before.get(rowKey(cur));
    if (!old) continue;
    const move: Move = { cve_id: cur.cve_id, vendor: cur.vendor, product: cur.product, version: cur.version, from: old.status, to: cur.status };
    if ((old.status === "affected" || old.status === "unverified") && isNegative(cur.status)) {
      const ex = exceptions.find((e) => rowKey(e) === rowKey(cur));
      if (ex) covered.push({ ...move, exception: ex });
      else failures.push(move);
    } else if (old.status === "affected" && cur.status === "unverified") {
      reported.push(move);
    }
  }
  return { failures, reported, covered, dropped };
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const dayNumber = (s: string): number | null => {
  if (!DATE.test(s)) return null;
  const t = Date.parse(`${s}T00:00:00Z`);
  if (Number.isNaN(t) || new Date(t).toISOString().slice(0, 10) !== s) return null;
  return t / 86_400_000;
};
const EXCEPTION_FIELDS = ["cve_id", "vendor", "product", "version", "reason", "approved_on", "approval", "expires", "normalizer_version"] as const;

export function checkExceptions(text: string | undefined, opts: { today: string; normalizerVersion: string }): { errors: string[]; active: Exception[] } {
  if (text === undefined) return { errors: ["exceptions file is missing: packages/matcher/test/labelled-exceptions.json"], active: [] };
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return { errors: ["exceptions file is not valid JSON: packages/matcher/test/labelled-exceptions.json"], active: [] };
  }
  const d = doc as { schema_version?: unknown; exceptions?: unknown } | null;
  if (!d || typeof d !== "object" || d.schema_version !== "1.0" || !Array.isArray(d.exceptions)) {
    return { errors: ['exceptions file needs schema_version "1.0" and an exceptions array'], active: [] };
  }
  const errors: string[] = [];
  const active: Exception[] = [];
  const today = dayNumber(opts.today);
  if (today === null) errors.push(`today is not a YYYY-MM-DD date: ${JSON.stringify(opts.today)}`);
  d.exceptions.forEach((raw, i) => {
    const e = raw as Record<string, unknown> | null;
    const name = `exception #${i + 1}`;
    const bad = EXCEPTION_FIELDS.filter((f) => !e || typeof e[f] !== "string" || (e[f] as string).trim() === "");
    if (!e || bad.length) {
      errors.push(`${name}: missing or non-string field(s): ${bad.join(", ")}`);
      return;
    }
    const ex = e as unknown as Exception;
    const label = `${name} (${ex.cve_id})`;
    const approved = dayNumber(ex.approved_on);
    const expires = dayNumber(ex.expires);
    if (approved === null || expires === null) {
      errors.push(`${label}: approved_on and expires must be YYYY-MM-DD dates`);
      return;
    }
    let ok = true;
    if (today === null) ok = false; // cannot judge expiry or approval date: not active
    else {
      if (expires < today) {
        errors.push(`${label}: expired on ${ex.expires}`);
        ok = false;
      }
      if (approved > today) {
        errors.push(`${label}: approved_on ${ex.approved_on} is in the future`);
        ok = false;
      }
    }
    if (expires > approved + 90) {
      errors.push(`${label}: expires ${ex.expires} is more than 90 days after approved_on ${ex.approved_on}`);
      ok = false;
    }
    if (ex.normalizer_version !== opts.normalizerVersion) {
      errors.push(`${label}: normalizer_version ${ex.normalizer_version} is not the current ${opts.normalizerVersion}`);
      ok = false;
    }
    if (ok) active.push(ex);
  });
  return { errors, active };
}

// ---- D-45 property check ----
export function propertyViolations(cases: PropertyCase[]): { id: string; device: string; status: Status }[] {
  const out: { id: string; device: string; status: Status }[] = [];
  for (const c of cases) {
    const v = evaluate(c.entries, c.installed);
    if (isNegative(v.status as Status) && c.entries.some((e) => e.rules.some((r) => r.kind === "unparsed"))) {
      out.push({ id: c.id, device: c.device, status: v.status as Status });
    }
  }
  return out;
}

// Pilot records x sample watchlist, as goldenRows pairs them, but with each product's real catalog pattern.
export function pilotCases(): PropertyCase[] {
  const fixtures: { id: string; affected: CnaAffected[] }[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));
  const devices: { vendor: string; product: string; version: string; qualifier?: string }[] = JSON.parse(
    readFileSync(new URL("./sample-watchlist.json", import.meta.url), "utf8"),
  );
  const out: PropertyCase[] = [];
  for (const f of fixtures) {
    const entries = f.affected.map((e) => normalizeEntry(e));
    for (const d of devices) {
      const named = entries.filter((e) => e.product === d.product);
      if (!named.length) continue;
      out.push({
        id: f.id,
        device: `${d.vendor}|${d.product}|${d.version}${d.qualifier ? `|${d.qualifier}` : ""}`,
        entries: named,
        installed: { version: d.version, qualifier: d.qualifier, versionPattern: catalogPattern(d.vendor, d.product) },
      });
    }
  }
  return out;
}

const passesPattern = (installed: Installed): boolean => {
  const p = installed.versionPattern;
  if (typeof p !== "string" || p === "" || typeof installed.version !== "string") return false;
  try {
    return new RegExp(p).test(installed.version.trim());
  } catch {
    return false;
  }
};

// ---- Baseline file ----
export function formatBaseline(rows: Row[]): string {
  const lines = rows
    .map((r) => [r.cve_id, r.vendor, r.product, r.version, r.expected, r.status, r.reason].map(flatten).join("\t"))
    .sort(lt);
  return `${[BASELINE_HEADER, ...lines].join("\n")}\n`;
}

const STATUSES = ["affected", "not_affected", "not_listed", "unverified"];
// Throws on a wrong header, a row with fewer than 7 columns, or an unknown expected or status value, so a
// corrupt baseline can never turn the regression comparison off.
export function parseBaseline(text: string): Row[] {
  const lines = text.split("\n").filter((l) => l !== "");
  if (lines[0] !== BASELINE_HEADER) throw new Error(`baseline header is not the expected ${JSON.stringify(BASELINE_HEADER)}`);
  return lines.slice(1).map((l, i) => {
    const [cve_id, vendor, product, version, expected, status, ...rest] = l.split("\t");
    if (rest.length < 1) throw new Error(`baseline row ${i + 1} has fewer than 7 columns`);
    if (expected !== "affected" && expected !== "not_affected") throw new Error(`baseline row ${i + 1} has an unknown expected value: ${expected}`);
    if (!STATUSES.includes(status)) throw new Error(`baseline row ${i + 1} has an unknown status: ${status}`);
    return { cve_id, vendor, product, version, expected: expected as Expected, status: status as Status, reason: rest.join("\t") };
  });
}

// `git show <ref>:<path>` from the repo root, argument array only. Null: the ref is valid and
// `git cat-file -e` says the path is absent there. A ref that does not resolve, or a `git show` that fails
// on a path that exists, throws, so the gate errors and never silently skips.
export function baselineAt(ref: string, path: string): string | null {
  const opts = { cwd: ROOT, encoding: "utf8" as const, maxBuffer: 64 * 1024 * 1024 };
  const verify = spawnSync("git", ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`], opts);
  if (verify.error) throw verify.error;
  if (verify.status !== 0) throw new Error(`git ref does not resolve: ${ref}`);
  const exists = spawnSync("git", ["cat-file", "-e", `${ref}:${path}`], opts);
  if (exists.error) throw exists.error;
  if (exists.status !== 0) return null;
  const show = spawnSync("git", ["show", `${ref}:${path}`], opts);
  if (show.error) throw show.error;
  if (show.status !== 0) throw new Error(`git show ${ref}:${path} failed: ${show.stderr.trim()}`);
  return show.stdout;
}

// ---- docs/labels/accuracy.json (U7.1) ----
export interface VendorAccuracy extends VendorStats {
  affected_unverified: number;
  verdict_coverage: { definite: number; labels: number; rate: number | null };
  catalog_coverage: { with_pattern: number; products: number; rate: number | null };
}
export interface Accuracy {
  schema_version: string;
  normalizer_version: string;
  labels_sha256: string;
  skips_total: number;
  notes: Record<string, string>;
  vendors: VendorAccuracy[];
}

const ACCURACY_NOTES = {
  fn_rate: "Misses over affected labels. An affected label that came out unverified is not a miss; affected_unverified counts those.",
  verdict_coverage: "Labelled versions that got a definite verdict, right or wrong. It describes the labelled sample, not what users run.",
  catalog_coverage: "Catalog products whose versions can be checked, counted equally. A product without a version pattern is always unverified; one with a pattern can still be.",
};
// 4 decimals, so the text does not depend on the last digits of Math.log and Math.exp.
const round4 = (x: number) => Math.round(x * 1e4) / 1e4;
const rate = (k: number, n: number) => (n ? round4(k / n) : null);

export function accuracyFigures(labelsText: string, records: LabelRecord[], catalog: CatalogFile[], skipsText: string | undefined): Accuracy {
  if (skipsText === undefined) throw new Error("docs/labels/SKIPS.md is missing: a rate is not written without its skip count (D-45)");
  const text = labelsText.replace(/\r\n/g, "\n");
  const rows = evaluateLabels(JSON.parse(text).labels as Label[], records, catalog);
  const skips = parseSkips(skipsText);
  return {
    schema_version: "1.0",
    normalizer_version: NORMALIZER_VERSION,
    labels_sha256: createHash("sha256").update(text).digest("hex"),
    skips_total: Object.values(skips).reduce((a, b) => a + b, 0),
    notes: ACCURACY_NOTES,
    vendors: vendorReport(rows, skips).map((v) => {
      const products = catalog.find((c) => c.vendor.slug === v.vendor)?.products ?? [];
      const definite = v.labels - v.unverified;
      const withPattern = products.filter((p) => p.version_pattern).length;
      return {
        ...v,
        fn_rate: rate(v.misses, v.affected_labels),
        fn_interval: v.fn_interval && [round4(v.fn_interval[0]), round4(v.fn_interval[1])],
        agreement: rate(v.agreed, v.labels),
        affected_unverified: rows.filter((r) => r.vendor === v.vendor && r.expected === "affected" && r.status === "unverified").length,
        verdict_coverage: { definite, labels: v.labels, rate: rate(definite, v.labels) },
        catalog_coverage: { with_pattern: withPattern, products: products.length, rate: rate(withPattern, products.length) },
      };
    }),
  };
}

// The file's text. `generated_on` is the day the content last changed: the previous file's date stays when it
// is a real date, not in the future, and nothing else differs, so a rerun alone never changes the file.
export function formatAccuracy(figures: Accuracy, previousText: string | undefined, today: string): string {
  const now = dayNumber(today);
  if (now === null) throw new Error(`today is not a YYYY-MM-DD date: ${JSON.stringify(today)}`);
  const { schema_version, ...rest } = figures;
  const at = (generated_on: string) => `${JSON.stringify({ schema_version, generated_on, ...rest }, null, 2)}\n`;
  const previous = previousText?.match(/"generated_on": "([^"]*)"/)?.[1];
  const day = dayNumber(previous ?? "");
  return previous !== undefined && day !== null && day <= now && at(previous) === previousText ? previousText : at(today);
}

// ---- The gate ----
const readText = (url: URL): string | undefined => {
  try {
    return readFileSync(url, "utf8").replace(/\r\n/g, "\n");
  } catch {
    return undefined;
  }
};

function loadCatalog(): CatalogFile[] {
  const dir = new URL("../../../catalog/vendors/", import.meta.url);
  return readdirSync(dir)
    .filter((n) => n.endsWith(".json"))
    .sort()
    .map((n) => JSON.parse(readFileSync(new URL(n, dir), "utf8")));
}

const pct = (x: number | null) => (x === null ? "n/a" : `${(x * 100).toFixed(1)}%`);
const moveLine = (m: Move) => `${m.cve_id} ${m.vendor}/${m.product} ${m.version}: ${m.from} -> ${m.to}`;
const rowLine = (r: Row) => `${r.cve_id} ${r.vendor}/${r.product} ${r.version}: ${r.reason}`;

export function runGate(opts: GateOptions): { ok: boolean; errors: string[]; lines: string[] } {
  const labels = opts.labels ?? (JSON.parse(readFileSync(new URL("../../../docs/labels/labelled-set.json", import.meta.url), "utf8")).labels as Label[]);
  const records = opts.records ?? (JSON.parse(readFileSync(new URL("../fixtures/labelled-cves.json", import.meta.url), "utf8")) as LabelRecord[]);
  const catalog = opts.catalog ?? loadCatalog();
  const errors: string[] = [];
  const lines: string[] = [];
  // An empty ref (`--base ""`) would fall through to "no base" and pass with no comparison.
  if (opts.base === "") errors.push("--base needs a git ref, not an empty string");

  const rows = evaluateLabels(labels, records, catalog);

  // Missing records fail the gate.
  for (const r of rows) if (r.reason === REASON_MISSING) errors.push(`${r.cve_id}: ${r.reason}`);

  // Exceptions.
  const ex = checkExceptions(opts.exceptionsText === undefined ? readText(EXCEPTIONS_URL) : (opts.exceptionsText ?? undefined), {
    today: opts.today,
    normalizerVersion: NORMALIZER_VERSION,
  });
  errors.push(...ex.errors);

  // Stale baseline: the working-tree file must match the current verdicts.
  const working = opts.baselineText ?? readText(BASELINE_URL);
  const currentText = formatBaseline(rows);
  if (working === undefined) errors.push(`baseline file is missing: ${BASELINE_PATH} (run the runner with --write)`);
  else if (working !== currentText) errors.push(`stale baseline: ${BASELINE_PATH} differs from the current verdicts (run the runner with --write and explain each changed row)`);

  // Report.
  const skipsText = opts.skipsText === undefined ? readText(new URL("../../../docs/labels/SKIPS.md", import.meta.url)) : (opts.skipsText ?? undefined);
  if (skipsText === undefined) lines.push("WARNING docs/labels/SKIPS.md missing: skips shown as 0");
  const skips = skipsText === undefined ? {} : parseSkips(skipsText);
  const skipTotal = Object.values(skips).reduce((a, b) => a + b, 0);
  lines.push("per-vendor false-negative report (D-45; rates are report only, not a gate)");
  for (const v of vendorReport(rows, skips)) {
    const interval = v.fn_interval ? `[${pct(v.fn_interval[0])}, ${pct(v.fn_interval[1])}]` : "n/a";
    lines.push(
      `  ${v.vendor}: labels=${v.labels} affected_labels=${v.affected_labels} misses=${v.misses} fn_rate=${pct(v.fn_rate)} 95%_interval=${interval} unverified=${v.unverified} agreement=${pct(v.agreement)} skips=${v.skips}${v.unvalidated ? ` UNVALIDATED (unvalidated: under ${MIN_AFFECTED_LABELS} affected labels)` : ""}`,
    );
  }
  lines.push(`published skips (docs/labels/SKIPS.md): ${skipTotal} total, shown next to every rate`);
  const notSet = rows.filter((r) => r.reason === "version pattern not set");
  lines.push(`labels with version pattern not set: ${notSet.length} of ${rows.length}`);
  for (const r of rows.filter((x) => x.reason.startsWith(REASON_GAP))) lines.push(`alias gap: ${rowLine(r)}`);
  for (const r of rows.filter((x) => x.reason.startsWith(REASON_D13))) lines.push(`D-13 unmapped product name: ${rowLine(r)}`);
  for (const r of rows.filter((x) => x.reason.startsWith(REASON_NO_CATALOG))) lines.push(`catalog gap: ${rowLine(r)}`);

  // Property check (D-45). The count shows whether the check tested anything: a case whose version fails its
  // pattern stops before the rules.
  const cases = [...labelCases(labels, records, catalog), ...pilotCases()];
  for (const v of propertyViolations(cases)) {
    errors.push(`property check: ${v.id} on ${v.device} gave ${v.status} from an entry with unparsed data`);
  }
  const reached = cases.filter((c) => c.entries.some((e) => e.rules.some((r) => r.kind === "unparsed")) && passesPattern(c.installed)).length;
  lines.push(`property check: ${reached} cases with unparsed data reached rule evaluation`);

  // D-63 regressions against the baseline at the base ref.
  let baseRows: Row[] | undefined;
  const parseBase = (text: string, what: string): Row[] | undefined => {
    try {
      return parseBaseline(text);
    } catch (e) {
      errors.push(`cannot use the ${what} baseline: ${(e as Error).message}`);
      return undefined;
    }
  };
  let baseLabels: Label[] | undefined; // the labels the base baseline must cover, one row each
  if ("baseText" in opts) {
    if (opts.baseText === null || opts.baseText === undefined) lines.push("no baseline at the base: regression comparison skipped");
    else {
      baseRows = parseBase(opts.baseText, "base");
      baseLabels = labels;
    }
  } else if (opts.base) {
    const readAt = opts.readAt ?? baselineAt;
    try {
      const t = readAt(opts.base, BASELINE_PATH);
      // Absent is the pre-gate bootstrap only when the runner is absent too; otherwise the gate cannot run.
      if (t === null) {
        if (readAt(opts.base, RUNNER_PATH) === null) lines.push(`no baseline at base ${opts.base}: regression comparison skipped`);
        else errors.push(`base ${opts.base} has the runner (${RUNNER_PATH}) but no baseline at ${BASELINE_PATH}`);
      } else {
        baseRows = parseBase(t.replace(/\r\n/g, "\n"), `base ${opts.base}`);
        const lt = readAt(opts.base, LABELS_PATH);
        const parsed = lt === null ? undefined : (JSON.parse(lt) as { labels?: unknown }).labels;
        if (!Array.isArray(parsed)) errors.push(`cannot read the labels at base ${opts.base}: ${LABELS_PATH} is missing or has no labels array`);
        else baseLabels = parsed as Label[];
      }
    } catch (e) {
      errors.push(`cannot read the baseline or labels at base ${opts.base}: ${(e as Error).message}`);
    }
  } else if (working !== undefined) {
    lines.push("D-63 regression gate NOT applied (no base): compared only with the working-tree baseline, which cannot show a regression");
    baseRows = parseBase(working, "working-tree");
  }
  // A base baseline must hold exactly one row per base label, so a truncated file cannot hide a label.
  if (baseRows && baseLabels) {
    const want = new Map<string, number>();
    for (const l of baseLabels) {
      const k = rowKey({ cve_id: flatten(String(l.cve_id)), vendor: flatten(String(l.vendor)), product: flatten(String(l.product)), version: flatten(String(l.version)) });
      want.set(k, (want.get(k) ?? 0) + 1);
    }
    const have = new Map<string, number>();
    for (const r of baseRows) have.set(rowKey(r), (have.get(rowKey(r)) ?? 0) + 1);
    const bad = [...want].filter(([k, n]) => have.get(k) !== n).map(([k]) => k.split("\0").join(" "));
    if (bad.length) errors.push(`base baseline does not cover the base labels: ${bad.length} label(s) without exactly one row, e.g. ${bad.slice(0, 3).join("; ")}`);
  }
  if (baseRows) {
    const res = regressions(baseRows, rows, ex.active);
    const droppedFail = res.dropped.filter((d) => !d.exception);
    lines.push(
      `regressions: ${res.failures.length}; dropped labels: ${droppedFail.length}; reported moves (affected -> unverified): ${res.reported.length}; covered by exception: ${res.covered.length + (res.dropped.length - droppedFail.length)}`,
    );
    for (const m of res.failures) errors.push(`D-63 regression: ${moveLine(m)}`);
    for (const d of droppedFail) errors.push(`D-63 dropped label: ${d.cve_id} ${d.vendor}/${d.product} ${d.version}: was ${d.from}, ${d.what}`);
    for (const m of res.reported) lines.push(`reported move: ${moveLine(m)}`);
    for (const m of res.covered) lines.push(`covered move: ${moveLine(m)}`);
  }

  // Active exceptions, every run.
  if (ex.active.length === 0) lines.push("active exceptions: none");
  else for (const e of ex.active) lines.push(`active exception: ${e.cve_id} ${e.vendor}/${e.product} ${e.version}: ${e.reason} (expires ${e.expires}, approval: ${e.approval})`);

  return { ok: errors.length === 0, errors, lines };
}

// ---- CLI ----
const MODES = ["--write", "--accuracy", "--gate"];

function main(argv: string[]): number {
  if (MODES.filter((m) => argv.includes(m)).length > 1) {
    console.error(`ERROR use one of ${MODES.join(", ")} at a time`);
    return 1;
  }
  if (argv.includes("--write")) {
    const labels = JSON.parse(readFileSync(new URL("../../../docs/labels/labelled-set.json", import.meta.url), "utf8")).labels as Label[];
    const records = JSON.parse(readFileSync(new URL("../fixtures/labelled-cves.json", import.meta.url), "utf8")) as LabelRecord[];
    writeFileSync(BASELINE_URL, formatBaseline(evaluateLabels(labels, records, loadCatalog())));
    console.log(`wrote ${fileURLToPath(BASELINE_URL)}`);
    return 0;
  }
  const arg = (name: string) => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const baseArg = arg("--base");
  if (argv.includes("--base") && (baseArg === undefined || baseArg.startsWith("--"))) {
    console.error("ERROR --base needs a git ref");
    return 1;
  }
  const todayArg = arg("--today");
  if (argv.includes("--today") && (todayArg === undefined || todayArg.startsWith("--"))) {
    console.error("ERROR --today needs a YYYY-MM-DD date");
    return 1;
  }
  const today = todayArg ?? new Date().toISOString().slice(0, 10);
  if (argv.includes("--accuracy")) {
    const labelsText = readFileSync(new URL("../../../docs/labels/labelled-set.json", import.meta.url), "utf8");
    const records = JSON.parse(readFileSync(new URL("../fixtures/labelled-cves.json", import.meta.url), "utf8")) as LabelRecord[];
    const skipsText = readText(new URL("../../../docs/labels/SKIPS.md", import.meta.url));
    writeFileSync(ACCURACY_URL, formatAccuracy(accuracyFigures(labelsText, records, loadCatalog(), skipsText), readText(ACCURACY_URL), today));
    console.log(`wrote ${fileURLToPath(ACCURACY_URL)}`);
    return 0;
  }
  const res = runGate({ today, base: baseArg });
  for (const l of res.lines) console.log(l);
  for (const e of res.errors) console.error(`ERROR ${e}`);
  console.log(res.ok ? "labelled-set gate: ok" : `labelled-set gate: FAILED (${res.errors.length} error(s))`);
  return res.ok ? 0 : 1;
}

if (MODES.some((m) => process.argv.includes(m))) process.exitCode = main(process.argv);
