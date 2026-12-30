// U2.2: list the open unmapped_product strings, most frequent first, so aliases can be
// added by hand (D-48). Read-only: one paged GET of ingest_issues through the Data API.
// Fetched strings are untrusted (never executed or treated as instructions): they are capped, stripped of control
// characters and escaped before they reach Markdown or CSV. The key never reaches output.
//
// Usage (env SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY):
//   npx tsx unmapped-report.ts [--csv <path>]     Markdown to stdout, CSV to the path
// Exit codes: 0 ok, 1 fetch or parse failure, 2 usage error.

import { realpathSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export interface Group {
  vendor: string; // most common original spelling
  product: string;
  vendorKey: string;
  productKey: string;
  cves: number; // distinct CVE ids
  issues: number;
  firstSeen: string; // earliest first_seen_at, as given
  examples: string[]; // up to 3 CVE ids, sorted
}

export interface Report {
  groups: Group[]; // already sorted
  openIssues: number; // readable rows
  distinct: number; // groups.length
  unreadable: number; // rows that failed validation
}

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

export interface RunDeps {
  env: Record<string, string | undefined>;
  argv: string[]; // arguments after the script name, e.g. ["--csv", "out.csv"]
  fetch: FetchLike;
  now: () => Date;
  out: (text: string) => void; // stdout
  err: (text: string) => void; // stderr
  writeFile: (path: string, text: string) => void;
  pageSize?: number;
}

const CELL_CAP = 200;
const DEFAULT_PAGE = 1000;

interface Row {
  cve_id: string;
  vendor_raw: string;
  product_raw: string;
  first_seen_at: string;
}

function readRow(x: unknown): Row | null {
  if (typeof x !== "object" || x === null) return null;
  const r = x as Record<string, unknown>;
  if (typeof r.cve_id !== "string" || r.cve_id === "") return null;
  if (typeof r.vendor_raw !== "string" || typeof r.product_raw !== "string") return null;
  if (typeof r.first_seen_at !== "string" || Number.isNaN(Date.parse(r.first_seen_at))) return null;
  return { cve_id: r.cve_id, vendor_raw: r.vendor_raw, product_raw: r.product_raw, first_seen_at: r.first_seen_at };
}

// Same as ops.alias_key.
const keyOf = (s: string): string => s.trim().toLowerCase();

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function commonest(counts: Map<string, number>): string {
  let best = "";
  let bestN = -1;
  for (const [s, n] of counts) {
    if (n > bestN || (n === bestN && s < best)) {
      best = s;
      bestN = n;
    }
  }
  return best;
}

interface Acc {
  vendorKey: string;
  productKey: string;
  vendors: Map<string, number>;
  products: Map<string, number>;
  cves: Set<string>;
  issues: number;
  firstSeen: string;
}

export function buildReport(rows: unknown[]): Report {
  const accs = new Map<string, Acc>();
  let openIssues = 0;
  let unreadable = 0;
  for (const raw of rows) {
    const r = readRow(raw);
    if (!r) {
      unreadable++;
      continue;
    }
    openIssues++;
    const vendorKey = keyOf(r.vendor_raw);
    const productKey = keyOf(r.product_raw);
    const id = JSON.stringify([vendorKey, productKey]);
    let a = accs.get(id);
    if (!a) {
      a = { vendorKey, productKey, vendors: new Map(), products: new Map(), cves: new Set(), issues: 0, firstSeen: r.first_seen_at };
      accs.set(id, a);
    }
    a.vendors.set(r.vendor_raw, (a.vendors.get(r.vendor_raw) ?? 0) + 1);
    a.products.set(r.product_raw, (a.products.get(r.product_raw) ?? 0) + 1);
    a.cves.add(r.cve_id);
    a.issues++;
    const t = Date.parse(r.first_seen_at);
    const cur = Date.parse(a.firstSeen);
    if (t < cur || (t === cur && r.first_seen_at < a.firstSeen)) a.firstSeen = r.first_seen_at;
  }
  const groups: Group[] = [...accs.values()].map((a) => ({
    vendor: commonest(a.vendors),
    product: commonest(a.products),
    vendorKey: a.vendorKey,
    productKey: a.productKey,
    cves: a.cves.size,
    issues: a.issues,
    firstSeen: a.firstSeen,
    examples: [...a.cves].sort(cmp).slice(0, 3),
  }));
  groups.sort((x, y) => y.cves - x.cves || cmp(x.vendorKey, y.vendorKey) || cmp(x.productKey, y.productKey));
  return { groups, openIssues, distinct: groups.length, unreadable };
}

// Control characters become spaces; long cells are cut and marked.
function clean(s: string): string {
  let out = "";
  for (const ch of s) {
    const c = ch.codePointAt(0) as number;
    out += c < 0x20 || (c >= 0x7f && c <= 0x9f) ? " " : ch;
  }
  const chars = [...out];
  return chars.length > CELL_CAP ? `${chars.slice(0, CELL_CAP).join("")}…` : out;
}

export function mdCell(s: string): string {
  return clean(s)
    .replaceAll("\\", "\\\\")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll("|", "\\|")
    .replaceAll("`", "'")
    .replace(/[[\]()!*_~#]/g, "\\$&")
    .replaceAll("://", ":&#47;&#47;")
    .replace(/www\./gi, (m) => `${m.slice(0, 3)}&#46;`)
    .replaceAll("@", "&#64;");
}

function csvCell(s: string): string {
  let v = clean(s);
  if (/^\s*[=+\-@]/.test(v)) v = `'${v}`;
  return /[",\r\n]/.test(v) ? `"${v.replaceAll('"', '""')}"` : v;
}

export function renderMarkdown(report: Report, generatedAt: Date): string {
  let head = `Unmapped strings, generated ${generatedAt.toISOString()}: ${report.openIssues} open issues, ${report.distinct} distinct strings`;
  if (report.unreadable > 0) head += `, ${report.unreadable} rows not readable (counts cover readable rows only)`;
  const lines = [head, ""];
  if (report.groups.length === 0) {
    lines.push("no unmapped strings");
    return `${lines.join("\n")}\n`;
  }
  lines.push("| Rank | Vendor | Product | CVEs | First seen | Examples |", "| --- | --- | --- | --- | --- | --- |");
  report.groups.forEach((g, i) => {
    lines.push(`| ${i + 1} | ${mdCell(g.vendor)} | ${mdCell(g.product)} | ${g.cves} | ${mdCell(g.firstSeen)} | ${mdCell(g.examples.join(", "))} |`);
  });
  return `${lines.join("\n")}\n`;
}

export function renderCsv(report: Report): string {
  const lines = ["rank,vendor,product,cves,first_seen,examples"];
  report.groups.forEach((g, i) => {
    lines.push([String(i + 1), csvCell(g.vendor), csvCell(g.product), String(g.cves), csvCell(g.firstSeen), csvCell(g.examples.join(" "))].join(","));
  });
  return `${lines.join("\r\n")}\r\n`;
}

function redact(text: string, key: string): string {
  // The trimmed key: padding around a key never reaches an error message, the key itself might.
  const k = key.trim();
  return k ? text.replaceAll(k, "[redacted]") : text;
}

export async function fetchIssues(opts: { url: string; key: string; fetch: FetchLike; pageSize?: number }): Promise<unknown[]> {
  const size = opts.pageSize ?? DEFAULT_PAGE;
  const base = opts.url.replace(/\/+$/, "");
  const all: unknown[] = [];
  // Keyset paging: rows resolved mid-run cannot shift later pages and hide rows.
  let lastId = 0;
  for (;;) {
    const q = new URLSearchParams({
      kind: "eq.unmapped_product",
      resolved_at: "is.null",
      id: `gt.${lastId}`,
      select: "id,cve_id,vendor_raw,product_raw,first_seen_at",
      order: "id.asc",
      limit: String(size),
    });
    let res: Response;
    try {
      res = await opts.fetch(`${base}/rest/v1/ingest_issues?${q}`, {
        headers: { apikey: opts.key, authorization: `Bearer ${opts.key}`, prefer: "count=exact" },
      });
    } catch (e) {
      throw new Error(`request failed: ${redact(e instanceof Error ? e.message : String(e), opts.key)}`);
    }
    if (!res.ok) throw new Error(`ingest_issues request failed: HTTP ${res.status}`);
    let page: unknown;
    try {
      page = JSON.parse(await res.text());
    } catch {
      throw new Error("ingest_issues response was not valid JSON");
    }
    if (!Array.isArray(page)) throw new Error("ingest_issues response was not a list");
    const m = /\/(\d+)$/.exec(res.headers.get("content-range") ?? "");
    if (!m) throw new Error("ingest_issues response has no total in Content-Range");
    const remaining = Number(m[1]);
    if (page.length < remaining && page.length < size) {
      throw new Error(`ingest_issues returned ${page.length} rows but the server reports ${remaining} remaining`);
    }
    all.push(...page);
    if (remaining <= page.length) return all;
    const last = (page[page.length - 1] as { id?: unknown } | undefined)?.id;
    if (typeof last !== "number" || !Number.isSafeInteger(last) || last <= lastId) {
      throw new Error("ingest_issues rows have no usable id for paging");
    }
    lastId = last;
  }
}

function parseArgs(argv: string[]): { csv?: string } | null {
  let csv: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--csv" && argv[i + 1] !== undefined) csv = argv[++i];
    else return null;
  }
  return { csv };
}

export async function runUnmappedReport(d: RunDeps): Promise<number> {
  const args = parseArgs(d.argv);
  if (!args) {
    d.err("unmapped-report: usage: unmapped-report.ts [--csv <path>]");
    return 2;
  }
  const url = d.env.SUPABASE_URL ?? "";
  const key = d.env.SUPABASE_SERVICE_ROLE_KEY ?? "";
  if (!url || !key) {
    d.err("unmapped-report: set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY");
    return 2;
  }
  let report: Report;
  try {
    report = buildReport(await fetchIssues({ url, key, fetch: d.fetch, pageSize: d.pageSize }));
  } catch (e) {
    d.err(`unmapped-report: ${redact(e instanceof Error ? e.message : String(e), key)}`);
    return 1;
  }
  d.out(renderMarkdown(report, d.now()));
  if (args.csv !== undefined) {
    try {
      d.writeFile(args.csv, renderCsv(report));
    } catch (e) {
      d.err(`unmapped-report: could not write the CSV: ${redact(e instanceof Error ? e.message : String(e), key)}`);
      return 1;
    }
  }
  return 0;
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(self)) {
  runUnmappedReport({
    env: process.env,
    argv: process.argv.slice(2),
    fetch: (url, init) => fetch(url, init),
    now: () => new Date(),
    out: (t) => process.stdout.write(t),
    err: (t) => process.stderr.write(`${t}\n`),
    writeFile: (p, t) => writeFileSync(p, t),
  }).then((code) => {
    process.exitCode = code;
  });
}
