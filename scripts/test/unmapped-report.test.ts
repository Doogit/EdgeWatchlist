// U2.2 unmapped-report: expected behaviour E1 to E8, offline (fake fetch, in-memory rows).
// E9 (the workflow) is unmapped-report-workflow.test.ts.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildReport,
  type FetchLike,
  fetchIssues,
  type RunDeps,
  renderCsv,
  renderMarkdown,
  runUnmappedReport,
} from "../unmapped-report.ts";

const KEY = "SECRET-SERVICE-KEY-abc123";
const URL_BASE = "https://example.supabase.co";
const NOW = new Date("2026-12-06T09:30:00.000Z");

interface Row {
  cve_id: string;
  vendor_raw: string;
  product_raw: string;
  raw_value?: string;
  first_seen_at: string;
}

let n = 0;
function row(cve: string, vendor: string, product: string, first = "2026-12-01T00:00:00Z", raw = ""): Row {
  n++;
  return { cve_id: cve, vendor_raw: vendor, product_raw: product, raw_value: raw || `v${n}`, first_seen_at: first };
}

// ---- E1 grouping ----

test("E1: a no-break space or a leading BOM does not split a group", () => {
  const r = buildReport([row("CVE-2026-0001", "QNAP Systems Inc.", "QTS"), row("CVE-2026-0002", "QNAP Systems Inc. ", "﻿QTS")]);
  assert.equal(r.groups.length, 1);
  assert.equal(r.groups[0]?.cves, 2);
});

test("E1: spelling, case, whitespace and newline variants of one string are one group; vendors stay apart", () => {
  const r = buildReport([
    row("CVE-2026-0001", "QNAP Systems Inc.", "QTS"),
    row("CVE-2026-0002", "qnap systems inc.", " qts "),
    row("CVE-2026-0003", "QNAP Systems Inc.", "QTS\n"),
    row("CVE-2026-0004", "Other Vendor", "QTS"),
  ]);
  assert.equal(r.groups.length, 2);
  assert.equal(r.distinct, 2);
  const [a, b] = r.groups;
  assert.equal(a?.cves, 3);
  assert.equal(a?.vendorKey, "qnap systems inc.");
  assert.equal(a?.productKey, "qts");
  assert.equal(b?.cves, 1);
  assert.equal(b?.vendorKey, "other vendor");
  assert.equal(r.openIssues, 4);
});

// ---- E2 counting ----

test("E2: the same CVE in two issues of a group counts once in cves, twice in issues", () => {
  const r = buildReport([
    row("CVE-2026-0001", "V", "P", "2026-12-01T00:00:00Z", "a"),
    row("CVE-2026-0001", "V", "P", "2026-11-20T00:00:00Z", "b"),
    row("CVE-2026-0002", "V", "P", "2026-12-03T00:00:00Z", "a"),
  ]);
  assert.equal(r.groups.length, 1);
  const g = r.groups[0];
  assert.equal(g?.cves, 2);
  assert.equal(g?.issues, 3);
  assert.equal(new Date(g?.firstSeen ?? "").toISOString(), "2026-11-20T00:00:00.000Z");
  assert.deepEqual(g?.examples, ["CVE-2026-0001", "CVE-2026-0002"]);
});

test("E2: examples are at most 3 CVE ids, sorted", () => {
  const r = buildReport(["CVE-2026-0009", "CVE-2026-0003", "CVE-2026-0007", "CVE-2026-0001", "CVE-2026-0005"].map((c) => row(c, "V", "P")));
  assert.deepEqual(r.groups[0]?.examples, ["CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0005"]);
});

// ---- E3 order ----

function shuffle<T>(xs: T[], seed: number): T[] {
  const a = [...xs];
  let s = seed;
  for (let i = a.length - 1; i > 0; i--) {
    s = (s * 1103515245 + 12345) & 0x7fffffff;
    const j = s % (i + 1);
    [a[i], a[j]] = [a[j] as T, a[i] as T];
  }
  return a;
}

test("E3: CVE count desc, then vendor key, then product key; identical across input orders", () => {
  const rows = [
    ...[1, 2, 3].map((i) => row(`CVE-2026-01${i}`, "Zeta", "A")),
    ...[1, 2].map((i) => row(`CVE-2026-02${i}`, "Beta", "Y")),
    ...[1, 2].map((i) => row(`CVE-2026-03${i}`, "Beta", "X")),
    ...[1, 2].map((i) => row(`CVE-2026-04${i}`, "Alpha", "Z")),
    row("CVE-2026-0501", "Alpha", "A"),
  ];
  const order = (rs: unknown[]) => buildReport(rs).groups.map((g) => `${g.vendorKey}/${g.productKey}/${g.cves}`);
  assert.deepEqual(order(rows), ["zeta/a/3", "alpha/z/2", "beta/x/2", "beta/y/2", "alpha/a/1"]);
  const base = JSON.stringify(buildReport(rows));
  for (const seed of [1, 2, 3, 4, 5]) assert.equal(JSON.stringify(buildReport(shuffle(rows, seed))), base);
});

// ---- E4 spelling ----

test("E4: the most common spelling is shown; a tie picks the lexically smallest", () => {
  const common = buildReport([
    row("CVE-2026-0001", "V", "qts"),
    row("CVE-2026-0002", "V", "QTS"),
    row("CVE-2026-0003", "V", "QTS"),
  ]);
  assert.equal(common.groups[0]?.product, "QTS");
  const tie = buildReport([row("CVE-2026-0001", "V", "qts"), row("CVE-2026-0002", "V", "QTS")]);
  assert.equal(tie.groups[0]?.product, "QTS");
  assert.equal(tie.groups[0]?.vendor, "V");
});

// ---- E5 paging ----

// The fake serves either offset paging (no id filter) or keyset paging (id=gt.N); rows get ids 1..n.
// onRequest(n, live) runs before the n-th request (0-based) and may remove rows, as a resolving sweep would.
function issuesApi(
  all: Row[],
  opts: { failPage?: number; hideTotal?: boolean; truncateAfter?: number; onRequest?: (n: number, live: (Row & { id: number })[]) => void } = {},
) {
  const urls: string[] = [];
  const headers: Record<string, string>[] = [];
  const live = all.map((r, i) => ({ ...r, id: i + 1 }));
  let calls = 0;
  const f: FetchLike = async (url, init) => {
    urls.push(url);
    headers.push(Object.fromEntries(Object.entries((init.headers ?? {}) as Record<string, string>)));
    opts.onRequest?.(calls, live);
    const u = new URL(url);
    const limit = Number(u.searchParams.get("limit"));
    const offset = Number(u.searchParams.get("offset") ?? 0);
    const gt = /^gt\.(\d+)$/.exec(u.searchParams.get("id") ?? "");
    const pageNo = gt ? calls : offset / limit;
    calls++;
    if (opts.failPage === pageNo) return new Response(`boom ${KEY}`, { status: 500 });
    const base = opts.truncateAfter === undefined ? live : live.slice(0, opts.truncateAfter);
    const matching = gt ? base.filter((r) => r.id > Number(gt[1])) : base;
    const page = matching.slice(gt ? 0 : offset, (gt ? 0 : offset) + limit);
    const total = gt ? live.filter((r) => r.id > Number(gt[1])).length : all.length;
    const end = offset + page.length - 1;
    return new Response(JSON.stringify(page), {
      status: 200,
      headers: { "content-type": "application/json", "content-range": `${page.length ? `${offset}-${end}` : "*"}/${total}` },
    });
  };
  return { f, urls, headers };
}

const ten = (k: number): Row[] => Array.from({ length: k }, (_, i) => row(`CVE-2026-${String(1000 + i)}`, "V", `P${i % 3}`));

test("E5: 2.5 pages are all returned; requests target open unmapped_product issues and carry the key only in headers", async () => {
  const all = ten(5);
  const api = issuesApi(all);
  const got = await fetchIssues({ url: URL_BASE, key: KEY, fetch: api.f, pageSize: 2 });
  assert.equal(got.length, 5);
  assert.deepEqual(
    (got as Row[]).map((r) => r.cve_id),
    all.map((r) => r.cve_id),
  );
  assert.ok(api.urls.length >= 3);
  for (const u of api.urls) {
    assert.ok(u.startsWith(`${URL_BASE}/rest/v1/ingest_issues?`), u);
    assert.ok(!u.includes(KEY), "the key is not in the URL");
    const p = new URL(u).searchParams;
    assert.equal(p.get("kind"), "eq.unmapped_product");
    assert.equal(p.get("resolved_at"), "is.null");
    assert.ok(p.get("order"), "a stable order so pages do not overlap");
  }
  for (const h of api.headers) {
    assert.equal(h.apikey, KEY);
    assert.equal(h.authorization, `Bearer ${KEY}`);
    assert.equal(h.prefer, "count=exact", "the total is requested, so a short read is detected");
  }
});

test("E5: an exact multiple of the page size ends cleanly", async () => {
  const got = await fetchIssues({ url: URL_BASE, key: KEY, fetch: issuesApi(ten(4)).f, pageSize: 2 });
  assert.equal(got.length, 4);
});

test("E5: an error page fails the fetch, and the error never contains the key", async () => {
  await assert.rejects(fetchIssues({ url: URL_BASE, key: KEY, fetch: issuesApi(ten(5), { failPage: 1 }).f, pageSize: 2 }), (e: unknown) => {
    return e instanceof Error && e.message !== "not implemented" && !e.message.includes(KEY);
  });
});

test("E5: fewer rows than the server's Content-Range total fails (no partial report as complete)", async () => {
  await assert.rejects(fetchIssues({ url: URL_BASE, key: KEY, fetch: issuesApi(ten(5), { truncateAfter: 3 }).f, pageSize: 2 }), (e: unknown) => {
    return e instanceof Error && /returned 1 rows but the server reports 3 remaining/.test(e.message);
  });
});

test("E5: a page that is empty while the server reports more remaining fails with the rows-vs-remaining message", async () => {
  await assert.rejects(fetchIssues({ url: URL_BASE, key: KEY, fetch: issuesApi(ten(5), { truncateAfter: 4 }).f, pageSize: 2 }), (e: unknown) => {
    return e instanceof Error && /returned 0 rows but the server reports 1 remaining/.test(e.message);
  });
});

test("E5: a response without a Content-Range total fails", async () => {
  const f: FetchLike = async () => new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
  await assert.rejects(fetchIssues({ url: URL_BASE, key: KEY, fetch: f, pageSize: 2 }), (e: unknown) => {
    return e instanceof Error && /no total in Content-Range/.test(e.message);
  });
});

test("E5: a full page whose last id does not advance fails instead of looping", async () => {
  const f: FetchLike = async () =>
    new Response(JSON.stringify([{ id: 1 }, { id: 1 }]), { status: 200, headers: { "content-range": "0-1/9" } });
  await assert.rejects(fetchIssues({ url: URL_BASE, key: KEY, fetch: f, pageSize: 2 }), (e: unknown) => {
    return e instanceof Error && /no usable id for paging/.test(e.message);
  });
});

test("E5: rows resolved between pages do not make later rows vanish (keyset paging)", async () => {
  const all = ten(6);
  const api = issuesApi(all, {
    onRequest: (n, live) => {
      if (n === 1) live.splice(0, 2); // the sweep resolves the two rows already fetched
    },
  });
  const got = (await fetchIssues({ url: URL_BASE, key: KEY, fetch: api.f, pageSize: 2 })) as Row[];
  assert.deepEqual(
    got.map((r) => r.cve_id),
    all.map((r) => r.cve_id),
  );
  for (const u of api.urls) assert.ok(!new URL(u).searchParams.has("offset"), "no offset paging");
});

test("E5: the request selects id and orders by it", async () => {
  const api = issuesApi(ten(1));
  await fetchIssues({ url: URL_BASE, key: KEY, fetch: api.f, pageSize: 2 });
  const p = new URL(api.urls[0] as string).searchParams;
  assert.ok((p.get("select") ?? "").split(",").includes("id"));
  assert.equal(p.get("order"), "id.asc");
});

function deps(over: Partial<RunDeps> & { fetch: FetchLike }): RunDeps & { outs: string[]; errs: string[]; files: Record<string, string> } {
  const outs: string[] = [];
  const errs: string[] = [];
  const files: Record<string, string> = {};
  return {
    env: { SUPABASE_URL: URL_BASE, SUPABASE_SERVICE_ROLE_KEY: KEY },
    argv: [],
    now: () => NOW,
    out: (t) => outs.push(t),
    err: (t) => errs.push(t),
    writeFile: (p, t) => {
      files[p] = t;
    },
    pageSize: 2,
    ...over,
    outs,
    errs,
    files,
  };
}

test("E5: the CLI exits 1 on a failed page and prints no table", async () => {
  const d = deps({ fetch: issuesApi(ten(5), { failPage: 1 }).f });
  assert.equal(await runUnmappedReport(d), 1);
  assert.ok(!d.outs.join("\n").includes("| "), "no table on failure");
  assert.ok(d.errs.length > 0);
});

test("CLI: exit 0 with the table; --csv writes the file; an empty list says so", async () => {
  const d = deps({ fetch: issuesApi(ten(5)).f, argv: ["--csv", "out.csv"] });
  assert.equal(await runUnmappedReport(d), 0);
  assert.match(d.outs.join("\n"), /\| *1 *\|/);
  assert.ok(d.files["out.csv"]?.startsWith("rank,vendor,product,cves,first_seen,examples"));
  const e = deps({ fetch: issuesApi([]).f });
  assert.equal(await runUnmappedReport(e), 0);
  assert.match(e.outs.join("\n"), /no unmapped strings/);
});

test("CLI: missing SUPABASE_URL or key is a usage error (exit 2) and nothing is fetched", async () => {
  for (const env of [{ SUPABASE_URL: URL_BASE }, { SUPABASE_SERVICE_ROLE_KEY: KEY }, {}]) {
    let called = 0;
    const d = deps({
      env,
      fetch: async () => {
        called++;
        return new Response("[]");
      },
    });
    assert.equal(await runUnmappedReport(d), 2);
    assert.equal(called, 0);
    assert.ok(!(d.outs.join("") + d.errs.join("")).includes(KEY));
  }
});

// ---- E6 hostile strings ----

const HOSTILE = [
  "a|b",
  "back`tick`",
  "line1\nline2\r\nline3",
  "<script>alert(1)</script>",
  "=cmd()|' /C calc'!A0",
  "+SUM(1)",
  "-2+3",
  "@SUM(1)",
  "with,comma and \"quote\"",
  "x".repeat(10_000),
  "ctl\u0000\u0007\u001b[31mred",
];

function hostileRows(): Row[] {
  return HOSTILE.map((p, i) => row(`CVE-2026-${7000 + i}`, "Hostile Vendor", p));
}

function hasControl(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

function mdCells(line: string): string[] {
  // split on pipes not preceded by a backslash; drop the empty edges
  const parts = line.split(/(?<!\\)\|/);
  return parts.slice(1, -1).map((c) => c.trim());
}

test("E6: hostile strings give a valid Markdown table: one row per group, the same column count, no raw break-outs", () => {
  const r = buildReport(hostileRows());
  assert.equal(r.groups.length, HOSTILE.length);
  const md = renderMarkdown(r, NOW);
  const tableLines = md.split("\n").filter((l) => l.startsWith("|"));
  assert.equal(tableLines.length, 2 + r.groups.length, "header + separator + one line per group");
  const width = mdCells(tableLines[0] as string).length;
  assert.equal(width, 6, "rank, vendor, product, CVEs, first seen, examples");
  for (const l of tableLines) assert.equal(mdCells(l).length, width, `column count: ${l.slice(0, 80)}`);
  assert.ok(!md.includes("`"), "backticks are escaped or removed");
  assert.ok(!hasControl(md.replaceAll("\n", "")), "control characters are replaced");
  for (const l of md.split("\n")) assert.ok(l.length < 2000, "no line carries a 10 kB cell");
  assert.ok(md.includes("…"), "the capped cell is marked with an ellipsis");
  assert.ok(!md.includes("<") && !md.includes(">"), "no raw angle brackets reach the Markdown");
  assert.ok(md.includes("&lt;script&gt;alert\\(1\\)&lt;/script&gt;"), "angle brackets are HTML-escaped");
});

test("E6: ampersand and backslash are escaped first, so entities and pipes stay literal", () => {
  const md = renderMarkdown(buildReport([row("CVE-2026-7100", "V", "a&lt;b"), row("CVE-2026-7101", "V", "x\\|y")]), NOW);
  assert.ok(md.includes("a&amp;lt;b"), "an existing entity is shown literally, not decoded");
  assert.ok(md.includes("x\\\\\\|y"), "a backslash is doubled and the pipe is escaped");
});

test("E6: Markdown links, images, emphasis, headings and autolinks in CNA strings render as plain text", () => {
  const hostile = ["[click](https://evil.example)", "![img](https://evil.example/x.png)", "*bold* _em_ ~~del~~ #tag", "see www.evil.example now"];
  const md = renderMarkdown(buildReport(hostile.map((p, i) => row(`CVE-2026-${7200 + i}`, "V", p))), NOW);
  assert.ok(md.includes("\\[click\\]\\(https:&#47;&#47;evil.example\\)"), md);
  assert.ok(md.includes("\\!\\[img\\]\\(https:&#47;&#47;evil.example/x.png\\)"), md);
  assert.ok(md.includes("\\*bold\\* \\_em\\_ \\~\\~del\\~\\~ \\#tag"), md);
  assert.ok(md.includes("see www&#46;evil.example now"), md);
  assert.ok(!md.includes("://"), "no autolink scheme survives");
});

test("E6: an e-mail address in a CNA string does not become a mailto autolink", () => {
  const md = renderMarkdown(buildReport([row("CVE-2026-7300", "V", "psirt@evil.example")]), NOW);
  assert.ok(md.includes("psirt&#64;evil.example"), md);
  assert.ok(!md.includes("@"), "no raw @ reaches the Markdown");
});

// Minimal RFC 4180 parser for the round trip.
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let cur: string[] = [];
  let cell = "";
  let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    if (q) {
      if (c === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (c === '"') q = false;
      else cell += c;
    } else if (c === '"') q = true;
    else if (c === ",") {
      cur.push(cell);
      cell = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      cur.push(cell);
      rows.push(cur);
      cur = [];
      cell = "";
    } else cell += c;
  }
  if (cell !== "" || cur.length) {
    cur.push(cell);
    rows.push(cur);
  }
  return rows;
}

test("E6: the CSV parses back to the same values, with the formula guard and the cap applied", () => {
  const r = buildReport([
    row("CVE-2026-0001", "=cmd()", "with,comma and \"quote\""),
    row("CVE-2026-0002", "+1", "-2"),
    row("CVE-2026-0003", "@x", "<script>alert(1)</script>"),
    row("CVE-2026-0004", "V", "pipe|and`tick`"),
    row("CVE-2026-0005", "V", "x".repeat(10_000)),
    row("CVE-2026-0006", "V", "two\nlines"),
  ]);
  const recs = parseCsv(renderCsv(r));
  assert.deepEqual(recs[0], ["rank", "vendor", "product", "cves", "first_seen", "examples"]);
  assert.equal(recs.length, 1 + r.groups.length, "a newline in a value does not add a record");
  for (const rec of recs) assert.equal(rec.length, 6);
  const byProduct = new Map(recs.slice(1).map((x) => [x[2] as string, x]));
  assert.equal(byProduct.get("with,comma and \"quote\"")?.[1], "'=cmd()");
  assert.equal(byProduct.get("'-2")?.[1], "'+1");
  assert.equal(byProduct.get("<script>alert(1)</script>")?.[1], "'@x");
  assert.ok(byProduct.has("pipe|and`tick`"), "pipes and backticks are plain in CSV");
  const long = recs.slice(1).find((x) => (x[2] as string).startsWith("xxx"));
  assert.ok(long && (long[2] as string).length <= 201 && (long[2] as string).endsWith("…"));
  for (const rec of recs.slice(1)) assert.ok(!hasControl(rec[2] as string));
});

// ---- E7 secrets ----

test("E7: a server that echoes the key in an error body does not leak it to stdout, stderr or files", async () => {
  const d = deps({
    argv: ["--csv", "o.csv"],
    fetch: async () => new Response(`bad key ${KEY} and Bearer ${KEY}`, { status: 401 }),
  });
  assert.equal(await runUnmappedReport(d), 1);
  const all = d.outs.join("\n") + d.errs.join("\n") + JSON.stringify(d.files);
  assert.ok(!all.includes(KEY));
  assert.ok(d.errs.length > 0, "the failure is reported");
});

test("E7: a network error whose message contains the key does not leak it", async () => {
  const d = deps({
    fetch: async () => {
      throw new Error(`connect failed for apikey=${KEY}`);
    },
  });
  assert.equal(await runUnmappedReport(d), 1);
  assert.ok(!(d.outs.join("\n") + d.errs.join("\n")).includes(KEY));
  assert.ok(d.errs.length > 0);
  await assert.rejects(
    fetchIssues({
      url: URL_BASE,
      key: KEY,
      fetch: async () => {
        throw new Error(`connect failed for apikey=${KEY}`);
      },
    }),
    (e: unknown) => e instanceof Error && e.message !== "not implemented" && !e.message.includes(KEY),
  );
});

test("E7: malformed JSON from the server fails with exit 1, no key in output", async () => {
  const d = deps({ fetch: async () => new Response(`{not json ${KEY}`, { status: 200 }) });
  assert.equal(await runUnmappedReport(d), 1);
  assert.ok(!(d.outs.join("\n") + d.errs.join("\n")).includes(KEY));
});

// ---- E8 invalid rows ----

test("E8: invalid rows are counted in the totals, listed nowhere, and valid rows still report", () => {
  const bad: unknown[] = [
    { vendor_raw: "BADVENDOR-1", product_raw: "p", first_seen_at: "2026-12-01T00:00:00Z" }, // no cve_id
    { cve_id: "CVE-2026-9999", vendor_raw: 42, product_raw: "BADPRODUCT-2", first_seen_at: "2026-12-01T00:00:00Z" },
    { cve_id: "CVE-2026-9998", vendor_raw: "BADVENDOR-3", product_raw: "p", first_seen_at: "not a date" },
    null,
    "a string",
    42,
  ];
  const good = [row("CVE-2026-0001", "V", "P"), row("CVE-2026-0002", "V", "P")];
  const r = buildReport([...good, ...bad]);
  assert.equal(r.unreadable, 6);
  assert.equal(r.openIssues, 2);
  assert.equal(r.groups.length, 1);
  assert.equal(r.groups[0]?.cves, 2);
  const md = renderMarkdown(r, NOW);
  assert.match(md, /6 rows not readable/);
  assert.ok(!/BADVENDOR|BADPRODUCT|CVE-2026-999/.test(md), "bad rows are not listed");
  assert.ok(!/BADVENDOR|BADPRODUCT|CVE-2026-999/.test(renderCsv(r)));
});

test("E8: the totals line gives open issues, distinct strings and the generated-at time", () => {
  const r = buildReport([row("CVE-2026-0001", "V", "P"), row("CVE-2026-0002", "V", "Q"), row("CVE-2026-0002", "V", "Q")]);
  const md = renderMarkdown(r, NOW);
  const head = md.split("\n").find((l) => l.includes(NOW.toISOString()));
  assert.ok(head, "a line carries the generated-at time");
  assert.match(head, /3 open issues/);
  assert.match(head, /2 distinct strings/);
  assert.ok(!/not readable/.test(md), "no unreadable note when every row is readable");
});

test("a failing --csv write exits 1 with a controlled message after the table is printed", async () => {
  const d = deps({
    fetch: issuesApi(ten(3)).f,
    argv: ["--csv", "/no/such/dir/out.csv"],
    writeFile: () => {
      throw new Error(`ENOENT: no such file or directory, open '/no/such/dir/out.csv' ${KEY}`);
    },
  });
  const code = await runUnmappedReport(d).catch(() => "threw");
  assert.equal(code, 1);
  assert.match(d.errs.join("\n"), /unmapped-report: could not write the CSV/);
  assert.ok(!(d.outs.join("\n") + d.errs.join("\n")).includes(KEY));
});

test("the header says the counts cover readable rows only when some rows are unreadable", () => {
  const md = renderMarkdown(buildReport([row("CVE-2026-0001", "V", "P"), null]), NOW);
  assert.match(md, /1 rows not readable \(counts cover readable rows only\)/);
});

test("the CSV formula guard also applies after leading whitespace", () => {
  const csv = renderCsv(buildReport([row("CVE-2026-0001", " =HYPERLINK(1)", " \t+cmd", "2026-12-01T00:00:00Z")]));
  const line = csv.split("\r\n")[1] ?? "";
  assert.ok(/^1,'/.test(line), line);
  assert.ok(line.includes(",'") && !/,\s+[=+]/.test(line), line);
});

test("E7: a whitespace-padded key is still redacted from error output", async () => {
  const d = deps({
    env: { SUPABASE_URL: URL_BASE, SUPABASE_SERVICE_ROLE_KEY: ` ${KEY}\n` },
    fetch: async () => {
      throw new Error(`connect failed for apikey=${KEY}`);
    },
  });
  assert.equal(await runUnmappedReport(d), 1);
  assert.ok(!(d.outs.join("\n") + d.errs.join("\n")).includes(KEY));
});
