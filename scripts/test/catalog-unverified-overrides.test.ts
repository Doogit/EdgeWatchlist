// U2.16 (2026-12-16): the catalog lint and seed payload for per-CVE unverified overrides.
// A vendor file may hold `unverified_overrides`: rows of { cve_id, products: [slug…], reason, evidence, reviewed }.
// Each row makes every clear verdict of the listed products' CNA entries for that CVE unverified (D-47, 2026-12-16).
// The lint rejects: a malformed CVE id; a slug that is not an active product of the same file; a slug listed twice in
// a row; a CVE in two rows (in one file or across files); an empty reason or evidence; a bad date; unknown keys.
// The seed sends the rows as the catalog gives them.
// Written before the build: red until check-catalog.ts knows unverified_overrides.
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { type CatalogFile, checkCatalog, type Issue } from "../check-catalog.ts";
import { seedCatalog } from "../seed-catalog.ts";

// biome-ignore lint/suspicious/noExplicitAny: test builder mutates arbitrary shapes
type Json = any;

function product(slug: string, vendor: string, name: string): Json {
  return { slug, name, kind: null, reviewed: false, aliases: [{ source: "cna", vendor, product: name }], cpe: [], platforms: [], observed: { cves: 0, version_examples: [] } };
}
function vendorFile(slug: string, vendorString: string, products: Json[], extra: Json = {}): Json {
  return {
    vendor: {
      slug,
      name: slug,
      profile: slug,
      status: "pilot",
      vendor_strings: [vendorString],
      filed_by: [],
      own_filers: [],
      own_filer_org_ids: [],
      own_filers_reviewed: false,
    },
    products,
    ...extra,
  };
}
function row(over: Json = {}): Json {
  return {
    cve_id: "CVE-2025-25249",
    products: ["fortios", "fortiswitchmanager"],
    reason: "CNA data leaves out versions the advisory calls affected",
    evidence: "description 7.6.0-7.6.3; NVD <7.6.4; data <=7.6.2",
    reviewed: "2026-12-16",
    ...over,
  };
}
function fortinet(rows: Json[] = [row()]): Json {
  return vendorFile("fortinet", "Fortinet", [product("fortios", "Fortinet", "FortiOS"), product("fortiswitchmanager", "Fortinet", "FortiSwitchManager")], {
    unverified_overrides: rows,
  });
}
const file = (j: Json): CatalogFile => ({ path: `catalog/vendors/${j.vendor.slug}.json`, text: JSON.stringify(j, null, 1) });
const show = (v: Issue[]) => JSON.stringify(v);
const TODAY = "2026-12-16";

function expectIssue(files: Json[], fileName: string, pattern: RegExp): void {
  const v = checkCatalog(files.map(file), TODAY);
  assert.ok(
    v.some((x) => basename(x.file) === fileName && pattern.test(x.message)),
    `wanted ${pattern} in ${fileName}; got ${show(v)}`,
  );
}

test("U2.16-L0 a well-formed unverified_overrides row passes the lint, and the key may be empty", () => {
  assert.deepEqual(checkCatalog([file(fortinet())], TODAY), []);
  assert.deepEqual(checkCatalog([file(fortinet([]))], TODAY), []);
});

test("U2.16-L1 a malformed CVE id is rejected", () => {
  for (const bad of ["CVE-25-25249", "cve-2025-25249", "CVE-2025-252", " CVE-2025-25249", ""]) {
    expectIssue([fortinet([row({ cve_id: bad })])], "fortinet.json", /unverified_overrides\[0\]\.cve_id/);
  }
});

test("U2.16-L2 a slug that is not a product of this vendor file is rejected (unknown, retired or out of scope)", () => {
  expectIssue([fortinet([row({ products: ["fortios", "fortinope"] })])], "fortinet.json", /unverified_overrides\[0\]\.products\[1\]: .*"fortinope"/);
});

test("U2.16-L2 a slug of another vendor file is rejected", () => {
  const other = vendorFile("qnap", "QNAP Systems Inc.", [product("qts", "QNAP Systems Inc.", "QTS")]);
  expectIssue([fortinet([row({ products: ["qts"] })]), other], "fortinet.json", /unverified_overrides\[0\]\.products\[0\]: .*"qts"/);
});

test("U2.16-L3 a slug listed twice in a row is rejected", () => {
  expectIssue([fortinet([row({ products: ["fortios", "fortiswitchmanager", "fortios"] })])], "fortinet.json", /unverified_overrides\[0\]\.products\[2\]: .*"fortios".*twice/);
});

test("U2.16-L4 a CVE in two rows of one file is rejected", () => {
  expectIssue([fortinet([row(), row({ products: ["fortios"] })])], "fortinet.json", /unverified_overrides\[1\]: .*CVE-2025-25249/);
});

test("U2.16-L4 a CVE in rows of two vendor files is rejected", () => {
  const q = vendorFile("qnap", "QNAP Systems Inc.", [product("qts", "QNAP Systems Inc.", "QTS")], {
    unverified_overrides: [row({ products: ["qts"] })],
  });
  expectIssue([fortinet(), q], "qnap.json", /unverified_overrides\[0\]: .*CVE-2025-25249.*fortinet\.json/);
});

test("U2.16-L5 an empty reason is rejected", () => {
  for (const reason of ["", "\t\r\n ", undefined, 3]) expectIssue([fortinet([row({ reason })])], "fortinet.json", /unverified_overrides\[0\]\.reason/);
});

test("U2.16-L5 an empty evidence is rejected", () => {
  for (const evidence of ["", undefined, ["x"]]) expectIssue([fortinet([row({ evidence })])], "fortinet.json", /unverified_overrides\[0\]\.evidence/);
});

test("U2.16-L6 a bad reviewed date is rejected", () => {
  // 0000-01-01 parses in JS but is no Postgres date, so the seed's backstop would refuse it.
  for (const reviewed of ["2026-13-01", "16/12/2026", "0000-01-01", "", undefined]) expectIssue([fortinet([row({ reviewed })])], "fortinet.json", /unverified_overrides\[0\]\.reviewed/);
});

test("U2.16-L7 an unknown key in a row is rejected", () => {
  expectIssue([fortinet([row({ note: "x" })])], "fortinet.json", /unverified_overrides\[0\]\.note: unknown key/);
});

test("U2.16-L8 the shape: an array of objects, products a non-empty array of slugs", () => {
  expectIssue([{ ...fortinet(), unverified_overrides: {} }], "fortinet.json", /unverified_overrides: must be an array/);
  expectIssue([fortinet(["CVE-2025-25249"])], "fortinet.json", /unverified_overrides\[0\]: must be an object/);
  expectIssue([fortinet([row({ products: [] })])], "fortinet.json", /unverified_overrides\[0\]\.products/);
  expectIssue([fortinet([row({ products: "fortios" })])], "fortinet.json", /unverified_overrides\[0\]\.products/);
});

// Item 15 PR 4: from 2026-12-22 a row's evidence must hold a double-quoted phrase (the text the description check found).
const NEW = "2026-12-22";
const QUOTED = 'description "FortiAnalyzer-BigData 7.4.0 and before 7.2.7"; data none';
const messages = (rows: Json[]) =>
  checkCatalog([file(fortinet(rows))], "2026-12-23")
    .map((x) => x.message)
    .filter((m) => /unverified_overrides\[\d+\]/.test(m));

test("I15-L1 evidence needs a quoted phrase on a row reviewed on or after 2026-12-22", () => {
  const m = messages([row({ reviewed: NEW, evidence: "description 7.6.0-7.6.3; NVD <7.6.4" })]);
  assert.ok(m.some((x) => /evidence.*double-quoted phrase/.test(x)), JSON.stringify(m));
  // the existing rule stays: a listed slug must be an active product of this vendor file (shape issues stop the later checks, so a valid row)
  assert.ok(messages([row({ reviewed: NEW, products: ["fortios", "nope"], evidence: QUOTED })]).some((x) => /products\[1\]: no active product "nope"/.test(x)));
  for (const evidence of ['""', '" "', '"ab"', 'foo" bar baz "qux', '"..."', 'one " quote only', "'single quoted phrase'", "\u201Csmart quoted phrase\u201D"]) {
    assert.ok(messages([row({ reviewed: NEW, evidence })]).some((x) => /evidence.*double-quoted phrase/.test(x)), evidence);
  }
  // a quoted phrase passes; a row reviewed before 2026-12-22 is not held to the rule
  assert.deepEqual(messages([row({ reviewed: NEW, evidence: QUOTED })]), []);
  assert.deepEqual(messages([row({ reviewed: "2027-01-05", evidence: QUOTED })]), []);
  assert.deepEqual(messages([row({ reviewed: "2026-12-21" })]), []);
});

// The seed sends the rows as the catalog gives them (the RPC owns the table, as for kev_attributions).
test("U2.16-S1 seed payload: unverified_overrides is sent as the catalog gives it", async () => {
  const realDir = fileURLToPath(new URL("../../catalog/vendors", import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), "seed-overrides-"));
  const realFetch = globalThis.fetch;
  try {
    cpSync(realDir, dir, { recursive: true });
    const p = join(dir, "fortinet.json");
    const j = JSON.parse(readFileSync(p, "utf8"));
    const rows = [row({ cve_id: "CVE-2099-0001", products: ["fortios"] })];
    j.unverified_overrides = rows;
    writeFileSync(p, JSON.stringify(j, null, 1));
    let body = "";
    globalThis.fetch = (async (_u: unknown, init?: { body?: string }) => {
      body = init?.body ?? "";
      return new Response("{}", { status: 200 });
    }) as typeof fetch;
    // a rejected payload is the wrong answer, not an inconclusive one
    await seedCatalog({ url: "http://127.0.0.1:1", key: "k", dir }).catch((e: Error) => assert.fail(`seed rejected a valid unverified_overrides row: ${e.message}`));
    const sent = (JSON.parse(body).p_catalog as Json[]).find((f) => f.vendor.slug === "fortinet");
    assert.deepEqual(sent?.unverified_overrides, rows);
  } finally {
    globalThis.fetch = realFetch;
    rmSync(dir, { recursive: true, force: true });
  }
});
