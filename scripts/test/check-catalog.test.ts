import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { type CatalogFile, checkCatalog, checkCatalogDir, type Issue } from "../check-catalog.ts";

const repoRoot = fileURLToPath(new URL("../../", import.meta.url));
const fx = fileURLToPath(new URL("./fixtures/catalog/", import.meta.url));
const script = fileURLToPath(new URL("../check-catalog.ts", import.meta.url));

const show = (v: Issue[]) => JSON.stringify(v);

// biome-ignore lint/suspicious/noExplicitAny: test builder mutates arbitrary shapes
type Json = any;

function vendorFile(slug: string, products: Json[] = [product(`${slug}-os`, slug, `${slug}OS`)]): Json {
  return {
    vendor: {
      slug,
      name: slug,
      profile: slug,
      status: "pilot",
      vendor_strings: [slug],
      filed_by: [],
      own_filers: [],
      own_filer_org_ids: [],
      own_filers_reviewed: false,
    },
    products,
  };
}

function product(slug: string, vendor: string, name: string): Json {
  return {
    slug,
    name,
    kind: null,
    reviewed: false,
    aliases: [{ source: "cna", vendor, product: name }],
    cpe: [],
    platforms: [],
    observed: { cves: 0, version_examples: [] },
  };
}

const file = (j: Json, name = `${j.vendor.slug}.json`): CatalogFile => ({
  path: `catalog/vendors/${name}`,
  text: JSON.stringify(j, null, 1),
});

function expectIssue(files: CatalogFile[], fileName: string, pattern: RegExp): void {
  const v = checkCatalog(files);
  assert.ok(v.length >= 1, "expected an issue");
  assert.ok(
    v.some((x) => basename(x.file) === fileName && pattern.test(x.message)),
    show(v),
  );
}

function expectIssueToday(files: CatalogFile[], fileName: string, pattern: RegExp): void {
  const v = checkCatalog(files, "2026-11-10");
  assert.ok(
    v.some((x) => basename(x.file) === fileName && pattern.test(x.message)),
    show(v),
  );
}

test("catalog: real tree passes", () => {
  assert.deepEqual(checkCatalogDir(`${repoRoot}catalog/vendors`), []);
});

test("catalog: minimal valid vendor file passes", () => {
  assert.deepEqual(checkCatalog([file(vendorFile("acme"))]), []);
});

test("catalog: good fixture dir passes", () => {
  assert.deepEqual(checkCatalogDir(`${fx}good`), []);
});

test("catalog: a missing dir gives one issue, and the CLI exits 1 on it", () => {
  const dir = `${fx}does-not-exist`;
  assert.deepEqual(checkCatalogDir(dir), [{ file: dir, message: "catalog directory not found" }]);
  const r = spawnSync(process.execPath, ["--import", "tsx", script, dir], { encoding: "utf8" });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stderr, /catalog directory not found/);
});

test("catalog: optional vendor notes and a string kind pass", () => {
  const j = vendorFile("acme");
  j.vendor.notes = "n";
  j.products[0].kind = "firewall";
  assert.deepEqual(checkCatalog([file(j)]), []);
});

test("catalog: malformed JSON names the file and does not throw", () => {
  expectIssue([{ path: "catalog/vendors/broken.json", text: "{ nope" }], "broken.json", /json/i);
});

test("catalog: top level that is not an object names the file", () => {
  expectIssue([{ path: "catalog/vendors/arr.json", text: "[]" }], "arr.json", /object/);
});

test("catalog: no files at all is an issue, not a silent pass", () => {
  const v = checkCatalog([]);
  assert.ok(v.length >= 1, show(v));
});

test("catalog: empty directory is an issue naming the directory", () => {
  const dir = mkdtempSync(join(tmpdir(), "catalog-empty-"));
  try {
    const v = checkCatalogDir(dir);
    assert.ok(v.length >= 1, show(v));
    assert.ok(
      v.some((x) => x.file.includes(basename(dir))),
      show(v),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog: an out_of_scope vendor that is not in vendor_strings is reported", () => {
  const j = vendorFile("acme");
  j.out_of_scope = [{ source: "cna", vendor: "Other Corp", product: "Thing", reason: "not an edge device" }];
  expectIssue([file(j)], "acme.json", /out_of_scope\[0\].*vendor_strings/);
  j.out_of_scope[0].vendor = " ACME ";
  assert.deepEqual(checkCatalog([file(j)]), [], "case and spacing do not matter");
});

test("catalog: a product alias vendor that is not in vendor_strings is reported", () => {
  const j = vendorFile("acme");
  j.products[0].aliases[0].vendor = "Other Corp";
  expectIssue([file(j)], "acme.json", /aliases\[0\].*vendor_strings/);
});

test("catalog: a vendor file not named in lower-case *.json is reported", () => {
  const v = checkCatalogDir(`${fx}upper`);
  assert.ok(
    v.some((x) => basename(x.file) === "acme.JSON"),
    show(v),
  );
});

test("catalog: missing vendor.slug fails", () => {
  const j = vendorFile("acme");
  delete j.vendor.slug;
  expectIssue([file(j, "acme.json")], "acme.json", /slug/);
});

test("catalog: missing products fails", () => {
  const j = vendorFile("acme");
  delete j.products;
  expectIssue([file(j)], "acme.json", /products/);
});

test("catalog: loose values fail: empty cpe, platforms and version_examples entries, duplicate vendor_strings, no products, unsafe cves", () => {
  const cases: [string, (j: Json) => void, RegExp][] = [
    ["empty cpe entry", (j) => (j.products[0].cpe = [""]), /cpe\[0\]/],
    ["empty platforms entry", (j) => (j.products[0].platforms = ["  "]), /platforms\[0\]/],
    ["empty version_examples entry", (j) => (j.products[0].observed.version_examples = [""]), /version_examples\[0\]/],
    ["duplicate vendor_strings", (j) => (j.vendor.vendor_strings = ["acme", " ACME "]), /vendor_strings\[1\].*twice/],
    ["no products", (j) => (j.products = []), /products: must not be empty/],
    ["cves 1e21", (j) => (j.products[0].observed.cves = 1e21), /cves/],
  ];
  for (const [what, edit, pattern] of cases) {
    const j = vendorFile("acme");
    edit(j);
    const v = checkCatalog([file(j)]);
    assert.ok(
      v.some((x) => basename(x.file) === "acme.json" && pattern.test(x.message)),
      `${what}: ${show(v)}`,
    );
  }
});

test("catalog: missing product aliases fails", () => {
  const j = vendorFile("acme");
  delete j.products[0].aliases;
  expectIssue([file(j)], "acme.json", /aliases/);
});

test("catalog: empty product aliases fails", () => {
  const j = vendorFile("acme");
  j.products[0].aliases = [];
  expectIssue([file(j)], "acme.json", /aliases/);
});

test("catalog: missing alias product fails", () => {
  const j = vendorFile("acme");
  delete j.products[0].aliases[0].product;
  expectIssue([file(j)], "acme.json", /product/);
});

test("catalog: empty alias vendor string fails", () => {
  const j = vendorFile("acme");
  j.products[0].aliases[0].vendor = "  ";
  expectIssue([file(j)], "acme.json", /vendor/);
});

test("catalog: reviewed as a string fails", () => {
  const j = vendorFile("acme");
  j.products[0].reviewed = "no";
  expectIssue([file(j)], "acme.json", /reviewed/);
});

test("catalog: negative observed.cves fails", () => {
  const j = vendorFile("acme");
  j.products[0].observed.cves = -1;
  expectIssue([file(j)], "acme.json", /cves/);
});

test("catalog: numeric kind fails", () => {
  const j = vendorFile("acme");
  j.products[0].kind = 3;
  expectIssue([file(j)], "acme.json", /kind/);
});

test("catalog: non-string cpe entry fails", () => {
  const j = vendorFile("acme");
  j.products[0].cpe = [1];
  expectIssue([file(j)], "acme.json", /cpe/);
});

test("catalog: own_filers_reviewed missing fails", () => {
  const j = vendorFile("acme");
  delete j.vendor.own_filers_reviewed;
  expectIssue([file(j)], "acme.json", /own_filers_reviewed/);
});

test("catalog: unknown vendor key fails", () => {
  const j = vendorFile("acme");
  j.vendor.slugg = "acme";
  expectIssue([file(j)], "acme.json", /slugg/);
});

test("catalog: unknown product key fails", () => {
  const j = vendorFile("acme");
  j.products[0].alias = [];
  expectIssue([file(j)], "acme.json", /alias\b/);
});

test("catalog: unknown alias key fails", () => {
  const j = vendorFile("acme");
  j.products[0].aliases[0].extra = "x";
  expectIssue([file(j)], "acme.json", /extra/);
});

test("catalog: unknown top-level key fails", () => {
  const j = vendorFile("acme");
  j.version_patterns = [];
  expectIssue([file(j)], "acme.json", /version_patterns/);
});

for (const bad of ["Acme", "acme_os", "-acme", "acme-", "acme--os", ""]) {
  test(`catalog: product slug ${JSON.stringify(bad)} fails`, () => {
    const j = vendorFile("acme");
    j.products[0].slug = bad;
    expectIssue([file(j)], "acme.json", /slug/);
  });
}

test("catalog: bad vendor slug fails", () => {
  const j = vendorFile("acme");
  j.vendor.slug = "Acme Inc";
  expectIssue([file(j, "acme.json")], "acme.json", /slug/);
});

test("catalog: file name that is not <vendor.slug>.json fails", () => {
  expectIssue([file(vendorFile("acme"), "acme-networks.json")], "acme-networks.json", /acme\.json/);
});

test("catalog: duplicate vendor slug across two files fails", () => {
  const a = vendorFile("acme");
  const b = vendorFile("acme", [product("acme-two", "Acme Two", "Two")]);
  const v = checkCatalog([file(a, "acme.json"), { path: "other/acme.json", text: JSON.stringify(b) }]);
  assert.ok(
    v.some((x) => /acme/.test(x.message) && /duplicate|already/i.test(x.message)),
    show(v),
  );
});

test("catalog: duplicate product slug within a vendor fails", () => {
  const j = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS"), product("acme-os", "Acme", "AcmeOS Two")]);
  expectIssue([file(j)], "acme.json", /acme-os/);
});

test("catalog: duplicate product slug across vendors fails", () => {
  const a = vendorFile("acme", [product("shared-os", "Acme", "AcmeOS")]);
  const b = vendorFile("other", [product("shared-os", "Other", "OtherOS")]);
  const v = checkCatalog([file(a), file(b)]);
  assert.ok(
    v.some((x) => /shared-os/.test(x.message)),
    show(v),
  );
});

test("catalog: duplicate alias within a vendor fails, case and spaces ignored", () => {
  const p2 = product("acme-os-two", "Acme", "AcmeOS Two");
  p2.aliases.push({ source: "cna", vendor: "ACME", product: "  acmeos " });
  const j = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS"), p2]);
  expectIssue([file(j)], "acme.json", /alias/i);
});

test("catalog: same alias twice in one product fails", () => {
  const j = vendorFile("acme");
  j.products[0].aliases.push({ ...j.products[0].aliases[0] });
  expectIssue([file(j)], "acme.json", /alias/i);
});

test("catalog: alias collision across vendors names both files", () => {
  const a = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS")]);
  const b = vendorFile("other", [product("other-os", "acme", "ACMEOS")]);
  const v = checkCatalog([file(a), file(b)]);
  assert.ok(
    v.some((x) => /alias/i.test(x.message) && x.message.includes("acme.json") && basename(x.file) === "other.json"),
    show(v),
  );
});

test("catalog: bad fixture dir reports the broken file and the cross-vendor collision", () => {
  const v = checkCatalogDir(`${fx}bad`);
  assert.ok(
    v.some((x) => basename(x.file) === "broken.json"),
    show(v),
  );
  assert.ok(
    v.some((x) => basename(x.file) === "other.json" && x.message.includes("acme.json")),
    show(v),
  );
});

test("catalog: CLI exits 1 and names the file on the bad dir", () => {
  const r = spawnSync(process.execPath, ["--import", "tsx", script, `${fx}bad`], { encoding: "utf8" });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout + r.stderr, /broken\.json/);
});

test("catalog: CLI exits 0 on the good dir", () => {
  const r = spawnSync(process.execPath, ["--import", "tsx", script, `${fx}good`], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

// --- U3.9 lifecycle rows and links (P4 lint) ---

const row = (over: Json = {}): Json => ({
  train: "10.2",
  eol_date: null,
  status: "supported",
  source_url: "https://acme.example/lifecycle",
  as_of: "2026-11-01",
  ...over,
});

const star = (over: Json = {}): Json => ({
  train: "*",
  eol_date: null,
  status: "unknown",
  source_url: null,
  as_of: "2026-11-01",
  ...over,
});

function lifecycle(trains: Json[], mutate?: (j: Json) => void): CatalogFile[] {
  const j = vendorFile("acme");
  j.vendor.hosts = ["acme.example"];
  j.products[0].trains = trains;
  mutate?.(j);
  return [file(j)];
}

test("catalog lifecycle: a row with all fields, upgrade_url and hardware_eol_url passes", () => {
  const files = lifecycle([row({ eol_date: "2027-06-30" })], (j) => {
    j.products[0].upgrade_url = "https://acme.example/upgrade";
    j.vendor.hardware_eol_url = "https://acme.example/hardware-eol";
  });
  assert.deepEqual(checkCatalog(files), []);
});

test("catalog lifecycle: a product-level unknown row with source_url null passes", () => {
  assert.deepEqual(checkCatalog(lifecycle([star()])), []);
});

test("catalog lifecycle: a train row with no source_url fails, naming the file", () => {
  const r = row();
  delete r.source_url;
  expectIssue(lifecycle([r]), "acme.json", /source_url: must be a URL/);
});

test("catalog lifecycle: a train row with source_url null fails", () => {
  expectIssue(lifecycle([row({ source_url: null })]), "acme.json", /source_url: must be a URL/);
});

test("catalog lifecycle: a row with no as_of fails, naming the file", () => {
  const r = row();
  delete r.as_of;
  expectIssue(lifecycle([r]), "acme.json", /as_of: must be a YYYY-MM-DD date/);
});

test("catalog lifecycle: the unknown row with no as_of fails", () => {
  const r = star();
  delete r.as_of;
  expectIssue(lifecycle([r]), "acme.json", /as_of: must be a YYYY-MM-DD date/);
});

test("catalog lifecycle: a non-https source_url fails", () => {
  expectIssue(lifecycle([row({ source_url: "http://acme.example/lifecycle" })]), "acme.json", /source_url: must be https/);
});

test("catalog lifecycle: a source_url host not in vendor hosts fails", () => {
  expectIssue(lifecycle([row({ source_url: "https://endoflife.example/acme" })]), "acme.json", /source_url: host "endoflife\.example" is not in vendor\.hosts/);
});

test("catalog lifecycle: a non-https upgrade_url fails", () => {
  const files = lifecycle([row()], (j) => {
    j.products[0].upgrade_url = "http://acme.example/upgrade";
  });
  expectIssue(files, "acme.json", /upgrade_url: must be https/);
});

test("catalog lifecycle: an upgrade_url host not in vendor hosts fails", () => {
  const files = lifecycle([row()], (j) => {
    j.products[0].upgrade_url = "https://other.example/upgrade";
  });
  expectIssue(files, "acme.json", /upgrade_url: host "other\.example" is not in vendor\.hosts/);
});

test("catalog lifecycle: a non-https hardware_eol_url fails", () => {
  const files = lifecycle([row()], (j) => {
    j.vendor.hardware_eol_url = "http://acme.example/hw";
  });
  expectIssue(files, "acme.json", /hardware_eol_url: must be https/);
});

test("catalog lifecycle: a hardware_eol_url host not in vendor hosts fails", () => {
  const files = lifecycle([row()], (j) => {
    j.vendor.hardware_eol_url = "https://other.example/hw";
  });
  expectIssue(files, "acme.json", /hardware_eol_url: host "other\.example" is not in vendor\.hosts/);
});

test("catalog lifecycle: a * row beside other rows fails", () => {
  expectIssue(lifecycle([star(), row()]), "acme.json", /"\*" must be the only row for this product/);
});

test("catalog lifecycle: a * row with a status other than unknown fails", () => {
  expectIssue(lifecycle([star({ status: "supported" })]), "acme.json", /a "\*" row must be unknown/);
});

test("catalog lifecycle: a * row with a non-null source_url fails", () => {
  expectIssue(lifecycle([star({ source_url: "https://acme.example/lifecycle" })]), "acme.json", /a "\*" row must have source_url null/);
});

test("catalog lifecycle: a * row with a non-null eol_date fails", () => {
  expectIssue(lifecycle([star({ eol_date: "2027-01-01" })]), "acme.json", /a "\*" row must have eol_date null/);
});

test("catalog lifecycle: a status outside supported, end_of_life, unknown fails", () => {
  expectIssue(lifecycle([row({ status: "retired" })]), "acme.json", /status: must be supported, end_of_life or unknown/);
});

test("catalog lifecycle: a train listed twice for one product fails", () => {
  expectIssue(lifecycle([row(), row({ as_of: "2026-10-01" })]), "acme.json", /train: "10\.2" listed twice for this product/);
});

test("catalog lifecycle: supported with eol_date on its as_of fails", () => {
  expectIssue(lifecycle([row({ eol_date: "2026-11-01" })]), "acme.json", /on or before its as_of/);
});

test("catalog lifecycle: supported with eol_date before its as_of fails", () => {
  expectIssue(lifecycle([row({ eol_date: "2025-01-01" })]), "acme.json", /on or before its as_of/);
});

test("catalog lifecycle: an impossible as_of date is an issue, not a crash", () => {
  let v: Issue[] = [];
  assert.doesNotThrow(() => {
    v = checkCatalog(lifecycle([row({ as_of: "2026-13-01" })]));
  });
  assert.ok(
    v.some((x) => basename(x.file) === "acme.json" && /as_of: must be a YYYY-MM-DD date/.test(x.message)),
    show(v),
  );
});

test("catalog lifecycle: an impossible eol_date is an issue, not a crash", () => {
  let v: Issue[] = [];
  assert.doesNotThrow(() => {
    v = checkCatalog(lifecycle([row({ eol_date: "2026-02-32" })]));
  });
  assert.ok(
    v.some((x) => basename(x.file) === "acme.json" && /eol_date: must be YYYY-MM-DD or null/.test(x.message)),
    show(v),
  );
});

// as_of is checked against an injected today (UTC date) with one day of slack.
const TODAY = "2026-11-10";

test("catalog lifecycle: as_of equal to today passes", () => {
  assert.deepEqual(checkCatalog(lifecycle([row({ as_of: "2026-11-10" })]), TODAY), []);
});

test("catalog lifecycle: as_of one day after today passes (slack for timezones east of UTC)", () => {
  assert.deepEqual(checkCatalog(lifecycle([row({ as_of: "2026-11-11" })]), TODAY), []);
});

test("catalog lifecycle: as_of two days after today fails as in the future", () => {
  expectIssueToday(lifecycle([row({ as_of: "2026-11-12" })]), "acme.json", /as_of: is in the future/);
});

test("catalog lifecycle: a row past its eol_date only because time passed passes", () => {
  // eol_date is after as_of, and the injected today is past it.
  assert.deepEqual(checkCatalog(lifecycle([row({ eol_date: "2026-11-15", as_of: "2026-11-01" })]), "2027-01-01"), []);
});

// --- U2.4 own_filer_org_ids (vendor, required) and version_hint (product, optional) ---

const ORG_A = "d1c1063e-7a18-46af-9102-31f8928bc633";
const ORG_B = "6abe59d8-c742-4dff-8ce8-9b0ca1073da8";

test("catalog own_filer_org_ids: lowercase UUIDs pass", () => {
  const j = vendorFile("acme");
  j.vendor.own_filer_org_ids = [ORG_A, ORG_B];
  assert.deepEqual(checkCatalog([file(j)]), []);
});

test("catalog own_filer_org_ids: missing fails, so a deleted line cannot clear the database value", () => {
  const j = vendorFile("acme");
  delete j.vendor.own_filer_org_ids;
  expectIssue([file(j)], "acme.json", /own_filer_org_ids: must be an array/);
});

test("catalog own_filer_org_ids: a string instead of an array fails", () => {
  const j = vendorFile("acme");
  j.vendor.own_filer_org_ids = ORG_A;
  expectIssue([file(j)], "acme.json", /own_filer_org_ids: must be an array/);
});

for (const bad of [ORG_A.toUpperCase(), "not-a-uuid", `${ORG_A}0`, "d1c1063e7a1846af910231f8928bc633", "", 7]) {
  test(`catalog own_filer_org_ids: entry ${JSON.stringify(bad)} fails`, () => {
    const j = vendorFile("acme");
    j.vendor.own_filer_org_ids = [bad];
    expectIssue([file(j)], "acme.json", /own_filer_org_ids\[0\]: must be a lowercase UUID/);
  });
}

test("catalog own_filer_org_ids: the same id twice fails", () => {
  const j = vendorFile("acme");
  j.vendor.own_filer_org_ids = [ORG_A, ORG_A];
  expectIssue([file(j)], "acme.json", /own_filer_org_ids\[1\]: .*listed twice/);
});

test("catalog version_hint: a string or null passes, and absent passes", () => {
  const j = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS"), product("acme-fw", "Acme", "AcmeFW"), product("acme-ap", "Acme", "AcmeAP")]);
  j.products[0].version_hint = "System > Status, for example 10.2.1";
  j.products[1].version_hint = null;
  assert.deepEqual(checkCatalog([file(j)]), []);
});

for (const [label, bad] of [["a number", 3], ["an empty string", ""], ["blank", "   "], ["an array", ["x"]]] as const) {
  test(`catalog version_hint: ${label} fails`, () => {
    const j = vendorFile("acme");
    j.products[0].version_hint = bad;
    expectIssue([file(j)], "acme.json", /products\[0\]\.version_hint: must be a non-empty string of at most 200 characters, or null/);
  });
}

test("catalog version_hint: 200 characters pass, 201 fail", () => {
  const j = vendorFile("acme");
  j.products[0].version_hint = "x".repeat(200);
  assert.deepEqual(checkCatalog([file(j)]), []);
  j.products[0].version_hint = "x".repeat(201);
  expectIssue([file(j)], "acme.json", /version_hint: must be a non-empty string of at most 200 characters/);
});

// --- U2.4 version_pattern (product, optional: absent, null or an anchored JavaScript RegExp source) ---

test("catalog version_pattern: absent, null and an anchored pattern all pass", () => {
  const j = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS"), product("acme-fw", "Acme", "AcmeFW"), product("acme-ap", "Acme", "AcmeAP")]);
  j.products[0].version_pattern = "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,3}$";
  j.products[1].version_pattern = null;
  assert.deepEqual(checkCatalog([file(j)]), []);
});

const VP_SHAPE = /products\[0\]\.version_pattern: must be a non-empty string of at most 200 characters, or null/;

test("catalog version_pattern: a non-string fails", () => {
  const j = vendorFile("acme");
  j.products[0].version_pattern = 3;
  expectIssue([file(j)], "acme.json", VP_SHAPE);
});

test("catalog version_pattern: an empty string fails", () => {
  const j = vendorFile("acme");
  j.products[0].version_pattern = "";
  expectIssue([file(j)], "acme.json", VP_SHAPE);
});

test("catalog version_pattern: 200 characters pass, 201 fail", () => {
  const j = vendorFile("acme");
  j.products[0].version_pattern = `^${"a".repeat(198)}$`;
  assert.deepEqual(checkCatalog([file(j)]), []);
  j.products[0].version_pattern = `^${"a".repeat(199)}$`;
  expectIssue([file(j)], "acme.json", VP_SHAPE);
});

test("catalog version_pattern: one that does not compile as a JavaScript RegExp fails", () => {
  const j = vendorFile("acme");
  j.products[0].version_pattern = "^(\\d$";
  expectIssue([file(j)], "acme.json", /products\[0\]\.version_pattern: must compile as a JavaScript regular expression/);
});

for (const [label, bad] of [
  ["no start anchor", "\\d+$"],
  ["no end anchor", "^\\d+"],
  ["neither anchor", "\\d+"],
  ["an escaped dollar instead of the end anchor", "^\\d+\\.\\d+\\$"],
] as const) {
  test(`catalog version_pattern: ${label} fails`, () => {
    const j = vendorFile("acme");
    j.products[0].version_pattern = bad;
    expectIssue([file(j)], "acme.json", /products\[0\]\.version_pattern: must start with "\^" and end with "\$"/);
  });
}

// A top-level "|" splits the anchors: "^a|b$" matches any string that starts with a.
test('catalog version_pattern: a "|" outside a group fails', () => {
  const j = vendorFile("acme");
  j.products[0].version_pattern = "^\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}|^v\\d$";
  expectIssue([file(j)], "acme.json", /products\[0\]\.version_pattern: must not use "\|" outside a group/);
});

test('catalog version_pattern: a "|" inside a group, a class or escaped passes', () => {
  const j = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS"), product("acme-fw", "Acme", "AcmeFW")]);
  j.products[0].version_pattern = "^(?:\\d+\\.\\d+|v\\d)$";
  j.products[1].version_pattern = "^[|a]\\|\\d$";
  assert.deepEqual(checkCatalog([file(j)]), []);
});

// Round 5: one message covers nesting, lookarounds, backreferences and the 10000-choice bound.
const VP_BACKTRACK =
  /products\[0\]\.version_pattern: must not quantify a group that contains a quantifier or a \|, use lookarounds or backreferences, or allow more than 10000 backtracking choices \(catastrophic backtracking\); this pattern scores (?:\d+|Infinity); use bounded \{n,m\} with small ranges, e\.g\. \\d\{1,3\}/;

// Round 6, SF-1: a NaN score must not skip the bound. The 200-character limit already refuses such a pattern (it needs
// two 309-digit numbers), so this may be green on arrival.
test("catalog version_pattern: a {huge,huge} quantifier pattern fails (round 6)", () => {
  const nines = "9".repeat(400);
  const j = vendorFile("acme");
  j.products[0].version_pattern = `^\\d+(?:x{${nines},${nines}})?$`;
  expectIssue([file(j)], "acme.json", /products\[0\]\.version_pattern: must be a non-empty string of at most 200 characters/);
});

// U2.8 review r1 S1: a quantified group that contains a quantifier can backtrack catastrophically.
test("catalog version_pattern: a quantified group containing a quantifier fails", () => {
  for (const bad of ["^(\\d+)+$", "^(\\d*)*$", "^(\\d+){2,}$"]) {
    const j = vendorFile("acme");
    j.products[0].version_pattern = bad;
    expectIssue([file(j)], "acme.json", VP_BACKTRACK);
  }
});

// Round 3, SF-A: a chain of unbounded quantifiers fails even with no group (round 5: its choice product is far over 10000).
test("catalog version_pattern: more than 3 unbounded quantifiers fails", () => {
  const j = vendorFile("acme");
  j.products[0].version_pattern = "^[vV]?\\d+[.-]?\\d*[.-]?\\d*[.-]?\\d*[.-]?\\d*[.-]?\\d*[.-]?\\d*$";
  expectIssue([file(j)], "acme.json", VP_BACKTRACK);
});

test("catalog version_pattern: a quantified alternation group or escaped-paren quantifier fails (round 2)", () => {
  for (const bad of ["^(\\d|\\d)+$", "^(?:\\d|\\d\\d)+$", "^((\\d)|(\\d))*$", "^(\\(?\\(?)+$"]) {
    const j = vendorFile("acme");
    j.products[0].version_pattern = bad;
    expectIssue([file(j)], "acme.json", VP_BACKTRACK);
  }
});

// Round 4's polynomial patterns, now refused by the round-5 choice bound instead of a timer.
test("catalog version_pattern: a polynomial-backtracking pattern fails (round 4)", () => {
  const slow = [
    `^${"\\d{0,64}".repeat(6)}$`,
    "^\\d+\\.?\\d*\\.?\\d*\\.?\\d{0,9}\\.?\\d{0,9}\\.?\\d{0,9}$",
    `^${"\\d?".repeat(26)}$`,
  ];
  for (const bad of slow) {
    assert.ok(bad.length <= 200, bad);
    const j = vendorFile("acme");
    j.products[0].version_pattern = bad;
    expectIssue([file(j)], "acme.json", VP_BACKTRACK);
  }
});

// Round 5, SF-1: the reviewer's probe patterns passed the round-4 timer but take 0.1 to 44 s on a 64-character version.
const D64 = "\\d{0,64}";
const R5_PROBES = [
  `^R${D64.repeat(8)}$`,
  `^\\d{1,2}\\.\\d{1,2}\\.\\d{1,2} ?\\(${"\\d{0,9}\\.?".repeat(8)}\\)$`,
  `^${"[A-Za-z]{0,64}".repeat(8)}$`,
  `^R${"\\d?".repeat(28)}$`,
  `^R${D64.repeat(6)}$`,
  `^V${D64.repeat(6)}$`,
  `^\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}\\(${"\\d{0,9}\\.?".repeat(6)}\\d{0,9}\\)$`,
  `^\\d{1,2}\\.\\d{1,2}_Update${D64.repeat(6)}$`,
  `^\\d{2}\\.\\d{2}-RELEASE-p${D64.repeat(6)}$`,
  `^\\d{1,2}\\.\\d{1,2}${"[a-z]{0,64}".repeat(6)}$`,
  `^${"[A-Za-z]{0,64}".repeat(6)}$`,
  `^\\d{1,2} ${D64.repeat(6)}$`,
  `^${"\\d{0,9},?".repeat(7)}$`,
  `^${"\\d{0,9}_?".repeat(7)}$`,
  `^${"[\\dx]{0,64}".repeat(6)}$`,
  `^R${"\\d?".repeat(24)}$`,
  `^${"\\d{0,64}?".repeat(6)}$`,
];

test("catalog version_pattern: the round-5 probe patterns fail", () => {
  for (const bad of R5_PROBES) {
    assert.ok(bad.length <= 200, bad);
    const j = vendorFile("acme");
    j.products[0].version_pattern = bad;
    expectIssue([file(j)], "acme.json", VP_BACKTRACK);
  }
});

test("catalog version_pattern: a lookaround or a backreference fails (round 5)", () => {
  for (const bad of ["^(?=\\d)\\d\\.\\d$", "^(?!0)\\d\\.\\d$", "^\\d\\.(?<=\\.)\\d$", "^\\d\\.(?<!-)\\d$", "^(\\d)\\.\\1$", "^(?<a>\\d)\\.\\k<a>$"]) {
    const j = vendorFile("acme");
    j.products[0].version_pattern = bad;
    expectIssue([file(j)], "acme.json", VP_BACKTRACK);
  }
});

test("catalog version_pattern: exactly 10000 choices passes; 10001 fails (round 5)", () => {
  const j = vendorFile("acme");
  j.products[0].version_pattern = "^\\d{1,100}\\.\\d{1,100}$"; // 100 x 100
  assert.deepEqual(checkCatalog([file(j)]), []);
  j.products[0].version_pattern = "^\\d{1,73}\\.\\d{1,137}$"; // 73 x 137
  expectIssue([file(j)], "acme.json", VP_BACKTRACK);
});

// N-e: the two copies must not drift. This may be green on arrival.
test("backtrackChoices is the same text in the matcher and in check-catalog", () => {
  const extract = (path: string) => {
    const src = readFileSync(path, "utf8");
    const start = src.indexOf("export function backtrackChoices(");
    assert.ok(start >= 0, path);
    const end = src.indexOf("\n}\n", start);
    assert.ok(end > start, path);
    return src.slice(start, end + 3);
  };
  assert.equal(extract(script), extract(join(repoRoot, "packages/matcher/src/evaluate.ts")));
});

test("catalog version_pattern: a group with a quantifier inside but none after, or an escaped or class quantifier, passes", () => {
  const j = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS"), product("acme-fw", "Acme", "AcmeFW")]);
  j.products[0].version_pattern = "^(\\d+)\\.(\\d+)$";
  j.products[1].version_pattern = "^(\\d\\+)+[+*]?$";
  assert.deepEqual(checkCatalog([file(j)]), []);
});

// Oracle: the K-CATALOG panel record of 2026-12-05 (docs/reviews/, main checkout only), section 2 Parts 3 and 4 (Netgate: keep none).
test("catalog own_filer_org_ids: the real catalog holds the K-CATALOG panel values", () => {
  const want: Record<string, string[]> = {
    cisco: ["d1c1063e-7a18-46af-9102-31f8928bc633"],
    fortinet: ["6abe59d8-c742-4dff-8ce8-9b0ca1073da8"],
    pfsense: [],
    qnap: ["2fd009eb-170a-4625-932b-17a53af1051f"],
    sonicwall: ["44b2ff79-1416-4492-88bb-ed0da00c7315"],
    ubiquiti: ["fe490ce8-0395-4072-90d8-2707e1bdf984"],
    watchguard: ["5d1c2695-1a31-4499-88ae-e847036fd7e3"],
  };
  const got: Record<string, unknown> = {};
  for (const slug of Object.keys(want)) {
    const j = JSON.parse(readFileSync(`${repoRoot}catalog/vendors/${slug}.json`, "utf8"));
    got[slug] = j.vendor.own_filer_org_ids;
  }
  assert.deepEqual(got, want);
});

// U2.4 endpoint-app scope (K-CATALOG panel Part 5, scope:endpoint-apps; D-13): a vendor file may carry a
// top-level "out_of_scope" array of known strings with a reason. Collisions use the alias comparison
// (trim, lower case, runs of whitespace as one space), within a file and across files.
const oos = (vendor: string, product: string, reason = "endpoint or host agent, out of scope"): Json => ({
  source: "cna",
  vendor,
  product,
  reason,
});

test("catalog out_of_scope: a valid entry passes, and an empty array passes", () => {
  const j = vendorFile("acme");
  j.out_of_scope = [oos("Acme", "Acme Agent")];
  assert.deepEqual(checkCatalog([file(j)]), []);
  const k = vendorFile("acme");
  k.out_of_scope = [];
  assert.deepEqual(checkCatalog([file(k)]), []);
});

test("catalog out_of_scope: not an array fails naming the file", () => {
  const j = vendorFile("acme");
  j.out_of_scope = { source: "cna", vendor: "Acme", product: "Acme Agent", reason: "r" };
  expectIssue([file(j)], "acme.json", /out_of_scope: must be an array/);
});

test("catalog out_of_scope: an entry that is not an object fails naming the file and index", () => {
  const j = vendorFile("acme");
  j.out_of_scope = ["Acme Agent"];
  expectIssue([file(j)], "acme.json", /out_of_scope\[0\]: must be an object/);
});

test("catalog out_of_scope: a missing, empty or blank reason fails", () => {
  for (const reason of [undefined, "", "   ", 3]) {
    const j = vendorFile("acme");
    const e = oos("Acme", "Acme Agent");
    if (reason === undefined) delete e.reason;
    else e.reason = reason;
    j.out_of_scope = [e];
    expectIssue([file(j)], "acme.json", /out_of_scope\[0\]\.reason: must be a non-empty string/);
  }
});

test("catalog out_of_scope: a missing or blank source, vendor or product fails naming the field", () => {
  for (const k of ["source", "vendor", "product"]) {
    for (const bad of [undefined, " "]) {
      const j = vendorFile("acme");
      const e = oos("Acme", "Acme Agent");
      if (bad === undefined) delete e[k];
      else e[k] = bad;
      j.out_of_scope = [e];
      expectIssue([file(j)], "acme.json", new RegExp(`out_of_scope\\[0\\]\\.${k}: must be a non-empty string`));
    }
  }
});

test("catalog out_of_scope: an unknown entry key fails", () => {
  const j = vendorFile("acme");
  j.out_of_scope = [{ ...oos("Acme", "Acme Agent"), product_id: 1 }];
  expectIssue([file(j)], "acme.json", /out_of_scope\[0\]\.product_id: unknown key/);
});

test("catalog out_of_scope: the same string twice in one file fails, case and spaces ignored", () => {
  const j = vendorFile("acme");
  j.out_of_scope = [oos("Acme", "Acme  Agent"), oos(" ACME ", "acme agent ")];
  expectIssue([file(j)], "acme.json", /out_of_scope\[1\].*duplicate/i);
});

test("catalog out_of_scope: a string that is also a product alias in the same file fails", () => {
  const j = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS")]);
  j.out_of_scope = [oos("acme", " ACMEOS")];
  expectIssue([file(j)], "acme.json", /out_of_scope\[0\].*duplicate/i);
});

test("catalog out_of_scope: a collision with a product alias in another vendor file names both files", () => {
  const a = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS")]);
  const b = vendorFile("other");
  b.out_of_scope = [oos("ACME", "acmeos")];
  const v = checkCatalog([file(a), file(b)]);
  assert.ok(
    v.some((x) => /duplicate/i.test(x.message) && /out_of_scope\[0\]/.test(x.message) && x.message.includes("acme.json") && basename(x.file) === "other.json"),
    show(v),
  );
});

test("catalog out_of_scope: a product alias in a later file that collides with an earlier out_of_scope entry names both files", () => {
  const a = vendorFile("acme");
  a.out_of_scope = [oos("Acme", "Shared Name")];
  const b = vendorFile("other", [product("other-os", "acme", "shared  name")]);
  const v = checkCatalog([file(a), file(b)]);
  assert.ok(
    v.some((x) => /duplicate/i.test(x.message) && x.message.includes("acme.json") && basename(x.file) === "other.json"),
    show(v),
  );
});

test("catalog out_of_scope: the same out-of-scope string in two vendor files names both files", () => {
  const a = vendorFile("acme");
  a.out_of_scope = [oos("Acme", "Acme Agent")];
  const b = vendorFile("other");
  b.out_of_scope = [oos("acme", "ACME AGENT")];
  const v = checkCatalog([file(a), file(b)]);
  assert.ok(
    v.some((x) => /duplicate/i.test(x.message) && /out_of_scope\[0\]/.test(x.message) && x.message.includes("acme.json") && basename(x.file) === "other.json"),
    show(v),
  );
});

test("catalog out_of_scope: different strings in one file and across files pass", () => {
  const a = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS")]);
  a.out_of_scope = [oos("Acme", "Acme Agent"), oos("Acme", "Acme Agent for macOS")];
  const b = vendorFile("other");
  b.out_of_scope = [oos("Other", "Acme Agent")];
  assert.deepEqual(checkCatalog([file(a), file(b)]), []);
});

// --- U2.10d partial_exact_lists (product, optional boolean) ---

test("catalog partial_exact_lists: true, false and absent pass", () => {
  const j = vendorFile("acme", [product("acme-os", "Acme", "AcmeOS"), product("acme-fw", "Acme", "AcmeFW"), product("acme-ap", "Acme", "AcmeAP")]);
  j.products[0].partial_exact_lists = true;
  j.products[1].partial_exact_lists = false;
  assert.deepEqual(checkCatalog([file(j)]), []);
});

for (const [label, bad] of [["a string", "true"], ["null", null], ["a number", 1]] as const) {
  test(`catalog partial_exact_lists: ${label} fails`, () => {
    const j = vendorFile("acme");
    j.products[0].partial_exact_lists = bad;
    expectIssue([file(j)], "acme.json", /products\[0\]\.partial_exact_lists: must be a boolean/);
  });
}
