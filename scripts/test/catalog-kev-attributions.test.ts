// Q2 round 2 (2026-12-14): the catalog lint for KEV attribution rows and no-vendor alias strings.
// A vendor file may hold `kev_attributions`: rows of { cve_id, assigner_org_id, cna_vendor, cna_product,
// products: [slug…], basis, reviewed }. The lint rejects an alias vendor string in the NA set or "IntelliShield",
// a row naming a product that is not in that vendor file, a malformed CVE id, a CVE listed in more than one vendor
// file, and a row whose cna_product is also an alias product string of that vendor.
// Written before the build: red until check-catalog.ts knows kev_attributions.
import assert from "node:assert/strict";
import { basename } from "node:path";
import { test } from "node:test";
import { NA } from "../../packages/matcher/src/normalize.ts";
import { type CatalogFile, checkCatalog, type Issue, NO_VENDOR } from "../check-catalog.ts";

// The lint's no-vendor strings are the matcher's NA set plus "intellishield" (the scripts do not import the matcher,
// so this pins the copy).
test("Q2-L0 NO_VENDOR is the matcher's NA set plus intellishield", () => {
  assert.deepEqual([...NO_VENDOR].sort(), [...NA, "intellishield"].sort());
});

// biome-ignore lint/suspicious/noExplicitAny: test builder mutates arbitrary shapes
type Json = any;

const CISCO_ORG = "d1c1063e-7a18-46af-9102-31f8928bc633";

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
    cve_id: "CVE-2017-6739",
    assigner_org_id: CISCO_ORG,
    cna_vendor: "IntelliShield",
    cna_product: "Universal Product",
    products: ["cisco-ios-software", "cisco-ios-xe-software"],
    basis: "Cisco IOS and IOS XE Software",
    reviewed: "2026-12-14",
    ...over,
  };
}
function cisco(rows: Json[] = [row()], aliasVendor = "Cisco"): Json {
  const f = vendorFile("cisco", "Cisco", [product("cisco-ios-software", "Cisco", "IOS"), product("cisco-ios-xe-software", "Cisco", "Cisco IOS XE Software")], {
    kev_attributions: rows,
  });
  if (aliasVendor !== "Cisco") {
    f.vendor.vendor_strings.push(aliasVendor);
    f.products[0].aliases.push({ source: "cna", vendor: aliasVendor, product: "Cisco IOS" });
  }
  return f;
}
const file = (j: Json): CatalogFile => ({ path: `catalog/vendors/${j.vendor.slug}.json`, text: JSON.stringify(j, null, 1) });
const show = (v: Issue[]) => JSON.stringify(v);
const TODAY = "2026-12-14";

function expectIssue(files: Json[], fileName: string, pattern: RegExp): void {
  const v = checkCatalog(files.map(file), TODAY);
  assert.ok(
    v.some((x) => basename(x.file) === fileName && pattern.test(x.message)),
    `wanted ${pattern} in ${fileName}; got ${show(v)}`,
  );
}

test("Q2-L0 a well-formed kev_attributions row passes the lint", () => {
  assert.deepEqual(checkCatalog([file(cisco())], TODAY), []);
});

test("Q2-L0 kev_attributions may be absent or empty", () => {
  assert.deepEqual(checkCatalog([file(cisco([]))], TODAY), []);
});

test("Q2-L1 an alias whose vendor string is in the NA set is rejected (n/a, N/A, unknown)", () => {
  for (const na of ["n/a", "N/A", "unknown"]) {
    expectIssue([cisco([], na)], "cisco.json", new RegExp(`products\\[0\\]\\.aliases\\[1\\]: vendor "${na.replace("/", "\\/")}"`));
  }
});

test('Q2-L1 an alias whose vendor string is "IntelliShield" is rejected', () => {
  expectIssue([cisco([], "IntelliShield")], "cisco.json", /products\[0\]\.aliases\[1\]: vendor "IntelliShield"/);
});

// A gate record whose CNA product is "n/a" must give unmapped_product, never hit an out-of-scope or alias key silently.
test("Q2-L7 an out_of_scope entry whose product string is in the NA set is rejected (n/a, Unknown)", () => {
  for (const na of ["n/a", "Unknown"]) {
    const f = cisco([]);
    f.out_of_scope = [{ source: "cna", vendor: "Cisco", product: na, reason: "x" }];
    expectIssue([f], "cisco.json", new RegExp(`out_of_scope\\[0\\]: product "${na.replace("/", "\\/")}" names no product`));
  }
});

test("Q2-L7 an alias whose product string is in the NA set is rejected", () => {
  const f = cisco([]);
  f.products[0].aliases.push({ source: "cna", vendor: "Cisco", product: "N/A" });
  expectIssue([f], "cisco.json", /products\[0\]\.aliases\[1\]: product "N\/A" names no product/);
});

// An NA vendor string in vendor_strings would let an out_of_scope entry (or an alias) carry it into the seeded aliases,
// so classifyVendor would match that vendor for every "n/a" record from any assigner. Both need it declared here.
test("Q2-L8 a vendor_strings entry in the NA set is rejected (n/a, Unknown)", () => {
  for (const na of ["n/a", "Unknown"]) {
    const f = cisco([]);
    f.vendor.vendor_strings = [...(f.vendor.vendor_strings ?? []), na];
    f.out_of_scope = [{ source: "cna", vendor: na, product: "Some Tool", reason: "x" }];
    expectIssue([f], "cisco.json", new RegExp(`vendor\\.vendor_strings\\[\\d+\\]: "${na.replace("/", "\\/")}" names no vendor`));
  }
});

test("Q2-L2 a row naming a product slug that is not in its vendor file is rejected (unknown, retired or out of scope)", () => {
  expectIssue([cisco([row({ products: ["cisco-ios-software", "cisco-nope"] })])], "cisco.json", /kev_attributions\[0\]\.products\[1\]: .*"cisco-nope"/);
});

test("Q2-L2 a row naming another vendor's product slug is rejected", () => {
  const other = vendorFile("qnap", "QNAP Systems Inc.", [product("qts", "QNAP Systems Inc.", "QTS")]);
  expectIssue([cisco([row({ products: ["qts"] })]), other], "cisco.json", /kev_attributions\[0\]\.products\[0\]: .*"qts"/);
});

test("Q2-L3 a malformed CVE id is rejected", () => {
  for (const bad of ["CVE-17-6739", "cve-2017-6739", "CVE-2017-67", " CVE-2017-6739"]) {
    expectIssue([cisco([row({ cve_id: bad })])], "cisco.json", /kev_attributions\[0\]\.cve_id/);
  }
});

test("Q2-L4 a CVE listed in more than one vendor file is rejected", () => {
  const q = vendorFile("qnap", "QNAP Systems Inc.", [product("qts", "QNAP Systems Inc.", "QTS")], {
    kev_attributions: [row({ products: ["qts"] })],
  });
  expectIssue([cisco(), q], "qnap.json", /kev_attributions\[0\]: .*CVE-2017-6739.*cisco\.json/);
});

test("Q2-L4 a CVE listed twice in one vendor file is rejected", () => {
  expectIssue([cisco([row(), row()])], "cisco.json", /kev_attributions\[1\]: .*CVE-2017-6739/);
});

test("Q2-L2 a row naming the same product slug twice is rejected", () => {
  expectIssue([cisco([row({ products: ["cisco-ios-software", "cisco-ios-xe-software", "cisco-ios-software"] })])], "cisco.json", /kev_attributions\[0\]\.products\[2\]: .*"cisco-ios-software".*twice/);
});

test("Q2-L5 a row whose cna_product is also an alias product string of that vendor is rejected", () => {
  expectIssue([cisco([row({ cna_vendor: "n/a", cna_product: "cisco ios xe software" })])], "cisco.json", /kev_attributions\[0\]\.cna_product/);
});

test("Q2-L6 row shape: assigner_org_id a lowercase UUID, products non-empty, basis non-empty, reviewed a date, no unknown keys", () => {
  expectIssue([cisco([row({ assigner_org_id: "cisco" })])], "cisco.json", /kev_attributions\[0\]\.assigner_org_id/);
  expectIssue([cisco([row({ products: [] })])], "cisco.json", /kev_attributions\[0\]\.products/);
  expectIssue([cisco([row({ basis: "" })])], "cisco.json", /kev_attributions\[0\]\.basis/);
  expectIssue([cisco([row({ reviewed: "2026-13-01" })])], "cisco.json", /kev_attributions\[0\]\.reviewed/);
  expectIssue([cisco([row({ note: "x" })])], "cisco.json", /kev_attributions\[0\]\.note: unknown key/);
  expectIssue([cisco([row({ cna_product: "" })])], "cisco.json", /kev_attributions\[0\]\.cna_product/);
});
