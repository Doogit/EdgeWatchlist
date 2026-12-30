import assert from "node:assert/strict";
import { test } from "node:test";
import { checkCatalog } from "../check-catalog.ts";

function vendorFile(extra: Record<string, unknown> = {}) {
  return {
    path: "acme.json",
    text: JSON.stringify({
      vendor: {
        slug: "acme",
        name: "Acme",
        profile: "generic",
        status: "pilot",
        vendor_strings: ["Acme"],
        filed_by: ["acme"],
        own_filers: ["acme"],
        own_filer_org_ids: [],
        own_filers_reviewed: true,
      },
      products: [
        {
          slug: "acme-a",
          name: "Acme A",
          kind: "os",
          reviewed: true,
          platforms: [],
          cpe: [],
          aliases: [{ source: "cna", vendor: "Acme", product: "Acme A" }],
          observed: { cves: 1, version_examples: [] },
        },
        {
          slug: "acme-b",
          name: "Acme B",
          kind: "os",
          reviewed: true,
          platforms: [],
          cpe: [],
          aliases: [{ source: "cna", vendor: "Acme", product: "Acme B" }],
          observed: { cves: 1, version_examples: [] },
        },
      ],
      out_of_scope: [{ source: "cna", vendor: "Acme", product: "Acme Client", reason: "endpoint app" }],
      ...extra,
    }),
  };
}

const VALID_ROW = {
  cna_vendor: "Acme",
  cna_product: "Acme A, Acme B",
  products: ["acme-a", "acme-b"],
  evidence: "panel 2026-12-29: combined string",
  reviewed: "2026-12-29",
};

test("multi_product_aliases: valid row passes", () => {
  assert.deepEqual(checkCatalog([vendorFile({ multi_product_aliases: [VALID_ROW] })], "2026-12-29"), []);
});

test("multi_product_aliases: declaring a vendor spelling alone does not teach ingest to recognize it", () => {
  const file = vendorFile({ multi_product_aliases: [{ ...VALID_ROW, cna_vendor: "Acme Security" }] });
  const data = JSON.parse(file.text);
  data.vendor.vendor_strings.push("Acme Security");
  const lint = () => checkCatalog([{ ...file, text: JSON.stringify(data) }], "2026-12-29");
  assert.ok(lint().some((i) => i.message.includes("vendor slug or an existing CNA alias")));
  data.out_of_scope[0].vendor = "Acme Security";
  assert.deepEqual(lint(), []);
});

test("multi_product_aliases: refuses fewer than 2 products, duplicate slug, and foreign slug", () => {
  const one = checkCatalog([vendorFile({ multi_product_aliases: [{ ...VALID_ROW, products: ["acme-a"] }] })], "2026-12-29");
  assert.ok(one.some((i) => i.message.includes("at least 2")));

  const dup = checkCatalog([vendorFile({ multi_product_aliases: [{ ...VALID_ROW, products: ["acme-a", "acme-a"] }] })], "2026-12-29");
  assert.ok(dup.some((i) => i.message.includes("listed twice")));

  const foreign = checkCatalog([vendorFile({ multi_product_aliases: [{ ...VALID_ROW, products: ["acme-a", "acme-z"] }] })], "2026-12-29");
  assert.ok(foreign.some((i) => i.message.includes('no active product "acme-z"')));
});

test("multi_product_aliases: refuses collision with plain alias, out_of_scope, and duplicate multi row (Condition 8)", () => {
  const plain = checkCatalog(
    [vendorFile({ multi_product_aliases: [{ ...VALID_ROW, cna_product: "  acme a  " }] })],
    "2026-12-29",
  );
  assert.ok(plain.some((i) => i.message.includes("alias")));

  const oos = checkCatalog(
    [vendorFile({ multi_product_aliases: [{ ...VALID_ROW, cna_product: "acme client" }] })],
    "2026-12-29",
  );
  assert.ok(oos.some((i) => i.message.includes("out_of_scope")));

  const dupRow = checkCatalog(
    [vendorFile({ multi_product_aliases: [VALID_ROW, { ...VALID_ROW, cna_product: "acme a, acme b" }] })],
    "2026-12-29",
  );
  assert.ok(dupRow.some((i) => i.message.includes("duplicate")));
});

test("multi_product_aliases: refuses undeclared vendor, NA vendor/product, bad date, and unknown key", () => {
  const badVendor = checkCatalog(
    [vendorFile({ multi_product_aliases: [{ ...VALID_ROW, cna_vendor: "Other" }] })],
    "2026-12-29",
  );
  assert.ok(badVendor.some((i) => i.message.includes("vendor.vendor_strings")));

  const naProd = checkCatalog(
    [vendorFile({ multi_product_aliases: [{ ...VALID_ROW, cna_product: "n/a" }] })],
    "2026-12-29",
  );
  assert.ok(naProd.some((i) => i.message.includes("names no product")));

  const badDate = checkCatalog(
    [vendorFile({ multi_product_aliases: [{ ...VALID_ROW, reviewed: "2026-13-01" }] })],
    "2026-12-29",
  );
  assert.ok(badDate.some((i) => i.message.includes("YYYY-MM-DD")));

  const extraKey = checkCatalog(
    [vendorFile({ multi_product_aliases: [{ ...VALID_ROW, extra: true }] })],
    "2026-12-29",
  );
  assert.ok(extraKey.some((i) => i.message.includes("unknown key")));
});
