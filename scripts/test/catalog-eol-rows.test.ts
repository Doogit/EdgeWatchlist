// U3.10 end-of-life rows (D-67): every catalog product has hand-written train rows or the product-level "*"
// unknown row, and every vendor names its own hosts. check-catalog checks each row's shape and hosts; this test
// checks the real catalog is complete. Written before the data change: red until the catalog carries the rows.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

type Row = { train: string; status: string; eol_date: string | null; source_url: string | null };
type VendorFile = { vendor: { slug: string; hosts?: string[] }; products: { slug: string; trains?: Row[]; upgrade_url?: string }[] };

const dir = new URL("../../catalog/vendors/", import.meta.url);
const files = readdirSync(dir)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(new URL(f, dir), "utf8")) as VendorFile);

// Forum hosts and the cross-check site are never sources (owner, 2026-12-05; D-67).
const BANNED_HOSTS = ["community.fortinet.com", "community.ui.com", "endoflife.date"];

test("U3.10 every vendor has a non-empty hosts[] with no forum or cross-check host", () => {
  assert.equal(files.length, 7, "all seven vendor files are read");
  for (const f of files) {
    assert.ok(Array.isArray(f.vendor.hosts) && f.vendor.hosts.length > 0, `${f.vendor.slug}: hosts[]`);
    for (const h of f.vendor.hosts ?? []) assert.ok(!BANNED_HOSTS.includes(h), `${f.vendor.slug}: host ${h} is not allowed`);
  }
});

// The "*" row's shape (the only row, unknown, null date and source) is check-catalog's (checkTrains).
test("U3.10 every product has a non-empty trains[]", () => {
  for (const f of files)
    for (const p of f.products) {
      const id = `${f.vendor.slug}/${p.slug}`;
      assert.ok(Array.isArray(p.trains) && p.trains.length > 0, `${id}: trains[] missing or empty`);
    }
});
