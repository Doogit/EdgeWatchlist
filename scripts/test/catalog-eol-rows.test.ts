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

// Pins which products carry checked rows and which trains they name (review r2 nit), so a row silently dropped
// back to "*" or a train lost in an edit fails here, not only in a source re-check.
const DATED: Record<string, string[]> = {
  "cisco/cisco-secure-firewall-threat-defense-ftd-software": ["7.7", "7.3", "7.2", "7.1", "7.0", "6.7", "6.6", "6.5", "6.4", "6.3", "6.2", "6.1", "6.0"],
  "cisco/cisco-secure-firewall-management-center-fmc": ["7.7", "7.3", "7.2", "7.1", "7.0", "6.7", "6.6", "6.5", "6.4", "6.3", "6.2", "6.1", "6.0", "5.4", "5.3"],
  "fortinet/fortios": ["3.3", "3.4", "3.5", "3.6", "3.7", "4.0", "4.1", "4.2", "4.3", "5.0", "5.2", "5.4", "5.6", "6.0", "6.2", "6.4", "7.0", "7.2", "7.4", "7.6", "8.0"],
  "pfsense/pfsense-ce": ["2.9", "2.8", "2.7", "2.6", "2.5", "2.4"],
  "pfsense/pfsense-plus": ["26.07", "26.03", "25.11", "25.07", "24.11", "24.03", "23.09", "23.05", "23.01", "22.05", "22.01", "21.05", "21.02"],
};

test("U3.10 the checked products carry exactly their trains, and every other product only the '*' row", () => {
  const seen: string[] = [];
  for (const f of files)
    for (const p of f.products) {
      const id = `${f.vendor.slug}/${p.slug}`;
      const trains = (p.trains ?? []).map((r) => r.train);
      if (DATED[id]) {
        seen.push(id);
        assert.deepEqual([...trains].sort(), [...DATED[id]].sort(), `${id}: trains`);
      } else assert.deepEqual(trains, ["*"], `${id}: only the '*' row`);
    }
  assert.deepEqual(seen.sort(), Object.keys(DATED).sort(), "every checked product is in the catalog");
  // Spot pins from the sources (Fortinet EOS; Cisco 6.2 sub-releases differ, so no date; Netgate status only).
  const row = (id: string, train: string) => {
    const [v, s] = id.split("/");
    return files.find((f) => f.vendor.slug === v)?.products.find((p) => p.slug === s)?.trains?.find((r) => r.train === train);
  };
  assert.deepEqual([row("fortinet/fortios", "7.4")?.status, row("fortinet/fortios", "7.4")?.eol_date], ["supported", "2028-11-11"]);
  assert.deepEqual(
    [row("cisco/cisco-secure-firewall-threat-defense-ftd-software", "6.2")?.status, row("cisco/cisco-secure-firewall-threat-defense-ftd-software", "6.2")?.eol_date],
    ["end_of_life", null],
  );
  assert.deepEqual([row("pfsense/pfsense-ce", "2.9")?.status, row("pfsense/pfsense-ce", "2.9")?.eol_date], ["supported", null]);
});
