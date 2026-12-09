// U2.4 endpoint-app scope: pins the K-CATALOG panel's scope:endpoint-apps ruling
// (docs/reviews/2026-12-05-k-catalog-panel.md section 2 Part 5, main checkout only; D-13)
// into catalog/vendors/*.json. The 12 endpoint and host-agent products leave the catalog's
// products, and each of their CNA alias strings (as they stood on origin/main before the
// change) becomes an out_of_scope entry with the panel's reason.
// Written before the data change: red until the catalog carries it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkCatalogDir } from "../check-catalog.ts";

const vendorsDir = fileURLToPath(new URL("../../catalog/vendors", import.meta.url));
const REASON = "endpoint or host agent, out of scope (D-13; K-CATALOG scope:endpoint-apps)";

// vendor file -> retired product slug -> its alias strings before retirement
const RETIRED: Record<string, Record<string, { source: string; vendor: string; product: string }[]>> = {
  fortinet: {
    forticlientmac: [{ source: "cna", vendor: "Fortinet", product: "FortiClientMac" }],
    forticlientwindows: [{ source: "cna", vendor: "Fortinet", product: "FortiClientWindows" }],
    forticlientwindowspam: [{ source: "cna", vendor: "Fortinet", product: "FortiClientWindowsPAM" }],
    forticlientems: [{ source: "cna", vendor: "Fortinet", product: "FortiClientEMS" }],
  },
  cisco: {
    "cisco-secure-client": [{ source: "cna", vendor: "Cisco", product: "Cisco Secure Client" }],
    "cisco-secure-endpoint": [{ source: "cna", vendor: "Cisco", product: "Cisco Secure Endpoint" }],
    "jabber-for-android": [{ source: "cna", vendor: "Cisco", product: "Jabber for Android" }],
  },
  watchguard: {
    "watchguard-agent": [{ source: "cna", vendor: "WatchGuard", product: "WatchGuard Agent" }],
    "mobile-vpn-with-ssl-client": [{ source: "cna", vendor: "WatchGuard", product: "Mobile VPN with SSL Client" }],
    "endpoint-security": [{ source: "cna", vendor: "WatchGuard", product: "Endpoint Security" }],
  },
  ubiquiti: {
    "wifiman-desktop": [{ source: "cna", vendor: "Ubiquiti Inc", product: "WiFiman Desktop" }],
    "wifiman-desktop-for-macos": [{ source: "cna", vendor: "Ubiquiti Inc", product: "WiFiman Desktop for macOS" }],
  },
};

interface VendorFile {
  products: { slug: string }[];
  out_of_scope?: { source: string; vendor: string; product: string; reason: string }[];
}
const load = (v: string) => JSON.parse(readFileSync(`${vendorsDir}/${v}.json`, "utf8")) as VendorFile;

test("endpoint scope: the 12 retired product slugs are no longer catalog products", () => {
  const slugs = Object.values(RETIRED).flatMap((m) => Object.keys(m));
  assert.equal(slugs.length, 12);
  const left: string[] = [];
  for (const v of Object.keys(RETIRED)) for (const p of load(v).products) if (slugs.includes(p.slug)) left.push(`${v}/${p.slug}`);
  assert.deepEqual(left, []);
});

test("endpoint scope: each retired product's alias strings are out_of_scope in its vendor file with the panel reason", () => {
  for (const [v, prods] of Object.entries(RETIRED)) {
    const key = (e: { source: unknown; vendor: unknown; product: unknown; reason: unknown }) =>
      JSON.stringify([e.source, e.vendor, e.product, e.reason]);
    const got = (load(v).out_of_scope ?? []).map(key);
    for (const [slug, aliases] of Object.entries(prods))
      for (const a of aliases) assert.ok(got.includes(key({ ...a, reason: REASON })), `${v}/${slug}: ${a.product} not out_of_scope; have ${got.join(", ")}`);
  }
});

test("endpoint scope: the real catalog with its out_of_scope entries still passes the lint", () => {
  let entries = 0;
  for (const vendor of Object.keys(RETIRED)) {
    const file = JSON.parse(readFileSync(`${vendorsDir}/${vendor}.json`, "utf8"));
    entries += Array.isArray(file.out_of_scope) ? file.out_of_scope.length : 0;
  }
  // The premise: the lint runs over real out_of_scope entries, not an empty catalog.
  assert.ok(entries >= 12, `expected at least 12 out_of_scope entries, found ${entries}`);
  assert.deepEqual(checkCatalogDir(vendorsDir), []);
});
