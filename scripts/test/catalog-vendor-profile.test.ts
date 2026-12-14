// Guard, partial: the server reads an entry with profileFor(vendor_raw) (worker/publish.ts, matcher normalize),
// while the CLI reads a vendor file's entries with the catalog vendor's `profile`, as published entries carry no
// vendor_raw. This checks only that every vendor string a vendor file declares resolves to that vendor's profile.
// It does not cover every spelling ingest maps to the vendor: classifyVendor (ingest-cves/parse.ts) also accepts
// variants such as "Sonic Wall" or "Fortinet_Inc", which profileFor reads as generic. Those stay a known gap.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { profileFor } from "../../packages/matcher/src/profiles.ts";

const vendorDir = fileURLToPath(new URL("../../catalog/vendors/", import.meta.url));

test("every declared vendor string resolves to its vendor file's profile", () => {
  const mismatches: string[] = [];
  let checked = 0;
  for (const name of readdirSync(vendorDir).filter((n) => n.endsWith(".json"))) {
    const json = JSON.parse(readFileSync(`${vendorDir}${name}`, "utf8")) as {
      vendor: { profile: string; vendor_strings?: string[] };
    };
    for (const s of json.vendor.vendor_strings ?? []) {
      checked++;
      const id = profileFor(s).id;
      if (id !== json.vendor.profile) mismatches.push(`${name}: "${s}" -> ${id}, vendor profile ${json.vendor.profile}`);
    }
  }
  assert.ok(checked > 0, "no vendor strings found");
  assert.deepEqual(mismatches, []);
});
