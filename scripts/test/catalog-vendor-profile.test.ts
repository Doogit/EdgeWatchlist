// Guard: the server reads an entry with profileFor(vendor_raw) (worker/publish.ts, matcher normalize), while the
// CLI reads a vendor file's entries with the catalog vendor's `profile`, as published entries carry no vendor_raw.
// The two agree only while every vendor string a vendor file declares, and every alias vendor string, resolves to
// that vendor's profile. A mapped entry's vendor_raw is one of these (the catalog lint requires alias vendors to be
// declared), and profile patterns ignore case, so this keeps both sides on the same profile.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { profileFor } from "../../packages/matcher/src/profiles.ts";

const vendorDir = fileURLToPath(new URL("../../catalog/vendors/", import.meta.url));

test("every declared and alias vendor string resolves to its vendor file's profile", () => {
  const mismatches: string[] = [];
  let checked = 0;
  for (const name of readdirSync(vendorDir).filter((n) => n.endsWith(".json"))) {
    const json = JSON.parse(readFileSync(`${vendorDir}${name}`, "utf8")) as {
      vendor: { profile: string; vendor_strings?: string[] };
      products: { aliases?: { vendor: string }[] }[];
    };
    const strings = new Set(json.vendor.vendor_strings ?? []);
    for (const p of json.products) for (const a of p.aliases ?? []) strings.add(a.vendor);
    for (const s of strings) {
      for (const v of [s, s.toUpperCase(), s.toLowerCase(), ` ${s} `]) {
        checked++;
        const id = profileFor(v).id;
        if (id !== json.vendor.profile) mismatches.push(`${name}: "${v}" -> ${id}, vendor profile ${json.vendor.profile}`);
      }
    }
  }
  assert.ok(checked > 0, "no vendor strings found");
  assert.deepEqual(mismatches, []);
});
