// Guards the normaliser: if the rules it produces change, NORMALIZER_VERSION must be bumped (D-47).
// To refresh after a bump: set normalizer_version in normalizer-version.json to the new version
// and rules_sha256 to the hash shown in the failing test's message ("rules_sha256 now ...").
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { NORMALIZER_VERSION, RULES_FORMAT } from "../src/version.ts";
import type { CnaAffected } from "../src/types.ts";

interface Fixture { id: string; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));
// U2.10b's real records add the equal-bound (CVE-2025-23091) and non-vendor exact-only shapes to the hash.
const u210b: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10b-cves.json", import.meta.url), "utf8"));
// U2.10c's add the SonicOS prefix, prose period, Fortinet "< X.*" and QNAP release-date shapes.
const u210c: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10c-cves.json", import.meta.url), "utf8"));
// U2.10d's add partial exact lists, the junk exact, the two-part open head and the IOS XR maintenance shapes.
const u210d: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10d-cves.json", import.meta.url), "utf8"));
// U2.10e's add the QNAP ' build N' bounds, the SonicWall Gen6 suffixes and the single-point '<=' shape.
const u210e: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/u2-10e-cves.json", import.meta.url), "utf8"));
const checkedIn: unknown = JSON.parse(readFileSync(new URL("./normalizer-version.json", import.meta.url), "utf8"));

// Hash the plain path, the D-26 path (filedByVendor false) and the partial-list path (U2.10d), so a change to
// any of them is caught.
const computeHash = (): string => {
  const all = [];
  for (const f of [...fixtures, ...u210b, ...u210c, ...u210d, ...u210e]) {
    for (const e of f.affected) {
      all.push([normalizeEntry(e), normalizeEntry(e, { filedByVendor: false }), normalizeEntry(e, { filedByVendor: true, partialList: true })]);
    }
  }
  return createHash("sha256").update(JSON.stringify(all), "utf8").digest("hex");
};

// U2.10d: stored rules depend on each product's partial_exact_lists flag, so a flag change needs a bump.
// "vendor-slug/product-slug" of every flagged catalog product, sorted.
const partialListProducts = (): string[] => {
  const dir = new URL("../../../catalog/vendors/", import.meta.url);
  const out: string[] = [];
  for (const n of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    const file = JSON.parse(readFileSync(new URL(n, dir), "utf8")) as { vendor: { slug: string }; products: { slug: string; partial_exact_lists?: unknown }[] };
    for (const p of file.products) if (p.partial_exact_lists === true) out.push(`${file.vendor.slug}/${p.slug}`);
  }
  return out.sort();
};

// D-26: stored rules depend on each vendor's own_filer_org_ids. Removing an id is the unsafe direction
// (stale entries say not_listed), but any change needs a bump so stored rules are recomputed. Adding a
// vendor file changes the hash too, and needs a bump as well: its records were unmatched before, so they
// had no filer check.
const ownFilerRows = (): [string, string[]][] => {
  const dir = new URL("../../../catalog/vendors/", import.meta.url);
  return readdirSync(dir)
    .filter((n) => n.endsWith(".json"))
    .sort()
    .map((n) => {
      const file = JSON.parse(readFileSync(new URL(n, dir), "utf8")) as { vendor?: { slug?: unknown; own_filer_org_ids?: unknown } };
      const v = file.vendor;
      if (typeof v?.slug !== "string" || !Array.isArray(v.own_filer_org_ids)) {
        throw new Error(`catalog/vendors/${n}: vendor.slug or vendor.own_filer_org_ids is missing`);
      }
      return [v.slug, v.own_filer_org_ids.map((x) => String(x).toLowerCase()).sort()];
    });
};
const computeOwnFilerHash = (): string => createHash("sha256").update(JSON.stringify(ownFilerRows()), "utf8").digest("hex");

const BUMP = (hash: string) =>
  `rules_sha256 is stale: if rules changed, bump NORMALIZER_VERSION; refresh test/normalizer-version.json (rules_sha256 now ${hash})`;
const REFRESH = (hash: string) =>
  `NORMALIZER_VERSION differs from test/normalizer-version.json: refresh the file (rules_sha256 now ${hash})`;
const OWN_CHANGED = (hash: string) =>
  `own_filer_org_ids changed (D-26): bump NORMALIZER_VERSION and refresh test/normalizer-version.json (own_filer_org_ids_sha256 now ${hash})`;
const MALFORMED =
  "test/normalizer-version.json is malformed: needs string normalizer_version and 64-char lowercase hex rules_sha256 and own_filer_org_ids_sha256";

const HEX = /^[0-9a-f]{64}$/;

// Returns the reasons the check fails; empty when ok.
function check(file: unknown, version: string, computedHash: string, ownHash: string): string[] {
  if (typeof file !== "object" || file === null) return [MALFORMED];
  const f = file as Record<string, unknown>;
  if (
    typeof f.normalizer_version !== "string" ||
    typeof f.rules_sha256 !== "string" ||
    !HEX.test(f.rules_sha256) ||
    typeof f.own_filer_org_ids_sha256 !== "string" ||
    !HEX.test(f.own_filer_org_ids_sha256)
  )
    return [MALFORMED];
  if (f.normalizer_version !== version) return [REFRESH(computedHash)];
  if (f.rules_sha256 !== computedHash) return [BUMP(computedHash)];
  if (f.own_filer_org_ids_sha256 !== ownHash) return [OWN_CHANGED(ownHash)];
  return [];
}

const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);

const FILE_A = { normalizer_version: NORMALIZER_VERSION, rules_sha256: HASH_A, own_filer_org_ids_sha256: HASH_A };

test("NORMALIZER_VERSION is the string 12 (Ubiquiti's affected X .. < X reads as < X plus unknown >= X); own_filer_org_ids hash guard", () => {
  // Positive first: fails on origin/main source (version 11).
  assert.equal(NORMALIZER_VERSION, "12");

  // Catalog own_filer_org_ids match the checked-in hash (D-26: a change needs a NORMALIZER_VERSION bump).
  assert.equal((checkedIn as { own_filer_org_ids_sha256?: unknown }).own_filer_org_ids_sha256, computeOwnFilerHash());

  // The hash reads the real ids from the catalog (vendor.own_filer_org_ids).
  const rows = new Map(ownFilerRows());
  assert.deepEqual(rows.get("fortinet"), ["6abe59d8-c742-4dff-8ce8-9b0ca1073da8"]);
  assert.deepEqual(rows.get("pfsense"), []);
  assert.ok([...rows.values()].filter((ids) => ids.length > 0).length >= 6, "most vendors have their own filer ids");

  // Changed own_filer_org_ids with unchanged version is rejected: bump NORMALIZER_VERSION.
  assert.deepEqual(check(FILE_A, NORMALIZER_VERSION, HASH_A, HASH_B), [OWN_CHANGED(HASH_B)]);
  assert.match(OWN_CHANGED(HASH_B), /own_filer_org_ids changed \(D-26\): bump NORMALIZER_VERSION/);
});

test("catalog partial_exact_lists products equal the checked-in list (U2.10d: a flag change needs a NORMALIZER_VERSION bump)", () => {
  const pinned = (checkedIn as { partial_exact_lists?: unknown }).partial_exact_lists;
  assert.deepEqual(
    partialListProducts(),
    pinned,
    "partial_exact_lists changed: bump NORMALIZER_VERSION and refresh partial_exact_lists in test/normalizer-version.json",
  );
  // The first set (U2.10d holds panel). APIC and IOS XR are not flagged.
  assert.deepEqual(pinned, [
    "cisco/cisco-campus-gateway-software",
    "cisco/cisco-ise-passive-identity-connector",
    "cisco/cisco-meraki-mr-wireless-access-points-software",
    "cisco/cisco-meraki-mv-firmware",
    "cisco/cisco-meraki-mx-firmware",
  ]);
});

test("RULES_FORMAT is semver with major 1", () => {
  assert.match(RULES_FORMAT, /^\d+\.\d+\.\d+$/);
  assert.equal(RULES_FORMAT.split(".")[0], "1");
  assert.equal(RULES_FORMAT, "1.0.0");
});

test("checked-in normalizer_version equals the export", () => {
  assert.equal((checkedIn as { normalizer_version?: unknown }).normalizer_version, NORMALIZER_VERSION);
});

test("rules hash of the 402 pilot records and the U2.10b records equals the checked-in hash", () => {
  assert.equal(fixtures.length, 402);
  assert.ok(u210b.length > 0);
  assert.deepEqual(check(checkedIn, NORMALIZER_VERSION, computeHash(), computeOwnFilerHash()), []);
});

test("changed hash with unchanged version is rejected: bump NORMALIZER_VERSION", () => {
  assert.deepEqual(check(FILE_A, NORMALIZER_VERSION, HASH_B, HASH_A), [BUMP(HASH_B)]);
});

test("stale rules hash with matching versions says the hash is stale, not only 'bump'", () => {
  // Both versions bumped, hash not refreshed: the message must name the stale hash.
  const [why] = check(FILE_A, NORMALIZER_VERSION, HASH_B, HASH_A);
  assert.match(why ?? "", /^rules_sha256 is stale: if rules changed, bump NORMALIZER_VERSION; refresh test\/normalizer-version\.json/);
});

test("version export differing from the file is rejected: refresh the file", () => {
  assert.deepEqual(check({ ...FILE_A, normalizer_version: "0" }, NORMALIZER_VERSION, HASH_A, HASH_A), [REFRESH(HASH_A)]);
});

test("malformed checked-in file is rejected, never a pass", () => {
  assert.deepEqual(check(FILE_A, NORMALIZER_VERSION, HASH_A, HASH_A), []);
  const bad: unknown[] = [
    null,
    "text",
    {},
    { normalizer_version: "1" },
    { rules_sha256: HASH_A },
    { normalizer_version: 1, rules_sha256: HASH_A, own_filer_org_ids_sha256: HASH_A },
    { normalizer_version: "1", rules_sha256: 5, own_filer_org_ids_sha256: HASH_A },
    { normalizer_version: "1", rules_sha256: "g".repeat(64), own_filer_org_ids_sha256: HASH_A },
    { normalizer_version: "1", rules_sha256: "A".repeat(64), own_filer_org_ids_sha256: HASH_A },
    { normalizer_version: "1", rules_sha256: "a".repeat(63), own_filer_org_ids_sha256: HASH_A },
    { normalizer_version: "1", rules_sha256: HASH_A },
    { normalizer_version: "1", rules_sha256: HASH_A, own_filer_org_ids_sha256: 5 },
    { normalizer_version: "1", rules_sha256: HASH_A, own_filer_org_ids_sha256: "A".repeat(64) },
    { normalizer_version: "1", rules_sha256: HASH_A, own_filer_org_ids_sha256: "a".repeat(63) },
  ];
  for (const b of bad) assert.deepEqual(check(b, NORMALIZER_VERSION, HASH_A, HASH_A), [MALFORMED]);
});
