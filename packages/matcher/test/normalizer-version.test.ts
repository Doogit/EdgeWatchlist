// Guards the normaliser: if the rules it produces change, NORMALIZER_VERSION must be bumped (D-47).
// To refresh after a bump: set normalizer_version in normalizer-version.json to the new version
// and rules_sha256 to the hash shown in the failing test's message ("rules_sha256 now ...").
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { normalizeEntry } from "../src/normalize.ts";
import { NORMALIZER_VERSION, RULES_FORMAT } from "../src/version.ts";
import type { CnaAffected } from "../src/types.ts";

interface Fixture { id: string; affected: CnaAffected[] }
const fixtures: Fixture[] = JSON.parse(readFileSync(new URL("../fixtures/pilot-cves.json", import.meta.url), "utf8"));
const checkedIn: unknown = JSON.parse(readFileSync(new URL("./normalizer-version.json", import.meta.url), "utf8"));

const computeHash = (): string => {
  const all = [];
  for (const f of fixtures) for (const e of f.affected) all.push(normalizeEntry(e));
  return createHash("sha256").update(JSON.stringify(all), "utf8").digest("hex");
};

const BUMP = (hash: string) =>
  `rules changed with the same version: bump NORMALIZER_VERSION and refresh test/normalizer-version.json (rules_sha256 now ${hash})`;
const REFRESH = (hash: string) =>
  `NORMALIZER_VERSION differs from test/normalizer-version.json: refresh the file (rules_sha256 now ${hash})`;
const MALFORMED = "test/normalizer-version.json is malformed: needs string normalizer_version and 64-char lowercase hex rules_sha256";

// Returns the reasons the check fails; empty when ok.
function check(file: unknown, version: string, computedHash: string): string[] {
  if (typeof file !== "object" || file === null) return [MALFORMED];
  const f = file as Record<string, unknown>;
  if (typeof f.normalizer_version !== "string" || typeof f.rules_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(f.rules_sha256))
    return [MALFORMED];
  if (f.normalizer_version !== version) return [REFRESH(computedHash)];
  if (f.rules_sha256 !== computedHash) return [BUMP(computedHash)];
  return [];
}

const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);

test("NORMALIZER_VERSION is the string 4 (U2.10 D-26 exact-only non-vendor records)", () => {
  assert.equal(NORMALIZER_VERSION, "4");
});

test("RULES_FORMAT is semver with major 1", () => {
  assert.match(RULES_FORMAT, /^\d+\.\d+\.\d+$/);
  assert.equal(RULES_FORMAT.split(".")[0], "1");
  assert.equal(RULES_FORMAT, "1.0.0");
});

test("checked-in normalizer_version equals the export", () => {
  assert.equal((checkedIn as { normalizer_version?: unknown }).normalizer_version, NORMALIZER_VERSION);
});

test("rules hash of the 402 pilot records equals the checked-in hash", () => {
  assert.equal(fixtures.length, 402);
  assert.deepEqual(check(checkedIn, NORMALIZER_VERSION, computeHash()), []);
});

test("changed hash with unchanged version is rejected: bump NORMALIZER_VERSION", () => {
  assert.deepEqual(check({ normalizer_version: NORMALIZER_VERSION, rules_sha256: HASH_A }, NORMALIZER_VERSION, HASH_B), [BUMP(HASH_B)]);
});

test("version export differing from the file is rejected: refresh the file", () => {
  assert.deepEqual(check({ normalizer_version: "0", rules_sha256: HASH_A }, NORMALIZER_VERSION, HASH_A), [REFRESH(HASH_A)]);
});

test("malformed checked-in file is rejected, never a pass", () => {
  assert.deepEqual(check({ normalizer_version: NORMALIZER_VERSION, rules_sha256: HASH_A }, NORMALIZER_VERSION, HASH_A), []);
  const bad: unknown[] = [
    null,
    "text",
    {},
    { normalizer_version: "1" },
    { rules_sha256: HASH_A },
    { normalizer_version: 1, rules_sha256: HASH_A },
    { normalizer_version: "1", rules_sha256: 5 },
    { normalizer_version: "1", rules_sha256: "g".repeat(64) },
    { normalizer_version: "1", rules_sha256: "A".repeat(64) },
    { normalizer_version: "1", rules_sha256: "a".repeat(63) },
  ];
  for (const b of bad) assert.deepEqual(check(b, NORMALIZER_VERSION, HASH_A), [MALFORMED]);
});
