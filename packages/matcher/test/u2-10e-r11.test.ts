// U2.10e review r11: NV8 gives not_affected or not_listed only from statements it read and placed (rule 2).
// - A statement NV8 cannot read or place for the installed version (unparsed, or not comparable), whatever its status,
//   blocks not_affected and not_listed for its entry.
// - A comparison a QNAP build decides (the answer differs with the builds removed, or the bounds name one release) may
//   make a version affected, never clear it.
// - QNAP's "_YYYYMMDD" and bracketed " ( YYYY/MM/DD )" spellings are not read: unparsed in a statement, unverified
//   when installed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate } from "../src/evaluate.ts";
import { normalizeEntry } from "../src/normalize.ts";
import type { CnaAffected } from "../src/types.ts";
import { compare, type DiffRecord } from "./nv7-diff.ts";

const ANY = "^.+$";
const qts = (versions: CnaAffected["versions"], defaultStatus?: string, product = "QTS"): CnaAffected => ({
  vendor: "QNAP Systems Inc.",
  product,
  ...(defaultStatus ? { defaultStatus } : {}),
  versions,
});
const verdict = (r: DiffRecord, version: string) =>
  evaluate(
    r.entries.map((e) => normalizeEntry(e, r)),
    { version, versionPattern: ANY },
  ).status;

// The fresh seeds of review r11 (seeds 12, 15, 20, 9001, 9002 at 4fe2db5): NV8 was clearer than NV7 in each.
const SEEDS: [string, string, DiffRecord][] = [
  [
    "seed 12: unaffected range to a dated bound, installed X with no build",
    "QTS 5.1.8.2823",
    {
      entries: [
        qts([
          { version: "0", status: "unaffected", lessThan: "5.1.8.2823_20240712", versionType: "custom" },
          { version: "QTS 5.1.8.2823 build 20240601", status: "unaffected", lessThan: "QTS 5.1.8.2823 build 20240601", versionType: "custom" },
          { version: "5.1.7.2770 build 20240520", status: "affected" },
        ]),
      ],
      filedByVendor: true,
      partialList: true,
    },
  ],
  [
    "seed 15: dated lower bound, installed X with no build",
    "4.4.0.16",
    {
      entries: [
        qts(
          [
            { version: "5.1 build 20240101", status: "unknown", lessThanOrEqual: "5.1 build 20240101", versionType: "custom" },
            { version: "0", status: "unaffected", lessThan: "QTS 5.1.8.2823 build 20240601", versionType: "custom" },
            { version: "4.3.6", status: "affected" },
          ],
          "affected",
        ),
        qts(
          [
            { version: "4.4.0.16_20240819", status: "unaffected", lessThan: "QTS 5.1.8.2823 build 20240601", versionType: "custom" },
            { version: "4.4.0.17", status: "unknown" },
          ],
          "unknown",
        ),
      ],
      filedByVendor: false,
      partialList: false,
    },
  ],
  [
    "seed 20: affected build window 'X .. < X build N', another release installed",
    "6.1",
    {
      entries: [
        qts(
          [
            { version: "5.1", status: "affected", lessThan: "5.1 build 20240101", versionType: "custom" },
            { version: "5.x", status: "unknown" },
            { version: "5.1.7.2770 build 20240520", status: "affected" },
            { version: "0", status: "unknown", lessThan: "QuTS hero h5.1.0.2424 build 20230609", versionType: "custom" },
          ],
          "unaffected",
        ),
      ],
      filedByVendor: true,
      partialList: false,
    },
  ],
  [
    "seed 9001: unaffected '0 .. < X_D', installed X with no build",
    "4.4.0.16",
    {
      entries: [
        qts(
          [
            { version: "QuTS hero h5.1.0.2424 build 20230609", status: "affected" },
            { version: "4.4.0.17", status: "unknown" },
            { version: "5.1.8.2823", status: "unaffected", lessThan: "5.1.8.2823", versionType: "custom" },
            { version: "0", status: "unaffected", lessThan: "4.4.0.16_20240819", versionType: "custom" },
          ],
          "unaffected",
        ),
      ],
      filedByVendor: false,
      partialList: true,
    },
  ],
  [
    "seed 9002: affected build window beside dated statements, installed build of another release",
    "5.3.6.2805 build 20240619",
    {
      entries: [
        qts(
          [
            { version: "5.1.8.2823_1", status: "unaffected", lessThan: "4.4.0.16_20240819 ( 2024/08/19 )", versionType: "custom" },
            { version: "4.3.6.2805 build 20240619", status: "unaffected", lessThanOrEqual: "4.3.6.2805 build 20240619", versionType: "custom" },
            { version: "5.1", status: "affected", lessThan: "5.1 build 20240101", versionType: "custom" },
            { version: "5.1.7.2770 build 20240520", status: "unaffected" },
          ],
          "unaffected",
        ),
        qts([{ version: "5.1.8.2823_20240712", status: "affected", lessThanOrEqual: "5.1.8.2823_20240712", versionType: "custom" }], "unaffected"),
      ],
      filedByVendor: true,
      partialList: false,
    },
  ],
];

for (const [name, version, r] of SEEDS) {
  test(`(-) r11 ${name}: unverified, and no NV8 verdict is clearer than NV7's`, () => {
    assert.equal(verdict(r, version), "unverified");
    assert.deepEqual(
      compare(r).violations.map((v) => `${v.version}: ${v.nv7.status} -> ${v.nv8.status}`),
      [],
    );
  });
}

const one = (versions: CnaAffected["versions"], defaultStatus?: string, product?: string): DiffRecord => ({
  entries: [qts(versions, defaultStatus, product)],
  filedByVendor: true,
  partialList: false,
});

test("(-) QNAP dated spellings are not read: unparsed in a statement", () => {
  for (const v of ["4.4.0.16_20240819", "4.4.0.16_20240819 ( 2024/08/19 )", "5.7.2 ( 2023/11/23 )"]) {
    const n = normalizeEntry(qts([{ version: v, status: "affected" }], undefined, "Qsync Central"), { filedByVendor: true, partialList: false });
    assert.deepEqual(
      n.rules.map((r) => r.kind),
      ["unparsed"],
      v,
    );
    const range = normalizeEntry(qts([{ version: "0", status: "unaffected", lessThan: v, versionType: "custom" }]), { filedByVendor: true, partialList: false });
    assert.ok(
      range.rules.every((r) => r.kind === "unparsed" || r.kind === "all"),
      v,
    );
  }
});

test("(-) QNAP dated spellings are not read: an installed one is unverified", () => {
  const r = one([{ version: "4.3.0", status: "affected", lessThan: "4.4.0", versionType: "custom" }], "unaffected", "Qsync Central");
  assert.equal(verdict(r, "4.4.0.16_20240819"), "unverified");
  assert.equal(verdict(r, "4.4.0.16"), "not_affected");
});

test("(-) an unread unaffected statement blocks not_affected and not_listed", () => {
  // "5.1.8.2823_1" cannot be read; it may clear or name versions NV8 cannot place.
  const r = one(
    [
      { version: "4.2.6", status: "affected" },
      { version: "5.1.8.2823_1", status: "unaffected" },
    ],
    "unaffected",
  );
  assert.equal(verdict(r, "5.0.1.2425"), "unverified");
  assert.equal(verdict(r, "4.2.6"), "affected");
  // No default: not_listed is blocked too.
  assert.equal(verdict(one(r.entries[0].versions), "5.0.1.2425"), "unverified");
  // (+) Without the unread statement, the default decides.
  assert.equal(verdict(one([{ version: "4.2.6", status: "affected" }], "unaffected"), "5.0.1.2425"), "not_affected");
});

test("(-) an unaffected statement an installed X with no build cannot be placed against blocks a clear verdict", () => {
  const r = one([{ version: "0", status: "unaffected", lessThan: "5.1.8.2823 build 20240712", versionType: "custom" }, { version: "4.2.6", status: "affected" }]);
  assert.equal(verdict(r, "5.1.8.2823"), "unverified");
  // (+) Placed: below the release, and above it.
  assert.equal(verdict(r, "5.1.7.2770"), "not_affected");
  assert.equal(verdict(r, "5.2.0.2850"), "not_listed");
});

test("(-) a build window 'X .. < X build N' says affected inside it and clears nothing outside it", () => {
  const r = one([{ version: "4.2.6", status: "affected", lessThan: "4.2.6 build 20240618", versionType: "custom" }], "unaffected");
  assert.equal(verdict(r, "4.2.6 build 20240301"), "affected");
  for (const v of ["5.0.1.2425", "4.2.6 build 20240618", "4.2.6 build 20240901", "4.2.6", "3.2.0"]) assert.equal(verdict(r, v), "unverified", v);
  const builds = one([{ version: "5.1.8.2823 build 20240601", status: "affected", lessThan: "5.1.8.2823 build 20240712", versionType: "custom" }]);
  assert.equal(verdict(builds, "5.1.8.2823 build 20240605"), "affected");
  for (const v of ["3.2.6", "5.2.0.2850", "5.1.8.2823 build 20240712"]) assert.equal(verdict(builds, v), "unverified", v);
});

test("(-) a lower bound a build decides does not clear an earlier build of its release", () => {
  const r = one([{ version: "5.1.8.2823 build 20240712", status: "affected", lessThan: "5.2", versionType: "custom" }], "unaffected");
  assert.equal(verdict(r, "5.1.8.2823 build 20240101"), "unverified");
  assert.equal(verdict(r, "5.1.8.2823 build 20240801"), "affected");
  assert.equal(verdict(r, "5.2.0.2850"), "not_affected");
});

test("(+) a fix bound 'X build N' clears X build N and later builds, as without the build", () => {
  const r = one([{ version: "0", status: "affected", lessThan: "5.1.8.2823 build 20240712", versionType: "custom" }], "unaffected");
  assert.equal(verdict(r, "5.1.8.2823 build 20240101"), "affected");
  assert.equal(verdict(r, "5.1.8.2823 build 20240712"), "not_affected");
  assert.equal(verdict(r, "5.1.8.2823 build 20240801"), "not_affected");
  assert.equal(verdict(r, "5.2.0.2850"), "not_affected");
  assert.equal(verdict(r, "5.1.7.2770"), "affected");
});
