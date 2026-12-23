# matcher

Decides whether an installed version is affected by a CVE, using the CNA `affected` block of the CVE record. Deterministic, offline, no runtime dependencies.

## Layout

| File | Role |
|---|---|
| `src/types.ts` | `CnaAffected` (input), `Rule`, `NormalizedEntry`, `Verdict` |
| `src/compare.ts` | Tokenising and ordering versions; what counts as orderable |
| `src/profiles.ts` | Per-vendor knowledge: SonicWall, QNAP, pfSense need some; the rest are generic |
| `src/normalize.ts` | `normalizeEntry(entry)`: CNA entry to rules |
| `src/evaluate.ts` | `evaluate(entries, installed)`: rules and a version to a verdict; `installed` carries the product's catalog `versionPattern` (D-22), and a version that fails it, or has no pattern, is unverified |
| `test/matcher.test.ts` | Behaviour per vendor, using strings from real records |
| `test/fixtures.test.ts` | Regression over 402 real records |
| `fixtures/pilot-cves.json` | Pilot-vendor records: Oct and Nov 2026 (design set) and July 2026 (held-out set) |
| `scripts/proof.ts` | Parse statistics, rule listings, watchlist evaluation, sampling |

## Verdicts

| Verdict | Meaning |
|---|---|
| `affected` | A rule with status affected contains the version |
| `not_affected` | The vendor says so: an unaffected rule matched, or the default status is unaffected |
| `not_listed` | Outside every stated rule and the vendor declared no default |
| `unverified` | A rule could not be parsed, or the version could not be compared |

## Labelled-set runner

`scripts/labelled-set.ts` evaluates the hand-checked labels in `docs/labels/labelled-set.json` against `fixtures/labelled-cves.json`, using each product's real catalog `version_pattern` (a product with none is `unverified`, "version pattern not set"). From the repo root:

- `npx tsx packages/matcher/scripts/labelled-set.ts --gate [--base <ref>] [--today YYYY-MM-DD]` prints the per-vendor false-negative rate with its 95% interval (D-45; report only, a vendor under 20 `affected` labels is marked unvalidated, and the published skip count from `docs/labels/SKIPS.md` is printed next to it), the "version pattern not set" count, alias-gap and D-13 rows, regressions, and active exceptions. It exits 1 on a D-63 regression or a dropped, re-keyed or flipped `affected` label not covered by an exception, a missing, expired or invalid `test/labelled-exceptions.json`, a missing record, a property-check violation (no `not_listed` or `not_affected` from an entry with unparsed data), a stale baseline, a base baseline that cannot be read, is invalid, or is truncated (not exactly one row per label in the base's `docs/labels/labelled-set.json`), or a base that has the runner but no baseline. With `--base`, regressions are measured against `test/labelled-baseline.tsv` as it is at that ref, so a PR cannot move its own baseline; only a base without the runner (before this gate existed) skips the comparison. Without `--base` it prints "D-63 regression gate NOT applied (no base)".
- `npx tsx packages/matcher/scripts/labelled-set.ts --write` rewrites `test/labelled-baseline.tsv`. Explain each changed row in the PR.
- `npx tsx packages/matcher/scripts/labelled-set.ts --accuracy` rewrites `docs/labels/accuracy.json`, the per-vendor accuracy and coverage figures. A test fails when it is stale, so run it after any edit to `labelled-set.json` (even a quote), a `normalizer_version` bump, or a change to a skip, a CVE fixture, a catalog product, a version pattern or the matcher that moves a figure.

The skip count depends on the wording of `docs/labels/SKIPS.md` (Vendor in the 2nd column; reasons starting "Not reached" or "Not labelled" are not skips).

## Adding a vendor

1. Run `scripts/proof.ts stats` and `bounds` over records for the vendor and look at what does not parse.
2. If the generic rules cover it, add a plain profile and tests. If not, add `clean` or `prose` to a profile, as small as possible.
3. Copy real strings into `test/matcher.test.ts`. Add the vendor's records to the fixtures and update the pinned counts.
4. Check a sample against the vendor's own advisories before trusting a heuristic. Until then, prefer `unverified` over `not_listed`.

## Known gaps

- D-26 is not implemented: records filed by a third party that list only exact versions should yield `unverified` for other versions.
- "All versions" of a retired branch is encoded by some vendors as a closed range up to the newest release at the time, which can go stale.
- Product identity is outside this package; callers pass entries already grouped by product.
