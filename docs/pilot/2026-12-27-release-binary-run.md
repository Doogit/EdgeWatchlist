# Release binary run: `v0.1.0` (2026-12-27)

The labelled set (set A, `packages/cli/test/inventory/set-a.test.ts`) run once with the `v0.1.0` Windows binary that the release workflow built (`edge-watchlist-x86_64-pc-windows-msvc.exe`, SHA-256 `38d79537484df7e52b90da8902f3eacc45309b930f4e38f08a9c964de121dd6a`, verified with `gh attestation verify`) against the live published files (D-49, 2026-12-22). On the run date the GitHub release was still a draft.

## Run

| Field | Value |
|---|---|
| Date (UTC) | `2026-12-27T23:54:27Z` |
| CLI tag | `v0.1.0` |
| CLI commit | `b019957e77a5c45b71ad8b2a0393c168cff746fd` |
| Data `index.json` SHA-256 | `3168c800144bcd39d04e156bfdbe83d58119fdea0d6269fd049bfb8efd9513dc` (`seq` `739`, `generated_at` `2026-12-27T23:07:02.690Z`) |

## Set A against the real published files

The labelled set run once with this tag's binary against the live published files named by the index hash above, not the frozen records CI uses.

| Vendor | Rows checked | `affected` labels | D-45 minimum (20) | Fails (label `affected`, CLI `not_listed` or `not_affected`) | False positives (reported) | Skipped |
|---|---|---|---|---|---|---|
| cisco | 35 | 22 | met | 0 | 0 | 0 |
| fortinet | 35 | 23 | met | 0 | 0 | 0 |
| pfsense | 26 | 22 | met | 0 | 2 | 0 |
| qnap | 35 | 21 | met | 0 | 0 | 0 |
| sonicwall | 30 | 20 | met | 0 | 0 | 0 |
| ubiquiti | 29 | 20 | met | 0 | 0 | 0 |
| watchguard | 32 | 20 | met | 0 | 0 | 0 |

- **Totals:** 222 of 222 labels checked, 0 skipped, **0 fails**.
- **Tally (`label -> CLI`):** `affected -> affected`: 98; `affected -> unverified`: 50; `not_affected -> not listed (not_listed, not_affected or missing)`: 36; `not_affected -> unverified`: 36; `not_affected -> affected`: 2.
- **Difference from `docs/labels/accuracy.json`:** that file counts 54 `affected -> unverified`, not 50. Its script also marks a label `unverified` when the CVE record names a product of that vendor that the catalog does not map (4 `affected` Ubiquiti labels).
- **False positives (reported, not failed — same two as CI):** `CVE-2026-56128` (`pfsense-ce`) and `CVE-2026-67189` (`pfsense-plus`).

## Synthetic inventory (sets G and M)

An inventory generated from `catalog/vendors/*.json` (set G, `packages/cli/test/inventory/set-g.test.ts`). It was not run with the release binary: it runs in CI, on the CLI's source, with frozen CVE records. D-49 asks for the live binary run only for set A.

| Field | Value |
|---|---|
| Commit | `b019957e77a5c45b71ad8b2a0393c168cff746fd` (the commit tagged `v0.1.0`) |
| CI run | `51908701118` (2026-12-26, passed) |
| Base rows | 459: 315 version examples, 1 placeholder version, 82 versions that fail the product's pattern, 61 end-of-life trains |
| Rows run | 900 over 30 invented clients: each base row once, then repeats drawn with a fixed seed |

The four set G tests check that:

- every catalog product and every end-of-life train has a row;
- each row gives exactly one device, with no warnings;
- each device gets the code `version_pattern_missing` or `version_pattern_failed`, or the CLI's device status `checked`, as the catalog's pattern says (here `checked` means only that the CLI could read the version);
- each end-of-life train row reads as end of life on that train.

Set M (`set-m.test.ts`, same CI run, passed) runs sets A and G again with changes that must not move a verdict, such as row order, renamed clients and devices, extra columns and repeated rows.

## What these checks do not show

- The catalog-generated inventory (set G) and the metamorphic relations (set M) have no verdict oracle. They show that nothing is dropped and that the expected `unverified` reasons appear; they do not show that a verdict is right.
- The sample-watchlist count check is a regression check against the matcher's own earlier output, not verification.
- Only set A verdicts were compared with a vendor's advisory.
