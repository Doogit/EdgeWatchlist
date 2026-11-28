# C7: fixture `affected` blocks vs cvelistV5 (U1.1)

Status: complete, observed 2026-11-27. Machine-readable result: `docs/research/c7-diff.json` (all 402 records, every difference with CVE ID, JSON path, fixture value, upstream value).

## Expected output (written before fetching)

- All 402 records in `packages/matcher/fixtures/pilot-cves.json` (NVD API 2.0 pull, 24 Nov 2026) re-pulled from cvelistV5 raw files and compared on the CNA container's `affected` array only.
- Each record lands in exactly one category. identical + differences + `unverified` = 402.
- Categories:
  - `identical`: CNA `affected` deep-equal to the fixture's `affected`.
  - `bounds_differ`: same vendor/product entries, a `version`, `lessThan`, `lessThanOrEqual` or `status` value differs.
  - `product_vendor_differs`: an entry's `vendor` or `product` string differs.
  - `default_status_differs`: an entry's `defaultStatus` differs or is missing on one side.
  - `versions_added_removed`: entries or `versions` items exist on one side only.
  - `other_field_differs`: any other key inside `affected` differs (platforms, modules, cpes, changes, ...).
  - `rejected`: the record is `REJECTED` upstream (becomes `withdrawn` in our data).
  - `unverified`: the record could not be fetched or parsed; the reason is given.
- A record with several kinds of difference is counted once under its first category in the order above and lists every difference.
- ADP containers that carry `affected` are listed separately and never merged into the CNA comparison.
- Every difference names the CVE ID, the JSON path and both values, explained in terms of what cvelistV5 says (no NVD CPE).

## Method

Source: cvelistV5 commit `49db688bbb1fbfe6bfda301eeb4e305e8173b117` (main HEAD at 2026-11-28T04:56:36Z). Raw base `https://raw.githubusercontent.com/CVEProject/cvelistV5/49db688bbb1fbfe6bfda301eeb4e305e8173b117/`, record path `cves/<year>/<floor(n/1000)>xxx/CVE-<year>-<n>.json`. Fetched 2026-11-27 local time (2026-11-28 UTC, after 04:56:36Z).

Algorithm (Node script kept in the session scratchpad, not in the repo):

1. Read the 402 fixture IDs; build each raw URL; download with concurrency 4 and up to 2 retries (3 attempts), recording the HTTP status per record. Raw files were only read with `JSON.parse`, never executed.
2. Per record, parse `cveMetadata` (`state`, `assignerShortName`, `assignerOrgId`, `dateUpdated`) and compare `containers.cna.affected` with the fixture's `affected` using a key-order-insensitive canonical form (array order significant).
3. Entries are paired by index when both sides have the same length, otherwise by `vendor|product`. Per pair: `vendor`/`product`, `defaultStatus`, then `versions` items (exact items cancel out; leftovers with the same `version` string are compared key by key as bounds; the rest are added/removed), then every other key. A difference that is only a reordering is reported as `other_field_differs` with note `reorder_only` (none occurred).
4. The record's category is the first matching in this order: rejected, unverified, product_vendor_differs, default_status_differs, versions_added_removed, bounds_differ, other_field_differs, identical.
5. `containers.adp[*]` entries with an `affected` array are listed separately and never compared.

Commands and output:

```
node c7.mjs download
http status counts {"200":402} records 402
node c7.mjs compare
{"rejected":0,"unverified":0,"product_vendor_differs":0,"default_status_differs":0,"versions_added_removed":0,"bounds_differ":1,"other_field_differs":141,"identical":260}
```

Self-check over `c7-diff.json` and the fixture:

```
records 402 unique 402 equal_to_fixture true counts_sum 402
```

## Summary

| Category | Count |
|---|---|
| identical | 260 |
| bounds_differ | 1 |
| other_field_differs | 141 |
| rejected | 0 |
| unverified | 0 |
| product_vendor_differs | 0 |
| default_status_differs | 0 |
| versions_added_removed | 0 |
| **Total** | **402** |

All 402 raw files returned HTTP 200 and all have `cveMetadata.state` PUBLISHED. No record differs in `vendor`, `product`, `defaultStatus`, or in the set of `versions` items other than the one below. Across the 402 records, 36 have an upstream `dateUpdated` later than the fixture's `lastModified`; of the 142 non-identical records, 20 do.

## Differences

142 records differ. The kinds, counted per record (all paths are `affected[i].<key>`; full per-record lists are in `c7-diff.json`):

| Assigner (upstream `assignerShortName`) | Records | Differing keys | Direction |
|---|---|---|---|
| fortinet | 123 | `cpeProducts`, `cpes` | `cpeProducts` present in fixture only (e.g. `["fortinet:fortios"]`); `cpes` present upstream only (list of CPE 2.3 strings the CNA supplied) |
| fortinet | 1 | `versions[].lessThanOrEqual`, `cpeProducts`, `cpes` | see bounds record below |
| VulnCheck | 17 | `repo`, `collectionURL`, `packageURL` | all three present upstream only |
| mitre | 1 | `repo`, `packageName` | both present upstream only |

First examples (fixture value vs upstream value):

| CVE | Path | Fixture | Upstream |
|---|---|---|---|
| CVE-2025-43892 | `affected[0].cpeProducts` | `["fortinet:fortios"]` | absent |
| CVE-2025-43892 | `affected[0].cpes` | absent | `["cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*", ...]` |
| CVE-2026-110908 | `affected[0].packageName` | absent | `"pfSense-pkg-frr"` |
| CVE-2026-110908 | `affected[0].repo` | absent | `"https://github.com/pfsense/FreeBSD-ports"` |
| CVE-2026-111214 | `affected[0].collectionURL` | absent | `"https://github.com"` |
| CVE-2026-111214 | `affected[0].packageURL` | absent | `"pkg:github/pfsense/pfsense"` |

The only verdict-relevant difference (category `bounds_differ`), CVE-2026-126256 (assigner fortinet, upstream `dateUpdated` 2026-11-25T13:52:03.637Z, fixture `lastModified` 2026-11-24T14:18:02.443; the record was updated upstream after the fixture pull):

| Path | Fixture | Upstream |
|---|---|---|
| `affected[0].versions[0].lessThanOrEqual` (version "8.0.0") | `8.0.1` | `8.0.2` |
| `affected[0].versions[1].lessThanOrEqual` (version "7.6.0") | `7.6.7` | `7.6.8` |

Cause of the 141 `other_field_differs` records: fixture-projection artefacts, not upstream changes. `docs/research/scripts/make_fixtures.py:40-44` keeps only `vendor`, `product`, `defaultStatus`, `platforms`, `versions` from each entry and derives `cpeProducts` from the entry's `cpes`; so `cpes`, `repo`, `collectionURL`, `packageURL` and `packageName` were stripped by the builder and `cpeProducts` was added by it. They differ only in keys the matcher does not use for verdicts. Only 1 record (CVE-2026-126256) is a real source difference.

## ADP `affected` (listed separately, not compared)

9 records have a `containers.adp[*].affected` array, all from ADP shortName `siemens-SADP`, 1 entry each. Source: the pinned raw files above, fetched 2026-11-27 local time (2026-11-28 UTC).

| CVE | Category (CNA comparison) | ADP shortName | Entries |
|---|---|---|---|
| CVE-2025-43892 | other_field_differs | siemens-SADP | 1 |
| CVE-2025-62675 | other_field_differs | siemens-SADP | 1 |
| CVE-2025-62826 | other_field_differs | siemens-SADP | 1 |
| CVE-2026-23573 | other_field_differs | siemens-SADP | 1 |
| CVE-2026-59837 | other_field_differs | siemens-SADP | 1 |
| CVE-2026-59839 | other_field_differs | siemens-SADP | 1 |
| CVE-2026-59840 | other_field_differs | siemens-SADP | 1 |
| CVE-2026-106174 | other_field_differs | siemens-SADP | 1 |
| CVE-2026-106175 | other_field_differs | siemens-SADP | 1 |

## Unverified

None. All 402 fetches returned HTTP 200 on the first or retried attempt and all parsed (`unverified` = 0). No record is `REJECTED` upstream (`rejected` = 0).

## Implications for U1.4 and U1.7

- The CNA `affected` verdict data (vendor, product, defaultStatus, versions, status, bounds) matched in 401 of 402 records. The one change (CVE-2026-126256) is an upstream update dated after the fixture pull. This covers only the 402 fixture records. Record selection (vendor match, date field, records the NVD pull missed) was not tested by C7 and stays open for U1.7; the 330 Oct-Nov per-vendor counts come from `docs/research/pilot-proof-results.md` and nothing here shows a cvelistV5 backfill reproduces them. Of the 36 records with upstream `dateUpdated` later than the fixture's NVD `lastModified`, only 5 are after 2026-11-24T00:00Z and 1 after 2026-11-25T00:00Z (command over `c7-diff.json`: `after 11-24T00Z 5 after 11-25T00Z 1`); the rest differ because NVD `lastModified` differs from CVE `dateUpdated`, so 36 does not measure drift.
- U1.4 (ingest) must tolerate extra CNA `affected` keys (`cpes`, `repo`, `collectionURL`, `packageURL`, `packageName`) and must not require `cpeProducts`; consumers ignore unknown fields (rule 6). The normaliser should read only the verdict keys and ignore the rest.
- U1.4 must keep ADP `affected` out of rule generation (rule 6); 9 of 402 records carry one (`siemens-SADP`).
- Pin rule `normalizer_version` tests to the CNA container only; if the fixtures are regenerated from cvelistV5, `pilot-cves.json` fields `cpeProducts` and `hasNvdCpe` have no cvelistV5 counterpart and would need to be dropped or kept as fixture metadata (decision for U1.7, not made here).
