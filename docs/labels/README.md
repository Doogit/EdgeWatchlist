# Labelled set

`labelled-set.json` is the independent oracle for the matcher (D-45): a hand-labelled sample of CVE and version pairs whose expected verdict comes from the vendor's own advisory. `scripts/check-labels.ts` checks the format.

## Rules

- Labels come from vendor advisories only. Every label carries the advisory URL and a quote copied from it.
- Quotes are copied as the page shows them, except that line breaks and table cell boundaries are written as a single space and `...` marks skipped text (for example, rows between a table header and the labelled row). A quote may start or end mid-sentence without `...`; only cuts inside the quote are marked.
- The labeller never runs or reads the matcher, its fixtures or its results.
- Sampling is described in `SAMPLING.md`; `seed` makes the draw repeatable.

## Format

```json
{
  "schema_version": "1.0",
  "seed": 42,
  "sampling": "See docs/labels/SAMPLING.md",
  "labels": [
    {
      "cve_id": "CVE-2024-21762",
      "vendor": "fortinet",
      "product": "fortinet-fortios",
      "version": "7.4.2",
      "expected": "affected",
      "advisory_url": "https://...",
      "quote": "text copied from the advisory",
      "version_range": "7.4.0 through 7.4.2",
      "labelled_on": "2026-12-04",
      "advisory_revision": "2024-02-08",
      "retrieved_on": "2026-12-04",
      "conditions": "optional text, only where the advisory states conditions"
    }
  ]
}
```

## Fields

| Field | Meaning |
|---|---|
| `schema_version` | Must be `"1.0"`. |
| `seed` | Integer used for the first (U2.13a) sample draw. The U2.13c top-up used seed 20261216 with an exclude list; `SAMPLING.md` gives both draws. |
| `sampling` | One line pointing to `docs/labels/SAMPLING.md`. |
| `cve_id` | `CVE-YYYY-NNNN` with four or more digits at the end. |
| `vendor` | A vendor slug from `catalog/vendors/*.json`. |
| `product` | A product slug listed under that vendor. |
| `version` | The version asked about; non-empty. |
| `expected` | `affected` or `not_affected` only. |
| `advisory_url` | `https://` URL of the vendor advisory. |
| `quote` | Non-empty text copied from the advisory that supports the label. |
| `version_range` | The affected range as the advisory states it. |
| `labelled_on` | `YYYY-MM-DD`. |
| `advisory_revision` | The advisory's revision or last-updated date, `YYYY-MM-DD`, or `"unknown"` if not yet confirmed. Vendors edit advisories; this pins the label to one version of the page. |
| `retrieved_on` | `YYYY-MM-DD`: the day the advisory was read. |
| `conditions` | Optional, non-empty text. Settings, platform or feature conditions the advisory attaches to the range (for example "Windows only"). |

Each `(cve_id, product, version)` appears once. The file covers at least 30 distinct `cve_id` values. D-45's "30 to 40" was the starting size; the top-up toward 20 `affected` labels per vendor grows it past 40 (D-45, 2026-12-16).

## What the set holds

93 CVEs and 222 labels across 7 vendors, after the U2.13c top-up (2026-12-16):

| Vendor | `affected` | `not_affected` | CVEs |
|---|---|---|---|
| cisco | 22 | 13 | 14 |
| fortinet | 23 | 12 | 15 |
| pfsense | 22 | 4 | 11 |
| qnap | 21 | 14 | 14 |
| sonicwall | 20 | 10 | 14 |
| ubiquiti | 20 | 9 | 13 |
| watchguard | 20 | 12 | 12 |

Every vendor has at least D-45's minimum of 20 `affected` labels. U2.13a (2026-12-04) gave the first 33 CVEs and 45 labels; U2.13c added the rest.

Removed 2026-12-08: the 2 WatchGuard Endpoint Security labels (CVE-2026-138722 and CVE-2026-142041, both `affected`). The K-CATALOG scope ruling (scope:endpoint-apps, D-13) moved `watchguard/endpoint-security` out of the catalog to an out-of-scope alias, so these labels no longer name a catalog product. They are not skips and are not counted in the skip count below.

## The figures file

`accuracy.json` is generated from this set by `labelled-set.ts --accuracy`; do not edit it by hand. It is an internal file, not part of the published data contract (D-47); the coverage page shows its miss, unverified and skip counts, read when the site is built. Rates are fractions from 0 to 1. Only vendors that have labels are listed.

- `fn_rate`, `fn_interval`: the D-45 miss rate and its 95% interval. An `affected` label that came out `unverified` is not a miss, so read the rate with `affected_unverified` and `skips`.
- `verdict_coverage`: labelled versions that got a definite verdict, right or wrong. It describes this sample, not what users run. The run does not apply the catalog's `unverified_overrides` rows, so a labelled version on such a CVE can count as definite here and be `unverified` in published data (today CVE-2024-12805 on SonicOS 7.0.1-5165).
- `catalog_coverage`: catalog products that have a version pattern, each counted once whatever its use. Without a pattern every version is `unverified`; with one, some still can be.
- `generated_on`: the UTC day the file's content last changed, not the day the advisories were read.
- `labels_sha256`: the hash of `labelled-set.json` only. The figures also depend on the CVE fixtures, the catalog and `SKIPS.md`; the staleness test covers them all.

## What the labels mean

- The meaning of `affected` is recorded in D-45 (dated line 2026-12-05).
- `affected`: the version is inside the advisory's stated range. Settings, platform and feature conditions are ignored; where the advisory has some, they are written in `conditions`.
- `not_affected`: the version is at or above the stated fixed version in the same release train. Today every negative sits on the fixed version. None is a version the vendor never listed.

## Limits

- The set covers only advisories that state a version range. Candidates without one are left out. There is no third label value for them.
- The published skip count is **28**. It is published next to any rate computed from this set (D-45, dated line 2026-12-05). `SKIPS.md` lists them:
  - U2.13a, 13 (its table also has 2 rows not reached, not counted): 10 with no advisory range or no usable advisory (2 Cisco advisories that defer to the Software Checker; 4 pfSense CVEs with no Netgate advisory or no version statement; 4 QNAP CVEs with no advisory text reachable or no listing of the CVE), and 3 for other reasons (one range cannot be tied to its CVE, CVE-2026-97730; one range contradicts itself, CVE-2025-30263; one advisory is for a different product, CVE-2024-45319).
  - U2.13c, 15: 10 Cisco advisories with no usable range (most defer to the Software Checker), 2 pfSense Suricata package CVEs that name no catalog product, and 3 QNAP CVEs with no stated range or no advisory.
- U2.13c drew candidates in a seeded order and took edge products first, until each vendor had at least 20 `affected` labels; `SAMPLING.md` says where and why some vendors went past 20. Candidates that were never read, or were read and usable but not labelled, are not skips and are not counted.
- Every Cisco and WatchGuard CVE has a `not_affected` label at its fixed version, except CVE-2025-20146 (Cisco IOS XR): its only listed fix, 24.2.21, is marked "(future release)" on an advisory that was never revised. For the other vendors, U2.13c added at most one `not_affected` label per new CVE where the advisory states a fix. 20 CVEs in the whole set have no `not_affected` label (19 outside Cisco and WatchGuard).
- pfSense's labels come from few distinct ranges: several pfSense CVEs share one Netgate advisory range line.
- The set still leans toward advisories with simple ranges. It has few versions on trains the advisory does not list, and Cisco ASA and FTD are thin because most of their advisories defer to the Software Checker.
- It is fit for the CI regression check (D-63). Each vendor has reached D-45's minimum of 20 `affected` labels, so none shows "unvalidated" for lack of labels; any published rate still carries its interval and the skip count.
- Where the advisory and the CVE record disagree, the label follows the advisory. Example: CVE-2023-51366, where QNAP's advisory lists QuTS hero h5.1.x as affected and the CNA record marks it unaffected.
- `advisory_revision` is filled for every label, from each page's last-updated or revision-history date (or its publish date where the page shows no later revision). Pages rendered by script (SonicWall, Ubiquiti) were read in a browser or from the vendor's machine-readable copy. The validator prints a warning if any label is `"unknown"`.
