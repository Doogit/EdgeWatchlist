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
| `seed` | Integer used for the sample draw. |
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

33 CVEs and 45 labels: 34 `affected` and 11 `not_affected`, across 7 vendors. D-45 counts records, so its "30 to 40" refers to the 33 CVEs, not the 45 labels.

Removed 2026-12-08: the 2 WatchGuard Endpoint Security labels (CVE-2026-138722 and CVE-2026-142041, both `affected`). The K-CATALOG scope ruling (scope:endpoint-apps, D-13) moved `watchguard/endpoint-security` out of the catalog to an out-of-scope alias, so these labels no longer name a catalog product. They are not skips and are not counted in the skip count below.

## What the labels mean

- The meaning of `affected` is recorded in D-45 (dated line 2026-12-05).
- `affected`: the version is inside the advisory's stated range. Settings, platform and feature conditions are ignored; where the advisory has some, they are written in `conditions`.
- `not_affected`: the version is at or above the stated fixed version in the same release train. Today every negative sits on the fixed version. None is a version the vendor never listed.

## Limits

- The set covers only advisories that state a version range. Candidates without one are left out. There is no third label value for them.
- The published skip count is **13**. It is published next to any rate computed from this set (D-45, dated line 2026-12-05). `SKIPS.md` has 15 rows: 13 skipped plus 2 not reached. The 13 are:
  - 10 with no advisory range or no usable advisory: 2 Cisco advisories that defer to the Software Checker; 4 pfSense CVEs with no Netgate advisory or no version statement; 4 QNAP CVEs with no advisory text reachable or no listing of the CVE.
  - 3 for other reasons: one range cannot be tied to its CVE (CVE-2026-97730), one range contradicts itself (CVE-2025-30263), and one advisory is for a different product (CVE-2024-45319).
- The 2 rows not reached are not counted in the 13. The vendor quota was full: CVE-2024-42025 was read and is usable, and CVE-2026-77556 was not examined.
- Cisco and WatchGuard have no `not_affected` labels.
- About 5 CVEs per vendor. pfSense's 12 labels come from 5 CVEs, and 4 of those share the same range line.
- The set leans toward advisories with simple ranges. It barely covers FortiGate, Meraki, SonicOS, UniFi gateways and Firebox, which is gear MSPs run. It has few versions on trains the advisory does not list.
- It is a seed. It is fit for the CI regression check (D-63). It is not big enough to publish a miss rate. A vendor counts as validated only at 20 `affected` labels (D-45, dated line 2026-12-05); until then all 7 show "unvalidated". Before any rate is published, the set needs a top-up: edge products, a fixed-version label for each Cisco and WatchGuard CVE, and versions on trains the advisory does not list.
- `advisory_revision` is filled for all 45 labels, from each page's last-updated or revision-history date (or its publish date where the page shows no later revision). The last 10 (SonicWall and Ubiquiti pages, rendered by script) were read in a browser on 2026-12-05. The validator prints a warning if any label is `"unknown"`.
