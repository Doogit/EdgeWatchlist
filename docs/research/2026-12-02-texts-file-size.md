# Texts file size measurement (P6, U6.11 early slice)

Measured 2026-12-02. Purpose: size of the per-CVE texts file (`v1/texts.<sha>.json`, U6.11) for the catalog vendors' CVEs published since 2024-01-01, and its share of Supabase Free egress per visit. Docs only; no code or decision changes.

## Source

| Item | Value | Date |
|---|---|---|
| Data | CVEProject/cvelistV5 release `cve_2026-12-02_2300Z`, asset `2026-12-02_all_CVEs_at_midnight.zip.zip` (680,914,918 bytes; a zip holding `cves.zip`) | downloaded 2026-12-02 |
| Release tag commit | `3ea8c98d4bae711ac527e0be7cd89a1c67dbb665` (GitHub API, `git/ref/tags/cve_2026-12-02_2300Z`) | 2026-12-02 |
| Content of the baseline | the "all CVEs at midnight" snapshot attached to that release, so records as of about 2026-12-02 00:00 UTC, not the tag's 2300Z commit | 2026-12-02 |
| Records scanned | 435,993 `CVE-*.json` files (matches the zip's entry count) | 2026-12-02 |
| Catalog | `catalog/vendors/*.json` at this branch's base (`93dd3af`): 7 vendors | 2026-12-02 |
| Script | `docs/research/scripts/measure-texts-size.mjs` (Node ESM, no dependencies, sorted by CVE ID) | 2026-12-02 |

Run: `node docs/research/scripts/measure-texts-size.mjs <records-dir> <repo>/catalog/vendors [sample-out.json]`. `<records-dir>` is the directory that holds the year folders. Extracting the outer zip, then `cves.zip`, nests them one level down (`<extracted>/cves/cves`); passing `<extracted>/cves` scans 0 files. One run over 435,993 files took over 10 minutes on the measuring machine.

## Selection and construction

- A record counts when `cveMetadata.state` is `PUBLISHED`, `datePublished` is on or after 2024-01-01 (any CVE-ID year, so CVE-2023-* published in 2024 count), and a CNA `containers.cna.affected[].vendor` equals one of a catalog vendor's `vendor_strings`, case-insensitive.
- Each entry holds the U6.11 fields: `description`, `solutions[]`, `workarounds[]`, `configurations[]`, as plain strings.
- Assumptions (U6.11 gives no rule for these, so they are stated here):
  - Language: only `en` / `en-*` entries, plus entries with no `lang`. Other languages are dropped.
  - `description` is one string: the English CNA descriptions joined with a blank line (U6.11 says "description", not a list).
  - ADP containers (`containers.adp`) are not read; only the CNA container, matching "the CNA text".
  - No schema length caps were applied, because the caps are not yet set. Real caps can only shrink the figures.
  - HTML in `supportingMedia` is not read; only each entry's `value`.
- File shape measured: `{"schema_version":"1.0","texts":{"<CVE-ID>":{...}}}`, compact JSON, keys sorted by CVE ID. The real file may add a `truncated` flag per entry (U6.11); that adds a few bytes per truncated CVE and is not counted.

## Results (2026-12-02, cvelistV5 as above)

Records since 2024-01-01 per catalog vendor:

| Vendor | Records |
|---|---|
| cisco | 1007 |
| fortinet | 581 |
| qnap | 453 |
| watchguard | 154 |
| ubiquiti | 128 |
| sonicwall | 101 |
| pfsense | 37 |
| **Total (distinct CVEs)** | **2461** |

The vendor rows add to 2481: 20 records name two catalog vendors and count once in the total.

Undercount: the match is exact (case-insensitive) on the catalog's `vendor_strings`, so CNA vendor-string variants are missed. The oracle's keyword survey of CNA vendor names in the same data (2026-12-02) found one: `Ubiquiti` (the catalog has `Ubiquiti Inc`), in 3 records published since 2024-01-01, about 0.1 percent of the total. It found no variant for the other six vendors.

Fields present: description 2461, solutions 1176, workarounds 8, configurations 53.

Texts file size:

| Measure | Bytes |
|---|---|
| Raw | 1,649,469 (about 1.57 MiB) |
| gzip, Node default level (6) | 200,145 (about 195 KiB) |
| gzip, level 9 | 196,529 (about 192 KiB) |

Per-record value size (raw JSON of one entry): mean 652, median 621, p95 1089, max 4458 bytes.

## Egress share per visit

Source: https://supabase.com/docs/guides/platform/manage-your-usage/egress, read 2026-12-02. Free plan: 5 GB uncached egress and 5 GB cached egress per month, separate quotas; Storage served through the Smart CDN is cached egress. Free has no over-usage rate: exceeding the quota gives a notification and a grace period (same page).

Assumptions: the file is served from the public Storage bucket (cached egress, 5 GB); 1 GB is taken as 10^9 bytes (the page does not say whether GB means 10^9 or 2^30; with 2^30, the share per visit falls by about 6.9 percent and the visits per month rise by about 7.4 percent); a cold visit downloads the file once (worst case, since `texts.<sha>.json` is content-addressed and a returning browser can reuse its cache); transfer is gzip (not confirmed for Supabase Storage; the raw column is the fallback).

| Transfer size | Per visit, share of 5 GB | Visits per month that use the 5 GB with this file alone |
|---|---|---|
| gzip level 6 (200,145 B) | 0.0040 percent | 24,982 |
| gzip level 9 (196,529 B) | 0.0039 percent | 25,442 |
| raw, no compression (1,649,469 B) | 0.033 percent | 3,031 |

These are the file alone. The other published files (rules, signals, index) share the same quota, so real headroom is smaller. The file grows with new CVEs: 2461 records in 23 months (2024-01 to 2026-11) is roughly 107 a month, about 70 KB raw and 9 KB gzipped a month at the current mean.

## Reading

With gzip the texts file is about 200 KB, so the Free cached quota covers about 25,000 cold visits a month from this file alone. Without compression, about 3,000. Whether Storage compresses JSON should be checked when U6.11 is built (the PR must record the measured size and share, per its Exp. list).
