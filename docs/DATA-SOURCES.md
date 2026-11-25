# Data sources

What we ingest, how, and under what terms. "Checked" means a researcher read the primary source on 24 Nov 2026. **Verify** means the detail came from a secondary source or from memory and must be confirmed in Phase 1 before code depends on it.

## Used in v1

| Source | Used for | Access | Cadence | Terms | Attribution |
|---|---|---|---|---|---|
| CVE List, `CVEProject/cvelistV5` on GitHub | CVE records, including the CNA `affected` block and the CISA ADP container (SSVC, some CVSS) | Git repository; refreshed about every 7 minutes with hourly delta files (checked: [README](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/README.md)). Layout per the README: a daily `YYYY-MM-DD_all_CVEs_at_midnight.zip` plus hourly `YYYY-MM-DD_delta_CVEs_at_HH00Z.zip` files that are cumulative since midnight; `deltaLog.json` holds about 30 days of changes. The `deltaLog.json` schema: **verify** | Every 30 min | CVE Terms of Use permit reproduction, derivative works and distribution with the notice retained (checked via research notes; copy the exact notice text from [cve.org](https://www.cve.org/Legal/TermsOfUse): **verify**) | Required. Goes in `NOTICE` and in the feed's `attribution` |
| CISA Known Exploited Vulnerabilities | KEV flag, date added, due date, ransomware use | JSON catalog at `cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, schema alongside; mirrored at [cisagov/kev-data](https://github.com/cisagov/kev-data). CISA states no update cadence | Every 30 min | CC0 (checked). The licence does not allow use of the CISA logo or DHS seal, or implying endorsement | Courtesy credit |
| FIRST EPSS | Exploit probability and percentile | Bulk: the daily file `epss.empiricalsecurity.com/epss_scores-current.csv.gz`. The API at `api.first.org/epss/` is for one CVE or a small batch, not bulk | Daily | Free to use, including commercially; attribution requested (checked: [first.org/epss/data](https://www.first.org/epss/data)) | Requested. In the feed's `attribution` |
| CISA Vulnrichment | SSVC decision points | Arrives inside CVE records as the CISA ADP container; no separate fetch | With the CVE List | CC0 (checked: [README](https://raw.githubusercontent.com/cisagov/vulnrichment/develop/README.md)) | Courtesy credit |

Vulnrichment stopped adding CPE in December 2024, so it is not a source of applicability data.

## Candidates for later

| Source | Possible use | Terms | Status |
|---|---|---|---|
| [anchore/nvd-data-overrides](https://github.com/anchore/nvd-data-overrides) | CPE strings for records NVD has not analysed; helps build `product_aliases` with `source = 'cpe'` | CC0 (checked) | Coverage for appliance vendors not measured |
| OSV.dev and the GitHub Advisory Database | The open-source package lane | CC-BY 4.0 or CC0 depending on the upstream source (checked) | Later lane (D-07) |
| NVD API 2.0 | Cross-check only; convenient for bulk research pulls | Public domain data. Rate limit reported as 5 requests per 30 seconds without a key, 50 with: **verify** | Used for the research, not for the product |
| Netgate security advisories | Cross-check for pfSense; plain-text `.asc` files at docs.netgate.com | Terms not found | Readable by machine; would have caught CVE-2026-92182 |
| Vendor CSAF feeds (Fortinet, Cisco, Red Hat publish some) | Cross-check | Per vendor. Red Hat's is CC BY 4.0 (checked); others: **verify** | Not investigated in depth |

## Not used

| Source | Why not |
|---|---|
| VulnCheck NVD++ and community data | The attribution page permits use in commercial products, but the site terms license content for non-commercial purposes and the service terms bar building a competing product. Ask for written confirmation before reconsidering (D-12) |
| NVD CPE as the matching key | Present on 4.3% of recent appliance-vendor CVEs |
| Vendor advisory web pages | SonicWall, Ubiquiti and QNAP pages are rendered by JavaScript and returned no text (D-14) |
| VulDB, GreyNoise free tiers | Free access is non-commercial only |

## Handling rules

- Everything fetched is third-party data. It is parsed as data and never executed or interpreted as instructions.
- Keep the raw record (`cve_records.raw`) and its hash so that any verdict can be traced to the bytes it came from.
- Respect rate limits and send a descriptive `User-Agent` naming the project and a contact address.
- The feed and the web app credit the sources. The catalog is our own compilation and is released under CC0; it contains product names and version format notes, not copied advisory text.
