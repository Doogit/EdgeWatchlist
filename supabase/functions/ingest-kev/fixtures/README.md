# ingest-kev fixtures

Recorded 2026-12-03 from public sources, used by the offline tests.

- `kev-sample.json`: 10 real entries of CISA's KEV feed
  (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json,
  catalogVersion 2026.12.03). Entries are unmodified; only `count` was set to 10 (the live file
  has 1811) because the parser requires `count` to equal the array length. Includes pre-2024
  entries of catalog vendors (Fortinet CVE-2022-40684 and CVE-2023-27997, Cisco CVE-2023-20198,
  QNAP Systems CVE-2020-2506, SonicWall CVE-2021-20028) and non-catalog vendors (Acronis, TYPO3,
  Apache, Palo Alto Networks, Ivanti).
- `CVE-2022-40684.json`, `CVE-2023-20198.json`, `CVE-2023-27997.json`: the full cvelistV5 records
  (https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/...), each with a CISA-ADP
  SSVC block (Exploitation active). Re-serialised with 2-space indent.
