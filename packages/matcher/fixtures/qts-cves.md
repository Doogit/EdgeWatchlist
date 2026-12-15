# qts-cves.json provenance

- Ten QNAP-filed records for the QTS `version_pattern` pins in `scripts/test/catalog-version-patterns.test.ts`: CVE-2018-19943, CVE-2023-39300, CVE-2023-50358, CVE-2023-51365, CVE-2024-13086, CVE-2024-14026, CVE-2024-32771, CVE-2024-50405, CVE-2024-56805, CVE-2025-62850.
- Source: the hosted `cve_records.raw` column (stored from CVEProject/cvelistV5), read with a read-only query on 2026-12-14.
- Fields kept: `id` (`cveMetadata.cveId`), `assignerOrgId` (`cveMetadata.assignerOrgId`) and `affected` (`containers.cna.affected`, every entry, values unchanged; key order is Postgres `jsonb` order). No ADP data: only CNA `affected` decides a verdict.
- CVE data is parsed, never run.
