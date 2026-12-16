# fortiportal-cves.json provenance

- Six Fortinet-filed records for the FortiPortal `version_pattern` pins in `scripts/test/catalog-version-patterns.test.ts`: CVE-2023-48783, CVE-2024-21759, CVE-2024-35278, CVE-2025-24470, CVE-2025-54838, CVE-2026-49938.
- Source: the hosted CVE store's CNA `affected` arrays (stored from CVEProject/cvelistV5), read with a read-only query on 2026-12-15.
- Fields kept: `id` (`cveMetadata.cveId`), `assignerOrgId` (Fortinet's own-filer org id from `catalog/vendors/fortinet.json`; every record was filed by Fortinet) and `affected` (`containers.cna.affected`, every entry, values unchanged; key order is Postgres `jsonb` order). No ADP data: only CNA `affected` decides a verdict.
- CVE data is parsed, never run.
