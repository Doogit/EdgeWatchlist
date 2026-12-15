# sma100-cves.json provenance

- Five SonicWall-filed records for the SMA 100 `version_pattern` pins in `scripts/test/catalog-version-patterns.test.ts`: CVE-2019-7481, CVE-2021-20035, CVE-2021-20038, CVE-2025-40596, CVE-2025-40603.
- Source: the hosted CVE store's CNA `affected` arrays (stored from CVEProject/cvelistV5), read with a read-only query on 2026-12-15.
- Fields kept: `id` (`cveMetadata.cveId`), `assignerOrgId` (SonicWall's own-filer org id from `catalog/vendors/sonicwall.json`; every record was filed by SonicWall) and `affected` (`containers.cna.affected`, every entry, values unchanged; key order is Postgres `jsonb` order). No ADP data: only CNA `affected` decides a verdict.
- CVE data is parsed, never run.
