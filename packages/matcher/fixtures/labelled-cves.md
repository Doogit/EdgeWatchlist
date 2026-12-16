# labelled-cves.json provenance

- One record per distinct `cve_id` in `docs/labels/labelled-set.json` (93 records: 33 from U2.13a, 60 added 2026-12-16 for the U2.13c top-up from the same commit below), for the labelled-set runner (U2.13b, D-45, D-63).
- Source: CVEProject/cvelistV5 at commit `c104af59d5eb6e32072992e2283f60a3029c9dbb` (committed 2026-12-09T06:46:37Z), fetched from `https://raw.githubusercontent.com/CVEProject/cvelistV5/<sha>/cves/<year>/<Nxxx>/<id>.json`.
- Retrieved 2026-12-08 (local date) for the first 33 records, and 2026-12-16 for the 60 added then.
- Fields kept: `id`, `cohort` (`"labelled"`), `filedBy` (`cveMetadata.assignerShortName`), `assignerOrgId` (`cveMetadata.assignerOrgId`), and `affected` (`containers.cna.affected`, verbatim). No ADP data: only CNA `affected` decides a verdict.
- To refresh, fetch the same paths at a newer commit, rebuild, record the new sha and date here, and explain any changed rows in `test/labelled-baseline.tsv`.
