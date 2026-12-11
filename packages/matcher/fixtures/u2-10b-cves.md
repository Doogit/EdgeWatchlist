# u2-10b-cves.json provenance

- Four records for `test/u2-10b.test.ts` (U2.10b):
  - CVE-2025-34175 and CVE-2025-34172: filed by VulnCheck, one exact pfSense CE package version each, `defaultStatus: "unaffected"` (D-26, 2026-12-09 dated line).
  - CVE-2025-23091: filed by HackerOne for Ubiquiti; each entry is one range with equal bounds (`version` = `lessThan`), `defaultStatus: "unaffected"`.
  - CVE-2026-34908: filed by HackerOne for Ubiquiti; ordinary `0 .. < X` ranges, `defaultStatus: "unaffected"`. Used as the negative case: it does not have the equal-bound shape.
- Source: CVEProject/cvelistV5 at commit `25048749654c6d1b4c433b26daec57fb73c2f615` (committed 2026-12-10T05:33:42Z), fetched from `cves/<year>/<Nxxx>/<id>.json` at that ref with `gh api`.
- Retrieved 2026-12-09 (local date).
- Fields kept: `id` (`cveMetadata.cveId`), `assignerOrgId` (`cveMetadata.assignerOrgId`) and `affected` (`containers.cna.affected`, verbatim). No ADP data: only CNA `affected` decides a verdict.
- The pfSense `-pN` upper-bound tests use a synthetic entry: no record in the pilot or labelled sets has that shape.
