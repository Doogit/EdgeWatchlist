# u2-10c-cves.json provenance

- Ten records for `test/u2-10c.test.ts` (U2.10c):
  - CVE-2024-12803: filed by SonicWall; Gen6 prose `6.5.4.15-117n and older versions` beside Gen7 `7.0.1-5161 and older version` (D-24 hard trains once the Gen6 bound parses). Added after review round 1.
  - CVE-2024-22394 and CVE-2020-5135: filed by SonicWall; versions written with a leading `SonicOS ` / `SonicOSv `, and CVE-2020-5135 writes "and earlier" without "versions".
  - CVE-2025-23006 and CVE-2026-4112: filed by SonicWall (SMA1000); prose ending in a period ("and earlier versions.").
  - CVE-2026-106175, CVE-2026-59839 and CVE-2021-26091: filed by Fortinet; ranges written `X.0 .. < X.*` (the whole train). CVE-2021-26091 FortiMail lists `6.2.0 .. <= 6.2.9` beside `6.2.0 .. < 6.2.*`.
  - CVE-2023-41287 and CVE-2025-30261: filed by QNAP; upper bounds carry a release date `( YYYY/MM/DD )`. CVE-2025-30261 is the `5.0.x.x .. < 5.0.0.0` shape that must stay unparsed.
- Source: CVEProject/cvelistV5 at commit `bb83079f51711eb2478300117e17a836faed5136` (committed 2026-12-11T06:46:36Z), fetched from `cves/<year>/<Nxxx>/<id>.json` at that ref with `gh api`.
- Retrieved 2026-12-10 (local date).
- Fields kept: `id` (`cveMetadata.cveId`), `assignerOrgId` (`cveMetadata.assignerOrgId`) and `affected` (`containers.cna.affected`, verbatim). No ADP data: only CNA `affected` decides a verdict.
- The item 5 tests (nits rows 275, 277, 286) use synthetic entries: the shapes come from the nit sweep's repros.
