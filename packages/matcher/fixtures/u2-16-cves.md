# u2-16-cves.json provenance

- Three records for `test/u2-16-overrides.test.ts` and the U2.16 run of `test/nv7-diff.test.ts` (per-CVE `unverified_overrides`):
  - CVE-2025-25249 (Fortinet, vendor-filed, default `unaffected`): FortiOS `7.6.0 .. <= 7.6.2`, `7.4.0 .. <= 7.4.7`, `7.2.4 .. <= 7.2.11`; FortiSwitchManager `7.2.2 .. <= 7.2.5`. The advisory text names 7.6.3, 7.4.8, 7.2.0 and up, 7.0 and 6.4 for FortiOS, and 7.2.0 to 7.2.6 and 7.0.0 to 7.0.5 for FortiSwitchManager.
  - CVE-2025-49784 (Fortinet, vendor-filed, default `unaffected`): FortiAnalyzer `7.6.0 .. <= 7.6.3`; FortiAnalyzer-BigData `7.6.0`. The advisory text also names 7.4, 7.2, 7.0 and 6.4.
  - CVE-2025-64155 (Fortinet, vendor-filed, default `unaffected`): FortiSIEM single points `7.4.0`, `7.2.6`, `7.1.8`, `7.0.4`, `6.7.10` beside `7.3.0 .. <= 7.3.4`. The advisory text names 7.1.0 to 7.1.8, 7.0.0 to 7.0.4 and 6.7.0 to 6.7.10.
- Source: the CVE List (`CVEProject/cvelistV5`, `main`), fetched 2026-12-16: `containers.cna.affected`, verbatim, in record order (`dateUpdated` 2026-12-08, 2026-03-11 and 2026-02-26). The ingest stores the same block verbatim; a read-only per-CVE query of the hosted database on 2026-12-16 mapped each entry to the catalog product named above.
- Fields kept: `id` (CVE id), `filedBy` (the assigner short name), `filedByVendor` (the assigner org id is in Fortinet's `own_filer_org_ids`) and `affected`. No ADP data: only CNA `affected` decides a verdict.
