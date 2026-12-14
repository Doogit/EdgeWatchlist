# u2-10e-cves.json provenance

- Sixteen records for `test/u2-10e.test.ts` (U2.10e):
  - Item 1, within-train skips (Cisco, vendor-filed, default `unknown` or none): CVE-2024-20508 (UTD Snort, `17.6.1a` ... `17.6.6`), CVE-2024-20254 (VCS Expressway, `X8.5.1`, `X8.5.3`; `X14.0.1` ... `X14.0.11`), CVE-2024-20466 (ISE, `2.7.0 p7`, `2.7.0 p9`), CVE-2024-20333 (DNA Center, `2.2.2.6`, `2.2.2.8`), CVE-2025-20112 (Finesse `12.6(2)ES…` without `ES5`; CUCM `14`, `14SU1` ... `14SU4`), CVE-2024-20417 (ISE `3.3 Patch 1`, `3.3 Patch 2` beside `3.3.0`: a word at the train position), CVE-2024-20289 (NX-OS `10.3(4g)` beside the outlier `10.3(99w)`), CVE-2026-20023 (ASA `9.23.1` beside `9.23.1.7`, `9.23.1.13`: a three-part release and its four-part line) and CVE-2024-20352 (Emergency Responder `11.5(4)` beside `11.5(4)SU2` ... `SU11` without `SU1`: a base release and its suffix series).
  - Item 2, SonicWall: CVE-2026-0516 (SonicOS, `6.5.5.2-28n and older versions`) and CVE-2025-40603 (SMA100, `10.2.2.2-92sv and earlier versions`); Gen6 letter suffixes that must keep working.
  - Item 3, QNAP ` build N`: CVE-2026-22896 (Network & Virtual Switch, `< QTS 5.1.8.2823 build 20240712`), CVE-2023-39300 (QTS, `4.2.6 .. < 4.2.6 build 20240618`) and CVE-2024-13086 (QTS, `5.x .. < QTS 5.2.0.2851 build 20240808`). Negative: CVE-2024-5974 (WatchGuard Fireware OS, `< 12.5.12+701324`).
  - Item 4, single point: CVE-2024-42028 (UniFi Network Application, `8.4.62 .. <= 8.4.62`, filed by HackerOne, not by the vendor).
- Source: the hosted database's stored CNA `affected` data, exported read-only 2026-12-13. The ingest stores `containers.cna.affected` verbatim.
- Fields kept: `id` (CVE id), `filedBy` (the filer's short name), `filedByVendor` (the filer is in the vendor's `own_filer_org_ids`, as the worker passes it) and `affected` (CNA `affected`, verbatim, in record order). No ADP data: only CNA `affected` decides a verdict.
- The synthetic cases in `test/u2-10e.test.ts` say so in their names.
