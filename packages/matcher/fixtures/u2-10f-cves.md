# u2-10f-cves.json provenance

- Four records for `test/u2-10f-unread-exacts.test.ts` (U2.10f, exact values that are not one release):
  - CVE-2022-40684 (Fortinet, vendor-filed, no default): one exact value listing FortiOS, FortiProxy and FortiSwitchManager releases, `FortiOS 7.2.1, 7.2.0, …; FortiProxy …`.
  - CVE-2023-34974 (QNAP, default `unaffected`): QuTScloud `c5.x.x` unaffected (a wildcard part beyond a trailing `.x`); QVR `5.1.0` unaffected (a readable unaffected exact).
  - CVE-2026-76435 (Cisco VCS Expressway, default `unknown`): `X15.2.4.` (trailing dot) beside `X15.2.4`.
  - CVE-2022-20939 (Cisco Smart Software Manager On-Prem, default `unknown`): `5.1.0 (LD)` (a spaced parenthesised note).
- Source: the hosted database's stored CNA `affected` data, exported read-only 2026-12-13. The ingest stores `containers.cna.affected` verbatim.
- Fields kept: `id` (CVE id), `filedBy` (the filer's short name), `filedByVendor` (the filer is in the vendor's `own_filer_org_ids`, as the worker passes it) and `affected` (CNA `affected`, verbatim, in record order). No ADP data: only CNA `affected` decides a verdict.
- Only the tests that call `realEntry` in `test/u2-10f-unread-exacts.test.ts` read these records; every other case there is synthetic, built with `synth`, `forti` or `qnap`.
