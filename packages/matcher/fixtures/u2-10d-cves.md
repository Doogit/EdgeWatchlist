# u2-10d-cves.json provenance

- Fifteen records for `test/u2-10d.test.ts` (U2.10d), all filed by the vendor:
  - Q1 partial exact lists (Cisco): CVE-2026-20147 and CVE-2026-20190 (ISE beside a shorter ISE-PIC list), CVE-2025-20212 (Meraki MX lists trains such as `16.2`), CVE-2026-76463 (Meraki MR, MV, MX and Campus Gateway; values carry `MR `/`CG `/`MX ` prefixes), CVE-2024-20509 (Meraki MX: the only exact values in the corpus that do not start with a letter or digit, `-16-2` ... `.16.6`). Negatives: CVE-2024-20293 (ASA and FTD exact-only, unflagged) and CVE-2019-16149 (FortiClientEMS, one three-part exact under default `unaffected`).
  - Q2 two-part head under default `unaffected` (WatchGuard Fireware OS): CVE-2025-12196, CVE-2025-13936, CVE-2025-13938 (bare `2025.1` / `12.0`); CVE-2025-13937 writes the same head as a range start and must not change.
  - Q3 IOS XR maintenance releases: CVE-2020-3118 (`< 6.6.3`); negatives CVE-2020-3452 (ASA four-part bounds) and CVE-2022-20846 (IOS XR exact-only, lists `6.5.92`).
- Source: the hosted database's stored CNA `affected` data, exported read-only 2026-12-10 (the U2.10b hosted export). The ingest stores `containers.cna.affected` verbatim.
- Fields kept: `id` (CVE id), `assignerOrgId` and `affected` (CNA `affected`, verbatim). No ADP data: only CNA `affected` decides a verdict.
- The N3 tests and a few negatives in `test/u2-10d.test.ts` are synthetic and say so; N3 extends CVE-2025-34172 from `u2-10b-cves.json`.
