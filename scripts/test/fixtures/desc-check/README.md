# desc-check fixtures

Used by `scripts/test/desc-check.test.ts` (U2.16 step 2, the weekly description-against-data check).

## cvelistV5 records

Real CVE JSON 5 records, copied unchanged from
`https://raw.githubusercontent.com/CVEProject/cvelistV5/54de8093d896c8ad417fd20cddac32e4078cf69e/<path>`
(cvelistV5 commit `54de8093d896c8ad417fd20cddac32e4078cf69e`). Tests change copies in memory, never these files.

| Record | cvelistV5 path | Why |
|---|---|---|
| CVE-2019-5591 | `cves/2019/5xxx/CVE-2019-5591.json` | FortiOS; the description names no version |
| CVE-2019-6697 | `cves/2019/6xxx/CVE-2019-6697.json` | override row (fortios) |
| CVE-2023-39300 | `cves/2023/39xxx/CVE-2023-39300.json` | QNAP (qts); parser noise |
| CVE-2023-44253 | `cves/2023/44xxx/CVE-2023-44253.json` | wider wording (fortimanager, fortianalyzer) |
| CVE-2024-23111 | `cves/2024/23xxx/CVE-2024-23111.json` | override row (fortios) |
| CVE-2024-26013 | `cves/2024/26xxx/CVE-2024-26013.json` | override row (fortios) |
| CVE-2024-35278 | `cves/2024/35xxx/CVE-2024-35278.json` | description typo (FortiPortal, reversed range) |
| CVE-2024-45331 | `cves/2024/45xxx/CVE-2024-45331.json` | override row (fortimanager) |
| CVE-2024-47570 | `cves/2024/47xxx/CVE-2024-47570.json` | wider wording (fortios) |
| CVE-2024-50566 | `cves/2024/50xxx/CVE-2024-50566.json` | override row (fortimanager-cloud) |
| CVE-2025-25249 | `cves/2025/25xxx/CVE-2025-25249.json` | override row (fortios, fortiswitchmanager) |
| CVE-2025-31366 | `cves/2025/31xxx/CVE-2025-31366.json` | override row (fortios) |
| CVE-2025-31514 | `cves/2025/31xxx/CVE-2025-31514.json` | override row (fortios) |
| CVE-2025-46773 | `cves/2025/46xxx/CVE-2025-46773.json` | override row, no NVD analysis (C2 tests only) |
| CVE-2025-47890 | `cves/2025/47xxx/CVE-2025-47890.json` | override row (fortios) |
| CVE-2025-49784 | `cves/2025/49xxx/CVE-2025-49784.json` | override row (fortianalyzer, fortianalyzer-bigdata) |
| CVE-2025-53949 | `cves/2025/53xxx/CVE-2025-53949.json` | override row (fortisandbox) |
| CVE-2025-59923 | `cves/2025/59xxx/CVE-2025-59923.json` | override row (fortiauthenticator) |
| CVE-2025-61848 | `cves/2025/61xxx/CVE-2025-61848.json` | override row (fortimanager, fortianalyzer, fortianalyzer-bigdata) |
| CVE-2025-62826 | `cves/2025/62xxx/CVE-2025-62826.json` | override row (fortios) |
| CVE-2025-64155 | `cves/2025/64xxx/CVE-2025-64155.json` | override row (fortisiem) |
| CVE-2025-67862 | `cves/2025/67xxx/CVE-2025-67862.json` | override row (fortios) |
| CVE-2025-68649 | `cves/2025/68xxx/CVE-2025-68649.json` | override row (fortimanager-cloud, fortianalyzer-cloud) |
| CVE-2026-23707 | `cves/2026/23xxx/CVE-2026-23707.json` | override row, no NVD analysis (C2 tests only) |
| CVE-2026-39812 | `cves/2026/39xxx/CVE-2026-39812.json` | override row (fortisandbox) |
| CVE-2026-22896 | `cves/2026/22xxx/CVE-2026-22896.json` | QNAP (network-virtual-switch); a `QuTS cloud c5.2.x` bound |
| CVE-2026-59839 | `cves/2026/59xxx/CVE-2026-59839.json` | wildcard train bound `7.2.0 .. < 7.2.*` (fortios, fortipam, fortiproxy) |
| CVE-2026-106175 | `cves/2026/106xxx/CVE-2026-106175.json` | wildcard train bound (fortios, fortiproxy, fortiswitch) |
| CVE-2026-126255 | `cves/2026/126xxx/CVE-2026-126255.json` | wildcard train bound (fortipam; fortios) |
| CVE-2026-142391 | `cves/2026/142xxx/CVE-2026-142391.json` | wildcard train bound (fortios) |
| CVE-2026-142392 | `cves/2026/142xxx/CVE-2026-142392.json` | wildcard train bound (fortios) |
| CVE-2026-144390 | `cves/2026/144xxx/CVE-2026-144390.json` | wildcard train bound (fortios) |

## Published files (`published/`)

Hand-trimmed copies of the live public vendor files, read on 2026-12-16 from index seq 319
(`generated_at` 2026-12-16T23:07:01.954Z): `fortinet.cbfdfcd1e4db392d.json`, `qnap.c92b6db67845ad0f.json` and
`pfsense.f5dc2fcac397abfb.json` under `v1/vendors/`. Each keeps the real CVE and entry objects unchanged, limited to:

- `fortinet.json`: the 30 Fortinet CVEs above, each with only the entries for the products named in the table;
- `qnap.json`: CVE-2023-39300 (all four entries) and CVE-2026-22896;
- `pfsense.json`: CVE-2025-34172 (pfsense-ce), a patterned product of a vendor the check has no parser for.

`unmapped_products` is emptied. The files validate against `schemas/v1/vendor.1.1.schema.json` (tested). The test
builds `index.json` itself, so its sha256 values always match these bytes.

## Catalog snapshot (`catalog/`)

Byte-for-byte copies of `catalog/vendors/*.json` from commit `dc928b0e` (the branch head before the catalog override
rows of PR #235 merged: 20 Fortinet override rows). The tests read this directory, not the live catalog, so later
catalog edits do not change the 20-row expectations or the fixtures that cover those rows.
