# desc-check fixtures

Used by `scripts/test/desc-check-eval.test.ts`. Real CVE JSON 5 records from cvelistV5 commit
`54de8093d896c8ad417fd20cddac32e4078cf69e`
(`https://raw.githubusercontent.com/CVEProject/cvelistV5/54de8093d896c8ad417fd20cddac32e4078cf69e/<path>`), trimmed
to the fields the check reads and pretty-printed: `cveMetadata.cveId` and `state`; in `containers.cna`,
`providerMetadata.dateUpdated`, the first English description, and each `affected` item's `product`, `defaultStatus`
and `versions[]` (`version`, `lessThan`, `lessThanOrEqual`, `status`). Values are unchanged.

| Record | cvelistV5 path | Why |
|---|---|---|
| CVE-2019-6697 | `cves/2019/6xxx/CVE-2019-6697.json` | FortiOS; data error (NVD agrees with the description) |
| CVE-2023-39300 | `cves/2023/39xxx/CVE-2023-39300.json` | QNAP QTS; parser noise (implied train starts) |
| CVE-2024-35278 | `cves/2024/35xxx/CVE-2024-35278.json` | FortiPortal; description typo (reversed range) |

The QNAP record runs through a builder catalog (not QNAP's real catalog), so it is a shape check only.

Expected points come from the 2026-12-15 description-mismatch scan's NVD-checked table, not from a run of the check.
