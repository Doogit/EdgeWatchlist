# ingest-cves raw vendor fixtures

Seven raw CVE JSON 5 records, one per catalog vendor. Each file is a byte-identical copy of the upstream file and must not be reformatted, re-saved or pretty-printed. All have `cveMetadata.state` = PUBLISHED, no CR bytes (checked with `tr -cd '\r' | wc -c`, 0 for every file), and match the repo `eol=lf` rule.

- Source: https://github.com/CVEProject/cvelistV5 at commit `49db688bbb1fbfe6bfda301eeb4e305e8173b117` (main HEAD at 2026-11-28T04:56:36Z)
- Raw base: `https://raw.githubusercontent.com/CVEProject/cvelistV5/49db688bbb1fbfe6bfda301eeb4e305e8173b117/cves/<year>/<floor(n/1000)>xxx/CVE-<year>-<n>.json`
- Fetched: 2026-11-27 local time (2026-11-28 UTC, after 04:56:36Z) with `curl -fsSL`. Each file was downloaded a second time to a separate directory; sha256 matched for all seven.
- Each CVE is one of the 402 records in `packages/matcher/fixtures/pilot-cves.json`.

| File | assignerShortName | sha256 | Why picked |
|---|---|---|---|
| `cisco-CVE-2026-20191.json` | cisco | `98ee0fd7e1b9e16e16d1e7e7cbefa4ba3b7b3f0d148bfbbfddee14c4599b3f03` | Own CNA; Catalyst Center with enumerated versions such as `2.3.7.0-VA`, defaultStatus unknown. |
| `fortinet-CVE-2025-62675.json` | fortinet | `a66aecfe4426e9e28d82b8d290eac392252459548f2754e09b3e8f08189217da` | Own CNA; FortiOS with many semver `version` to `lessThanOrEqual` ranges across trains (9309 bytes of affected data). Also carries a `siemens-SADP` ADP `affected` entry (Siemens RUGGEDCOM APE1808, `0` to `*`); use it to test that ADP data is excluded from rules (rule 6). |
| `pfsense-CVE-2026-92182.json` | zdi | `2a543524ca53929fe157b934179745de5bc2e385c4cdcfaf886b0c93c1fa65b5` | No Netgate-filed record in the pilot set; filed by ZDI (Trend Micro). Vendor "Netgate", product "pfSense", version string `2.8.1 CE` (CE suffix). |
| `qnap-CVE-2025-62839.json` | qnap | `109abadf2f6da54815f9c0b2e8c12aa1a300f561c6ad966261b862a11dfd8a6c` | Own CNA; Hybrid Backup Sync with `26.4.x` train plus `lessThan` build strings like `26.4.0.521`, versionType custom. |
| `sonicwall-CVE-2026-107154.json` | sonicwall | `631dbffee208352addd1c9691328afc5ddeb2f2dfddefd2b6fdd7effd20f02e8` | Own CNA; SonicOS with prose versions `7.3.3-7015 and older versions`. |
| `ubiquiti-CVE-2026-132802.json` | Ubiquiti | `e02d5b0fe5d9414423d1f26fef2b578f9e47d2a564816adfabc38b473876a590` | Own CNA (assignerShortName `Ubiquiti`); UniFi Access Application `0` to `lessThan` `4.3.24`, semver. |
| `watchguard-CVE-2026-13050.json` | WatchGuard | `794cea3ee9453c153953ecc542caa114ae997bdba93bfd444edd358baa722038` | Own CNA; Fireware OS with `2025.1` style versions and a platforms field. |

Raw URLs (append to the raw base above):

- cisco: `cves/2026/20xxx/CVE-2026-20191.json`
- fortinet: `cves/2025/62xxx/CVE-2025-62675.json`
- pfsense: `cves/2026/92xxx/CVE-2026-92182.json`
- qnap: `cves/2025/62xxx/CVE-2025-62839.json`
- sonicwall: `cves/2026/107xxx/CVE-2026-107154.json`
- ubiquiti: `cves/2026/132xxx/CVE-2026-132802.json`
- watchguard: `cves/2026/13xxx/CVE-2026-13050.json`

U1.4 owns the rest of this folder later.

## Synthetic fixtures (U1.4)

Written by hand for U1.4 tests, not copied from upstream. Each name starts with `synthetic-`.

- `synthetic-deltalog.json`: a three-entry deltaLog in the shape of `docs/research/deltalog-schema.md` (newest first, five keys per entry, four string fields per item). `fetchTime` values are invented; each item's `cveId` and `dateUpdated` equal the `cveMetadata` of a raw fixture above (qnap, fortinet, ubiquiti, pfsense), so a run over it fetches only fixtures. Tests derive error-list, malformed and large-entry variants from it in code.
- `synthetic-hostile-CVE-2026-99999.json` (U3.7, C23): a fictional Fortinet FortiOS record whose references hold `javascript:`, `data:`, `file:`, `ftp:`, protocol-relative, whitespace-led and over-long (over 2048 chars) URLs beside good `http(s)://example.com` ones, and whose title, description, reference names, tags and one product string hold HTML, entities, markdown links, an instruction-shaped sentence, RTL/zero-width and control characters. The text is test data, never instructions.
- `synthetic-rejected-CVE-2026-20191.json`: the cisco record as a REJECTED record in the CVE JSON 5 shape (`state` REJECTED, `dateRejected`, a CNA container with only `providerMetadata` and `rejectedReasons`). No real rejection of this CVE exists.

## KEV records with no catalog vendor (2026-12-14)

- `kev-na-48.json`: the 48 KEV records whose CNA vendor is "n/a" (or "IntelliShield"), fetched 2026-12-14 from cvelistV5 `main` (`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<Nxxx>/<CVE>.json`). Trimmed, not byte-identical: each keeps `dataType`, `dataVersion`, `cveMetadata` and, of the CNA container, only `providerMetadata`, `title` (when present) and `affected` verbatim. Re-serialised with one-space indent, sorted by CVE id.
- `kev-na-groups.ts`: the ruling's per-group table (CVE to target product slugs, 70 entries), and a test catalog shaped as the build seeds it (new aliases, the Secure ACS product, 30 attribution rows). Shared by the ingest-cves, ingest-kev and worker tests.
