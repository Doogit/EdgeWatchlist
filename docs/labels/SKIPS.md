# Skipped candidates

Candidates from `candidates.json` that were not labelled, with the reason.

| CVE | Vendor | Reason |
|---|---|---|
| CVE-2026-20341 | cisco | Advisory (cisco-sa-fmc-mulivulns-4PsnFwvx) says FMC affected regardless of configuration but gives no version table; defers to Software Checker |
| CVE-2026-20006 | cisco | Advisory (cisco-sa-ftd-tcp-dos-rHfqnwRg) has no version/fixed-release statement; defers to Software Checker |
| CVE-2025-34173 | pfsense | No Netgate advisory; references are a commit, a redmine issue and a VulnCheck page only |
| CVE-2025-53392 | pfsense | No vendor advisory; only a third-party research repo, and supplier disputes it |
| CVE-2026-110908 | pfsense | Redmine issue page has no version statement; no Netgate SA referenced |
| CVE-2025-34174 | pfsense | No Netgate advisory; commit, redmine and VulnCheck only |
| CVE-2026-97730 | pfsense | Netgate SA-26_18 states affected/fixed versions but has no CVE line, so it cannot be tied to this CVE from the advisory |
| CVE-2026-24718 | qnap | Only reference is the dynamic app release-notes page; no CVE or version text reachable |
| CVE-2026-34006 | qnap | Only reference is the dynamic app release-notes page; no advisory text reachable (sMedio DTCP MOVE) |
| CVE-2026-26245 | qnap | Referenced QSA-26-02 does not list this CVE; no advisory version statement |
| CVE-2025-29896 | qnap | Only reference is the dynamic app release-notes page; no advisory text reachable |
| CVE-2025-30263 | qnap | QSA-25-28 says affected Qsync Central 5.0.x but fixed 5.0.0.0 and later; range is self-contradictory so not labelled |
| CVE-2024-45319 | sonicwall | Advisory SNWLID-2024-0018 covers SMA 100 Series (SMA 200/210/400/410/500v), not in the catalog; catalog has only sma1000, and the advisory states SMA1000 is not affected. Loose substring match. |
| CVE-2024-42025 | ubiquiti | Not labelled: 5 labels reached first. Advisory (Bulletin 042) was read and is usable: UniFi Network Application 8.3.32 and earlier, fixed 8.4.59 or later, self-hosted Linux only. |
| CVE-2026-77556 | ubiquiti | Not reached: 5 labels already reached before this candidate in order (candidates after CVE-2026-34911 not examined). |

## U2.13c (from `candidates-u2-13c.json`, 2026-12-16)

All 15 rows are skips (no usable range or not a catalog product). Candidates that were not reached, or were read and usable but not needed once a vendor reached 20 `affected` labels, are not listed here and are not counted as skips.

| CVE | Vendor | Reason |
|---|---|---|
| CVE-2026-20276 | cisco | IOS XR hardening advisory (cisco-sa-hardening-iosxr-qg64NcM): text and train table agree that 26.2.2 and 26.3.1 are the only first fixed releases; the other trains list only SMUs, and the functional-area SMU table is keyed by functional area and SMU identifier, not by CVE ID, so it cannot say which trains or areas this CVE affects. |
| CVE-2025-20237 | cisco | Advisory states no version range; ASA/FTD releases defer to the Cisco Software Checker. |
| CVE-2024-20297 | cisco | Advisory states no version range; ASA/FTD releases defer to the Cisco Software Checker. |
| CVE-2024-20293 | cisco | Advisory states no version range; ASA/FTD releases defer to the Cisco Software Checker. |
| CVE-2024-20483 | cisco | Routed PON Controller package (optional RPM, not the router OS function); table rows overlap ('24.1 and later', '24.2 and later', '24.3 and later' all 'Migrate', then '24.4.1 Not vulnerable') and no affected train has a fixed release. |
| CVE-2025-20221 | cisco | Advisory (cisco-sa-snmp-bypass-HHUVujdn) states an affected IOS XE range (releases 17.2.1r and later running in Controller mode; earlier releases not affected) but gives no fixed release for any train and defers fixed releases to the Cisco Software Checker, so no affected label can be bounded and no not_affected label can be placed. |
| CVE-2026-20012 | cisco | Advisory states no version range; IOS, IOS XE, ASA and FTD releases defer to the Cisco Software Checker. |
| CVE-2025-20253 | cisco | Advisory states no version range; IOS, IOS XE, ASA and FTD releases defer to the Cisco Software Checker. |
| CVE-2026-20016 | cisco | Advisory (cisco-sa-ftd-cmd-inj-mTzGZexf) states no version range; FTD releases defer to the Cisco Software Checker. |
| CVE-2026-20104 | cisco | Advisory (cisco-sa-xe-secureboot-bypass-B6uYxYSZ) states no version range; IOS XE releases defer to the Cisco Software Checker. |
| CVE-2025-34176 | pfsense | Suricata package 7.0.8_2, not a catalog product; no Netgate advisory (commit, redmine and VulnCheck only) |
| CVE-2025-34178 | pfsense | Suricata package 7.0.8_2, not a catalog product; no Netgate advisory (commit, redmine and VulnCheck only) |
| CVE-2025-66280 | qnap | QSA-26-10 states no range: its table pairs single versions ("QTS version 5.2.7" with "QTS version 5.2.9.3499", "QuTS hero h5.2.8" with "QuTS hero h5.2.9") and the fixed builds disagree with the CVE record (5.2.9.3410) |
| CVE-2022-27600 | qnap | QSA-23-09 lists fixed versions only ("Affected products: Certain QNAP Devices"); no affected range stated |
| CVE-2025-62850 | qnap | No QNAP security advisory; the CVE record references release notes only, which state no affected range |
