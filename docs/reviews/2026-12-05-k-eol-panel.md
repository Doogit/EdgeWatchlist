# K-EOL consensus panel record (U3.10)

Date: 2026-12-05. Run id: `wf_488a59e3-e02`. Source: `docs/research/2026-12-04-eol-source-packet.md`. Result: 8 items passed and 10 went to the owner; round 2 (2026-12-05, `docs/reviews/2026-12-05-k-gates-round2.md`) decided 3 of the 10, and the other 7 are decided as "drop". Now 18 decided, 0 for the owner.

## 1. Method

Three independent checkers opened each source page in the packet. They were a page reader, a term definer and a skeptic. Each gave one item per vendor mapping line in section 0a (Fortinet, Cisco, SonicWall, Netgate) and one item per vendor source URL. Each answer was confirmed, wrong or unreadable, with a finding and a quote.

An item passed only if all three agreed and a fresh verifier saw the quote on the page. Everything else goes to the owner. The checkers used a browser for script-rendered pages. curl and WebFetch see only an empty shell on those.

Limits that still hold:

- Nothing in `catalog/` or the packet's tables changes in this commit. No train rows, statuses or `as_of` values were written.
- The run's output file holds verifier notes only for items that reached the owner. For the passed items it does not hold a per-item verifier result, so the passed list rests on the three checkers' agreement.
- Forum hosts (`community.fortinet.com`, `community.ui.com`) and `endoflife.date` are never sources (the owner, 2026-12-05; D-67). Those items were marked wrong without being opened.

## 2. Passed or decided (18)

### 2a. Vendor mapping lines (3)

| Id | Result | Evidence |
|---|---|---|
| `map:cisco` | FTD "End of updates" is the fixes-stop date. Mapping confirmed. | The table never defines its terms. The English notices do, and the dates match. FTD 7.2(x): End of SW Maintenance Releases and End of Vulnerability/Security Support are both 2026-11-18, equal to the table's End of updates. 7.3(x): both 2026-05-18. 7.7(x): both 2027-09-29. The table's End of support equals Last Date of Support (7.2 and 7.3: 2027-11-30; 7.7: 2028-09-30), which is about service contracts and not the main date. The match is by date, checked on three trains. Quote: "End of Vulnerability/Security Support: App SW — November 18, 2026". |
| `map:sonicwall` | End of Support is the fixes-stop date. Mapping confirmed. The packet is wrong on firmware (see below). | SonicWall defines End of Support as no more technical support, firmware updates or replacement. For software it means "No new patches or fixes will be created for this release." ARM and LRM begin dates are not the main date. |
| `map:netgate` | No date, status only. Mapping confirmed. | The versions table has a Support icon (current supported, previous unsupported, future release) and a Released date. It has no end-of-life column, and "end of life" appears on neither Netgate page. |

SonicWall details the checkers added:

- **The packet is wrong that SonicWall has no firmware source.** All three checkers say the page has SonicOS firmware rows with `end_of_support` dates. Examples: SonicOS 7.3.2 ends 2027-02-23; 7.3.1 and 7.3.0 end 2026-09-30; 7.1.x and 7.0.X end 2025-09-30; 6.5.4.15 and older 6.x end 2025-02-04; 7.3.3 has a blank date. See `src:sonicwall` in section 3. The fresh verifier could not see these strings, because the data is script-rendered. The claim needs one browser check by the owner.
- **A second, labelled date is available.** Hardware LRM (Limited Retirement Mode) allows fixes only for critical bugs and vulnerabilities. Software has a "Limited Support" phase before End of Support: "No new code fixes will be generated except under extreme circumstances". Two checkers suggest showing this as a second date, like Fortinet's EOES. The packet proposes none.
- **SMA 1000 and GMS software use different fields.** The end-of-support field is empty there. The page data has `limited_support_date` and `support_discontinued_date` instead, and the fixes-stop field is `support_discontinued_date`. Example: GMS 9.4.1 has limited support 2024-12-01 and discontinued 2025-06-01. The on-screen column label is rendered by script and was not seen.
- No NSM rows were found, so `network-security-manager-nsm` has no source.

### 2b. Vendor source URLs (5)

| Id | Result | Evidence |
|---|---|---|
| `src:` Cisco FTD compatibility (`.../compatibility/threat-defense-compatibility.html`) | Valid source for FTD train dates. | Cisco's own page. "Table 28. Software EOL announcements" has Version, End of sale, End of updates, End of support, Announcement, in YYYY-MM-DD. Rows read 2026-12-05: 7.7 is 2026-09-29, 2027-09-29, 2028-09-30; 7.3 is 2025-11-18, 2026-05-18, 2027-11-30; 7.2 is 2025-11-18, 2026-11-18, 2027-11-30. Terms are not defined on the page. curl gets 403; WebFetch reads it. |
| `src:` Cisco notice listing (`.../firepower-ngfw/eos-eol-notice-listing.html`) | Valid as an index of notices, not a date table. | Newest entry is FTD/FMC 7.7(x), dated 31/Mar/2026. The linked English notices carry the milestone tables and definitions. Software and hardware notices are mixed (Firepower 2100, 4100 and 9300 hardware sit beside the software ones), so the owner must open a software notice. French-Canadian copies exist, as the packet says. |
| `src:` Cisco FMC compatibility (`.../compatibility/management-center-compatibility.html`) | Usable FMC source. The packet's "not opened" is wrong. | The page opens and has "Table 21. Software EOL announcements", with the same columns and the same dates as the FTD table. The same term mapping applies. This can move FMC from a lead to a source. |
| `src:` Netgate versions (`docs.netgate.com/.../releases/versions.html`) | Valid, status only, for `pfsense-plus` and `pfsense-ce`. | Separate Plus and CE tables with a Support icon and no end dates. The string "frr" does not appear, so the page does not cover `pfsense-pkg-frr`, and that row is wrong for it. |
| `src:` Netgate release index (`docs.netgate.com/.../releases/index.html`) | Valid as a supported/unsupported split, with no dates and no policy text. | Sections "Current and Upcoming Supported Releases" and "Older/Unsupported Releases" for Plus and CE. |

Totals: 3 mapping + 5 source = 8.

### 2c. Decided in round 2 (3)

Record: `docs/reviews/2026-12-05-k-gates-round2.md`. Two fresh reviewers (research and safety) both read the pages in a browser and agreed; a judge re-fetched the Fortinet data and it matched.

| Id | Decided value | Evidence |
|---|---|---|
| `map:fortinet` | `eol_date` = EOS. The second labelled date = EOES ("reduced fixes from"). EEOS (Extended EOS) is never `eol_date`; an optional note "Extended EOS, FortiCare Elite only". | Policy text: 36 months of engineering support, then 18 months of "Must Fix" support. The policy PDF says Extended EOS access needs a FortiCare Elite contract. FortiOS rows (GA, EOES, EOS, EEOS): 6.4 2020-03-31, 2023-03-31, 2024-09-30, 2026-03-31; 7.0 2021-03-30, 2024-03-30, 2025-09-30, none; 7.2 2022-03-31, 2025-03-31, 2026-09-30, 2028-03-31; 7.4 2023-05-11, 2027-05-11, 2028-11-11, none; 7.6 2024-07-25, 2028-07-25, 2030-01-25, 2031-07-29; 8.0 2026-04-21, 2029-04-21, 2030-10-21, none. This settles the 7.4 to 8.0 row dispute. |
| `src:https://support.fortinet.com/welcome/#/lifecycle` | Valid source. U3.10 fetches `POST https://support.fortinet.com/app/common/api/nonesec/app/landing/init/support/prodlifecycle` with body `{"type":"Software"}`. `as_of` = `lastUpdateTime` (2026-11-27 on the judge's fetch). Dates are read from the table, never computed from the policy (7.4 EOES is GA plus 48 months). Fail loudly if the shape changes. | Unauthenticated POST returned 200, 154498 bytes. The hardware tab works with `{"type":"Hardware"}`. |
| `src:https://www.sonicwall.com/support/product-lifecycle-tables` | Valid SonicOS source (Firmware view per series). `eol_date` = "EOS Date". No Limited Support date (none published). A blank EOS means no announced end (null date). Map by exact release label; the most specific row wins; else the catch-all "and older" row by `<=`; else unknown. Not fetchable headless (Incapsula): a browser or a manual read, with `as_of`. | Two browser reads quoted rows, for example "SonicOS 7.3.2 ... Release Date 2026-02-23 EOS Date 2027-02-23". One reader found 7.0.1-5169 with EOS 2026-09-30 and a blank EOS for 6.5.5.1. The packet's "no firmware source" is wrong. |

### 2d. Dropped (7)

Round 1 was unanimous on each (wrong or unreadable). The recommendation in each row of the old section 3 was to drop, and it is now decided.

| Id | Decision | Evidence |
|---|---|---|
| `src:https://support.fortinet.com/Information/ProductLifeCycle.aspx` | Drop. Use the `/welcome/#/lifecycle` address. | All three checkers got only a "Ticketing" app shell. |
| `src:https://support.fortinet.com/Download/Fortinet_Life_Cycle_Policy.pdf` | Drop as a public `source_url`. | Redirects to Fortinet SSO login. A login-only page cannot be a public source. |
| `src:https://community.fortinet.com/customer-service-42/customer-service-tip-product-life-cycle-information-on-fortinet-products-96482` | Drop. | Forum host, a lead only (D-67). The policy wording is on the vendor's lifecycle page. |
| `src:https://community.fortinet.com/fortigate-3/technical-tip-fortios-end-of-support-change-for-fortios-v7-4-and-v7-6-224876` | Drop. | Forum host, not opened. The 7.4 to 8.0 rows are now checked against the vendor page. |
| `src:https://endoflife.date/fortios` | Drop as a source. | Cross-reference only (D-67); no licence stated. |
| `src:https://www.cisco.com/c/en/us/products/eos-eol-listing.html` | Drop as a source for ASA software. ASA software stays "unknown". | Redirects to a category index with no dates; its only ASA entries are hardware. |
| `src:https://community.ui.com/questions/UniFi-Video-Products-End-of-Life-Announcement/dc529d39-0e58-43cc-96f0-8f0eed0d002c` | Drop. Ubiquiti stays "unknown". | Forum host; the post is about UniFi Video, which is no catalog product. |

Totals: 2a 3 + 2b 5 + 2c 3 + 2d 7 = 18.

## 3. For the owner (0)

None. In round 1, 8 items passed and 10 went to the owner. Round 2 decided 3 of the 10 (section 2c). The other 7 had unanimous round-1 answers and are decided as "drop" (section 2d). The owner's earlier asks (a browser check of the Fortinet 7.4 to 8.0 rows, a ruling on Extended EOS, a one-row SonicWall check) were answered by the two round-2 browser reads and the judge's re-fetch.

## 4. Next

- **Cisco FTD and FMC:** the "End of updates" mapping passed. U3.10 can use the FTD (Table 28) and FMC (Table 21) pages as sources. Cisco ASA and the other Cisco products stay "unknown".
- **SonicWall:** the mapping passed and the firmware source is decided (section 2c). Add SonicOS rows from a browser or manual read, with `as_of`; no second labelled date, since Limited Support has none published. NSM, SMA 1000 and GMS rows still need a check.
- **Netgate:** status only, no date. `pfsense-pkg-frr` is not covered by the versions page and needs another source or stays "unknown".
- **Fortinet:** decided (section 2c). U3.10 fetches the page's API with `{"type":"Software"}` and takes EOS as `eol_date`, EOES as the second date.
- **Packet cleanup (not done here):** the packet's "hardware only" SonicWall line and its "FMC page not opened" line are wrong. Drop the dead and forum addresses listed in section 2d. Only a one-line status was updated in the packet.
