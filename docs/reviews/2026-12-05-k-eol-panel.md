# K-EOL consensus panel record (U3.10)

Date: 2026-12-05. Run id: `wf_488a59e3-e02`. Source: `docs/research/2026-12-04-eol-source-packet.md`. Result: 8 items passed, 10 items for the owner.

## 1. Method

Three independent checkers opened each source page in the packet. They were a page reader, a term definer and a skeptic. Each gave one item per vendor mapping line in section 0a (Fortinet, Cisco, SonicWall, Netgate) and one item per vendor source URL. Each answer was confirmed, wrong or unreadable, with a finding and a quote.

An item passed only if all three agreed and a fresh verifier saw the quote on the page. Everything else goes to the owner. The checkers used a browser for script-rendered pages. curl and WebFetch see only an empty shell on those.

Limits that still hold:

- Nothing in `catalog/` or the packet's tables changes in this commit. No train rows, statuses or `as_of` values were written.
- The run's output file holds verifier notes only for items that reached the owner. For the passed items it does not hold a per-item verifier result, so the passed list rests on the three checkers' agreement.
- Forum hosts (`community.fortinet.com`, `community.ui.com`) and `endoflife.date` are never sources (the owner, 2026-12-05; D-67). Those items were marked wrong without being opened.

## 2. Passed (8)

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

## 3. For the owner (10)

"Answers" are page reader / term definer / skeptic, in that order.

| Id | Answers | What they disagree on | Recommendation |
|---|---|---|---|
| `map:fortinet` | confirmed / confirmed / unreadable | The first two read the Fortinet lifecycle page in a browser: Software tab, FortiOS table, columns EOES and EOS, "Software information last updated date: 2026-11-27". Policy text: engineering support runs 36 months from GA, then "Must Fix" support for 18 more months after EOES. So EOS is the fixes-stop date and EOES is "reduced fixes from". The skeptic got only a script shell and no terms (curl and WebFetch), the policy PDF needs login, and the only definitions it could find were on the forum host. Two open points: (1) LTS trains show a second value, "Extended EOS" (6.4: EOS 2024-09-30, Extended 2026-03-31; 7.2: 2026-09-30, Extended 2028-03-31; 7.6: 2030-01-25, Extended 2031-07-29). The page does not define it. (2) The checkers disagree on rows. The page reader lists 7.4 (EOES 2027-05-11, EOS 2028-11-11) and 8.0 (EOS 2030-10-21). The term definer says the table stops at 7.2. | Majority, not consensus. Accept EOS as `eol_date` and EOES as the second date, as in packet section 0a. Do not use Extended EOS as `eol_date` without a ruling (D-67: unclear means unknown). The owner: open the Software tab once, confirm the 7.4 to 8.0 rows and say what to do with Extended EOS. |
| `src:https://support.fortinet.com/welcome/#/lifecycle` | confirmed / confirmed / unreadable | Same split as above. Both readers saw FortiOS 3.3 up to at least 7.2 with GA, EOES and EOS, no login needed. They disagree on whether 7.4, 7.6 and 8.0 rows exist. The page is script-rendered, so curl and WebFetch show only "Welcome". Page reader: the data is behind `POST .../app/common/api/nonesec/app/landing/init/support/prodlifecycle`; body shape not found. | The page is the right source. U3.10 cannot fetch it with plain HTTP; it needs a browser or the page's API. The owner: check the 7.4 to 8.0 rows. |
| `src:https://support.fortinet.com/Information/ProductLifeCycle.aspx` | unreadable / unreadable / unreadable | None. All three got only a "Ticketing" app shell. The packet records no source for this address. | Drop it. Use the `/welcome/#/lifecycle` address. |
| `src:https://support.fortinet.com/Download/Fortinet_Life_Cycle_Policy.pdf` | unreadable / unreadable / unreadable | None. It redirects to Fortinet SSO login. | Drop it as a public `source_url`. A login-only page cannot be a public source. |
| `src:https://community.fortinet.com/customer-service-42/customer-service-tip-product-life-cycle-information-on-fortinet-products-96482` | wrong / wrong / wrong | None. Forum host; a lead only. | Drop it. The policy wording is now on the vendor's own lifecycle page. |
| `src:https://community.fortinet.com/fortigate-3/technical-tip-fortios-end-of-support-change-for-fortios-v7-4-and-v7-6-224876` | wrong / wrong / wrong | None. Forum host; not opened. | Drop it. Keep it as a lead: it suggests the 7.4 and 7.6 end-of-support dates changed, which is one more reason to check the 7.4 to 8.0 rows. |
| `src:https://endoflife.date/fortios` | wrong / wrong / wrong | None. Cross-reference only (D-67), no licence stated. | Drop it as a source. |
| `src:https://www.cisco.com/c/en/us/products/eos-eol-listing.html` | wrong / wrong / wrong | None. It redirects to `.../support/eol/index.html`, a category index with no dates. Its only ASA entries are hardware (ASA 5500-X Firewalls, ASA 5500-X w/FirePOWER Services, ASA 5500 modules). No ASA software train has a date. | Drop it as a source for ASA software. Cisco ASA software stays "unknown". |
| `src:https://www.sonicwall.com/support/product-lifecycle-tables` | confirmed / confirmed / confirmed, but the verifier could not confirm | All three say the packet is wrong: the Firmware view has SonicOS rows with `end_of_support`, and the page has Software sets for GMS and SMA 1000. The fresh verifier could not see it. curl is blocked by Incapsula, and WebFetch strips the script data. The strings "SonicOS", "end_of_support", "GMS" and "support_discontinued_date" were not found. It did see the lead-in "SonicWall software has three post-release phases" with Release Date, Limited Support and End of Support, and a "Firmware" tab. So the core claim is not confirmed by an independent read. | Likely right, since all three checkers saw the data. The owner: open the Firmware tab in a browser and check one SonicOS row (for example SonicOS 7.3.2, End of Support 2027-02-23). If it holds, correct the packet and add SonicOS train rows. NSM, SMA 1000 and GMS firmware rows still need a check. |
| `src:https://community.ui.com/questions/UniFi-Video-Products-End-of-Life-Announcement/dc529d39-0e58-43cc-96f0-8f0eed0d002c` | wrong / wrong / wrong | None. Forum host. The post is also about UniFi Video, which is no catalog product. | Drop it. Ubiquiti stays "unknown". |

Totals for section 3: 10. Section 2 plus section 3: 8 + 10 = 18 items, the number in the run's JSON.

## 4. Next

- **Cisco FTD and FMC:** the "End of updates" mapping passed. U3.10 can use the FTD (Table 28) and FMC (Table 21) pages as sources. Cisco ASA and the other Cisco products stay "unknown".
- **SonicWall:** the mapping passed. Add SonicOS firmware rows only after the owner's one-row browser check. Decide whether to show LRM or "Limited Support" as the second labelled date.
- **Netgate:** status only, no date. `pfsense-pkg-frr` is not covered by the versions page and needs another source or stays "unknown".
- **Fortinet:** needs the owner's browser check of the lifecycle page (7.4 to 8.0 rows) and a ruling on Extended EOS. U3.10's fetch for Fortinet needs a browser or the page's API.
- **Packet cleanup (not done here):** the packet's "hardware only" SonicWall line and its "FMC page not opened" line are wrong. Drop the dead and forum addresses listed in section 3. Only a one-line status was added to the packet in this commit.
