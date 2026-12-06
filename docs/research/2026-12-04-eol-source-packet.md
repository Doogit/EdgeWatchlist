# End-of-life source packet (K-EOL)

- **Purpose:** feeds U3.10 and gate K-EOL. It lists the vendor pages the owner should open to confirm a train's end-of-life date.
- **Date:** 2026-12-04 (all "fetched" results are from this date).
- **Updated:** 2026-12-05 for the owner's answers (section 0a).
- **Status (2026-12-05):** K-EOL panel run; 18 passed, 0 for the owner; records in `docs/reviews/2026-12-05-k-eol-panel.md` and `docs/reviews/2026-12-05-k-gates-round2.md`. The packet's claim that SonicOS firmware rows have no end-of-support dates (and "no firmware source") is wrong, confirmed by two browser reads in round 2.
- **Status:** draft; no catalog rows. This file holds no train rows, no statuses and no `as_of` values. The only ticks are the owner's 2026-12-05 decisions on forum hosts and unsupported trains; no source is confirmed.
- **Method:** each page was fetched with the WebFetch tool (a small model summarises the page). Where a fetch failed, the page is marked "no" and the URL is not confirmed. Quoted lines are format examples only, not data to copy. Fetched text was treated as data. A claim with no URL and date was left out.
- **endoflife.date:** cross-reference only (D-67). Its page for FortiOS (https://endoflife.date/fortios, read 2026-12-04) states no licence, so nothing is copied from it.

## 0. How many of the 108 products get a date at launch

Very few. At most, if K-EOL confirms the sources: FortiOS and Cisco FTD software get dates (FTD only once the checker confirms that "End of updates" is the fixes-stop date). Cisco FMC software may get dates: its page was not opened, so it is a lead only. pfSense CE and Plus get a status with no date ("unsupported, no date stated"). SonicWall publishes hardware dates only, QNAP apps, Ubiquiti and WatchGuard have no source found, and 29 of 32 Cisco products have no source found. Every product without a confirmed source shows "unknown". That is about 3 products with a date out of 108.

## 0a. Decisions applied (the owner, 2026-12-05)

- **Which date `eol_date` holds.** `eol_date` means the per-vendor "fixes stop" date (D-67, dated line 2026-12-05). Other dates a vendor gives are shown second, labelled, in an optional added field (allowed within 1.x). Where a vendor's meaning is unclear, the answer is "unknown", never the later date by guess. The mapping below comes from research (`docs/research/2026-12-05-gate-questions-research.md`) and rests on snippets and third-party copies of vendor wording. **The checker must confirm each line on the vendor's own page, and mark it confirmed or wrong.**

| Vendor | `eol_date` means | Shown second, labelled | Not the main date | Confirmed on vendor page by checker |
|---|---|---|---|---|
| Fortinet | End of Support (EOS) | End of Engineering Support (EOES), labelled "reduced fixes from". After EOES, Fortinet still builds fixes only for critical and PSIRT issues | End of Order, Last Service Extension Date | [ ] yes  [ ] no, use: ____ |
| Cisco | End of Vulnerability/Security Support where published, else End of SW Maintenance Releases. The FTD compatibility table (the only Cisco source read) uses neither term: it has End of sale, End of updates and End of support. Proposed for FTD: "End of updates" is the fixes-stop date. The checker must confirm this | none proposed | Last Date of Support (it is about service contracts) | [ ] yes  [ ] no, use: ____ |
| SonicWall | End of Support | none proposed | Active Retirement Mode and Limited Retirement Mode begin dates | [ ] yes  [ ] no, use: ____ |
| Netgate | no date: the page gives only supported or unsupported | none | n/a | [ ] yes  [ ] no, use: ____ |
| QNAP, Ubiquiti, WatchGuard | unclear: no source found, so "unknown" | none | n/a | n/a |

- **Hosts.** No forum hosts: `community.fortinet.com` and `community.ui.com` are not allowed. Posts there stay leads only, not sources.
- **"Unsupported" with no date.** A pfSense release that Netgate marks unsupported shows as "unsupported, no date stated", not "unknown". U3.10's row must allow a status with no date (`eol_date` null with a status).

## 1. Host allowlist problem (read first)

None of the seven `catalog/vendors/*.json` files has a `hosts[]` field yet. U3.9 adds it, and its lint then requires every `source_url` to be https on a host in `hosts[]`. So the hosts below are proposals for the owner to approve, not catalog facts.

Pages on a host other than the vendor's main site are flagged "OTHER HOST". Each needs a decision on whether that host is the vendor's own.

| Vendor | Host | Evidence in this packet (2026-12-04) |
|---|---|---|
| Cisco | www.cisco.com | Opened: Threat Defense compatibility guide and notice listing |
| Fortinet | support.fortinet.com | Lifecycle page not opened as a lifecycle page. The address https://support.fortinet.com/welcome/#/lifecycle comes from the community policy tip (below), which says no login is needed. The older `.aspx` address returned only the heading "Ticketing" on a 2026-12-04 re-fetch (an earlier fetch reported a connection reset; that did not reproduce) |
| Fortinet | community.fortinet.com | NOT ALLOWED (2026-12-05: forum host, leads only). Policy tip opened; it is a lead, not a source |
| Netgate (pfSense) | docs.netgate.com | Opened: release versions table and release index |
| QNAP | www.qnap.com | Opened: long-term support announcement |
| SonicWall | www.sonicwall.com | Opened: Product Life Cycle table |
| Ubiquiti | help.ui.com | No page opened. Every article tried returned 403 |
| Ubiquiti | community.ui.com | NOT ALLOWED (2026-12-05: forum host, leads only). Seen in a search result only |
| WatchGuard | www.watchguard.com | No lifecycle page found. The URLs tried returned 404 |

No Netgate marketing host, no Fortinet docs host and no `ui.com` host is proposed: no usable page was seen on them.

## 2. Sources by product

Columns: product id, source page URL, what it lists, date terms used, fetched OK, notes. Every catalog product id is named in a row.

### Cisco (32 products)

Date format: `YYYY-MM-DD` in the Threat Defense compatibility guide table (fetched). The notice listing shows `DD/Mon/YYYY`.

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| cisco-secure-firewall-threat-defense-ftd-software | https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/compatibility/threat-defense-compatibility.html | Table "Software EOL announcements": FTD software versions | End of sale, End of updates, End of support, Announcement | yes | Software trains. Row shape: `<train> \| <YYYY-MM-DD> \| <YYYY-MM-DD> \| <YYYY-MM-DD>` (end of sale, end of updates, end of support). |
| cisco-secure-firewall-threat-defense-ftd-software | https://www.cisco.com/c/en/us/products/security/firepower-ngfw/eos-eol-notice-listing.html | Index of end-of-sale and end-of-life announcements (FTD, FMC, FXOS software, and hardware such as Firepower 2100/4100/9300) | Announcement date; each notice has its own milestone table | yes | Mixed software and hardware. The owner opens the notice for the train. On the 2026-12-04 re-read every listed link was an HTML collateral page, none a PDF. The listing shows entries up to 7.7(x) dated 31/Mar/2026. Caution: a French-Canadian copy of the same notice shows different dates, so check the English page and the date on it. |
| cisco-secure-firewall-management-center-fmc | https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/compatibility/management-center-compatibility.html | FMC compatibility and software support | not read | no | Taken from a search result, not opened. The owner should check it carries an EOL table. |
| cisco-secure-firewall-management-center-fmc | https://www.cisco.com/c/en/us/products/security/firepower-ngfw/eos-eol-notice-listing.html | Same listing as above (an FMC 6.6(x) notice appears) | as above | yes | See above. |
| cisco-secure-firewall-adaptive-security-appliance-asa-software | https://www.cisco.com/c/en/us/products/eos-eol-listing.html | Cisco-wide end-of-sale and end-of-life listing | not read | no | Connection reset on fetch. The owner should open it by hand and check whether ASA software is listed here. |

**No source found for the other 29 Cisco products** (all 32 except FTD, FMC and ASA; for example NX-OS, IOS XR, ISE, Catalyst Center, APIC, Meraki and the UCM family). The rows that said "same / not read" were removed. The Cisco-wide listing (https://www.cisco.com/c/en/us/products/eos-eol-listing.html) reset the connection on fetch, so it is a lead for ASA only.

Unconfirmed lead, not opened, not a source: Meraki's own documentation site (https://documentation.meraki.com) for MX, MR and MV firmware end-of-support. The owner or a later pass checks it by hand. Meraki MS is not in the catalog.

Cisco notes: Cisco lists software trains and hardware in the same index. Whether any bulletin needs a cisco.com login was not established. Expect a product-level unknown for the products with no page found (U3.10 text).

### Fortinet (22 products)

Date format: not captured from a fetched page.

**Source not confirmed.** The lead is the Product Life Cycle page at https://support.fortinet.com/welcome/#/lifecycle (address from the policy tip). It has not been opened as a lifecycle page, and a fragment address is likely script-rendered. Nothing here says it lists any product. The community policy tip says it has Hardware, VM/Software and Services tabs.

The packet is split in two:
- **FortiOS (needed now, K-EOL):** the rows below.
- **The other 21 Fortinet products (later):** `fortimanager`, `fortianalyzer`, `fortimanager-cloud`, `fortianalyzer-cloud`, `fortimail`, `fortiauthenticator`, `fortipam`, `fortiproxy`, `fortisandbox`, `fortisiem`, `forticlientems`, `fortisandbox-cloud`, `fortisandbox-paas`, `fortirecorder`, `fortianalyzer-bigdata`, `fortiswitchmanager`, `fortisiemwindowsagent`, `forticlientmac`, `forticlientwindows`, `forticlientwindowspam`, `fortiswitch`. No source found. The 21 repeated "own row unknown" rows were removed. Check them only after FortiOS is confirmed.

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| fortios | https://support.fortinet.com/welcome/#/lifecycle | Product Life Cycle page (tabs per the policy tip below) | End of Order, Last Service Extension Date, End of Engineering Support, End of Support (terms from the policy tip) | no | Address named in the policy tip (opened 2026-12-04), which says no login is needed. Not opened as a lifecycle page; a fragment address is likely script-rendered, so the owner should confirm in a browser. A second address, https://support.fortinet.com/Information/ProductLifeCycle.aspx, is not named in the policy tip and its source was not recorded; "not verified". A 2026-12-04 re-fetch of it returned only the heading "Ticketing". |
| fortios | https://community.fortinet.com/customer-service-42/customer-service-tip-product-life-cycle-information-on-fortinet-products-96482 | Policy tip: where lifecycle info lives and what each term means | End of Order, LSED, EoES, EOS | yes | OTHER HOST. Policy only, no dates. Says engineering support runs 36 months from GA, plus 18 months "Must Fix". General policy; whether it covers each Fortinet product above was not checked. |
| fortios | https://support.fortinet.com/Download/Fortinet_Life_Cycle_Policy.pdf | Lifecycle Policy | policy terms | no | PDF. Link taken from the endoflife.date FortiOS page (read 2026-12-04); not opened. |
| fortios | https://endoflife.date/fortios | Cross-check only. Columns: Release, Released, End of Engineering Support, End of Support | as left | yes | Cycles listed: 8.0, 7.6, 7.4, 7.2, 7.0, 6.4, 6.2, 6.0. No licence stated. Not a source for rows. |

Fortinet notes: software trains use two dates (engineering support and end of support). Per the policy tip, hardware dates are on the same page, a different tab.

Unconfirmed leads (search result seen 2026-12-04, page not opened, not a source): a community staff bulletin about FortiOS 7.4 and 7.6 end-of-support changes, at https://community.fortinet.com/fortigate-3/technical-tip-fortios-end-of-support-change-for-fortios-v7-4-and-v7-6-224876 (OTHER HOST). If the owner opens it, it may show that dates move after announcement.

### Netgate (pfSense) (4 products)

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| pfsense-plus | https://docs.netgate.com/pfsense/en/latest/releases/versions.html | Table of every Plus and CE release: Version, Support, Released, Config Rev, FreeBSD Version, Branch | Support column uses icons: current supported, previous unsupported, future release | yes | No end-of-life dates, only a supported or unsupported mark. The icon legend is on the page. |
| pfsense-ce | same | same | same | yes | As above. |
| pfsense | same | same | same | yes | Unclear which release rows map to this id (decision 2026-12-05: merge `pfsense` into `pfsense-ce` and `pfsense-plus`). |
| pfsense-pkg-frr | same | same | same | yes | A package, not a release train. This page may not cover it. |
| pfsense-plus, pfsense-ce | https://docs.netgate.com/pfsense/en/latest/releases/index.html | Release index: "Current and Upcoming Supported Releases" and "Older/Unsupported Releases" | none | yes | States no policy. Links to "pfSense Plus and CE Software Release Details and History". |

Netgate notes: the pages above give a supported or unsupported mark and no end-of-life dates. Decided 2026-12-05: a release marked unsupported with no date shows as "unsupported, no date stated", not `unknown`. U3.10's row must allow a status with `eol_date` null.

### QNAP (15 products)

**No source found for any of the 15 QNAP app products** (`file-station-5`, `video-station`, `notes-station-3`, `download-station`, `hybrid-backup-sync`, `hybriddesk-station`, `qumagie`, `qsirch`, `virtualization-station`, `quftp-service`, `qsync-central`, `qurouter`, `network-virtual-switch`, `qcalagent`, `smedio-dtcp-move`). The rows that pointed them all to a QTS 5.2 news post were removed (2026-12-05 review): that post covers the operating system (QTS 5.2 and QuTS hero h5.2 to August 2029), not these apps. It is a lead for a future QTS or QuTS hero product row only, and is not in the catalog today. It is not a source for any app.

QNAP notes: no software-train lifecycle table was found and no per-app support page. QNAP's product support status page was not located (https://www.qnap.com/en/product-support-status returned only the heading "Ticketing" on fetch, probably script-rendered). Release notes (https://www.qnap.com/en/release-notes/quts_hero/h6.0.1.3564/20260723, search snippet only, not opened) mention end of product support for hardware expansion cards, which are not catalog products. Expect product-level unknown unless the owner finds a page.

### SonicWall (4 products)

Date format shown: `YYYY-MM-DD` (row shape: `<model> | <YYYY-MM-DD> | <YYYY-MM-DD> | <YYYY-MM-DD> | <YYYY-MM-DD> | <YYYY-MM-DD>`).

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| sonicos | https://www.sonicwall.com/support/product-lifecycle-tables | Product Life Cycle tables for current products, by product line. The rows are hardware models. "Firmware" appears only as a selector option above the table | Last Order Day, ARM Begin (Active Retirement Mode), LRM Begin (Limited Retirement Mode), 1 Year LOD, End Of Support | yes | Does not use "Last Day of Support". The table may give no SonicOS train date. The owner should check whether a firmware view exists and whether notices are PDFs. **Hardware only; no firmware source found.** |
| sma1000 | same | same | same | yes | Hardware only; no firmware source found. Not checked whether this product has its own rows. |
| global-management-system-gms | same | same | same | yes | Hardware only; no firmware source found. Not checked whether this product has its own rows. |
| network-security-manager-nsm | same | same | same | yes | Hardware only; no firmware source found. Not checked whether this product has its own rows. |

### Ubiquiti (25 products)

No official Ubiquiti lifecycle page was found. Every help.ui.com article tried returned 403 (blocks automated fetch), so none is listed as a source. The only other lead is below.

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| none (not tied to a catalog id) | https://community.ui.com/questions/UniFi-Video-Products-End-of-Life-Announcement/dc529d39-0e58-43cc-96f0-8f0eed0d002c | 2020 community announcement of an end-of-life process (search result) | LTS period, then EOL | no (search snippet only) | OTHER HOST (forum). Old, and about UniFi Video only. Not tied to a catalog id. |
| unifi-access-application | none found | not found | not found | no | Expect product-level unknown unless the owner finds an official page. |
| unifi-network-application | none found | not found | not found | no | As above. |
| unifi-os-server | none found | not found | not found | no | As above. |
| unifi-protect-application | none found | not found | not found | no | As above. |
| unifi-protect-ai-key | none found | not found | not found | no | As above. |
| unifi-protect-floodlight | none found | not found | not found | no | As above. |
| unifi-talk-application | none found | not found | not found | no | As above. |
| unifi-connect-application | none found | not found | not found | no | As above. |
| dream-machines | none found | not found | not found | no | As above. |
| dream-wall | none found | not found | not found | no | As above. |
| dream-routers | none found | not found | not found | no | As above. |
| cloud-gateways | none found | not found | not found | no | As above. |
| enterprise-fortress-gateway | none found | not found | not found | no | As above. |
| express-7 | none found | not found | not found | no | As above. |
| cloud-keys | none found | not found | not found | no | As above. |
| enterprise-firewall-core | none found | not found | not found | no | As above. |
| network-attached-storage | none found | not found | not found | no | As above. |
| network-video-recorders | none found | not found | not found | no | As above. |
| enterprise-video-recorders | none found | not found | not found | no | As above. |
| solarpoint-solarswitch | none found | not found | not found | no | As above. |
| airmax-m | none found | not found | not found | no | As above. |
| ltu-ptmp | none found | not found | not found | no | As above. |
| ltu-ptp | none found | not found | not found | no | As above. |
| wifiman-desktop | none found | not found | not found | no | As above. |
| wifiman-desktop-for-macos | none found | not found | not found | no | As above. |

Ubiquiti notes: the owner should look for an official help.ui.com article by hand in a browser.

### WatchGuard (6 products)

No official lifecycle page was found. Three URLs tried on www.watchguard.com (/wgrd-support/lifecycle, /wgrd-support/product-lifecycle, /wgrd-products/lifecycle) returned 404, so none is listed as a source.

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| fireware-os | none found | not found | not found | no | Fireware trains may have no stated date. |
| dimension | none found | not found | not found | no | |
| authpoint-authentication-gateway | none found | not found | not found | no | |
| mobile-vpn-with-ssl-client | none found | not found | not found | no | |
| endpoint-security | none found | not found | not found | no | |
| watchguard-agent | none found | not found | not found | no | |

WatchGuard notes: one lead, not opened: https://www.watchguard.com/wgrd-blog/wifi-5-end-life-legacy-watchguard-wi-fi-access-points (a blog post about access point hardware, from a search result). The owner or a later pass must find the official page.

## 3. Cross-cutting findings

- Official pages with train-level data, as far as fetched: Cisco FTD (compatibility guide). Leads not confirmed: Fortinet's Product Life Cycle page (not opened as a lifecycle page). SonicWall's table lists hardware models, not firmware trains. Netgate's table has supported or unsupported marks and no dates.
- No official page found: QNAP (per app), Ubiquiti and WatchGuard.
- Fetch limits: the Cisco-wide listing (https://www.cisco.com/c/en/us/products/eos-eol-listing.html) reset the connection on the first pass (not re-tested). The Fortinet `.aspx` address returned only the heading "Ticketing" on re-fetch. help.ui.com returned 403. A browser may open these.
- Dates can move after announcement, so they must be read from the live page on the day. (A possible Fortinet example is listed as an unconfirmed lead in the Fortinet section.)
- `hosts[]`, `hardware_eol_url` and `upgrade_url` were not researched beyond the pages above. Hardware pages seen: Cisco notice listing (mixed) and the SonicWall table (hardware models). Fortinet's hardware tab is not confirmed.

## 4. Checklist for the owner

Unticked. Open each page and confirm it is the vendor's own page and states a date for the train you run.

- [ ] opened and confirmed: Cisco Threat Defense compatibility guide, Table "Software EOL announcements" (https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/compatibility/threat-defense-compatibility.html)
- [ ] opened and confirmed: Cisco Secure Firewall EoS/EoL notice listing (https://www.cisco.com/c/en/us/products/security/firepower-ngfw/eos-eol-notice-listing.html)
- [ ] opened and confirmed: Cisco Management Center compatibility guide (https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/compatibility/management-center-compatibility.html)
- [ ] opened and confirmed: Cisco-wide EoS/EoL listing, for ASA and other products (https://www.cisco.com/c/en/us/products/eos-eol-listing.html)
- [ ] opened and confirmed: Fortinet Product Life Cycle page (https://support.fortinet.com/welcome/#/lifecycle, named in the policy tip; the older `.aspx` address has no recorded source, not verified); note whether login is needed
- [ ] opened and confirmed: Fortinet Life Cycle Policy PDF (https://support.fortinet.com/Download/Fortinet_Life_Cycle_Policy.pdf)
- [x] decided 2026-12-05: community.fortinet.com is not an allowed host (leads only)
- [ ] confirmed on the vendor's own page: the `eol_date` mapping per vendor in section 0a (Fortinet End of Support; Cisco End of Vulnerability/Security Support else End of SW Maintenance Releases; SonicWall End of Support; Netgate no date)
- [ ] opened and confirmed: Netgate release versions table (https://docs.netgate.com/pfsense/en/latest/releases/versions.html)
- [x] decided 2026-12-05: a train Netgate marks "unsupported" with no date shows as "unsupported, no date stated"
- [ ] found: QNAP's official product support status page (not located in this pass)
- [ ] opened and confirmed: SonicWall Product Life Cycle table (https://www.sonicwall.com/support/product-lifecycle-tables); check whether a firmware view exists
- [ ] found: Ubiquiti's official end-of-life or support policy article on help.ui.com (not located; articles tried returned 403)
- [x] decided 2026-12-05: community.ui.com is not an allowed host (leads only)
- [ ] found: WatchGuard's official lifecycle page (three URLs tried returned 404)
- [ ] approved: the `hosts[]` proposals in section 1 for each vendor
