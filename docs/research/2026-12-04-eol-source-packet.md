# End-of-life source packet (K-EOL)

- **Purpose:** feeds U3.10 and gate K-EOL. It lists the vendor pages the owner should open to confirm a train's end-of-life date.
- **Date:** 2026-12-04 (all "fetched" results are from this date).
- **Status:** draft; no catalog rows. This file holds no train rows, no statuses and no `as_of` values. Nothing here is ticked or decided for the owner.
- **Method:** each page was fetched with the WebFetch tool (a small model summarises the page). Where a fetch failed, the page is marked "no" and the URL is not confirmed. Quoted lines are format examples only, not data to copy. Fetched text was treated as data. A claim with no URL and date was left out.
- **endoflife.date:** cross-reference only (D-67). Its page for FortiOS (https://endoflife.date/fortios, read 2026-12-04) states no licence, so nothing is copied from it.

## 1. Host allowlist problem (read first)

None of the seven `catalog/vendors/*.json` files has a `hosts[]` field yet. U3.9 adds it, and its lint then requires every `source_url` to be https on a host in `hosts[]`. So the hosts below are proposals for the owner to approve, not catalog facts.

Pages on a host other than the vendor's main site are flagged "OTHER HOST". Each needs a decision on whether that host is the vendor's own.

| Vendor | Host | Evidence in this packet (2026-12-04) |
|---|---|---|
| Cisco | www.cisco.com | Opened: Threat Defense compatibility guide and notice listing |
| Fortinet | support.fortinet.com | Lifecycle page not opened as a lifecycle page. The address https://support.fortinet.com/welcome/#/lifecycle comes from the community policy tip (below), which says no login is needed. The older `.aspx` address returned only the heading "Ticketing" on a 2026-12-04 re-fetch (an earlier fetch reported a connection reset; that did not reproduce) |
| Fortinet | community.fortinet.com | OTHER HOST (user community forum, staff post bulletins). Policy tip opened |
| Netgate (pfSense) | docs.netgate.com | Opened: release versions table and release index |
| QNAP | www.qnap.com | Opened: long-term support announcement |
| SonicWall | www.sonicwall.com | Opened: Product Life Cycle table |
| Ubiquiti | help.ui.com | No page opened. Every article tried returned 403 |
| Ubiquiti | community.ui.com | OTHER HOST (forum). Seen in a search result only |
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
| cisco-nx-os-software | https://www.cisco.com/c/en/us/products/eos-eol-listing.html | Cisco-wide listing | not read | no | Fetch failed. No product page found in this pass. |
| cisco-nx-os-system-software-in-aci-mode | same | same | not read | no | As above. |
| cisco-ios-xr-software | same | same | not read | no | As above. |
| cisco-identity-services-engine-software | same | same | not read | no | As above. |
| cisco-ise-passive-identity-connector | same | same | not read | no | As above. |
| cisco-catalyst-center | same | same | not read | no | As above. |
| cisco-application-policy-infrastructure-controller-apic | same | same | not read | no | As above. |
| cisco-meraki-mx-firmware | same | same | not read | no | As above. |
| cisco-meraki-mr-wireless-access-points-software | same | same | not read | no | As above. |
| cisco-meraki-mv-firmware | same | same | not read | no | As above. |
| cisco-secure-endpoint | same | same | not read | no | Not researched per product. |
| cisco-open-source-snort3 | same | same | not read | no | Not researched per product. |
| cisco-utd-snort-ips-engine-software | same | same | not read | no | Not researched per product. |
| cisco-unified-communications-manager | same | same | not read | no | Not researched per product. |
| cisco-telepresence-video-communication-server-vcs-expressway | same | same | not read | no | Not researched per product. |
| cisco-emergency-responder | same | same | not read | no | Not researched per product. |
| cisco-unified-communications-manager-im-and-presence-service | same | same | not read | no | Not researched per product. |
| cisco-unity-connection | same | same | not read | no | Not researched per product. |
| cisco-license-on-prem | same | same | not read | no | Not researched per product. |
| cisco-unified-computing-system-managed | same | same | not read | no | Not researched per product. |
| cisco-unified-computing-system-central-software | same | same | not read | no | Not researched per product. |
| cisco-campus-gateway-software | same | same | not read | no | Not researched per product. |
| cisco-roomos-software | same | same | not read | no | Not researched per product. |
| cisco-cyber-vision | same | same | not read | no | Not researched per product. |
| cisco-umbrella-insights-virtual-appliance | same | same | not read | no | Not researched per product. |
| cisco-secure-client | same | same | not read | no | Not researched per product. |
| jabber-for-android | same | same | not read | no | Not researched per product. |
| cisco-finesse | same | same | not read | no | Not researched per product. |
| cisco-secure-email | same | same | not read | no | Not researched per product. |

Cisco notes: Cisco lists software trains and hardware in the same index. Whether any bulletin needs a cisco.com login was not established. Expect a product-level unknown for the products with no page found (U3.10 text).

### Fortinet (22 products)

Date format: not captured from a fetched page.

One row per product on purpose. All 22 ids share the same lead page, the Product Life Cycle page at https://support.fortinet.com/welcome/#/lifecycle (address from the policy tip). It is not confirmed. The community policy tip says it has Hardware, VM/Software and Services tabs. Whether each product has its own row on that page is unknown for every id below.

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| fortios | https://support.fortinet.com/welcome/#/lifecycle | Product Life Cycle page (tabs per the policy tip below) | End of Order, Last Service Extension Date, End of Engineering Support, End of Support (terms from the policy tip) | no | Address named in the policy tip (opened 2026-12-04), which says no login is needed. Not opened as a lifecycle page; a fragment address is likely script-rendered, so the owner should confirm in a browser. A second address, https://support.fortinet.com/Information/ProductLifeCycle.aspx, is not named in the policy tip and its source was not recorded; "not verified". A 2026-12-04 re-fetch of it returned only the heading "Ticketing". |
| fortimanager | same | same | same | no | Own row on the page unknown. |
| fortianalyzer | same | same | same | no | Own row on the page unknown. |
| fortimanager-cloud | same | same | same | no | Own row on the page unknown. Cloud product. |
| fortianalyzer-cloud | same | same | same | no | Own row on the page unknown. Cloud product. |
| fortimail | same | same | same | no | Own row on the page unknown. |
| fortiauthenticator | same | same | same | no | Own row on the page unknown. |
| fortipam | same | same | same | no | Own row on the page unknown. |
| fortiproxy | same | same | same | no | Own row on the page unknown. |
| fortisandbox | same | same | same | no | Own row on the page unknown. |
| fortisiem | same | same | same | no | Own row on the page unknown. |
| forticlientems | same | same | same | no | Own row on the page unknown. |
| fortisandbox-cloud | same | same | same | no | Own row on the page unknown. Cloud product. |
| fortisandbox-paas | same | same | same | no | Own row on the page unknown. Cloud product. |
| fortirecorder | same | same | same | no | Own row on the page unknown. |
| fortianalyzer-bigdata | same | same | same | no | Own row on the page unknown. |
| fortiswitchmanager | same | same | same | no | Own row on the page unknown. |
| fortisiemwindowsagent | same | same | same | no | Own row on the page unknown. Agent. |
| forticlientmac | same | same | same | no | Own row on the page unknown. Agent. |
| forticlientwindows | same | same | same | no | Own row on the page unknown. Agent. |
| forticlientwindowspam | same | same | same | no | Own row on the page unknown. Agent. |
| fortiswitch | same | same | same | no | Own row on the page unknown. |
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
| pfsense | same | same | same | yes | Unclear which release rows map to this id. |
| pfsense-pkg-frr | same | same | same | yes | A package, not a release train. This page may not cover it. |
| pfsense-plus, pfsense-ce | https://docs.netgate.com/pfsense/en/latest/releases/index.html | Release index: "Current and Upcoming Supported Releases" and "Older/Unsupported Releases" | none | yes | States no policy. Links to "pfSense Plus and CE Software Release Details and History". |

Netgate notes: the pages above give a supported or unsupported mark and no end-of-life dates. Ask whether "no date stated" means `unknown` or a status without a date (a U3.10 question; the plan's row shape has `eol_date | null`).

### QNAP (15 products)

Date format: month and year only in the announcement ("to August 2029").

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| file-station-5 | https://www.qnap.com/en/news/2024/qnap-announces-long-term-support-for-qts-5-2-and-quts-hero-h5-2-operating-systems | Press announcement: long-term support for QTS 5.2 and QuTS hero h5.2 | "extending the support for QTS 5.2 and QuTS hero h5.2 to August 2029" | yes | News post, not a policy table. Covers the operating system, not this app. Same note for each QNAP id below. |
| video-station | same | same | same | yes | As above. |
| notes-station-3 | same | same | same | yes | As above. |
| download-station | same | same | same | yes | As above. |
| hybrid-backup-sync | same | same | same | yes | As above. |
| hybriddesk-station | same | same | same | yes | As above. |
| qumagie | same | same | same | yes | As above. |
| qsirch | same | same | same | yes | As above. |
| virtualization-station | same | same | same | yes | As above. |
| quftp-service | same | same | same | yes | As above. |
| qsync-central | same | same | same | yes | As above. |
| qurouter | same | same | same | yes | As above. Name suggests a router product; the owner to check. |
| network-virtual-switch | same | same | same | yes | As above. |
| qcalagent | same | same | same | yes | As above. |
| smedio-dtcp-move | same | same | same | yes | As above. |

QNAP notes: no software-train lifecycle table was found and no per-app support page. QNAP's product support status page was not located (https://www.qnap.com/en/product-support-status returned only the heading "Ticketing" on fetch, probably script-rendered). Release notes (https://www.qnap.com/en/release-notes/quts_hero/h6.0.1.3564/20260723, search snippet only, not opened) mention end of product support for hardware expansion cards, which are not catalog products. Expect product-level unknown unless the owner finds a page.

### SonicWall (4 products)

Date format shown: `YYYY-MM-DD` (row shape: `<model> | <YYYY-MM-DD> | <YYYY-MM-DD> | <YYYY-MM-DD> | <YYYY-MM-DD> | <YYYY-MM-DD>`).

| Product id | Source page URL | What it lists | Date terms used | Fetched OK | Notes |
|---|---|---|---|---|---|
| sonicos | https://www.sonicwall.com/support/product-lifecycle-tables | Product Life Cycle tables for current products, by product line. The rows are hardware models. "Firmware" appears only as a selector option above the table | Last Order Day, ARM Begin (Active Retirement Mode), LRM Begin (Limited Retirement Mode), 1 Year LOD, End Of Support | yes | Does not use "Last Day of Support". The table may give no SonicOS train date. The owner should check whether a firmware view exists and whether notices are PDFs. |
| sma1000 | same | same | same | yes | Not checked whether this product has its own rows. |
| global-management-system-gms | same | same | same | yes | Not checked whether this product has its own rows. |
| network-security-manager-nsm | same | same | same | yes | Not checked whether this product has its own rows. |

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
- [ ] decided: is community.fortinet.com an allowed host for Fortinet
- [ ] opened and confirmed: Netgate release versions table (https://docs.netgate.com/pfsense/en/latest/releases/versions.html)
- [ ] decided: how to record a train Netgate marks "unsupported" with no date
- [ ] opened and confirmed: QNAP long-term support announcement (https://www.qnap.com/en/news/2024/qnap-announces-long-term-support-for-qts-5-2-and-quts-hero-h5-2-operating-systems)
- [ ] found: QNAP's official product support status page (not located in this pass)
- [ ] opened and confirmed: SonicWall Product Life Cycle table (https://www.sonicwall.com/support/product-lifecycle-tables); check whether a firmware view exists
- [ ] found: Ubiquiti's official end-of-life or support policy article on help.ui.com (not located; articles tried returned 403)
- [ ] decided: is community.ui.com an allowed host for Ubiquiti
- [ ] found: WatchGuard's official lifecycle page (three URLs tried returned 404)
- [ ] approved: the `hosts[]` proposals in section 1 for each vendor
