# Data coverage measurements

Source: NVD CVE API 2.0, pulled 24 Nov 2026. The API passes through each record's CNA `affected` block, which is what was measured. That this matches cvelistV5 field for field is **verify** (see C7 in `docs/reviews/2026-11-24-design-review.md`). Window: CVEs published 1 Oct to 24 Nov 2026, excluding rejected records (30,828 in total). Scripts: `scripts/appliance.py`, `scripts/shapes.py`.

These numbers count whether data is present and parseable by simple rules. They say nothing about whether it is correct.

## 1. Edge and appliance vendors

1,206 CVEs matched one of 33 vendor patterns on the CNA vendor field. Each CVE is classified by its version data:

- **clean**: every affected version item is a bounded range or an exact version in a plain numeric format
- **mixed**: some clean items, some vendor-specific strings
- **free text**: vendor-specific strings only
- **all versions**: an unbounded range
- **no version**: no item with status "affected" (in practice, Ivanti listing fixed versions as "unaffected" under an affected default)

| Vendor | CVEs | NVD CPE | Clean | Mixed | Free text | All versions | No version | CNA CPE |
|---|---|---|---|---|---|---|---|---|
| HPE / Aruba | 228 | 0.0% | 80.3% | 0.0% | 19.7% | 0.0% | 0.0% | 0.0% |
| Juniper | 171 | 1.2% | 97.7% | 2.3% | 0.0% | 0.0% | 0.0% | 0.0% |
| Fortinet | 112 | 0.9% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 100.0% |
| Cisco | 86 | 3.5% | 64.0% | 24.4% | 11.6% | 0.0% | 0.0% | 0.0% |
| TOTOLINK | 56 | 0.0% | 46.4% | 0.0% | 53.6% | 0.0% | 0.0% | 46.4% |
| Arista | 51 | 2.0% | 98.0% | 0.0% | 0.0% | 2.0% | 0.0% | 0.0% |
| WatchGuard | 41 | 2.4% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| ASUS | 37 | 0.0% | 10.8% | 2.7% | 86.5% | 0.0% | 0.0% | 0.0% |
| pfSense / OPNsense | 37 | 37.8% | 67.6% | 0.0% | 32.4% | 0.0% | 0.0% | 0.0% |
| QNAP | 37 | 24.3% | 97.3% | 0.0% | 2.7% | 0.0% | 0.0% | 0.0% |
| TP-Link | 35 | 0.0% | 8.6% | 2.9% | 82.9% | 5.7% | 0.0% | 0.0% |
| Citrix / NetScaler | 35 | 2.9% | 2.9% | 85.7% | 11.4% | 0.0% | 0.0% | 0.0% |
| F5 | 34 | 32.4% | 76.5% | 0.0% | 0.0% | 23.5% | 0.0% | 0.0% |
| Synology | 29 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| D-Link | 25 | 0.0% | 84.0% | 0.0% | 12.0% | 4.0% | 0.0% | 100.0% |
| Linksys | 23 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 87.0% |
| Ivanti | 22 | 13.6% | 4.5% | 0.0% | 0.0% | 0.0% | 95.5% | 0.0% |
| Palo Alto | 21 | 4.8% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 76.2% |
| Ubiquiti | 20 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| VMware / Broadcom | 20 | 5.0% | 70.0% | 10.0% | 20.0% | 0.0% | 0.0% | 55.0% |
| DrayTek | 19 | 0.0% | 52.6% | 0.0% | 47.4% | 0.0% | 0.0% | 100.0% |
| SonicWall | 15 | 6.7% | 0.0% | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% |
| Moxa | 12 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| Tenda | 10 | 0.0% | 90.0% | 10.0% | 0.0% | 0.0% | 0.0% | 90.0% |
| Netgear | 8 | 0.0% | 87.5% | 0.0% | 12.5% | 0.0% | 0.0% | 0.0% |
| Zyxel | 6 | 0.0% | 0.0% | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% |
| MikroTik | 4 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 25.0% |
| Check Point | 4 | 25.0% | 0.0% | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% |
| Teltonika | 3 | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| Barracuda | 2 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| Sophos, Dahua, Extreme | 1 each | 0.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| **Total** | **1,206** | **4.3%** | **75.3%** | **5.0%** | **17.0%** | **1.0%** | **1.7%** | **19.8%** |

Notes:

- Every one of the 1,206 records had a CNA vendor and product; none had to be matched by description text.
- All 15 KEV-listed CVEs in the set had NVD CPE. NIST still enriches those, but only after exploitation is known.
- "Clean" here was judged by a rough classifier written before the matcher existed. The matcher later normalised 100% of the seven pilot vendors' records, including SonicWall's "free text".
- The vendor patterns were broad. "HPE / Aruba" includes non-Aruba HPE products, "ASUS" includes motherboards and desktop software, "VMware / Broadcom" includes Symantec products.

### Vendor-specific string shapes

Digits replaced by 9. Count is the number of version items with that shape.

| Vendor | Shapes | Most common |
|---|---|---|
| Cisco | 16 | `X9.9.9` (858), `9SU9` (330), `9SU9a` (72) |
| ASUS | 18 | `9.9.9.9.9 series` (38), `through 9` (13) |
| Citrix / NetScaler | 8 | `9.9-9.9 FIPS` (30), `9.9-9.9 FIPs and NDcPP` (28) |
| TP-Link | 11 | `9.9.9 Build 9 Rel.9` (24) |
| HPE | 28 | `T9L9 and earlier` (9) |
| TOTOLINK | 1 | `TOTOLINK-X9R-Gh-V9.9.9-B9.9` (30) |
| SonicWall | 3 | `9.9.9-9 and older versions` (14), `9.9.9-9 (platform-hotfix) and older versions` (8) |
| Check Point | 3 | `R9.9 with Jumbo Hotfix Take 9 or below` (11) |
| Zyxel | 14 | `<= 9.9(ABVY.9.9)C9` (3) |
| DrayTek | 1 | `9.9.9.9 Revision 9` (9) |

### Catalog size

The 33 vendors used 396 distinct product names in the window. The seven pilot vendors, including July, used 108.

## 2. Open-source operating systems

Same window, 30,828 CVEs.

| OS | CVEs naming it | Finding |
|---|---|---|
| Linux kernel | 1,632 (5.3% of all CVEs) | Versions are upstream commits and kernel releases; they do not map to a distribution's patched kernel |
| Red Hat (any product) | 414 | Filed per Red Hat product; mostly OpenShift and RHEL |
| Canonical / Ubuntu | 8 | Distribution applicability is not in CVE records |
| Debian | 5 | Same |
| SUSE | 16 | Mostly Rancher |
| FreeBSD | 14 | 78.6% had NVD CPE; version strings are vendor-specific |
| pfSense | 20 | 90% clean ranges; filed as "pfSense CE" and "pfSense Plus" |
| OPNsense | 18 | 39% clean; filed under a product called "core" |
| OpenWrt | 10 | Filed per component (odhcpd, uhttpd), not per OS version |
| Proxmox, VyOS, Home Assistant | 0 | Nothing to test |
| TrueNAS | 1 | Nothing to test |

Conclusion: general-purpose distributions need distribution trackers or OSV plus a package inventory, which is a different pipeline (D-06). Firewall-style open-source systems with a single version number fit the appliance lane, with the caveat that flaws in bundled components are usually filed against the upstream project.

## 3. Who files the pilot vendors' records

| Vendor | Filers seen |
|---|---|
| Fortinet | psirt@fortinet.com |
| Cisco | psirt@cisco.com, disclosure@vulncheck.com |
| SonicWall | PSIRT@sonicwall.com |
| QNAP | security@qnapsecurity.com.tw |
| WatchGuard | one CNA organisation ID (5d1c2695-…), assumed to be WatchGuard |
| Ubiquiti | support@hackerone.com and one organisation ID |
| pfSense | disclosure@vulncheck.com, zdi-disclosures@trendmicro.com, cve@mitre.org. Netgate does not file its own |

This matters for D-26: pfSense records are never filed by the vendor, and the one false negative found in the accuracy check was a third-party record.
