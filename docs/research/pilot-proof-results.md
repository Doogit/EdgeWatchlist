# Pilot proof: results (24 November 2026)

Question: can CVE records alone, with no NVD CPE data, tell a small organisation whether the firmware version it runs is affected?

Short answer: yes for parsing and matching (every record parsed), and mostly yes for accuracy (29 of the 33 records I could check against the vendor's own advisory agreed). Three disagreements and three other findings (sections 3 and 4) turned up, each with a known mitigation.

## Scope

- Vendors: Fortinet, SonicWall, Cisco, Ubiquiti, WatchGuard, QNAP, pfSense (Netgate).
- Data: NVD API 2.0 pages pulled 24 Nov 2026. Design set: CVEs published 1 Oct to 24 Nov 2026. Held-out set: July 2026.
- The NVD API passes through the CNA `affected` block; that this matches cvelistV5 field for field is **verify** (see C7 in `docs/reviews/2026-11-24-design-review.md`).
- Source of truth for matching: the CNA `affected` block in each CVE record. NVD CPE was not used.
- Code: `packages/matcher` (TypeScript). Reproduce offline with `npx tsx scripts/proof.ts stats|watch|sample fixtures/pilot-cves.json <cohort...>`; cohorts are `oct`, `nov` and `jul`.

## 1. Parse rate

| Vendor | CVEs (Oct-Nov) | With NVD CPE | Fully evaluable | Version rules | Products |
|---|---|---|---|---|---|
| Fortinet | 112 | 0.9% | 112 | 781 | 20 |
| Cisco | 86 | 3.5% | 86 | 10,587 | 29 |
| WatchGuard | 41 | 2.4% | 41 | 72 | 6 |
| QNAP | 37 | 24.3% | 37 | 57 | 15 |
| Ubiquiti | 20 | 0.0% | 20 | 23 | 8 |
| pfSense | 19 | 73.7% | 19 | 37 | 4 |
| SonicWall | 15 | 6.7% | 15 | 26 | 4 |
| **Total** | **330** | **8.8%** | **330 (100%)** | **11,583** | |

Held-out July data (72 CVEs, not used to design the parsers): 70 of 72 parsed on the first run. The two misses were one new shape, a WatchGuard build suffix (`11.12.4+541730`), fixed with a one-character change. Expect a steady trickle of new shapes; the design must report them, not hide them.

What needed vendor-specific code:

| Vendor | What is unusual | Handling |
|---|---|---|
| SonicWall | Prose: "7.3.3-7015 and older versions"; one statement per release train; no default status | Prose parser, train scoping, `not_listed` verdict |
| QNAP | "5.8.x" trains, "QTS 5.1.8.2823 build 20240712", OS flavour prefixes | Strip flavour and build date; wildcard becomes a train prefix |
| pfSense | "2.8.1 CE", "-RELEASE" suffixes | Strip edition and release suffix |
| Cisco | Thousands of enumerated exact versions in many formats ("14SU1", "9.3(7a)", "3.3 Patch 2") | No ordering; match by normalised equality |
| Fortinet, Ubiquiti, WatchGuard | Clean ranges | Generic rules only |

## 2. Sample watchlist (Oct-Nov CVEs)

| Product | Installed | CVEs naming product | Affected | Not affected | Not listed |
|---|---|---|---|---|---|
| FortiOS | 7.4.8 | 10 | 7 | 3 | 0 |
| FortiOS | 7.6.8 | 10 | 1 | 9 | 0 |
| FortiManager | 7.4.11 | 46 | 35 | 11 | 0 |
| SonicOS | 7.1.3-7015 | 7 | 7 | 0 | 0 |
| SonicOS | 7.3.4-7020 | 7 | 0 | 0 | 7 |
| SMA1000 | 12.5.0-03100 | 4 | 0 | 0 | 4 |
| Cisco FTD | 7.2.5 | 13 | 13 | 0 | 0 |
| Cisco NX-OS | 9.3(7a) | 13 | 13 | 0 | 0 |
| UniFi Access Application | 4.3.20 | 7 | 7 | 0 | 0 |
| airMAX M | 6.3.26 | 4 | 0 | 4 | 0 |
| Fireware OS | 12.11.2 | 17 | 16 | 1 | 0 |
| Fireware OS | 2026.4 | 17 | 0 | 17 | 0 |
| QNAP Hybrid Backup Sync | 26.4.0.500 | 2 | 2 | 0 | 0 |
| QNAP File Station 5 | 5.5.6.5243 | 3 | 0 | 3 | 0 |
| pfSense CE | 2.8.1 | 17 | 17 | 0 | 0 |
| pfSense Plus | 26.07.1 | 17 | 0 | 17 | 0 |

Product-level matching would alert on every CVE in the third column. For a patched device, version-level matching removes all or nearly all of them.

## 3. Accuracy check against vendor advisories

Sample: 49 CVEs, seven per vendor, seeded random, spread across products (`accuracy-sample.json` in this folder). Each record's parsed rules were compared with the vendor's advisory.

| Vendor | Agree | Disagree or unresolved | Partly checkable | Could not read advisory |
|---|---|---|---|---|
| Fortinet | 6 | 1 | 0 | 0 |
| WatchGuard | 7 | 0 | 0 | 0 |
| pfSense | 5 | 1 | 0 | 1 |
| Cisco | 4 | 1 | 1 | 1 |
| SonicWall | 5 | 0 | 0 | 2 |
| Ubiquiti | 1 | 0 | 0 | 6 |
| QNAP | 1 | 0 | 0 | 6 |
| **Total** | **29** | **3** | **1** | **16** |

Of the 33 I could check, 29 agreed (88%). The 16 unread advisories are a limit of the check, not evidence either way: SonicWall PSIRT, Ubiquiti community and QNAP release-note pages are rendered by JavaScript and returned no text. SonicWall and one Ubiquiti and one QNAP case were confirmed through the vendor's support notice or the vendor wording quoted in the CVE record instead.

### The three disagreements

| CVE | What the record says | What the advisory says | Kind of error |
|---|---|---|---|
| CVE-2026-92182 (pfSense) | Only "2.8.1 CE". Filed by ZDI, not Netgate | pfSense CE <= 2.9.0 and Plus <= 26.07 (pfSense-SA-26_22) | Record too narrow: a false negative for every other version |
| CVE-2026-20011 (Cisco, Snort 3 / UTD) | Lists IOS XE UTD 17.12.8 and 17.15.6 as affected; no Snort 3.11 or 3.12 versions | First fixed: 17.12.8, 17.15.6, 17.18.5; Snort 3.10.1.0 and 3.12.4.0 | Record appears to include fixed releases; needs a human look |
| CVE-2026-23706 (Fortinet) | Narrower ranges than the advisory table (e.g. FortiAnalyzer 7.6.0-7.6.2) | FG-IR-26-178 covers four CVEs in one table (7.6.0-7.6.4, plus 7.2 "all versions") | Not resolvable: the advisory does not split versions per CVE |

### Other things the check showed

- **Model-specific entries.** WatchGuard files two entries for Fireware OS: "Default" (fixed in 12.12.4 and 2026.4) and "T15/T35" (fixed in 12.5.22). The data is right, but without the model a T35 on 12.5.22 is shown as affected. The record's `platforms` field carries the split.
- **"All versions" of an old branch.** Fortinet's advisories say "7.0 all versions"; the record encodes that as 7.0.0 through the newest 7.0 release at the time (7.0.19). Correct today, wrong if a later 7.0 build ships unfixed and the record is not updated. Four of the seven Fortinet samples had this.
- **SonicWall train scoping is confirmed.** SNWLID-2026-0014 states Gen7 "7.3.3-7015 and older" and Gen8 "8.2.2-8015 and older" separately, with fixes 7.3.4-7013 and 8.2.3-8015. SNWLID-2026-0017 does the same for the 12.4 and 12.5 trains. Without scoping, a patched Gen7 firewall falls under the Gen8 statement.
- **Lower bounds.** Netgate advisories give only an upper bound; the CVE records add a lower bound (e.g. ">= 2.7.0"). The record is more specific and could not be verified.
- **One product name, several platforms.** Cisco files Secure Endpoint as one product with Windows, Mac and Linux connector versions mixed (fixes are 8.6.4, 1.27.5 and 1.29.3 respectively).

## 4. What this changes in the design

1. **Four verdicts, not two.** `affected`, `not_affected`, `not_listed` (outside every stated range and the vendor declared no default; SonicWall and Cisco do this) and `unverified`. The feed shows `affected` and `unverified`.
2. **Record the filer.** When the CNA is not the vendor and the record lists only exact versions, treat other versions as `unverified`, not `not_listed`. This would have caught CVE-2026-92182.
3. **Optional model on a watchlist item.** Needed for WatchGuard today; likely for others.
4. **Vendor profiles are small and testable.** Three of seven vendors needed specific code, each under 20 lines. New vendors should arrive with fixtures taken from real records.
5. **Unknown shapes must surface.** Parse failures go to `unverified` and to a maintainer queue, as the held-out run showed they will keep appearing.
6. **Do not plan on scraping advisories.** Three of seven vendors' advisory pages cannot be read without a browser. CVE records are the practical primary source; machine-readable vendor feeds (CSAF, Netgate's plain-text advisories) are a later cross-check for the vendors that publish them.

## 5. Limits of this proof

- Seven vendors chosen partly because they looked tractable; 100% is not a forecast for the next seven.
- The accuracy sample is small, and a third of it could not be checked.
- Advisory text was read through an automated summary of each page, so each "agree" is a comparison of version strings, not a line-by-line audit.
- Product identity was not tested: the watchlist used the vendors' exact product strings. Alias resolution ("ADC" vs "NetScaler ADC") is still the main unbuilt piece.
- No test yet of how fast records change after publication.
