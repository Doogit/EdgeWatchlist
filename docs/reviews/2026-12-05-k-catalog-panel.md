# K-CATALOG consensus panel record (U2.4)

Date: 2026-12-05. Run id: `wf_caafde68-7b6`. Source: `docs/research/2026-12-04-catalog-review-packet.md`. Result: 62 items passed (37 in the first run, 25 more from a second verifier on the same day), 18 items for the owner.

## 1. Method

The owner asked for a consensus panel on 2026-12-05 (dated line in `docs/DECISIONS.md`). Three blind reviewers each read the packet's short list: Part 1A patterns, kind and hint; Part 2 platforms; Part 3 own filers; and the endpoint-app scope question. The reviewers were a vendor-format expert, a matcher-safety reviewer and a data tester. The data tester ran each regex over `pilot-cves.json` and the priority corpus.

An item passed only if all three gave the same decision and the same value, and a fresh adversarial verifier confirmed it. Everything else goes to the owner. Items where the reviewers agreed in substance but wrote the value differently (for example "(empty on purpose)" and "empty") did not reach the verifier. For those 25 items, the values were then normalised (for example, every own-filer value written as a JSON array) and given to one more fresh verifier (opus), who did not read this record. It confirmed all 25 and refuted none. They are in section 2, Part 4.

Limit that still holds: the full-corpus re-test after the backfill (CP-5) runs before any pattern lands in `catalog/` (packet decision 3). Nothing in `catalog/` changes in this commit. Pattern results here are fixture and corpus results only.

## 2. Passed (62)

### Part 1A: kind and version_pattern (19)

| Id | Value | Evidence |
|---|---|---|
| `1A:fortios:kind` | os | FortiOS is the firmware image on FortiGate; three-part releases such as 7.4.14. |
| `1A:fortiproxy:kind` | os | Full firmware image on FortiProxy; same numbering as FortiOS. |
| `1A:fortimanager:kind` | os | Whole-image upgrade with FortiOS-style numbering (CVE-2025-61625). |
| `1A:fortianalyzer:kind` | os | Same image-based firmware as FortiManager. |
| `1A:cisco-secure-firewall-adaptive-security-appliance-asa-software:kind` | os | ASA software is the appliance OS image. |
| `1A:cisco-secure-firewall-adaptive-security-appliance-asa-software:version_pattern` | `^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$` | Passes all 142 fixture strings. The on-device form `9.16(4)19` fails the pattern and becomes unverified, where without it the matcher says not_listed. |
| `1A:cisco-secure-firewall-threat-defense-ftd-software:kind` | os | FTD is a full system image. |
| `1A:cisco-secure-firewall-threat-defense-ftd-software:version_pattern` | `^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$` | Passes all 67 fixture strings, including 4-part 6.4.0.18. |
| `1A:cisco-secure-firewall-management-center-fmc:version_pattern` | `^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?$` | Passes all 68 fixture strings; same numbering as FTD. |
| `1A:cisco-meraki-mx-firmware:kind` | firmware | CNA product name is "Cisco Meraki MX Firmware". |
| `1A:cisco-meraki-mr-wireless-access-points-software:kind` | firmware | Access-point firmware; matches MX. |
| `1A:pfsense-ce:kind` | os | FreeBSD-based firewall OS. |
| `1A:pfsense-plus:kind` | os | Same family as CE. |
| `1A:fireware-os:kind` | os | WatchGuard advisories say "Fireware OS". |
| `1A:sonicos:kind` | os | Firewall OS. |
| `1A:unifi-network-application:kind` | application | Controller application. |
| `1A:dream-machines:version_pattern` | `^\d{1,2}\.\d{1,2}\.\d{1,3}$` | One record only (CVE-2026-54401, lessThan 5.1.19). Thin: no Ubiquiti page was read. |
| `1A:dream-routers:version_pattern` | `^\d{1,2}\.\d{1,2}\.\d{1,3}$` | Same single record. |
| `1A:cloud-gateways:version_pattern` | `^\d{1,2}\.\d{1,2}\.\d{1,3}$` | Same single record. |

### Part 2: platforms (17)

All "keep none" unless stated. Evidence: no `platforms` field in the fixture records for the product.

| Id | Value | Evidence |
|---|---|---|
| `2:fortios:platforms` | keep none | 17 records, no platforms field. |
| `2:fortiproxy:platforms` | keep none | 7 records. |
| `2:fortimanager:platforms` | keep none | 46 records. |
| `2:fortianalyzer:platforms` | keep none | 38 records. |
| `2:cisco-secure-firewall-adaptive-security-appliance-asa-software:platforms` | keep none | CVE-2026-76418 has none; Cisco lists exact versions. |
| `2:cisco-secure-firewall-threat-defense-ftd-software:platforms` | keep none | 13 records. |
| `2:cisco-secure-firewall-management-center-fmc:platforms` | keep none | CVE-2026-20316 has none. |
| `2:cisco-meraki-mx-firmware:platforms` | keep none | CVE-2026-76463 has none. |
| `2:cisco-meraki-mr-wireless-access-points-software:platforms` | keep none | CVE-2026-76463 has none. |
| `2:pfsense-ce:platforms` | keep none | 17 records; edition is a qualifier in the profile. |
| `2:pfsense-plus:platforms` | keep none | CVE-2026-111214 has none. |
| `2:sonicos:platforms` | Gen5, Gen6, Gen7, Gen8 | Already decided 2026-12-05. CVE-2024-40766 names Gen5 to Gen7; Gen8 from CVE-2026-107154. |
| `2:unifi-network-application:platforms` | keep none | 5 records. |
| `2:unifi-os-server:platforms` | keep none | CVE-2026-54401 has none. |
| `2:dream-machines:platforms` | keep none | None; the per-family product split carries the model line. |
| `2:dream-routers:platforms` | keep none | Same. |
| `2:cloud-gateways:platforms` | keep none | Same. |

(17 rows listed; the 18th passed item is in Part 3 below.)

### Part 3: own filers (1)

| Id | Value | Evidence |
|---|---|---|
| `3:netgate:own_filer_org_ids` | keep none | No Netgate-assigned record in the corpus; Netgate records come only from VulnCheck, zdi and mitre. |

### Part 4: passed by the second verifier (25)

These are the items where all three reviewers agreed in substance and only the wording differed. The verifier used the priority corpus (`docs/research/data/priority-corpus-2026-12-02`, 402 records), because `pilot-cves.json` holds no assigner org ids.

| Id | Value | Evidence |
|---|---|---|
| `1A:cisco-meraki-mx-firmware:version_pattern` | keep none | All 7 MX entries (CVE-2026-76463, 76464, 76467 to 76470, 76472) mix bare `16.2` to `19.1` with `MX 18.211.2`, all `exact`, `defaultStatus: unknown`. A user on `18.211.2` gets not_listed against `MX 18.211.2`. With no pattern, every version is unverified. **Revisit condition (corrected by the verifier):** a "MX " prefix step is not enough. The bare two-part strings look like train labels, but the matcher reads them as exact versions, so a user on `18.211.4` would still get not_listed. The matcher needs train handling for them, or must make them unverified, before a pattern lands. |
| `1A:cisco-meraki-mr-wireless-access-points-software:version_pattern` | keep none | The MR strings in the same records are all prefixed (`MR 33.1.2`, `MR 30.6`; 6 strings, none bare), so "the records mix forms" is not true for MR. The risk is still real: a user typing `33.1.2` gets not_listed against `MR 33.1.2`. |
| `1A:sonicos:version_pattern` | keep none; test the candidate `^\d{1,2}\.\d{1,2}\.\d{1,2}(\.\d{1,3})?(-\d{1,5}[a-z]{0,3})?$` after CP-5 | The corpus has only 2 strings, both prose (`7.3.3-7015 and older versions`). The candidate rejects `SonicOS `-prefixed and multi-hyphen Gen6 builds, which is the safe side. Retest on real build strings, including the Gen5 and Gen6 forms in CVE-2024-40766. |
| `1A:unifi-network-application:version_pattern` | keep none; revisit after CP-5 | One distinct string (range to `10.4.57`, CVE-2026-54405). Too few for a pattern. |
| `1A:unifi-os-server:version_pattern` | keep none; revisit after CP-5 | One distinct string (range to `5.1.19`, CVE-2026-54401). |
| `3:cisco:own_filer_org_ids` | `["d1c1063e-7a18-46af-9102-31f8928bc633"]` | 101 records, every entry `Cisco`. VulnCheck (`83251b91-4cc7-4094-a5c7-464a1b83ea10`) is not an own filer: it files 1 Cisco record (CVE-2026-101886) and 34 Netgate entries. |
| `3:fortinet:own_filer_org_ids` | `["6abe59d8-c742-4dff-8ce8-9b0ca1073da8"]` | 124 records, 260 entries, all `Fortinet`. No other assigner files Fortinet. |
| `3:sonicwall:own_filer_org_ids` | `["44b2ff79-1416-4492-88bb-ed0da00c7315"]` | 17 records, all `SonicWall`. |
| `3:qnap:own_filer_org_ids` | `["2fd009eb-170a-4625-932b-17a53af1051f"]` | 37 records, all `QNAP Systems Inc.` |
| `3:watchguard:own_filer_org_ids` | `["5d1c2695-1a31-4499-88ae-e847036fd7e3"]` | 58 records, 103 entries, all `WatchGuard`. Confirms the catalog's "assumed" value. |
| `3:ubiquiti:own_filer_org_ids` | `["fe490ce8-0395-4072-90d8-2707e1bdf984"]` | 20 records, all `Ubiquiti Inc`. HackerOne (`36234546-b8fa-4601-9d6f-f4e334aa8ea1`, 25 Ubiquiti records) is a shared CNA and not an own filer. Leaving it out gives more unverified, never a wrong not_affected (D-26). |
| `1A:fireware-os:version_hint` | For example 12.11.9 or 2026.2.1 | Both examples pass the packet pattern and the stricter three-part variant in section 3a, so this holds whichever way the pattern is decided. |
| `1A:fortiproxy:version_hint` | empty on purpose | No source page was read. A hint has no effect on a verdict. |
| `1A:fortimanager:version_hint` | empty on purpose | Same. |
| `1A:fortianalyzer:version_hint` | empty on purpose | Same. |
| `1A:cisco-secure-firewall-threat-defense-ftd-software:version_hint` | empty on purpose | Same. |
| `1A:cisco-secure-firewall-management-center-fmc:version_hint` | empty on purpose | Same. |
| `1A:cisco-meraki-mx-firmware:version_hint` | empty on purpose | Same; with no pattern, a hint would show a form whose handling is undecided. |
| `1A:cisco-meraki-mr-wireless-access-points-software:version_hint` | empty on purpose | Same. |
| `1A:sonicos:version_hint` | empty on purpose | Same; the advisory fetch returned only a title. |
| `1A:unifi-network-application:version_hint` | empty on purpose | The Ubiquiti releases page returned a placeholder only. |
| `1A:unifi-os-server:version_hint` | empty on purpose | Same. |
| `1A:dream-machines:version_hint` | empty on purpose | Same. |
| `1A:dream-routers:version_hint` | empty on purpose | Same. |
| `1A:cloud-gateways:version_hint` | empty on purpose | Same. |

"Keep none" and empty hints are interim states only. ROADMAP Phase 2 exit needs a pattern and a reviewed hint for every product.

Totals: Part 1A 19 + Part 2 17 + Part 3 1 + Part 4 25 = 62.

## 3. For the owner (18)

Order: Part 1A version_pattern (these gate U2.8), then platforms, scope, then kind and hint. "Answers" are vendor-format / matcher-safety / data-tester, in that order. These are real splits: the reviewers disagree on the decision itself, or one reviewer raised an objection the others did not answer.

### 3a. Part 1A version_pattern (7)

| Id | Answers | What they disagree on | Recommendation |
|---|---|---|---|
| `1A:fortios:version_pattern` | change to `^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$` / accept `^\d{1,2}\.\d{1,2}\.\d{1,2}$` / accept same | Whether to allow a leading v (the GUI shows `v7.4.2`). The matcher strips the v, so both forms give the same verdict; the strict pattern only makes `v7.4.2` unverified. Corpus note: 3 wildcard bounds (`7.2.*`) in re-filed CVE-2026-59839 fail, but they are CVE bounds, not typed strings. | Majority, not consensus: accept the strict pattern. The v? change gains convenience, not safety. |
| `1A:fortiproxy:version_pattern` | change (v?) / accept strict / accept strict | Same as FortiOS. 14 of 14 fixture strings pass. | Majority, not consensus: accept strict. |
| `1A:fortimanager:version_pattern` | change (v?) / accept strict / accept strict | Same. 25 of 25 pass. | Majority, not consensus: accept strict. |
| `1A:fortianalyzer:version_pattern` | change (v?) / accept strict / accept strict | Same. 23 of 23 pass. | Majority, not consensus: accept strict. |
| `1A:pfsense-ce:version_pattern` | change to `^2\.\d{1,2}\.\d{1,2}([.-]p\d{1,2})?(-RELEASE(-p\d{1,2})?)?$` / accept `^2\.\d\.\d(\.\d)?(\.p\d)?$` / accept same | Whether to accept Netgate's `2.4.5-p1` form and the device form `2.7.2-RELEASE`. Under the original, those become unverified (safe). Vendor-format also notes the profile reads `2.4.5-RELEASE-p1` as 2.4.5, which errs toward affected; flag to U2.8. | Majority, not consensus: accept the original. The rejected forms show as unverified, which is the safe side. |
| `1A:pfsense-plus:version_pattern` | change: also accept `-RELEASE` suffix / accept `^\d{2}\.\d{2}(\.\d)?(-p\d)?$` / accept same | Whether to allow `-RELEASE`. Thin test: 1 distinct fixture string. | Majority, not consensus: accept the original. |
| `1A:fireware-os:version_pattern` | accept `^(\d{4}\.\d{1,2}(\.\d{1,2})?\|\d{1,2}\.\d{1,2}(\.\d{1,2})?(\+\d+)?)$` / change: require three parts for the classic line / accept the first form | Matcher-safety probe on CVE-2026-13084: user `11.10` gives not_affected while `11.10.4` gives affected, because the D-22 precision guard is not built. The other two reviewers did not address that. | None. The objection is backed by a probe and is not answered. Either require three parts, or build the precision guard before patterns go live. |

### 3b. Part 2 platforms (1)

| Id | Answers | What they disagree on | Recommendation |
|---|---|---|---|
| `2:fireware-os:platforms` | change to `Default, EUCC, FIPS, T15/T35` / change to `Default, EUCC, FIPS, T15, T35` / change to `Default, EUCC, FIPS, T15/T35` | All three add `FIPS` (CVE-2025-9242 has a separate FIPS entry with its own bound). They disagree on `T15/T35` versus split `T15`, `T35`. Matcher-safety probe: the matcher splits the record value on `/` but compares the user's value whole, so a user who picks `T15/T35` falls back to Default and gets not_affected on CVE-2026-13722, where `T35` gives affected. | None. The probe is not answered by the other two. Needs the owner or a matcher check. All agree on adding FIPS. |

### 3c. Endpoint-app scope (1)

| Id | Answers | What they disagree on | Recommendation |
|---|---|---|---|
| `scope:endpoint-apps` | reject (take out of scope, no patterns; consider also Mobile VPN with SSL Client and Endpoint Security) / reject (out of scope, but keep as out-of-scope aliases so a CSV row shows "not covered") / change (out of scope, map to out-of-scope aliases with a reason) | All three take FortiClient (Mac, Windows, WindowsPAM), Cisco Secure Client, Jabber for Android and WatchGuard Agent out of scope. They differ on whether to keep out-of-scope aliases (two say yes, so rows are never dropped silently) and on adjacent products. Not covered by the ruling: Mobile VPN with SSL Client (2 records), WatchGuard Endpoint Security (2), Cisco Secure Endpoint (17), WiFiman Desktop (3), FortiClientEMS (2, a server product). | Majority, not consensus: out of scope with out-of-scope aliases (D-13). The adjacent products still need the owner's ruling. |

### 3d. Part 1A kind (5)

| Id | Answers | What they disagree on | Recommendation |
|---|---|---|---|
| `1A:cisco-secure-firewall-management-center-fmc:kind` | change to os / accept application / accept application | FMC uses FTD's numbering and is upgraded as a whole image, like FortiManager (os). `kind` is classification only; the matcher does not read it. | None; low stakes. For consistency with FortiManager, os; the packet value is application. |
| `1A:unifi-os-server:kind` | change to application / accept os / accept os | The software is installed on the user's own host, but the product name says OS. Classification only. | None; low stakes. |
| `1A:dream-machines:kind` | change to firmware / accept hardware / change to firmware | The version users type is the UniFi OS release (5.1.19), not a hardware revision. | Majority, not consensus: firmware. The dissent says only that kind is not used by the matcher. |
| `1A:dream-routers:kind` | change to firmware / accept hardware / change to firmware | Same. | Majority, not consensus: firmware. |
| `1A:cloud-gateways:kind` | change to firmware / accept hardware / change to firmware | Same. | Majority, not consensus: firmware. |

### 3e. Part 1A version_hint (4)

| Id | Answers | What they disagree on | Recommendation |
|---|---|---|---|
| `1A:fortios:version_hint` | change: keep the example 7.4.14, add "a leading v is fine" only if the v? pattern is taken / accept `Three-part release number, for example 7.4.14` / accept same | Only the v note, which depends on the pattern item above. | Majority, not consensus: accept without the v note (follows the strict pattern). |
| `1A:cisco-secure-firewall-adaptive-security-appliance-asa-software:version_hint` | change: "Dotted form, for example 9.16.4.19. If the device shows 9.16(4)19, type 9.16.4.19 and keep the build number." / accept empty / accept empty | The device shows `9.16(4)19` but CNA records use the dotted form, so a hint would cut unverified rows. The other two say it needs a source page first. All three agree the dotted hint would help. | None. Only the source-page requirement is in dispute. |
| `1A:pfsense-ce:version_hint` | change: `2.x.y` with optional patch, for example 2.8.1 or 2.4.5-p1; `-RELEASE` also accepted / accept `2.x.y` with `.pN`, for example 2.8.1 or 2.4.5.p1 (nit: the .p1 example always gives unverified) / change: `2.x.y`, for example 2.8.1; a patch level such as 2.4.5-p1 shows as unverified | The packet's example `2.4.5.p1` always evaluates to unverified; Netgate's own form is `-p1`. | Majority, not consensus: `2.x.y`, for example `2.8.1`; a patch level such as `2.4.5-p1` shows as unverified. The data tester's wording is the one the matcher run supports. |
| `1A:pfsense-plus:version_hint` | accept `YY.MM` with optional patch, for example 25.11.1 or 21.02-p1 / accept same (nit: -p1 example) / change: `YY.MM`, for example 25.11.1; a `-pN` patch level shows as unverified | `21.02-p1` gives unverified on all 17 Plus records. | Majority, not consensus: the data tester's wording. The matcher-safety nit points the same way. |
Totals for section 3: 7 + 1 + 1 + 5 + 4 = 18.

## 4. Next

These U2.4 field PRs can be prepared now from the passed items. All of them still wait on U2.3 merging, and the version_pattern values also wait on the post-backfill re-test (CP-5), so nothing is written to `catalog/` yet.

- Part 1A `kind` PR: the 13 passed kinds (FortiOS, FortiProxy, FortiManager, FortiAnalyzer, ASA, FTD, both Meraki, both pfSense, Fireware OS, SonicOS, UniFi Network Application).
- Part 1A `version_pattern` PR: ASA, FTD and FMC (Cisco numbering), and the three UniFi gateway products (thin evidence, one record).
- Part 2 `platforms` PR: 16 rows stay "keep none"; SonicOS gets Gen5 to Gen8. Fireware OS waits on the owner (3b).
- Part 3 `own_filer_org_ids` PR: all seven vendors (Netgate keep none; the six arrays in Part 4). The value is a JSON array of UUID strings; the database column is `uuid[]` (`0001_init.sql:26`). The field cannot land through the catalog yet: `scripts/check-catalog.ts:104` rejects it as an unknown vendor key, and `0003_seed_catalog.sql` does not write it. The PR must extend both.
- Part 1A `version_hint` PR: the Fireware OS hint and the 13 empty-on-purpose hints.

Matcher notes for U2.8 from the panel: Meraki needs a prefix step ("MX ", "MR ") with a normalizer_version bump, **and** train handling (or unverified) for the bare two-part MX strings such as `18.2`, which the matcher now reads as exact versions; Meraki MV likely has the same mix. Also: the D-22 precision guard (not built); `selectByPlatform` compares the user's platform whole against the split record value; the pfSense profile reads `-RELEASE-p1` as the base release.

Found by the second verifier, outside these items: `packages/matcher/src/parse.ts:37` compares the catalog's `own_filers` with `assignerShortName`, but the catalog holds emails (`psirt@cisco.com`) and, for WatchGuard, an org id, so it never matches. Whoever lands the org ids should decide whether `own_filers` becomes the short names (`cisco`, `fortinet`, `sonicwall`, `qnap`, `WatchGuard`, `Ubiquiti`). This is a Lane A (matcher) item.
