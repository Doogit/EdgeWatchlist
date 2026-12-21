# Products named in a CVE's description but missing from its data (2026-12-21)

Question: some CVE records name products in their description that have no `affected[]` entry, so those products get no versions and end up `not_listed` or held `unverified`. How big is this gap, and can a second structured source give accurate verdicts for those products?

Method: three agents, working separately. One measured the corpus, one surveyed vendor advisory feeds, and one fresh verifier re-fetched a sample of both. No hosted database queries were run. Sources were accessed 2026-12-20/21.

## 1. Size of the gap

Corpus: the published files (`https://edgewatchlist.com/data/v1/index.json`, seq 473, generated 2026-12-21T07:44Z). They hold 2,687 CVEs: Cisco 1,086, Fortinet 612, QNAP 465, WatchGuard 236, Ubiquiti 135, SonicWall 116, pfSense 37. Descriptions come from the published `texts` file. For the flagged set they were checked against raw cvelistV5 records and matched 84 of 84.

Flagging rule:
- A case-insensitive, word-bounded match of each catalog product name or alias of the same vendor in the description.
- A match nested inside a longer product name is dropped.
- A match followed by a capitalised word that starts a different name is dropped. For example, "Nexus Dashboard Fabric Controller" does not count as "Nexus Dashboard".
- A match is flagged when the matched product has no published entry on that record.

Results:
- **Flagged:** 84 CVEs (3.1%). By vendor: Cisco 31, Fortinet 39, QNAP 6, Ubiquiti 5, pfSense 3, SonicWall 0, WatchGuard 0.
- **Hand labels on all 84 (one rater):** 49 true gaps, 6 alias gaps, 29 false positives.
  - The false positives are incidental mentions: peers, managers, platform context.
  - The verifier disputed 2 to 4 labels. The QNAP "Network & Virtual Switch" cases are a component whose fixes are the existing QTS builds, so they are not gaps.
  - The flagger also missed 5 true gaps: CVE-2017-6736, -6740, -6743, -6744 ("Cisco IOS and IOS XE Software", entries for IOS only) and CVE-2024-20370 (FXOS).
- **Corrected count:** about 50 true gaps, roughly 2% of the corpus. The flag's precision is about 55%, so it finds candidates. It cannot decide a verdict.
- **Where the gap sits:**
  - Fortinet sibling products, about 22 CVEs: FortiAnalyzer-BigData 10, FortiManager Cloud 8, FortiAnalyzer Cloud 4. Their descriptions often state the sibling's version range in words, e.g. CVE-2024-31496: "FortiAnalyzer-BigData 7.4.0 and before 7.2.7".
  - Cisco IOS / IOS XE, about 13. Examples: CVE-2024-20373, CVE-2025-20154, CVE-2025-20191, and the four 2017 records.
  - Cisco ASA / FTD, about 7 (e.g. CVE-2020-3452, CVE-2025-20222).
  - Cisco ISE-PIC, 4.
  - A few single cases.
- **Alias gaps (6 CVEs):** the CNA data does name the product, but as a combined string ("Fortinet FortiOS, FortiProxy", CVE-2018-13379 and others) or a hardware name ("FortiGate", CVE-2019-6693). This is the multi-product mapping problem (#225), not a description problem. It can be fixed accurately from CNA data.
- **Not this gap:** 456 CVEs have no published entry at all. 438 of them name no catalog product, because they concern products outside the catalog (AnyConnect, ClamAV, IP phones, StarOS and similar). This figure was not re-checked beyond the flagged set.

## 2. Vendor structured advisories

| Vendor | Feed | Versions | Index of all documents | Terms |
|---|---|---|---|---|
| Cisco | CSAF 2.0 `https://www.cisco.com/.well-known/csaf/provider-metadata.json`; CVRF 1.2 per advisory | Exact `known_affected` versions only; no ranges; `vendor_fix` has no versions | Yes | No licence; "AS IS" legal note |
| Cisco | openVuln API | First fixed release per OS and version | n/a (query API) | OAuth registration; licence reserves all rights and bars use to "substantially replicate and compete" |
| Fortinet | CSAF 2.1 per advisory (`filestore.fortinet.com/fortiguard/psirt/csaf_<slug>_<fg-ir>.json`) | Real ranges plus fixed versions (e.g. FG-IR-26-280: "FortiWeb >=8.0.2\|<=8.0.5", fix 8.0.6) | No; the RSS feed lists only the latest ~50; no `provider-metadata.json` | TLP CLEAR; no licence; site says "All Rights Reserved" |
| WatchGuard | CSAF 2.1 `psirt.watchguard.com/csaf/WGSA-*.json` | Free-text ranges ("vers >= 12.0, < 12.10.4-b701004") | No; the index and metadata return 403 | TLP CLEAR; no licence |
| QNAP | none (the per-advisory JSON is the CVE record itself) | n/a | n/a | "All Rights Reserved" |
| Ubiquiti | RSS bulletins (20 items) | Prose only | No | n/a |
| Netgate | PGP-signed text advisories | "Affects: ... <= 26.07" header; "Corrected" holds a date | Listing page | n/a |
| SonicWall | nothing found (bot challenge; JavaScript single-page app) | n/a | n/a | n/a |

None of our seven vendors is in the BSI CSAF lister (`wid.cert-bund.de`, 2026-12-21).

Tests on the known gap CVEs:
- **CVE-2024-20373**
  - Cisco's CVRF lists 388 exact affected versions: IOS 221, IOS XE 166.
  - Its CSAF lists 311 for the same advisory, so Cisco's two files disagree.
  - Neither file gives a fixed version. "First fixed" comes only from the Software Checker form or openVuln.
  - Both documents are v1.0 from 2024-04-17 and have never been revised.
  - 10 of the CVE record's 20 SD-WAN versions are missing from the IOS XE list.
- **CVE-2025-20364 and -20365:** one product with no versions. The fixed table is prose keyed by controller train. No usable data.
- **CVE-2024-20385:** APIC and Nexus Dashboard are named only as certificate peers; NDO is the affected product. The description named the other products only as peers, so mapping by product name would have been wrong here.
- **CVE-2024-50387:** QNAP gives only SMB Service versions. "Several QNAP operating system versions" is stock wording. No OS versions exist anywhere.

## 3. Conclusions

1. The gap is small, about 2% of the corpus, and concentrated in a few shapes. Matching product names in descriptions is too noisy to drive verdicts: precision is about 55%, and the wording does not say whether a named product is affected or only a peer.
2. **No vendor feed fills the gap for old CVEs.** Cisco gives affected lists only, inconsistent between its two formats, with no fixed versions. Fortinet has good ranges, but only for new advisories, with no index of older ones. The others have nothing structured.
3. These can be made accurate **without a new data source**:
   - **Alias gaps (6 CVEs):** a multi-product mapping (#225) from the CNA's own data.
   - **Fortinet sibling products (~22 CVEs):** the version range is stated in the CNA's own description. A panel could write it as a catalog row, checked by code to be a verbatim substring of the description. This still widens rule 6, which today allows only `affected[]` to decide a verdict.
4. These need a vendor source, under new terms:
   - **Cisco IOS / IOS XE / ASA / FTD (~20 CVEs):** the CVRF exact lists could turn a device on a listed version from `unverified` to `affected`. A version not on the list can never become clear, because the lists are inconsistent and do not cover every version.
   - First-fixed data needs openVuln, whose licence bars this kind of use.
5. **Some cases can't be made accurate from any public source,** for example CVE-2024-50387 (QNAP gives no OS versions anywhere). Those stay `unverified` with a visible reason (rule 2).
6. **Reading these feeds:** reading the CSAF, CVRF or signed advisory files themselves is reading published data, which D-14 already names as a later cross-check. Pulling versions out of prose notes, HTML pages or the Software Checker form is scraping, which the project bans.

## 4. Decisions this raises (owner-only parts marked)

- **Rule 6 / D-47 (owner):** should a verdict be decided by anything other than CNA `affected[]`?
  - (a) A panel-written range that is checked to appear verbatim in the CNA's own description.
  - (b) A vendor feed's exact affected list, which may give `affected` but never a clear verdict.
- **Legal (owner):** reusing version facts from feeds that have no licence and say "All Rights Reserved" (Cisco, Fortinet, WatchGuard).
- **Third-party contact (owner):** asking the CNAs (Cisco, Fortinet) to add the missing `affected[]` entries. This fixes the source for every consumer.
- **Not owner-only:** the #225 multi-product mapping for the alias gaps, and a panel design for the description-range rows, which would be built only if (a) is approved.

Working files (scripts, flagged list, notes) were kept in the session scratchpad and are not in the repo. The method above is enough to reproduce the counts from the published files and cvelistV5.
