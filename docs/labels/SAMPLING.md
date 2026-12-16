# U2.13a candidate sampling

Drawn 2026-12-04, before any label was written. The sample was drawn without reading or running the matcher, its fixtures or any matcher output.

## Method

- Source: CVE Program `CVEProject/cvelistV5`, release `cve_2026-12-04_1800Z`, asset `2026-12-04_all_CVEs_at_midnight.zip.zip` (nested `cves.zip`). Not fixture files.
- Window: records with `cveMetadata.state` = `PUBLISHED` and `datePublished` on or after 2024-01-01. A record with an older CVE id can be in the window if it was published late.
- Attribution to a catalog vendor: some `containers.cna.affected[]` entry has a `vendor` equal (case-insensitive, trimmed) to the catalog vendor `name`, one of its `vendor_strings`, or an alias `vendor`, AND a `product` that matches a catalog product `name` or alias `product` by case-insensitive substring either way. Strings under 3 characters never match. Only `catalog/vendors/*.json` was read from the repo.
- Draw: per vendor, in vendor slug order, sort the pool ids as strings, shuffle (Fisher-Yates) with mulberry32 seeded 20261204 (one PRNG stream across vendors), keep the first 15 (all if fewer).
- Reproduce: `node docs/labels/sample-candidates.mjs <extracted cves/ dir> <out.json> cve_2026-12-04_1800Z 2026-12-04_all_CVEs_at_midnight.zip.zip`. Two runs gave byte-identical output. The output is `candidates.json`.

Each vendor got the same number of random picks (15). The draw is not weighted by what MSPs run.

The loose product match let in a wrong vendor product once (CVE-2024-45319, SMA 100 against SMA 1000; see `SKIPS.md`). The pool sizes below therefore include some false matches.

## Pool sizes

| Vendor | Pool |
|---|---|
| cisco | 527 |
| fortinet | 428 |
| pfsense | 33 |
| qnap | 200 |
| sonicwall | 77 |
| ubiquiti | 92 |
| watchguard | 175 |

## Candidates (sampled order)

- cisco: CVE-2024-20509, CVE-2026-20341, CVE-2024-20478, CVE-2026-20180, CVE-2026-20006, CVE-2026-76487, CVE-2026-76447, CVE-2026-20024, CVE-2026-76432, CVE-2024-20286, CVE-2026-76485, CVE-2024-20515, CVE-2026-20332, CVE-2025-20340, CVE-2026-20195
- fortinet: CVE-2025-68648, CVE-2024-31491, CVE-2026-26083, CVE-2023-25610, CVE-2024-23671, CVE-2025-47294, CVE-2025-54820, CVE-2026-25815, CVE-2023-37937, CVE-2026-126221, CVE-2026-126250, CVE-2020-29010, CVE-2026-126232, CVE-2024-26015, CVE-2025-43892
- pfsense: CVE-2025-34173, CVE-2026-111224, CVE-2025-53392, CVE-2026-110908, CVE-2025-34174, CVE-2026-111228, CVE-2026-111220, CVE-2026-111216, CVE-2026-97730, CVE-2026-56128, CVE-2025-34172, CVE-2026-92182, CVE-2026-111215, CVE-2026-56126, CVE-2025-34177
- qnap: CVE-2025-53595, CVE-2026-24718, CVE-2026-34006, CVE-2026-26245, CVE-2025-58467, CVE-2025-29896, CVE-2025-29871, CVE-2023-47219, CVE-2025-30263, CVE-2025-30275, CVE-2025-68406, CVE-2025-47210, CVE-2025-44015, CVE-2025-44007, CVE-2025-29877
- sonicwall: CVE-2026-102257, CVE-2024-45319, CVE-2026-109593, CVE-2026-66145, CVE-2024-22397, CVE-2026-0402, CVE-2025-32819, CVE-2026-109594, CVE-2024-12806, CVE-2026-82308, CVE-2025-23006, CVE-2026-4112, CVE-2024-12803, CVE-2024-22394, CVE-2025-40595
- ubiquiti: CVE-2026-21633, CVE-2026-77537, CVE-2026-56842, CVE-2026-116838, CVE-2026-34911, CVE-2024-42025, CVE-2026-77556, CVE-2025-52665, CVE-2026-132802, CVE-2025-24292, CVE-2026-132805, CVE-2026-77533, CVE-2026-77543, CVE-2026-110457, CVE-2026-54404
- watchguard: CVE-2026-78616, CVE-2025-13937, CVE-2026-138722, CVE-2026-142041, CVE-2026-4266, CVE-2025-1071, CVE-2026-126037, CVE-2026-78103, CVE-2025-13936, CVE-2026-13053, CVE-2026-78498, CVE-2026-138719, CVE-2026-142039, CVE-2026-86131, CVE-2026-78010

## U2.13c top-up draw

Drawn 2026-12-16, before any U2.13c label was written, without reading or running the matcher, its fixtures or any matcher output.

- Same source release, window and attribution rule as above, applied to `catalog/vendors/*.json` at commit `c9836ab`. The catalog has gained products and aliases since 2026-12-04, so the pools are larger and the U2.13a draw cannot be replayed with it (it reproduces only with the catalog of that date).
- New seed 20261216. The CVE ids drawn for U2.13a (`candidates.json`) are taken out of each pool before the shuffle. Keep the first 45 per vendor (all if fewer).
- Reproduce: `node docs/labels/sample-candidates.mjs <extracted cves/ dir> <out.json> cve_2026-12-04_1800Z 2026-12-04_all_CVEs_at_midnight.zip.zip 45 20261216 docs/labels/candidates.json`. The output is `candidates-u2-13c.json`.
- Labelling order (D-45 top-up): within each vendor's sampled order, edge products first; then, for cisco and watchguard, records that give a fixed version, so the set gains `not_affected` labels. Target 20 `affected` labels per vendor. A vendor that runs out of usable candidates is noted, not padded.

### What "edge" meant per vendor

Each labeller recorded its reading of "edge products" before labelling. Candidates for other products were deferred, not skipped.

- cisco: IOS XE (including the UTD Snort IPS Engine that runs on IOS XE routers, catalog `cisco-utd-snort-ips-engine-software`), IOS, IOS XR, Secure Firewall ASA, Secure Firewall Threat Defense, Meraki MX.
- fortinet: FortiOS (FortiGate), FortiProxy, FortiWeb, FortiMail, FortiADC. Not edge: FortiSwitch, FortiAP, management, analysis and identity products.
- ubiquiti: UniFi OS console firmware on gateways, firewalls, NAS, NVR and Express. Deferred: UniFi applications, airMAX, LTU, EdgeSwitch and UBB bridges.
- sonicwall: SonicOS and SMA. Deferred: Email Security.
- pfsense, qnap, watchguard: the whole pool is firewall or NAS firmware, so the sampled order applied directly.

Labelling went down each vendor's sampled order until the vendor had at least 20 `affected` labels, counting the U2.13a labels. Some vendors ended above 20:
- one CVE can add two labels at once;
- cisco (22): CVE-2026-20057 was first passed over, then added back in its place after the review, when CVE-2026-20154 was already labelled. The cisco labeller also read every remaining edge candidate, so cisco skips include candidates after its last label;
- fortinet (23): the review round added two labels to fill a shortfall it found;
- pfsense (22): one more CVE was labelled after the 20th label;
- qnap (21): its last CVE added two labels, as in the first point.

A skip is only a candidate with no usable range or no catalog product. A candidate that was read and usable but not labelled, or never read, is not a skip.

## U2.13a labelling rule (2026-12-04)

- Labellers walk each vendor's candidates in the order above.
- Label a record only if its vendor advisory is reachable and states an affected version range.
- Record every skipped candidate with its reason.
- Target 5 records per vendor and 30 to 40 records total.
- A vendor with too few usable candidates is noted, not padded (pfsense is the likeliest, since Netgate does not file its own records).
