# Priority table re-check (independent recomputation and three extra analyses)

Numbers only. No threshold is recommended here.

## 1. What was re-computed and how independence was kept

- Same downloaded inputs as the first run: the EPSS bulk file, the CISA KEV JSON and 402 CVE JSON 5 records (cache directory `priority-measure`). Nothing was re-downloaded.
- Separate code. The checker is a new dependency-free Node script written from the written specification only. It was written and run twice (identical output) before `docs/research/scripts/priority_table_measure.mjs` or `2026-12-02-priority-table-measurements.md` was opened.
- The checker script was written in the session scratchpad and copied into the repo afterwards as `docs/research/scripts/priority_table_recheck.mjs`. Run: `node docs/research/scripts/priority_table_recheck.mjs <cache dir> packages/matcher/fixtures/pilot-cves.json`. The cache directory is the one `priority_table_measure.mjs` fills. Exit status 0 on both runs. Both runs gave byte-identical output.
- Choices the specification left open, made by the checker:
  - Within a container, the first metric of the order v3.1, v3.0, v4.0, v2.0 is used.
  - "More severe of CNA and ADP" takes the higher score. A tie goes to CNA. Attack vector and privileges come from the chosen vector. (No record has both, so this never mattered.)
  - CVSS v2 has no privileges field, so it never matches "privileges none". No v2 vector was used in this corpus.
  - Only the container named `CISA-ADP` is used for ADP CVSS and SSVC.
  - Vendor is `affected[0].vendor` from the fixture.
- One early difference in reading the spec: the first run of the checker kept "Exploitation = active" when removing row 1 for the KEV recall test. The spec says row 1 is removed from each table, and in the proposed table row 1 includes Exploitation = active. The checker was corrected to remove both. After that, all figures match.
- Sanity checks: all four level-count rows total 402. All four movement matrices total 402. 402 of 402 records have EPSS. 402 of 402 have CVSS (385 CNA only, 17 ADP only, 0 both). 402 of 402 have all three SSVC fields.

## 2. Comparison with the first run

| # | Headline number | Re-check | First run | Result |
|---|---|---|---|---|
| 1 | Corpus size | 402 | 402 | match |
| 2 | Records with all three SSVC fields | 402 | 402 | match |
| 3 | KEV CVEs in corpus | 8 | 8 | match |
| 4 | Internet yes: current act / schedule / track | 83 / 225 / 94 | 83 / 225 / 94 | match |
| 5 | Internet yes: proposed act / schedule / track | 53 / 115 / 234 | 53 / 115 / 234 | match |
| 6 | Internet no, crit high: current | 81 / 227 / 94 | 81 / 227 / 94 | match |
| 7 | Internet no, crit not high: current | 8 / 300 / 94 | 8 / 300 / 94 (matrix row totals) | match |
| 8 | Internet no: proposed | 8 / 160 / 234 | 8 / 160 / 234 | match |
| 9 | Matrix, internet yes (both criticalities) | 49 17 17 / 3 73 149 / 1 25 68 | same | match |
| 10 | Matrix, internet no, crit high | 8 56 17 / 0 78 149 / 0 26 68 | same | match |
| 11 | Matrix, internet no, crit not high | 8 0 0 / 0 134 166 / 0 26 68 | same | match |
| 12 | Schedule to track, four settings | 149 / 149 / 149 / 166 | 149 / 149 / 149 / 166 | match |
| 13 | KEV or Exploitation = active moves down | none in all four settings | none | match |
| 14 | KEV recall, current, internet yes: act / at least schedule | 6 of 8 / 8 of 8 | 6 / 8 | match |
| 15 | KEV recall, proposed, internet yes | 6 of 8 / 8 of 8 | 6 / 8 | match |
| 16 | KEV recall, current, internet no | 0 of 8 / 8 of 8 | 0 / 8 | match |
| 17 | KEV recall, proposed, internet no | 0 of 8 / 8 of 8 | 0 / 8 | match |
| 18 | EPSS >= 0.01 | 51 | 51 | match |
| 19 | EPSS >= 0.04 | 19 | 19 | match |
| 20 | EPSS >= 0.10 | 6 | 6 | match |
| 21 | EPSS >= 0.36 | 3 | 3 | match |
| 22 | EPSS >= 0.50 | 2 | 2 | match |
| 23 | EPSS median | 0.0043 | 0.00430 | match |
| 24 | CVSS in both CNA and ADP | 0 | 0 | match |
| 25 | Of those, scores differ | 0 | 0 | match |
| 26 | CNA only / ADP only / neither | 385 / 17 / 0 | 385 / 17 / 0 | match |

26 headline figures compared. 26 match. No mismatches remain, so no side needs to be called wrong. The one early difference (section 1, KEV recall) was a reading of the spec in the checker and is fixed.

The "149" figure only holds when internet-facing is yes, or criticality is high. With internet no and criticality not high it is 166. The extra 17 are CVEs with CVSS 9.0 or more. The current table makes those act in the other three settings (rows 2 and 3), so they are not a schedule-to-track move there.

Extra checks the first run did not state: the 8 KEV CVEs are the same 8 with Exploitation = active (no active-only CVE outside KEV). KEV CVEs by EPSS were not re-tabulated.

## 3. Analysis A: no SSVC at all

The proposed table with every SSVC value removed. Under (i) a missing value never matches a row (as specified). Under (ii) a record with any SSVC field missing gets the higher of its proposed level and its current-table level. With all SSVC removed, (ii) applies to every record.

Counts are act / schedule / track.

| Setting | Current | Proposed with SSVC | (i) missing never matches | (ii) floor |
|---|---|---|---|---|
| internet yes, crit high | 83 / 225 / 94 | 53 / 115 / 234 | 10 / 64 / 328 | 83 / 227 / 92 |
| internet yes, crit not high | 83 / 225 / 94 | 53 / 115 / 234 | 10 / 64 / 328 | 83 / 227 / 92 |
| internet no, crit high | 81 / 227 / 94 | 8 / 160 / 234 | 8 / 66 / 328 | 81 / 229 / 92 |
| internet no, crit not high | 8 / 300 / 94 | 8 / 160 / 234 | 8 / 66 / 328 | 8 / 302 / 92 |

CVEs sitting lower under (i) than under the current table:

| Setting | Lower under (i) | Lower under (ii) |
|---|---|---|
| internet yes, crit high | 291 | 0 |
| internet yes, crit not high | 291 | 0 |
| internet no, crit high | 291 | 0 |
| internet no, crit not high | 236 | 0 |

Movement under (i), internet no, crit not high:

| Current \ no-SSVC proposed | act | schedule | track |
|---|---|---|---|
| act | 8 | 0 | 0 |
| schedule | 0 | 64 | 236 |
| track | 0 | 2 | 92 |

Notes:

- The 8 KEV CVEs stay at act in the no-SSVC case, because row 1 uses the KEV flag.
- With internet yes, act falls from 83 (current) to 10 under (i). Rows 2 and 3 need SSVC or EPSS 0.10 or more.
- The floor can only raise levels. Its extra schedule items come from "track" CVEs (current track is 94, floor gives 92 track, so 2 rose to schedule).

## 4. Analysis B: internet yes versus no, proposed table

| Measure | Count |
|---|---|
| CVEs that change level between internet yes and no | 45 |
| Change schedule to act via row 2 (Automatable = yes and Technical Impact = total) | 43 |
| Change schedule to act via row 3 (EPSS >= 0.10) | 2 |
| Any other change | 0 |

So treating an untagged device as internet-facing raises 45 of 402 CVEs from schedule to act (11.2%). Act goes from 8 to 53. Nothing goes down.

## 5. Analysis C: CVEs that move from schedule to track

Set used: internet no, criticality not high. It has 166 CVEs. All 166 were row 4 (schedule) in the current table. The subset that moves in all four settings is the 149 with CVSS below 9.0. The other 17 have CVSS 9.0 or more and only drop in this one setting.

By vendor (166):

| Vendor | Count |
|---|---|
| Fortinet | 62 |
| WatchGuard | 30 |
| Ubiquiti Inc | 28 |
| Cisco | 20 |
| QNAP Systems Inc. | 18 |
| SonicWall | 6 |
| Netgate | 2 |

By CVSS band (the same for the current-table score and the more-severe score):

| Band | Count (166) |
|---|---|
| 7.0 to 7.9 | 78 |
| 8.0 to 8.9 | 71 |
| 9.0 and up | 17 |

By attack vector and privileges required:

| AV / PR | Count |
|---|---|
| AV:N PR:H | 57 |
| AV:N PR:L | 53 |
| AV:N PR:N | 21 |
| AV:L PR:L | 16 |
| AV:A PR:N | 15 |
| AV:L PR:H | 2 |
| AV:A PR:L | 1 |
| AV:L PR:N | 1 |

By SSVC and EPSS:

| SSVC (Exploitation / Automatable / Technical Impact) | Count |
|---|---|
| none / no / total | 148 |
| none / no / partial | 18 |

| EPSS | Count |
|---|---|
| below 0.01 | 147 |
| 0.01 to 0.039 | 19 |

All 166 have Exploitation = none and Automatable = no, and EPSS below 0.04. That is why none of the proposed rows catch them.

AV:N and PR:N: 21 of the 166 (all 21 are in the 149 subset; none of the 17 with CVSS 9.0 or more is AV:N PR:N, because those would reach row 4 and stay at schedule).

| ID | Vendor | CVSS | EPSS | SSVC (E / A / TI) |
|---|---|---|---|---|
| CVE-2026-54409 | Ubiquiti Inc | 7.5 | 0.00272 | none / no / total |
| CVE-2026-55110 | Ubiquiti Inc | 7.5 | 0.00148 | none / no / total |
| CVE-2026-55113 | Ubiquiti Inc | 7.5 | 0.00223 | none / no / partial |
| CVE-2026-20156 | Cisco | 8.1 | 0.00256 | none / no / total |
| CVE-2026-121637 | WatchGuard | 8.9 | 0.00264 | none / no / partial |
| CVE-2026-86126 | WatchGuard | 8.6 | 0.00296 | none / no / total |
| CVE-2026-107154 | SonicWall | 8.8 | 0.01072 | none / no / total |
| CVE-2026-107155 | SonicWall | 8.8 | 0.00989 | none / no / total |
| CVE-2026-26248 | Fortinet | 7.9 | 0.00505 | none / no / total |
| CVE-2026-121528 | Fortinet | 7.7 | 0.00225 | none / no / total |
| CVE-2026-126162 | Fortinet | 8.7 | 0.00599 | none / no / total |
| CVE-2026-126163 | Fortinet | 8.1 | 0.00462 | none / no / total |
| CVE-2026-126176 | Fortinet | 8.1 | 0.00373 | none / no / partial |
| CVE-2026-126177 | Fortinet | 8.1 | 0.00373 | none / no / partial |
| CVE-2026-126242 | Fortinet | 7.4 | 0.00379 | none / no / total |
| CVE-2026-126245 | Fortinet | 8.1 | 0.00387 | none / no / total |
| CVE-2026-126255 | Fortinet | 7.4 | 0.00754 | none / no / total |
| CVE-2026-126256 | Fortinet | 7.4 | 0.00527 | none / no / total |
| CVE-2026-116838 | Ubiquiti Inc | 8.8 | 0.00427 | none / no / total |
| CVE-2026-116839 | Ubiquiti Inc | 7.1 | 0.00128 | none / no / partial |
| CVE-2026-110455 | Ubiquiti Inc | 8.1 | 0.01205 | none / no / total |

## 6. Limits

- 402 records from the pilot fixture, edge vendors only (Cisco, Fortinet, Netgate, QNAP, SonicWall, Ubiquiti, WatchGuard). Fortinet is 124 of 402.
- Only 8 KEV entries. Recall figures of 6 of 8 or 8 of 8 move by 12.5 points per CVE.
- All 402 records have a full SSVC block, so the "partial SSVC" path is untested on real data. Analysis A is a what-if, not an observation.
- CNA and ADP CVSS never overlap in this corpus (0 records with both), so "more severe wins" had no effect here.
- EPSS for recent CVEs may still be settling. The score date is 2026-12-02.
- CVSS v3.1, v3.0 and v4.0 scores are compared as one scale (306, 1 and 95 uses respectively).
- Both runs used the same inputs. This check confirms the code and the reading of the spec, not the downloaded data.
