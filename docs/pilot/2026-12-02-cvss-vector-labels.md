# CVSS vector labels for the owner (gate K-VECTORS)

Date: 2026-12-02.

Purpose: gate K-VECTORS (unit U4.14, decision D-69). The owner writes the expected condition line for each vector below before any condition code is written. The labels become the oracle the code is tested against.

Source: the fixture `docs/research/data/cvss-vectors-2026-12-02.json` (420 vectors, extracted on 2026-12-02 by `docs/research/scripts/extract-cvss-vectors.mjs`) from the frozen corpus `docs/research/data/priority-corpus-2026-12-02/` (402 CVE JSON 5 records, CVEProject/cvelistV5 `main`, fetched 2026-12-02).

## How to fill it in

1. For each row, read the vector string and write the line a reader should see, in the "expected line" column.
2. Build it only from the fixed vocabulary below. Use one phrase for how the attacker reaches the device, one for the login needed, and add "needs a user action" where it applies.
3. If a row cannot be answered from its vector, use "CVSS vector not available" or "(sources differ)", whichever fits.
4. Where you think the vocabulary is missing a phrase, write your own line and add a note after the table; do not change the vocabulary.

## D-69 fixed vocabulary

"network", "adjacent network", "local", "physical access", "no login", "needs any valid account (for example a VPN user)", "needs an admin account", "needs a user action", "CVSS vector not available", "(sources differ)"

## Selection rule

Facts from the fixture on 2026-12-02: 306 vectors are v3.1, 1 is v3.0, 113 are v4.0, none are v2.0. The CNA container holds 403 vectors and the CISA-ADP container 17. All 17 ADP vectors are on records whose CNA container has no CVSS metric. No record has CNA and ADP vectors that differ on AV or PR, because no record has both.

Rows were picked deterministically, walking the fixture in its sorted order (CVE ID, container, version, vector):

1. The first 3 ADP vectors.
2. For each target in turn, the first unused vector that meets it, skipped if an earlier pick already meets it: v3.0 (the only one); v3.1 with AV:P, AV:A, AV:L, AV:N; v4.0 with AV:A, AV:L, AV:N; any PR:N, PR:L, PR:H; any UI:R, UI:N; v4.0 UI:P and UI:A; v4.0 PR:H and PR:L; v3.1 PR:H and PR:L.
3. Then, in fixture order, any vector with a new combination of version, AV, PR and UI, until there are 20 rows.

Coverage in the 20 rows: 3 ADP-only, 9 v4.0, all four AV values (N, A, L, P), PR:N, PR:L and PR:H, UI:R and UI:N, v4.0 UI:P and UI:A, and the v3.0 vector. No v2.0 vector or CNA-versus-ADP disagreement exists in the corpus, so neither is covered. Rows 8 and 9 (and 16 and 17) are the v3.1 and v4.0 vectors of the same CVE, both from the CNA.

## Vectors

| # | CVE ID | Container | CVSS version | Vector | Expected line |
|---|---|---|---|---|---|
| 1 | CVE-2025-29895 | cna | 4.0 | `CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N` | network, needs any valid account (for example a VPN user) |
| 2 | CVE-2025-43892 | cna | 3.1 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N/E:P/RL:O/RC:C` | network, needs any valid account (for example a VPN user) |
| 3 | CVE-2025-62675 | cna | 3.1 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:N/I:L/A:N/E:P/RL:O/RC:C` | network, no login, needs a user action |
| 4 | CVE-2025-62839 | cna | 4.0 | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | adjacent network, no login |
| 5 | CVE-2025-68403 | cna | 4.0 | `CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N` | local, needs an admin account |
| 6 | CVE-2025-68404 | cna | 4.0 | `CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | adjacent network, no login, needs a user action |
| 7 | CVE-2026-100232 | adp:CISA-ADP | 3.1 | `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` | network, needs an admin account |
| 8 | CVE-2026-101886 | cna | 3.1 | `CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | local, no login |
| 9 | CVE-2026-101886 | cna | 4.0 | `CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N` | local, no login |
| 10 | CVE-2026-102255 | adp:CISA-ADP | 3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | network, no login |
| 11 | CVE-2026-102256 | adp:CISA-ADP | 3.1 | `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | local, needs any valid account (for example a VPN user) |
| 12 | CVE-2026-103579 | cna | 4.0 | `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | network, needs an admin account |
| 13 | CVE-2026-103594 | cna | 4.0 | `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H` | network, no login |
| 14 | CVE-2026-106171 | cna | 3.1 | `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H/E:U/RL:O/RC:C` | adjacent network, needs an admin account |
| 15 | CVE-2026-106175 | cna | 3.1 | `CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L/E:P/RL:O/RC:C` | local, needs an admin account |
| 16 | CVE-2026-111232 | cna | 3.1 | `CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N` | network, needs an admin account, needs a user action |
| 17 | CVE-2026-111232 | cna | 4.0 | `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N` | network, needs an admin account, needs a user action |
| 18 | CVE-2026-39991 | cna | 4.0 | `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N` | network, needs any valid account (for example a VPN user), needs a user action |
| 19 | CVE-2026-59839 | cna | 3.1 | `CVSS:3.1/AV:P/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H/E:P/RL:O/RC:C` | physical access, needs an admin account |
| 20 | CVE-2026-92182 | cna | 3.0 | `CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | network, needs any valid account (for example a VPN user) |

Labels filled 2026-12-05 by the K-VECTORS consensus panel (the owner 2026-12-05, DECISIONS dated line; record `docs/reviews/2026-12-05-k-vectors-panel.md`). All 20 rows were unanimous across three blind labellers. Phrase order: reach, login, user action.

Notes from the owner:
