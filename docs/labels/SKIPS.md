# Skipped candidates

Candidates from `candidates.json` that were not labelled, with the reason.

| CVE | Vendor | Reason |
|---|---|---|
| CVE-2026-20341 | cisco | Advisory (cisco-sa-fmc-mulivulns-4PsnFwvx) says FMC affected regardless of configuration but gives no version table; defers to Software Checker |
| CVE-2026-20006 | cisco | Advisory (cisco-sa-ftd-tcp-dos-rHfqnwRg) has no version/fixed-release statement; defers to Software Checker |
| CVE-2025-34173 | pfsense | No Netgate advisory; references are a commit, a redmine issue and a VulnCheck page only |
| CVE-2025-53392 | pfsense | No vendor advisory; only a third-party research repo, and supplier disputes it |
| CVE-2026-110908 | pfsense | Redmine issue page has no version statement; no Netgate SA referenced |
| CVE-2025-34174 | pfsense | No Netgate advisory; commit, redmine and VulnCheck only |
| CVE-2026-97730 | pfsense | Netgate SA-26_18 states affected/fixed versions but has no CVE line, so it cannot be tied to this CVE from the advisory |
| CVE-2026-24718 | qnap | Only reference is the dynamic app release-notes page; no CVE or version text reachable |
| CVE-2026-34006 | qnap | Only reference is the dynamic app release-notes page; no advisory text reachable (sMedio DTCP MOVE) |
| CVE-2026-26245 | qnap | Referenced QSA-26-02 does not list this CVE; no advisory version statement |
| CVE-2025-29896 | qnap | Only reference is the dynamic app release-notes page; no advisory text reachable |
| CVE-2025-30263 | qnap | QSA-25-28 says affected Qsync Central 5.0.x but fixed 5.0.0.0 and later; range is self-contradictory so not labelled |
| CVE-2024-45319 | sonicwall | Advisory SNWLID-2024-0018 covers SMA 100 Series (SMA 200/210/400/410/500v), not in the catalog; catalog has only sma1000, and the advisory states SMA1000 is not affected. Loose substring match. |
| CVE-2024-42025 | ubiquiti | Not labelled: 5 labels reached first. Advisory (Bulletin 042) was read and is usable: UniFi Network Application 8.3.32 and earlier, fixed 8.4.59 or later, self-hosted Linux only. |
| CVE-2026-77556 | ubiquiti | Not reached: 5 labels already reached before this candidate in order (candidates after CVE-2026-34911 not examined). |
