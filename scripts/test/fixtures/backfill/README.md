# U1.7 backfill fixtures

`cves/` mirrors the cvelistV5 `cves/` layout (`<year>/<floor(n/1000)>xxx/CVE-<year>-<n>.json`), so `dirSource` walks it as it walks a real checkout. Every file is a byte-identical copy of an upstream file and must not be reformatted. Tests build malformed, oversized, renamed and prompt-injection variants in memory from these; none is committed.

| File | sha256 | Source | datePublished | In scope |
|---|---|---|---|---|
| `2025/62xxx/CVE-2025-62675.json` | `a66aecfe4426e9e28d82b8d290eac392252459548f2754e09b3e8f08189217da` | A | 2026-07-14 | fortinet (also a siemens-SADP ADP entry) |
| `2025/62xxx/CVE-2025-62839.json` | `109abadf2f6da54815f9c0b2e8c12aa1a300f561c6ad966261b862a11dfd8a6c` | A | 2026-10-29 | qnap |
| `2026/13xxx/CVE-2026-13050.json` | `794cea3ee9453c153953ecc542caa114ae997bdba93bfd444edd358baa722038` | A | 2026-07-02 | watchguard |
| `2026/20xxx/CVE-2026-20191.json` | `98ee0fd7e1b9e16e16d1e7e7cbefa4ba3b7b3f0d148bfbbfddee14c4599b3f03` | A | 2026-07-01 | cisco |
| `2026/92xxx/CVE-2026-92182.json` | `2a543524ca53929fe157b934179745de5bc2e385c4cdcfaf886b0c93c1fa65b5` | A | 2026-11-17 | pfsense (filed by ZDI) |
| `2026/107xxx/CVE-2026-107154.json` | `631dbffee208352addd1c9691328afc5ddeb2f2dfddefd2b6fdd7effd20f02e8` | A | 2026-11-06 | sonicwall |
| `2026/132xxx/CVE-2026-132802.json` | `e02d5b0fe5d9414423d1f26fef2b578f9e47d2a564816adfabc38b473876a590` | A | 2026-11-19 | ubiquiti |
| `2026/144xxx/CVE-2026-144734.json` | `0c605c51f69ecfd5429f901437b8e9e2edf906b7b1d6f2cfdf09a210967195d4` | B | 2026-12-04 | none (twcert, Interinfo): out of scope |
| `delta.json` | `00fd3370ddca9b054e005041f0f544ec9a60cfc724550f979dc4da82af8f41ee` | B | n/a | not a record: must be ignored |

Sources:

- A: copied from `supabase/functions/ingest-cves/fixtures/` (cvelistV5 commit `49db688bbb1fbfe6bfda301eeb4e305e8173b117`; see that folder's README). sha256 unchanged.
- B: cvelistV5 commit `511bbb69fb57359aab159fe901fda744d8feb108` (main HEAD on 2026-12-04 UTC), fetched with `curl -fsSL` from `https://raw.githubusercontent.com/CVEProject/cvelistV5/<commit>/cves/...`; the record was fetched twice (from `main` and from the pinned commit) and the sha256 matched. No CR bytes.

The four records published 1 Oct to 24 Nov 2026 (qnap, pfsense, sonicwall, ubiquiti) are among the 330 pilot records in `packages/matcher/fixtures/pilot-cves.json`.
