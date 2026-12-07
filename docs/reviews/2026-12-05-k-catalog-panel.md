# K-CATALOG consensus panel record (U2.4)

Date: 2026-12-05. Run id: `wf_caafde68-7b6`. Source: `docs/research/2026-12-04-catalog-review-packet.md`. Result: 74 items passed (37 in the first run, 25 more from a second verifier, 12 more in round 2, all on the same day); the owner decided the last 6 on 2026-12-06 (section 3), so all 80 are decided. Round 2 record: `docs/reviews/2026-12-05-k-gates-round2.md`.

## 1. Method

The owner asked for a consensus panel on 2026-12-05 (dated line in `docs/DECISIONS.md`). Three blind reviewers each read the packet's short list: Part 1A patterns, kind and hint; Part 2 platforms; Part 3 own filers; and the endpoint-app scope question. The reviewers were a vendor-format expert, a matcher-safety reviewer and a data tester. The data tester ran each regex over `pilot-cves.json` and the priority corpus.

An item passed only if all three gave the same decision and the same value, and a fresh adversarial verifier confirmed it. Everything else goes to the owner. Items where the reviewers agreed in substance but wrote the value differently (for example "(empty on purpose)" and "empty") did not reach the verifier. For those 25 items, the values were then normalised (for example, every own-filer value written as a JSON array) and given to one more fresh verifier (opus), who did not read this record. It confirmed all 25 and refuted none. They are in section 2, Part 4.

Limit that still holds: the full-corpus re-test after the backfill (CP-5) runs before any pattern lands in `catalog/` (packet decision 3). Nothing in `catalog/` changes in this commit. Pattern results here are fixture and corpus results only.

## 2. Passed (74)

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

### Part 5: decided in round 2 (12)

Source for every row: `docs/reviews/2026-12-05-k-gates-round2.md`.

| Id | Value | Evidence |
|---|---|---|
| `1A:pfsense-ce:version_pattern` | `^2\.\d{1,2}\.\d{1,2}(-RELEASE)?$` | Netgate uses `-pN`, never `.pN`. The round-1 `.pN` pattern gave a wrong not_affected against an exact `-p1` rule in a judge re-run (`2.4.5.p1`, `2.4.5-RELEASE-p1`). Patch-level CE releases are all unsupported. |
| `1A:pfsense-ce:version_hint` | 2.x.y, for example 2.8.1 (2.8.1-RELEASE also accepted); a patch level such as 2.4.5-p1 shows as unverified | Same as the round-1 majority plus the `-RELEASE` clause the new pattern accepts. |
| `1A:pfsense-plus:version_hint` | YY.MM or YY.MM.N, for example 25.11 or 25.11.1; a patch level such as 21.02-p1 shows as unverified | Matches round-1 majority. `21.02-p1` is unverified on all 17 real Plus records. Add "(-RELEASE also accepted)" only if the owner takes the new Plus pattern. |
| `1A:fireware-os:version_pattern` | `^(\d{4}\.\d{1,2}(\.\d{1,2})?\|\d{1,2}\.\d{1,2}(\.\d{1,2})?(\+\d+)?)$`, live only with the D-22 precision guard in the same U2.8 change | Two-part releases are real (Fireware v12.10 notes). Probe: `11.10` gives not_affected where `11.10.4` gives affected, so the guard is a hard condition. |
| `2:fireware-os:platforms` | `Default, EUCC, FIPS, T15, T35` | The combined `T15/T35` gave wrong not_affected in a re-run probe (CVE-2026-13368, CVE-2026-13722). FIPS has its own entry in CVE-2025-9242. |
| `scope:endpoint-apps` | out of scope, with out-of-scope aliases | Covers FortiClient Mac, Windows and WindowsPAM, FortiClientEMS, Cisco Secure Client, Cisco Secure Endpoint, Jabber for Android, WatchGuard Agent, Mobile VPN with SSL Client, WatchGuard Endpoint Security, WiFiman Desktop (and for macOS). D-13. Retire a product only in the change that adds its alias. The catalog format cannot hold these yet (`scripts/check-catalog.ts:144`), so format, seed and retirement land in one PR. |
| `1A:cisco-secure-firewall-management-center-fmc:kind` | os | Cisco compatibility guide: FMC 7.0+ uses the FXOS operating system. Classification only. |
| `1A:unifi-os-server:kind` | application | Ubiquiti calls it a self-hosted software package. The hint must say "the UniFi OS Server version (for example 5.1.42), not your host's OS version". |
| `1A:dream-machines:kind` | firmware | ui.com firmware releases list "UniFi OS - Dream Machine 6.0.19". |
| `1A:dream-routers:kind` | firmware | Download API gives category Firmware for UDR. |
| `1A:cloud-gateways:kind` | firmware | Download API gives category Firmware for UCG. |
| `1A:cisco-secure-firewall-adaptive-security-appliance-asa-software:version_hint` | Dotted form, for example 9.16.4.19. If the device shows 9.16(4)19 or 9.16(4.19), type 9.16.4.19 and keep the build number. | Cisco 9.16(3) interim notes list `cisco-asa-fp1k.9.16.3.23.SPA`; CVE-2026-76418 has both example builds. The ASA pattern must stay dotted-only: parenthesised input gives not_listed. |

Totals: Part 1A 19 + Part 2 17 + Part 3 1 + Part 4 25 + Part 5 12 = 74.

## 3. For the owner (6), decided 2026-12-06

**Owner, 2026-12-06: round 2's value for all six.** The four Fortinet patterns are `^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, with a v-strip regression test (CVE-2026-126258: `v8.0.0` and `V8.0.0` give affected). The FortiOS hint is "Three-part release number, for example 7.4.14 (a leading v is fine; leave off the build number)". The pfSense Plus pattern is `^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$`, and its hint (Part 5) adds "(-RELEASE also accepted)". Dated line in `docs/DECISIONS.md`. The tables below keep the question as it was asked.

Order: Part 1A version_pattern (these gate U2.8), then version_hint. These six had no consensus after round 2. Both new reviewers agree on a value for each, but the value overturns the round-1 majority, so the owner decides. "Round 1" is the first panel's majority; "Round 2" is the second pair's choice. Detail: `docs/reviews/2026-12-05-k-gates-round2.md`.

### 3a. Part 1A version_pattern (5)

| Id | Round 1 | Round 2 | Question for the owner |
|---|---|---|---|
| `1A:fortios:version_pattern` | strict `^\d{1,2}\.\d{1,2}\.\d{1,2}$` (3-3 split) | `^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, both reviewers; 0 verdict differences over 1707 probe cases | Allow a leading v (the CLI prints `v7.4.2`), with a v-strip regression test (CVE-2026-126258, `v8.0.0` and `V8.0.0` give affected)? |
| `1A:fortiproxy:version_pattern` | strict | same as FortiOS | Same question. |
| `1A:fortimanager:version_pattern` | strict | same as FortiOS | Same question. |
| `1A:fortianalyzer:version_pattern` | strict | same as FortiOS | Same question. |
| `1A:pfsense-plus:version_pattern` | `^\d{2}\.\d{2}(\.\d)?(-p\d)?$` | `^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$`, both reviewers; matches the decided CE pattern | Switch to the new pattern (accept `-RELEASE`, reject the one unsupported `21.02-p1` release), or keep round 1's? No probe shows a wrong not_affected from either. |

### 3b. Part 1A version_hint (1)

| Id | Round 1 | Round 2 | Question for the owner |
|---|---|---|---|
| `1A:fortios:version_hint` | `Three-part release number, for example 7.4.14` | Both reviewers add the build-number clause; the v clause follows the pattern item | If the v? pattern is taken: "Three-part release number, for example 7.4.14 (a leading v is fine; leave off the build number)". If strict: "Three-part release number, for example 7.4.14 (leave off the v and the build number)". |

Totals for section 3: 5 + 1 = 6.

## Round 2 (2026-12-05)

The owner ruled on 2026-12-05 that where round 1 had no consensus, a second round decides. Two more blind Opus reviewers (run id `wf_1d126319-ea2`) read each of the 18 items without seeing round 1's answers. One used external research on vendor primary sources, with a browser for script-rendered pages. The other ran matcher probes. A fresh Opus judge then decided an item only if both reviewers agreed, their value agreed with the round-1 majority (or round 1 had none), and every concrete objection was answered by evidence. Result: 12 decided (moved to section 2, Part 5) and 6 for the owner (section 3). The full record is `docs/reviews/2026-12-05-k-gates-round2.md`.

### Matcher findings for Lane A (round 2)

Items marked SAFETY BUG show a wrong not_affected or not_listed in a probe. Numbers are the finding numbers in the round-2 record.

1. SAFETY BUG. `packages/matcher/src/evaluate.ts:183-192`: `selectByPlatform` compares the user's platform whole, but splits the record's values on `/` and `,`. A combined or variant value (`T15/T35`, `T35-R`, `T15-W`) falls back to Default and can give a wrong not_affected (probe: CVE-2026-13368, CVE-2026-13722). Fix: split both sides, or give unverified when the user's platform matches no entry and the record has platform-specific entries. Lint catalog platforms for `/` and `,`.
2. SAFETY BUG. `packages/matcher/src/profiles.ts:81`: the pfSense clean step strips `-RELEASE-pN` from CVE-side bounds too. A bound `lessThan 2.4.5-RELEASE-p3` becomes hi 2.4.5, so an unpatched 2.4.5 gives not_affected. Latent: no corpus record uses it. Fix: strip only `-RELEASE`, keep `-pN` (non-orderable, so unverified), bump `normalizer_version`, add a fixture test.
3. SAFETY BUG. `packages/matcher/src/evaluate.ts` (exact rules): a non-orderable input against an exact rule uses string equality, and a miss is false, not incomparable. Decorated input (`FortiOS 8.0.0`, `8.0.0 build1234`, `9.16(4)19`) gives not_affected or not_listed. The `version_pattern` gate must run before `evaluate()` (a null pattern gives unverified, enforced first, per D-22).
4. SAFETY BUG. D-22 precision guard is not built (`grep -rn precis packages/` finds nothing; D-22 is at `docs/DECISIONS.md:42`). Two-part input flips verdicts (Fortinet `7.4`: 68 affected become not_affected; Fireware `11.10` gives not_affected where `11.10.4` gives affected). It must ship with any pattern going live, in the same U2.8 change.
5. `docs/research/data/priority-corpus-2026-12-02/cve/CVE-2026-59839.json`: has `lessThan "7.2.*"`, `"7.0.*"` and `"6.4.*"`. A research probe says these normalise to unparsed and make every FortiOS version unverified for that record. The pilot fixture copy has plain bounds, so the regression does not cover the shape. Consider a wildcard-upper-bound rule (normalizer bump).
6. Scope ruling needed for two more host agents: `catalog/vendors/fortinet.json:444` (FortiSIEMWindowsAgent) and `catalog/vendors/qnap.json:243` (QcalAgent). Same treatment as S1 if ruled out of scope. The catalog format cannot hold out-of-scope aliases yet (`scripts/check-catalog.ts:144`, `0003_seed_catalog.sql:28`). **Decided 2026-12-06 by a scope panel (owner sent it to a panel): FortiSIEMWindowsAgent out of scope, QcalAgent in scope.** See "Scope panel (2026-12-06)" below.

### Scope panel (2026-12-06)

Three blind Opus reviewers (MSP operator, scope maintainer, vendor researcher) ruled on finding 6 without reading round 2's record; a fresh Sonnet verifier re-fetched every cited source. Both items were 3 to 0 and the verifier confirmed them.

| Id | Ruling | Evidence |
|---|---|---|
| `scope:fortisiemwindowsagent` | out of scope; joins the endpoint-app scope PR (Part 5) | Fortinet's Windows Agent installation guide: "FortiSIEM Windows Agent can collect a wide variety of logs and other telemetry for Windows hosts", supported on Windows 7 to 11 and Windows Server 2008 R2 to 2022 (docs.fortinet.com, fortisiem windows-agent-7-2-x-installation-guide). CVE-2026-59841 is a local privilege escalation in 7.4.0 to 7.4.1. `docs/PRD.md:40` lists "Workstations and servers that an agent can already inventory" as a non-goal. |
| `scope:qcalagent` | in scope; stays a QNAP product | QNAP's QcalAgent page requires "QNAP NAS with QTS 4.3.3 (or later)" and "Container Station v1.7.2415 (or later)" (qnap.com/en/solution/qcalagent); it is a NAS app like Qsync Central and File Station 5, already in `catalog/vendors/qnap.json`. CVE-2026-41544 is a remote path traversal, fixed in QcalAgent 1.1.10. The verifier notes the page implies, rather than states, that the install happens on the NAS. |
7. SAFETY BUG. UniFi console patterns `^\d{1,2}\.\d{1,2}\.\d{1,3}$` accept Network application versions (9.0.114, 10.0.162) and host OS strings (22.04.5), which give not_affected against `< 5.1.19` (CVE-2026-54401, CVE-2026-55116). Version hints must name the UniFi OS version; consider a tighter major range.
10. U3.10 (SonicWall firmware): rows overlap (7.0.1-5169 against "7.1.x and 7.0.X"). U3.10 must pick the most specific row or unknown, never a train-prefix match.

Packet errors (finding 8): the catalog packet says pfSense CE uses `.pN`; Netgate uses `-pN` (git tags use `_N`).

## 4. Next

These U2.4 field PRs can be prepared now from the passed items. All of them still wait on U2.3 merging, and the version_pattern values also wait on the post-backfill re-test (CP-5), so nothing is written to `catalog/` yet.

The values decided in round 2 (section 2, Part 5) feed these PRs too.

- Part 1A `kind` PR: the 13 passed kinds (FortiOS, FortiProxy, FortiManager, FortiAnalyzer, ASA, FTD, both Meraki, both pfSense, Fireware OS, SonicOS, UniFi Network Application), plus the round-2 kinds: FMC os, UniFi OS Server application, the three UniFi gateway products firmware.
- Part 1A `version_pattern` PR: ASA, FTD and FMC (Cisco numbering), the three UniFi gateway products (thin evidence, one record), pfSense CE and Fireware OS (Fireware only with the D-22 precision guard). Also the four Fortinet patterns (with the v-strip test) and pfSense Plus, as the owner decided on 2026-12-06 (section 3).
- Part 2 `platforms` PR: 16 rows stay "keep none"; SonicOS gets Gen5 to Gen8; Fireware OS gets `Default, EUCC, FIPS, T15, T35`.
- Endpoint-app scope PR: out-of-scope aliases, with the catalog format change (Part 5). FortiSIEMWindowsAgent joins it; QcalAgent stays in scope (scope panel, 2026-12-06).
- Part 3 `own_filer_org_ids` PR: all seven vendors (Netgate keep none; the six arrays in Part 4). The value is a JSON array of UUID strings; the database column is `uuid[]` (`0001_init.sql:26`). The field cannot land through the catalog yet: `scripts/check-catalog.ts:104` rejects it as an unknown vendor key, and `0003_seed_catalog.sql` does not write it. The PR must extend both.
- Part 1A `version_hint` PR: the Fireware OS hint, the 13 empty-on-purpose hints, and the round-2 hints for pfSense CE, pfSense Plus and ASA. Also the FortiOS hint the owner chose on 2026-12-06 (section 3), and "(-RELEASE also accepted)" on the pfSense Plus hint.

Matcher notes for U2.8 from the panel: Meraki needs a prefix step ("MX ", "MR ") with a normalizer_version bump, **and** train handling (or unverified) for the bare two-part MX strings such as `18.2`, which the matcher now reads as exact versions; Meraki MV likely has the same mix. Also: the D-22 precision guard (not built); `selectByPlatform` compares the user's platform whole against the split record value; the pfSense profile reads `-RELEASE-p1` as the base release.

Found by the second verifier, outside these items: `packages/matcher/src/parse.ts:37` compares the catalog's `own_filers` with `assignerShortName`, but the catalog holds emails (`psirt@cisco.com`) and, for WatchGuard, an org id, so it never matches. Whoever lands the org ids should decide whether `own_filers` becomes the short names (`cisco`, `fortinet`, `sonicwall`, `qnap`, `WatchGuard`, `Ubiquiti`). This is a Lane A (matcher) item.
