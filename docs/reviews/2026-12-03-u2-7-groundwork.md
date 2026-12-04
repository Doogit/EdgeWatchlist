# U2.7 groundwork: evidence for matcher findings 1, 2, 4 (read-only, 2026-12-03)

Evidence for `2026-12-03-u2-14-matcher-findings.md`, by a read-only opus agent with a throwaway script over `packages/matcher/fixtures/pilot-cves.json` (matcher source as on `main` at `a70c6a3`). The script and its full output were not kept; "out.txt" below refers to that output. Not yet checked by a second reader: U2.7's tests are the check. Line numbers are as of `a70c6a3`.

## Repro output

```
=== Repro 1: train prefix
  7.0.x affected, installed 7: not_affected
  7.0.x affected, installed 7.0: affected
  7.0.x affected, installed 7.0.0: affected
  7.0.x affected, installed 7.0.5: affected
  plain range 7.0.0..<7.0.17, installed 7: affected
  range lo=7.0.x <7.0.17, installed 7: not_affected
=== Repro 2: SonicWall scopeTrains
  bounds 2 + 2.3: prefixes -,2.3; installed 1.5 -> affected; installed 2 -> affected; installed 2.0.1 -> not_listed
  bounds 2.0 + 2.3: prefixes 2.0,2.3; installed 1.5 -> not_listed; installed 2 -> not_listed; installed 2.0.1 -> not_listed
  bounds 2.0.0 + 2.3: prefixes 2.0,2.3; installed 1.5 -> not_listed; installed 2 -> not_listed; installed 2.0.1 -> not_listed
=== Repro 4: no-version installed vs exact-only entry
  installed "latest": exact-only/unknown -> not_listed; exact-only/unaffected -> not_affected; range -> unverified
  installed "": exact-only/unknown -> not_listed; exact-only/unaffected -> not_affected; range -> unverified
  (same for "  ", "unknown", "n/a")
```

## Finding 1: train prefix ("7" vs "7.0")

Cause: compare.ts:56-60 `startsWithTokens` requires every prefix token to be present in v (`tv[i] === t`), while compareVersions (compare.ts:22-42) pads missing trailing components with 0. Applied at evaluate.ts:26 (`rule.prefix`) and evaluate.ts:32 (`rule.softPrefix`). Prefix is set at normalize.ts:37 (train "X.x"), normalize.ts:55 (range with wildcard lo), normalize.ts:92-93 (scopeTrains).

Fixture scan: 84 rules carry a prefix; distinct prefixes: 7 8 4.2 26.4 12.4 12.5 5.0 5.8 2.7 2.6 5.1 5.2 5.3 5.5 5.10 5.11 1.1 1.4 3.9 2.9 4.3 1.5 1.6 7.0 4.1. Seven rules (7 CVEs) have a trailing-zero prefix, so the short spelling reads as not affected:

```
CVE-2025-29895 | QNAP / Qsync Central | {"version":"5.0.x","upper":"5.0.0.4"} | prefix 5.0 | default unaffected | 5 -> not_affected vs 5.0 -> affected
CVE-2025-29896 | QNAP / Qsync Central | same shape
CVE-2025-29897 | QNAP / Qsync Central | same shape
CVE-2026-24718 | QNAP / Qsync Central | 5.0.x .. <5.0.0.7
CVE-2026-26243 | QNAP / Qsync Central | 5.0.x .. <5.0.0.6
CVE-2026-41541 | QNAP / Qsync Central | 5.0.x .. <5.0.0.7
CVE-2026-50619 | QNAP / Qsirch       | 7.0.x .. <7.0.3.0 | 7 -> not_affected vs 7.0 -> affected
```

Expected after fix: CVE-2026-50619 Qsirch installed "7" -> affected (7 == 7.0 == 7.0.0, which lies in [7.0, 7.0.3.0) and in the 7.0 train). Same for Qsync installed "5". Synthetic: "7.0.x" affected, default unaffected, installed "7" -> affected.

Fix direction: in startsWithTokens treat a missing token in v as 0 (match when tp[i] === (tv[i] ?? 0) for numeric tokens). Evaluate-only; rules unchanged, so rule count and normalizer_version are untouched. Sample watchlist and golden-verdicts.tsv have no Qsync/Qsirch device and no short spelling of a train, so pinned verdict counts should not move (confirm by running the fixtures test).

## Finding 2: SonicWall scopeTrains joins tokens as strings

Cause: normalize.ts:84-91. `distinct` is deduped by raw string, and the uniqueness test compares `toks.slice(0,k).join(".")` strings without padding. A bound whose tokens are a strict prefix of another's ("2" vs "2.3") never finds a unique prefix, so it stays unscoped (normalize.ts:89 loop ends with no assignment); "2.0" gets train "2.0". Hard mode (profiles.ts:43) then drops 1.5 for "2.0" but keeps it for "2". Interplay with finding 1: with "2.0"+"2.3", installed "2" (== 2.0 <= bound) is not_listed because startsWithTokens("2","2.0") is false.

Fixture scan: 11 SonicWall entries have >= 2 open-ended affected bounds; none has a token-prefix collision or pad-equal bounds:

```
CVE-2026-107154, -107155, -19703, -19868, -77708, -77709, -82308 | SonicOS | 7.3.3-7015 ; 8.2.2-8015 | trains 7 ; 8
CVE-2026-102255, -102256, -102257, -102258 | SMA1000 | 12.4.3-03526 ; 12.5.0-02952 | trains 12.4 ; 12.5
```

So: reproduced, synthetic only.

Expected after fix: the two spellings give the same verdict. Synthetic entry SonicWall ["2 and earlier versions", "2.3 and earlier versions"] vs ["2.0 and earlier versions", ...]: installed 1.5 -> not_listed in both (train 2.0, hard mode, consistent with how 6.x is treated against 7/8 trains today); installed "2" -> affected in both (needs fix 1 too). Caveat: hard mode was confirmed against cross-train shapes (7 vs 8, 12.4 vs 12.5); a bound that is a token prefix of another has never been seen in an advisory. If the panel judges that shape unconfirmed, the conservative alternative is to fall back to soft for that entry, giving 1.5 -> unverified in both spellings. Either is acceptable; the current split (affected vs not_listed) is not.

Fix direction: pad all distinct bounds' numeric tokens with zeros to the same length before computing distinguishing prefixes, and dedupe distinct bounds with compareVersions === 0 rather than string identity; if a bound still has no unique prefix, mark it soft (unverified out of train) rather than leaving it unscoped. Normalisation change: bump normalizer_version. The 11 real entries keep the same trains (bounds already equal length), so rule count and sample-watchlist counts should not move.

## Finding 4: installed string with no version falls to the vendor default

Cause: evaluate.ts:19-22. For an exact rule, a non-orderable installed value falls to normalizeForEquality equality, which returns false (not "incomparable"), so no blocker is set and evaluate.ts:59-61 returns the default. evaluateEntry (evaluate.ts:38-40) never checks that the cleaned installed value contains a version at all. Ranges are fine (evaluate.ts:25 -> incomparable -> unverified).

Fixture scan: 194 entries in 106 distinct CVEs (Cisco 186, Fortinet 6, Netgate 2; full list in out.txt) have every non-unaffected rule of kind exact. Verdict for "latest" or "": default unknown -> not_listed (188), default unaffected -> not_affected (6).

Excerpts:
```
CVE-2026-20191 | Cisco / Cisco Catalyst Center | default unknown | 17 exact | "latest" -> not_listed
CVE-2026-20213 | Cisco / Cisco Secure Endpoint | default unknown | 146 exact | not_listed
CVE-2026-20146 | Cisco / Cisco Identity Services Engine Software | 42 exact | not_listed
CVE-2026-20150 | Cisco / Cisco RoomOS Software | 68 exact | not_listed
CVE-2026-20316 | Cisco / Cisco Secure Firewall Management Center (FMC) | 68 exact | not_listed
CVE-2026-126258 | Fortinet / FortiOS | default unaffected | 2 exact | not_affected
CVE-2026-126234 | Fortinet / FortiManager, FortiAnalyzer (+Cloud) | default unaffected | 1 exact | not_affected
CVE-2026-121529 | Fortinet / FortiClientWindowsPAM | default unaffected | 2 exact | not_affected
CVE-2026-92182 | Netgate / pfSense | default unknown | 1 exact | not_listed
CVE-2026-110908 | Netgate / pfSense-pkg-frr | default unknown | 2 exact | not_listed
```

Expected after fix: CVE-2026-126258 FortiOS, installed "latest" (or "") -> unverified, reason like "installed version has no version number". Rule 2: the string cannot be compared, and not_affected/not_listed would hide a possibly affected device.

Fix direction: in evaluateEntry, after clean, if the value is empty or has no digit, return unverified before the rule loop (or have contains() return "incomparable" for an exact rule when v has no digit). Keep equality for digit-bearing non-orderable strings ("9.3(7a)", "14SU1") so Cisco enumerations still work. Evaluate-only: no normalizer_version bump. Sample watchlist versions all contain digits, so golden-verdicts.tsv and fixtures counts should not move; properties.test.ts:561-565 `needsComparison` narrowing can then be widened to include exact-only entries for the no-digit inputs.
