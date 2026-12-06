# K-CATALOG and K-EOL gates, round 2 judge record (2026-12-05)

Date: 2026-12-05. Run id: `wf_1d126319-ea2`. Panel records: `docs/reviews/2026-12-05-k-catalog-panel.md` and `docs/reviews/2026-12-05-k-eol-panel.md`.

Inputs: `docs/reviews/2026-12-05-k-catalog-panel.md` section 3 (18 items), `docs/reviews/2026-12-05-k-eol-panel.md` section 3 (map:fortinet, src fortinet lifecycle, src sonicwall). Two fresh blind Opus reviewers per item (research lens, safety lens).

Rule applied: decided only if (1) both new reviewers agree on decision and value, (2) it agrees with the round-1 majority, or round 1 had none (the panel record's own "Majority" / "None" label is used), (3) every concrete objection is answered by evidence. A real, unanswered safety objection to the round-1 value is overridden only when both new reviewers chose the same safe option.

Judge spot-checks (re-run, read-only):
- `packages/matcher/src/profiles.ts:31` genericClean strips a leading v (`if (/^v\d/i.test(value)) value = value.slice(1);`); `:95` fortinet is `plain(...)`; `:81` pfsense clean strips `/-RELEASE(-p\d+)?$/i`. Confirmed.
- `packages/matcher/src/evaluate.ts:183-192` platformNames splits record values on `/[/,]/`; selectByPlatform compares the user's value whole. Confirmed.
- `grep -rn precis packages/` finds nothing: no D-22 precision guard. Confirmed. D-22 (DECISIONS.md:42) does specify it.
- `forti-probe.ts` re-run: `cases where "vX"/"VX" verdict != "X" verdict: 0`; `"X.2571": affected->affected x931, affected->not_affected x378`. `fortiv.ts`: `{ total: 108, diffsBetweenPlainAndV: 0 }`.
- `pf-probe.ts` re-run: exact `2.4.5-p1` (default unaffected): `2.4.5.p1 -> not_affected`, `2.4.5-RELEASE-p1 -> not_affected`, `2.4.5-p1 -> affected`. Exact `21.02-p1`: `21.02.p1 -> not_affected`, `21.02-RELEASE-p1 -> not_affected`.
- `probe-wg2.ts` re-run: `PREC CVE-2026-13084 plat=Default lo=11.10.2: "11.10"=not_affected vs "11.10.2"=affected`; `PLAT CVE-2026-13368 v=12.5.0 "T15/T35"=not_affected T35=affected` (and more).
- Fortinet API re-fetched: `POST .../prodlifecycle {"type":"Software"}` -> 200, 154498 bytes, lastUpdateTime 2026-11-27. FortiOS rows (ver ga eoes eos eeos): 6.4 2020-03-31 2023-03-31 2024-09-30 2026-03-31; 7.0 2021-03-30 2024-03-30 2025-09-30 null; 7.2 2022-03-31 2025-03-31 2026-09-30 2028-03-31; 7.4 2023-05-11 2027-05-11 2028-11-11 null; 7.6 2024-07-25 2028-07-25 2030-01-25 2031-07-29; 8.0 2026-04-21 2029-04-21 2030-10-21 null. Matches both reviewers.
- `catalog/vendors/fortinet.json:444` FortiSIEMWindowsAgent and `catalog/vendors/qnap.json:243` QcalAgent exist. `scripts/check-catalog.ts:144` allows alias keys only source/vendor/product; `0003_seed_catalog.sql:28` says out-of-scope rows cannot be written from catalog/ yet. Confirmed.
- CVE-2026-76418 contains both `9.16.4.19` and `9.16.3.23`. Cisco 9.16(4) notes page returned 403 to curl (not re-checked).
- CVE-2026-59839 corpus copy does have `lessThan "7.2.*"`, `"7.0.*"`, `"6.4.*"` (research reviewer right; safety reviewer's "no wildcards in the corpus copy" is wrong). Irrelevant to the input pattern.

---

## Fortinet version_pattern (F1-F4: fortios, fortiproxy, fortimanager, fortianalyzer)

- Round 1: change to `^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$` / accept strict `^\d{1,2}\.\d{1,2}\.\d{1,2}$` / accept strict. Panel: majority strict.
- Research (high): (b) `^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`. Fortinet CLI prints `Version: FortiGate-201F v7.4.1,build4295,230817 (STS)`, GUI Firmware `7.4.1 build4291 (STS)` (docs.fortinet.com/document/fortigate/7.4.5/administration-guide/523817); FortiManager `Version : v6.0.1-build0150 180606 (GA)`. Probe: 108 entries, 0 differences plain vs v.
- Safety (high): (b), same regex. Probe 1707 cases, 0 differences. Pattern is load-bearing: without it, `X.2571` flips 378 affected to not_affected; `8.0.0 build1234` gives not_affected on CVE-2026-126258. Asks for a regression test: CVE-2026-126258 FortiOS `v8.0.0`/`V8.0.0` -> affected, so the v-strip cannot silently go away.
- Status: **owner**. Both new reviewers agree with evidence, and no safety objection to either option, but the value overturns the round-1 majority (strict), so rule (2) fails.
- Owner's decision (2026-12-05): allow the leading v, `^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$` for all four, with the v-strip regression test.
- Question: Allow a leading v in the four Fortinet patterns (`^[vV]?\d{1,2}\.\d{1,2}\.\d{1,2}$`, as the CLI prints v7.4.2), with a v-strip regression test? Both Opus reviewers say yes (0 verdict differences over 1707 probe cases); round 1's majority said strict.

## F5 fortios version_hint

- Round 1: change (v note only if v? pattern) / accept / accept. Panel: majority, accept without the v note.
- Research (high): (b) `Three-part release number, for example 7.4.14; a leading v is fine` (+ optional "leave off the build number").
- Safety (medium): (b) `Three-part release number, for example 7.4.14 (a leading v is fine)`; suggests "leave out the build number".
- Status: **owner**, follows F1. If F1 = v?: "Three-part release number, for example 7.4.14 (a leading v is fine; leave off the build number)". If strict: "Three-part release number, for example 7.4.14 (leave off the v and the build number)". Both reviewers asked for the build-number clause; GUI and CLI both show a build.
- Owner's decision (2026-12-05): F1 = v?, so the hint is "Three-part release number, for example 7.4.14 (a leading v is fine; leave off the build number)".

## P1 pfsense-ce version_pattern

- Round 1: change to `^2\.\d{1,2}\.\d{1,2}([.-]p\d{1,2})?(-RELEASE(-p\d{1,2})?)?$` / accept `^2\.\d\.\d(\.\d)?(\.p\d)?$` / accept same. Panel: majority original.
- Research (high): own option `^2\.\d{1,2}\.\d{1,2}(-RELEASE)?$`. Netgate source globals.inc builds `product_version_string` with `-p{patch}`; /etc/version `2.7.2-RELEASE`; releases index uses `2.4.5-p1`, SA-20_06 `<= 2.4.4-p3`; no Netgate source uses `.p1`. Probe: exact `2.4.5-p1` rule -> `2.4.5.p1` not_affected (wrong), `2.4.5-RELEASE-p1` not_affected (wrong).
- Safety (medium): same value. Same hazard probe; download name `pfSense-CE-2.9.0-RELEASE-amd64.iso.gz`; Netgate blog "pfSense 2.4.5-RELEASE-p1". Original (a) wrongly unverifies `2.7.2-RELEASE`.
- Status: **decided** `^2\.\d{1,2}\.\d{1,2}(-RELEASE)?$`. The round-1 majority value accepts `.pN`, which the probe (judge re-run) shows gives a wrong not_affected against an exact `-p1` rule; that objection is unanswered for the original, and both new reviewers chose the same safe option. Patch-level CE releases are all unsupported (versions.html), so the cost is small.

## P2 pfsense-plus version_pattern

- Round 1: change (also accept -RELEASE) / accept `^\d{2}\.\d{2}(\.\d)?(-p\d)?$` / accept same. Panel: majority original. Thin: 1 fixture string.
- Research (medium): `^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$`. 21.02-p1 is the only Plus patch release, unsupported. No vendor page shows Plus `-RELEASE` (forum leads only).
- Safety (medium): same value. Probe: real records `< 26.07.1` correct for -RELEASE forms; `21.02-p1` -> unverified on all 17 real records.
- Status: **owner**. New value overturns the round-1 majority, and no probe shows the original value (which accepts only `21.02-p1`, not `.p1` or `-RELEASE-p1`) giving a wrong not_affected. The wrong-not_affected forms are already rejected by the original.
- Owner's decision (2026-12-05): switch to `^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$`. P4's hint therefore gets "(-RELEASE also accepted)".
- Question: For pfSense Plus, switch to `^\d{2}\.\d{2}(\.\d{1,2})?(-RELEASE)?$` (accept -RELEASE, reject the one unsupported -p1 release; matches CE) or keep round 1's `^\d{2}\.\d{2}(\.\d)?(-p\d)?$`?

## P3 pfsense-ce version_hint

- Round 1: three variants; panel majority: "2.x.y, for example 2.8.1; a patch level such as 2.4.5-p1 shows as unverified".
- Research (high): "2.x.y as shown on the dashboard, for example 2.8.1 or 2.7.2-RELEASE; a patch level such as 2.4.5-p1 shows as unverified".
- Safety (high): "2.x.y, for example 2.8.1 (2.8.1-RELEASE also accepted); a patch level such as 2.4.5-p1 shows as unverified". Probe: hints (a) `.p1` and (c) `-p1` advertise forms that always give unverified.
- Status: **decided**. Same meaning in both; same as round-1 majority plus the -RELEASE clause that P1 (decided) now accepts. Value: "2.x.y, for example 2.8.1 (2.8.1-RELEASE also accepted); a patch level such as 2.4.5-p1 shows as unverified".

## P4 pfsense-plus version_hint

- Round 1: panel majority: data tester's "YY.MM, for example 25.11.1; a -pN patch level shows as unverified".
- Research (medium): "YY.MM with an optional .N ..., for example 25.11.1 or 24.11-RELEASE; a patch level such as 21.02-p1 shows as unverified".
- Safety (high): "YY.MM or YY.MM.N, for example 25.11 or 25.11.1 (-RELEASE also accepted); a patch level such as 21.02-p1 shows as unverified". versions.html: patch part omitted when 0. Probe: 21.02-p1 unverified on all 17 Plus records.
- Status: **decided** on the core: "YY.MM or YY.MM.N, for example 25.11 or 25.11.1; a patch level such as 21.02-p1 shows as unverified". Matches the round-1 majority and both reviewers. The "(-RELEASE also accepted)" clause is added only if the owner picks the new P2 pattern. The -p1 clause holds under either P2 option, because the matcher gives unverified on every real Plus record (probe).
- Owner's decision on P2 (2026-12-05): the new pattern, so the hint includes "(-RELEASE also accepted)".

## W1 fireware-os version_pattern

- Round 1: accept / change to three parts / accept. Panel: none (safety probe unanswered).
- Research (medium): regex (a) on condition the D-22 precision guard ships in the same U2.8 change. Two-part releases are real (`Fireware v12.10` release notes, build 685791). Year scheme quote from v2025.1 notes.
- Safety (high): (c) regex (a), not live until the precision guard exists. Probe `11.10` -> not_affected vs `11.10.4` affected. (b) would only guard the classic line.
- Status: **decided**: `^(\d{4}\.\d{1,2}(\.\d{1,2})?|\d{1,2}\.\d{1,2}(\.\d{1,2})?(\+\d+)?)$`, live only together with the D-22 precision guard (same U2.8 change; if U2.8 is split, the pattern waits). Both reviewers say the same; the probe objection is answered by the gate; no round-1 majority.

## W2 fireware-os platforms

- Round 1: `Default, EUCC, FIPS, T15/T35` / `Default, EUCC, FIPS, T15, T35` / `Default, EUCC, FIPS, T15/T35`. Panel: none.
- Research (high): `Default, EUCC, FIPS, T15, T35`. Probe CVE-2026-13722 at 12.12.2: `T15/T35` not_affected, `T35` affected. FIPS entry live in CVE-2025-9242. WatchGuard blog: 12.5.22 covers "T15, T15-W, T35-DW, and T35-R".
- Safety (high): same value. Probe 138 wrong not_affected from the combined choice (judge re-run shows CVE-2026-13368 rows). Advisory wgsa-2025-00015 has separate FIPS row.
- Status: **decided** `Default, EUCC, FIPS, T15, T35`. Both agree; combined value has an unanswered, re-run probe showing wrong not_affected; safe option chosen by both. Follow-ups (matcher): variants (T35-R, T15-W) and a wrong Default pick still fall back to Default.

## S1 scope: endpoint apps

- Round 1: out, no aliases / out with aliases / out with aliases. Panel: majority out with out-of-scope aliases; adjacent products open.
- Research (high): (b) out of scope with out-of-scope aliases, for FortiClient Mac/Windows/WindowsPAM, FortiClientEMS, Cisco Secure Client, Cisco Secure Endpoint, Jabber for Android, WatchGuard Agent, Mobile VPN with SSL Client, WatchGuard Endpoint Security, WiFiman Desktop, WiFiman Desktop for macOS. Cites D-13 (unmapped string makes the whole vendor unverified). Sequencing: retire a product only in the change that adds its alias.
- Safety (high): same list, same value, same sequencing; exact-string match only. Probe: no corpus record mixes an endpoint string with an in-scope product.
- Status: **decided**. Agrees with round-1 majority; adjacent products settled by both. Blocker: catalog format cannot express out-of-scope aliases yet (check-catalog.ts:144, 0003_seed_catalog.sql:28), so land format + seed + retirement in one PR.

## C2 FMC kind

- Round 1: os / application / application. Panel: none, low stakes.
- Research (high): os. Cisco compat guide: "The Version 7.0+ Firewall Management Center uses the FXOS operating system"; "Upgrading the Firewall Management Center Virtual software automatically upgrades FXOS."
- Safety (medium): os. FMC hardware banner "Cisco Secure Firewall Management Center 4600 v7.1.0 (build 90)"; FMCv deployed as a VM image. No code reads kind.
- Status: **decided** os.

## S2 unifi-os-server kind

- Round 1: application / os / os. Panel: none, low stakes.
- Research (high): application. Ubiquiti blog "Self-hosted software package"; help center "Install the Application".
- Safety (high): application. Download API lists it with category "Software" vs consoles "Firmware". Probe: reading "OS" as host OS, `22.04.5` passes the pattern and gives not_affected on CVE-2026-54401.
- Status: **decided** application. Hint must say "the UniFi OS Server version (for example 5.1.42), not your host's OS version".

## S3-S5 dream-machines, dream-routers, cloud-gateways kind

- Round 1: firmware / hardware / firmware. Panel: majority firmware.
- Research (medium): firmware. ui.com/download/releases/firmware lists "UniFi OS - Dream Machine 6.0.19" etc.
- Safety (high): firmware. Download API `"cat":"Firmware"` for UDM, UDR, UCG lines.
- Status: **decided** firmware for all three.

## C1 ASA version_hint

- Round 1: dotted hint / accept empty / accept empty. Panel: none; only dispute was the need for a source page.
- Research (high): dotted hint; source https://www.cisco.com/web/software/280775065/160837/ASA-9163-Interim-Release-Notes.html: heading "Version 9.16(3)23" lists `cisco-asa-fp1k.9.16.3.23.SPA`. Swapped example to 9.16(3)23.
- Safety (medium): dotted hint, also map `9.16(4.19)`; 9.16(4) notes "Version 9.16.4.19 – May 4, 2023". Probe CVE-2026-76418: `9.16(4)19` and `9.16(4.19)` -> not_listed, `9.16.4.19` affected.
- Status: **decided**. Same instruction; the source-page objection is now answered by Cisco pages. Both example builds exist in CVE-2026-76418 (judge grep). Value: "Dotted form, for example 9.16.4.19. If the device shows 9.16(4)19 or 9.16(4.19), type 9.16.4.19 and keep the build number." Source: the 9.16(3) interim notes URL above. Safety note: the ASA pattern must be dotted-only, since parenthesised input gives not_listed.

## E-map:fortinet and src:https://support.fortinet.com/welcome/#/lifecycle

- Round 1: confirmed / confirmed / unreadable; majority EOS = eol_date, EOES second date, no EEOS without ruling; 7.4-8.0 rows disputed.
- Research: saw the Software tab in Playwright, quoted "Software information last updated date: 2026-11-27" and the 7.4/7.6/8.0 rows; policy text "Engineering Software support for thirty six (36) months ... 'Must Fix' support for an additional eighteen (18) months"; eol_date = EOS, EOES "reduced fixes from"; EEOS optional note only (Elite, FortiGate only, from sb-forticare-elite.pdf). Fetch: unauthenticated POST.
- Safety: saw the page in a browser, same rows; fetched the policy PDF via the page API, quoting "*Access to Long Term Supported firmware ... during the Extended End of Support period is granted only with the prior purchase, and registration, of FortiCare Elite Service Contracts." Same mapping. EOL never enters evaluate().
- Judge re-fetch of the API matched every row.
- Status: **decided**. eol_date = eos; second labelled date = eoes ("reduced fixes from"); eeos never eol_date, optional note "Extended EOS, FortiCare Elite only". Source = the lifecycle page; U3.10 fetches `POST https://support.fortinet.com/app/common/api/nonesec/app/landing/init/support/prodlifecycle` body `{"type":"Software"}`, as_of = lastUpdateTime, dates read from the table (never computed from policy: 7.4 EOES is GA+48 months), fail loudly on shape change.

## src:https://www.sonicwall.com/support/product-lifecycle-tables

- Round 1: confirmed x3, fresh verifier could not see it.
- Research: Playwright on .../TZ-Series/Firmware and NSa-Series/Firmware, quoted "SonicOS 7.3.2 ... Type GR Release Date 2026-02-23 EOS Date 2027-02-23 Status General Release" and other rows; Limited Support defined but no date column.
- Safety: claude-in-chrome on the same views, quoted rows; found 7.0.1-5169 exception (EOS 2026-09-30) and blank EOS for 6.5.5.1; curl blocked by Incapsula.
- Status: **decided**. Valid SonicOS source (Firmware view per series). eol_date = "EOS Date"; no Limited Support date (none published); blank EOS = no announced end (null date); map by exact release label, most specific row wins, else catch-all "and older" row by <= comparison, else unknown. Not fetchable headless: browser or manual read with as_of. Packet's "no firmware source" is wrong.

---

## New findings

1. `packages/matcher/src/evaluate.ts:183-192` selectByPlatform compares the user's platform whole; record values are split. Any combined or variant value (T15/T35, T35-R, T15-W) falls back to Default and can give a wrong not_affected (probe: CVE-2026-13368, CVE-2026-13722). Fix: split both sides, or unverified when the user's platform matches no entry and the record has platform-specific entries; lint catalog platforms for `/` and `,`.
2. `packages/matcher/src/profiles.ts:81` pfsense clean strips `-RELEASE-pN` from CVE-side bounds too: a bound `lessThan 2.4.5-RELEASE-p3` becomes hi 2.4.5, so unpatched 2.4.5 gives not_affected. Latent (no corpus record uses it). Fix: strip only `-RELEASE`, keep `-pN` (non-orderable -> unverified), with a normalizer_version bump and fixture test.
3. evaluate (exact rules): a non-orderable input against an exact rule uses string equality and a miss is false, not incomparable, so decorated input (`FortiOS 8.0.0`, `8.0.0 build1234`, `9.16(4)19`) gives not_affected/not_listed. The version_pattern gate must run before evaluate() (D-22 null pattern => unverified enforced first).
4. D-22 precision guard is not built (`grep -rn precis packages/` empty). Two-part input flips verdicts (Fortinet `7.4`: 68 affected->not_affected; Fireware `11.10`). Must ship with any pattern going live.
5. CVE-2026-59839 (corpus `docs/research/data/priority-corpus-2026-12-02/cve/CVE-2026-59839.json`) has `lessThan "7.2.*"` / `"7.0.*"` / `"6.4.*"`; research probe says these normalise to unparsed and make every FortiOS version unverified for that record. The pilot fixture copy has plain bounds, so the regression does not cover the shape. Consider a wildcard-upper-bound rule (normalizer bump).
6. Out-of-scope alias candidates outside S1: `catalog/vendors/fortinet.json:444` FortiSIEMWindowsAgent and `catalog/vendors/qnap.json:243` QcalAgent (host agents). Need a scope ruling.
7. UniFi console patterns `^\d{1,2}\.\d{1,2}\.\d{1,3}$` accept Network application versions (9.0.114, 10.0.162) and host OS strings (22.04.5), which give not_affected against `< 5.1.19` (CVE-2026-54401, CVE-2026-55116). Version hints must name the UniFi OS version; consider a tighter major range.
8. Packet errors: k-catalog packet says pfSense CE uses `.pN` (Netgate uses `-pN`; tags use `_N`); k-eol packet says SonicWall has no firmware source and Fortinet hardware tab unconfirmed (API `{"type":"Hardware"}` works).
9. `.playwright-mcp/` is untracked and not git-ignored at the repo root (git status `?? .playwright-mcp/`); also untracked `deno.lock`.
10. SonicWall firmware rows overlap (7.0.1-5169 vs "7.1.x and 7.0.X"); U3.10 must pick the most specific row or unknown, never a train-prefix match.
