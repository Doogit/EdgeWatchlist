# U0.12b: matcher results vs a product-level alert tool (2026-12-07)

## Outcome (2026-12-07)

U0.12b is closed on this modelled comparison. The owner chose not to run the SecAlerts trial. The exit item "what each tool actually reported per sample device" is not met; the owner waived it on 2026-12-07. The numbers come from public data only: against the 214 alerts a product-level tool would raise (modelled, not observed), we say 138 affected, 65 not affected, 11 not listed and 0 unverified, so 76 alerts (35.5%) drop for this 18-row sample.

Done without accounts or trials, so nothing here was observed inside OpenCVE or SecAlerts. The baseline is a model of a product-level tool built from our own fixtures. See section 5 for what was not done.

## 1. What each tool publicly says it matches on (re-read 2026-12-07)

| Tool | Matching basis | Source |
|---|---|---|
| OpenCVE | "Users can subscribe to specific vendors or products." Versions are listed only as CVE detail fields, not as a matching criterion. How vendor/product are derived (CPE or otherwise): not stated | https://docs.opencve.io/ |
| SecAlerts | The introduction page describes no matching method. It says data comes from "vendor advisories, package managers, and news forums". Whether alerts are version-aware: not stated | https://docs.secalerts.co/getting-started/introducing-secalerts |

Earlier observations (pricing, tiers, self-host) are in `docs/research/wedge.md`. A docs page on OpenCVE subscriptions (`/guides/subscriptions/`) returned 404, so no deeper page was read.

## 2. Method

- Data: `packages/matcher/fixtures/pilot-cves.json`, cohorts `oct` and `nov` (330 CVEs from seven vendors).
- Watchlist: `packages/matcher/scripts/sample-watchlist.json` (18 rows, the proof-run sample, not anyone's real gear).
- Our result: `npx tsx scripts/proof.ts watch ...` (output in section 3).
- Baseline "product-level tool": it alerts on every CVE whose CNA data names the product, whatever the installed version. This is an assumption: OpenCVE's pages say users subscribe to products but do not say whether alerts are version-filtered. It is a model, not an observation of OpenCVE, and the 35.5% headline depends on it. It uses the fixture's `named` set, which is not the same as OpenCVE's own product list.
- NVD CPE is used only as a second baseline column (`hasNvdCpe`, a CVE-level flag captured with the fixtures: the CVE had any NVD CPE configuration). It is never used by the matcher. The flag does not say the CPE is for the watchlist product, and NVD enrichment lags, so it is an upper bound on what a CPE-fed tool could have shown at capture time.

## 3. Results

Command output, from `packages/matcher`:

```
product | installed | CVEs naming product | affected | not affected | not listed | unverified
FortiOS | 7.4.8 | 10 | 7 | 3 | 0 | 0
FortiOS | 7.6.8 | 10 | 1 | 9 | 0 | 0
FortiManager | 7.4.11 | 46 | 35 | 11 | 0 | 0
SonicOS | 7.1.3-7015 | 7 | 7 | 0 | 0 | 0
SonicOS | 7.3.4-7020 | 7 | 0 | 0 | 7 | 0
SMA1000 | 12.5.0-03100 | 4 | 0 | 0 | 4 | 0
Cisco Secure Firewall Threat Defense (FTD) Software | 7.2.5 | 13 | 13 | 0 | 0 | 0
Cisco Secure Firewall Threat Defense (FTD) Software | 7.7.11 | 13 | 13 | 0 | 0 | 0
Cisco Meraki MX Firmware | 17.6 | 7 | 7 | 0 | 0 | 0
Cisco NX-OS Software | 9.3(7a) | 13 | 13 | 0 | 0 | 0
UniFi Access Application | 4.3.20 | 7 | 7 | 0 | 0 | 0
airMAX M | 6.3.26 | 4 | 0 | 4 | 0 | 0
Fireware OS | 12.11.2 | 17 | 16 | 1 | 0 | 0
Fireware OS | 2026.4 | 17 | 0 | 17 | 0 | 0
Hybrid Backup Sync | 26.4.0.500 | 2 | 2 | 0 | 0 | 0
File Station 5 | 5.5.6.5243 | 3 | 0 | 3 | 0 | 0
pfSense CE | 2.8.1 | 17 | 17 | 0 | 0 | 0
pfSense Plus | 26.07.1 | 17 | 0 | 17 | 0 | 0
```

Totals over the 18 rows (summed from the table):

| Measure | Count |
|---|---|
| Alerts a product-level tool would raise (CVEs naming the product) | 214 |
| We say affected | 138 (64.5%) |
| We say not affected | 65 (30.4%) |
| We say not listed | 11 (5.1%) |
| We say unverified | 0 |

Noise reduction: 76 of 214 product-level alerts (35.5%) are not affected or not listed for the installed version. Rows with a patched or newer version show it best: Fireware OS 2026.4 17 to 0, pfSense Plus 26.07.1 17 to 0, FortiOS 7.6.8 10 to 1 (CVE-2026-106175, range `>= 7.6.0 and <= 7.6.8`), File Station 5 3 to 0, airMAX M 4 to 0. Rows with an old version gain nothing (e.g. pfSense CE, FTD 7.2.5 and 7.7.11, NX-OS, Meraki, UniFi Access, Hybrid Backup Sync): the product-level tool and ours agree.

Caveat: the 18 rows were picked to include patched and unpatched pairs. The 35.5% is for this sample, not a general rate.

### Cases where we say not listed or unverified but a product-level tool would alert

- Unverified: none in this sample.
- Not listed: 11 CVEs, all with reason "outside every stated version; vendor declared no default".
  - SonicOS 7.3.4-7020: CVE-2026-107154, CVE-2026-107155, CVE-2026-19703, CVE-2026-19868, CVE-2026-77708, CVE-2026-77709, CVE-2026-82308 (7).
  - SMA1000 12.5.0-03100: CVE-2026-102255 to CVE-2026-102258 (4).
  - These are the cases to check first. Without a vendor default we cannot say "not affected", so the result is the weaker `not_listed`, which is shown to the user. A product-level tool would alert on all 11. Whether the installed versions are really unaffected needs a vendor advisory check; not done here.

### NVD CPE baseline (comparison only)

- 35 of the 214 product-level CVEs (16.4%) carry any NVD CPE configuration in the fixtures. A CPE-fed tool could have shown at most those 35 at capture time.
- Of our 138 affected results, 121 (87.7%) have no NVD CPE flag. Example: FortiManager 7.4.11 has 35 affected, 0 with a CPE flag. Fortinet, Cisco NX-OS and Meraki rows show 0 flagged.
- Known exploited: 4 row hits are KEV-listed (SonicOS 7.1.3, SonicOS 7.3.4, FTD 7.2.5 and 7.7.11 each name 1; a CVE named by two rows counts twice). We say affected for three of those rows; SonicOS 7.3.4-7020 has its KEV CVE under `not_listed`, which is worth a look.

This second point depends on the fixture's `hasNvdCpe` flag at capture time; it says nothing about what OpenCVE shows today.

## 4. What this does and does not show

- Shows: on this sample, version-aware matching removes about a third of the alerts a product-level tool raises, and, on these fixtures, more of our affected results had no CVE-level NVD CPE flag at capture than had one (121 of 138; the flag is CVE-level, not product-level).
- Does not show: what OpenCVE or SecAlerts actually do on these devices. Both may add version logic that their public pages do not describe.

## 5. Not done (waived by the owner, 2026-12-07)

Project rule: an agent does not create accounts on third-party tools, and real inventory is not entered into them. Not run:

1. OpenCVE free tier (a 5-subscription cap, read on https://www.opencve.io/pricing on 2026-11-25; see `docs/research/wedge.md` section 1): subscribe to the sample products and record whether alerts are version-aware. Needs the owner's account.
2. SecAlerts trial: add the sample watchlist and record per-device output. Needs the owner's account. Trial length and cost are not confirmed here; `docs/research/wedge.md` section 2 gives them only from a search summary, and the pricing page returned no text.
3. The owner confirms `sample-watchlist.json` is not their real gear before it goes into either tool.

So the U0.12b exit item "what each tool reported per sample device" is unmet and waived. `docs/research/wedge.md` section 5 marks the tool columns "Not run (waived 2026-12-07)".
