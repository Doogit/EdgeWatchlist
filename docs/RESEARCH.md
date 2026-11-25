# Research summary

Everything here was gathered on 24 Nov 2026. Detail and sources are in `docs/research/`.

| File | What it holds |
|---|---|
| `research/competitor-landscape.md` | Existing products, their operating models and prices, the data landscape, adjacent free tools, demand evidence. About 4,700 words with source links |
| `research/data-coverage-measurements.md` | Our own measurements of CVE records for edge and appliance vendors and for open-source operating systems |
| `research/pilot-proof-results.md` | Parse rates, the sample watchlist, and the accuracy check against vendor advisories |
| `research/accuracy-sample.json` | The 49 CVEs sampled for the accuracy check, with parsed rules and reference links |
| `research/scripts/` | The scripts behind the measurements |

## What the research established

### 1. The whole product does not exist; parts of it do

- **Closest competitor:** SecAlerts. Paid only, from $990 a year, with inventory upload, a collector script and version-aware alerts. No free tier, no guest access. Its matching method is undocumented and untested by us.
- **Crowded low end:** a dozen or more hosted alert services at $7 to $170 a month (OpenCVE, cvefeed.io, Vulmon, stack.watch, vuln.today and others). They match by vendor, product or keyword and cap free use at 1 to 10 items.
- **Not found in any hosted product:** guest watchlists with a private feed URL; free version-level matching across commercial gear; bundled scripts for the user's side.
- **Paywalled almost everywhere:** personal feed URLs, API volume, real-time delivery, chat and webhook integrations.
- **Watch:** OpenCVE already uses a model to extract vendor and product, and describes version filtering as planned.

### 2. The gap is edge gear, not endpoints

- Endpoint software is covered free: Action1 (200 endpoints), Wazuh, Defender for Business at $3 per user.
- Edge gear is not: agents cannot run on it, Nessus Essentials is down to 5 non-commercial IPs, and Greenbone's community feed has limited coverage of enterprise appliances compared with its paid feed (greenbone.net/en/feedvergleich).
- Insurer data puts the risk there. Coalition's 2025 claims ranked SonicWall, Fortinet and Cisco as the most-targeted VPN vendors. The At-Bay 2026 InsurSec Report (2025 claims; **verify** until the PDF is read) attributed 73% of 2025 ransomware claims to a VPN entry point and 27% to SonicWall devices.

### 3. The data needed already sits in CVE records

Measured on 1,206 CVEs from 33 edge and appliance vendors, 1 Oct to 24 Nov 2026:

| Measure | Result |
|---|---|
| Have NVD CPE | 4.3% |
| Have a CNA vendor and product name | 100% |
| Clean, machine-parseable versions | 75.3% |
| Mix of clean and vendor-specific strings | 5.0% |
| Vendor-specific strings only | 17.0% |
| Fixed versions only, or "all versions" | 2.7% |

The vendor-specific strings are patterned, with a handful of shapes per vendor. The hard remaining problem is identity: the same product appears under different names, and only 8 to 10% of new CVEs carry a CNA-supplied CPE (population not stated in the sources: **verify**; for the 33 edge and appliance vendors above it is 19.8%, `docs/research/data-coverage-measurements.md`). The pfSense count is 20 in the coverage measurements and 19 in the pilot results; the two use different record filters and have not been reconciled.

### 4. Per-CVE enrichment with a model is redundant

VulnCheck and Anchore give CPE data away, Vulners and Volerion sell it, and NIST has run its own model-based workflow since August 2026. Nobody has published accuracy for model-generated version ranges. A model is useful here only for suggesting product aliases.

### 5. The pilot proof

| Measure | Result |
|---|---|
| Pilot-vendor records normalised, Oct to Nov (330 CVEs, 11,583 rules) | 100% |
| Held-out July records normalised on the first run | 70 of 72 |
| Advisory checks that agreed | 29 of 33 |
| Advisories that could not be read | 16 of 49 |

Three disagreements: a third-party record that was too narrow (a real false negative), a Cisco record that appears to list fixed releases as affected, and a Fortinet record that could not be resolved because its advisory covers four CVEs in one table.

### 6. Demand is stated, payment is not

Practitioners repeatedly ask for "alerts only for what I run". No source states a price anyone would pay, and look-alike launches show very little traction. This is why the project is non-commercial (D-02). The plausible outside triggers are PCI DSS 6.3.1, CIS safeguard 7.1, Cyber Essentials' 14-day firmware rule, insurer patch windows and MSPs.

## Limits to keep in mind

- No competitor product was tested hands-on; feature claims come from vendor pages.
- Several prices are third-party or cached (SecAlerts, OpenCVE).
- The coverage measurements count the presence of data, not its correctness. The accuracy check is the only correctness evidence, and it covers 33 records.
- The vendor list for the 1,206-CVE measurement was rough and included some non-edge products.
- Seven pilot vendors were chosen partly because they looked tractable.
