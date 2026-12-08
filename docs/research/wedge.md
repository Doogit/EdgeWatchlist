# Wedge research: what existing alerting tools do (U0.12a)

Observed 2026-11-25 from public pages only. No accounts were created. Every observation has a source URL. Page text was read through an automated summary of each page, so quotes are as the summary returned them. Anything I could not confirm is marked.

## 1. OpenCVE (observed 2026-11-25)

| Fact | Observation | Source |
|---|---|---|
| What it is | Platform to "explore, enrich, and track vulnerabilities from NVD, MITRE, CISA, Redhat and other trusted sources". Claims "400k+ CVEs across 46k+ vendors and 245k+ products" | https://www.opencve.io/ |
| Subscriptions | Users "subscribe to specific vendors or products". Subscriptions are grouped by organisations and projects | https://docs.opencve.io/, https://github.com/opencve/opencve |
| Version-level matching | Not described. "Versions" is listed only as a CVE detail field. Marketing page says "Products and versions mapped to your environment" under AI Enrichment, with no explanation of how. Whether an alert fires only for an affected version: not stated on any page I read | https://docs.opencve.io/, https://www.opencve.io/ |
| Data source | MITRE, Vulnrichment, NVD, RedHat (github README adds "..." so the list is partial). CPE is not named as a source; it appears only as a CVE detail field. How vendor/product names are derived: not stated | https://docs.opencve.io/, https://github.com/opencve/opencve |
| Pricing (prices) | The pricing page shows no amounts for any tier ("/ month" only). Yearly billing gives "2 bonus months". Extra Pro capacity: subscription $1/month or $10/year, project $5/$50, user $5/$50, automation $5/$50 | https://www.opencve.io/pricing |
| Free tier limits | Free: 1 project, 1 user, 1 automation, 5 subscriptions, 100 API calls/hour, no report retention. Email notifications. Starter: 3/3/3/15, 1,000 calls/hour, 1 month retention, adds Slack and webhooks. Pro: 10/10/10/50, 5,000 calls/hour, 12 months. Enterprise: unlimited, 24 months. Notifications unlimited on all tiers | https://www.opencve.io/pricing |
| Self-host | Yes, Docker. Needs Debian 11/12 or similar, Docker 25+ with Compose V2, 4 cores, 4 GB RAM, about 25 to 30 GB disk. Stack: Django, Airflow, Redis, PostgreSQL, Nginx | https://docs.opencve.io/deployment/ |
| Licence | Community edition under a Business Source License (BSL): no-cost use, some commercial activity restricted. Marketing page: commercial on-premise use such as reselling or monitoring customers' products needs a commercial licence | https://github.com/opencve/opencve, https://www.opencve.io/ |

Note: a search-engine summary quoted "3 projects, 3 users, 3 automations, 15 subscriptions" as the free tier. The pricing page itself shows those numbers under Starter, so I use the page.

## 2. SecAlerts (observed 2026-11-25)

| Fact | Observation | Source |
|---|---|---|
| What it is | Alert service drawing on "100+ sources, including vendors, researchers, forums, and blogs". Software is organised into Stacks; Channels are Email, Slack, Teams, Webhook; Alerts filter by Severity, Known Exploited, EPSS, Trending | https://www.bleepingcomputer.com/news/security/stop-waiting-on-nvd-get-real-time-vulnerability-alerts-now/ (sponsored article) |
| Input | Software added manually, by file (CSV, XLSX, SPDX), or by a local scan script that builds an SBOM. Dashboard reportedly shows "Which software and versions have been affected" | same |
| Version-level matching | The method is not explained on any page I could read. Docs say data comes from "vendor advisories, package managers, and news forums" | same; https://docs.secalerts.co/getting-started/introducing-secalerts |
| Price | **$90/month (Starter), or $990/year**: 1,000 software items, 2 users, 2 alert groups. Corporate $390/month or $4,290/year. Enterprise unlisted. USD, 30-day free trial, no card. The owner's $90/month figure matches. **Caveat:** secalerts.co/pricing returned no text to my fetch tool; these numbers come from a web-search summary of that page, which said it was last indexed about a year ago. Re-confirm in a browser before quoting | https://secalerts.co/pricing (via search summary, not read directly) |
| Self-host | Not observed | n/a |
| Not readable | secalerts.co home and /alerting returned empty text | n/a |

## 3. Free or free-tier alternatives for the per-device comparison

| Tool | What it would show per device | Limits observed | Source |
|---|---|---|---|
| OpenCVE hosted free tier | Vendor/product subscription alerts and CVE pages with per-CVE version details. Per-version verdict: not stated, to be tested | 5 subscriptions. The sample watchlist spans 7 vendors and 14 distinct products (18 rows), so one account covers only part of it. Needs an account (owner creates it) | https://www.opencve.io/pricing |
| OpenCVE self-hosted | Same as hosted, no stated subscription cap in docs I read | Docker host, 4 cores, 4 GB RAM, 25 to 30 GB; BSL licence, internal use only | https://docs.opencve.io/deployment/, https://github.com/opencve/opencve |
| CVE-Alert (Dataforge) | Vendor and product subscription, email alerts; source is CVE.org cvelistV5. Version: not mentioned, so likely product level only | Free; no limits stated; needs sign-up | https://dev.to/carlvon77/introducing-cve-alert-free-real-time-vulnerability-tracking-by-dataforge-4230, https://cve-alert.app.dataforgecanada.com |
| SecurityOnline CVE Alerts, free | Vendor-level only, KEV and EPSS alerts | Up to 3 vendors; Pro $7/month, Team $29/month. Not useful for per-device versions | https://securityonline.info/cve-alerts/ |

**Recommendation: OpenCVE hosted free tier.** It is the only free option whose public pages mention versions and a product catalogue, and it is the closest like-for-like to SecAlerts (vendor/product subscriptions, CVE data). With 5 subscriptions, the sample watchlist needs three batches at product level (14 products) or two at vendor level (7 vendors). Fall back to self-hosted OpenCVE if the cap blocks the comparison and the owner has a spare Linux host. CVE-Alert is a second check for the product-level baseline. Whether OpenCVE tells an owner of a patched version "not affected" is the question U0.12b must answer; no public page says.

## 4. Wedge (observed facts only)

- The tools above take vendor or product subscriptions. For OpenCVE, CVE-Alert and SecurityOnline, no page I read says that an alert is suppressed when the installed version is outside the affected range. For SecAlerts a dashboard "shows which software and versions have been affected", but the method is not published.
- All of them are hosted services. The user lists their software with the service (SecAlerts also accepts CSV/SBOM uploads and a scan script). Edge Watchlist matches on the user's side, so no inventory is sent.
- None of the pages I read say what happens when a record's version data cannot be parsed. Edge Watchlist reports `unverified` and shows it.
- Our pilot found the cost of product-level matching on a patched device: FortiOS 7.6.8 has 10 CVEs naming the product, 1 affected; Fireware OS 2026.4 has 17 naming it, 0 affected (`docs/research/pilot-proof-results.md`).
- Limits: this is a reading of public marketing and docs pages. It does not show how any tool behaves on a given version; that is U0.12b.

## 5. Per-device comparison (sample-watchlist.json, not the owner's real gear)

Our column is from `docs/research/pilot-proof-results.md` section 2 (Oct to Nov 2026 CVEs, 24 Nov 2026). "Named" is CVEs naming the product. Where the pilot doc has no row, the cell is "not in pilot table".

| Vendor | Product | Version | Our pilot result (named: affected / not affected / not listed) | OpenCVE free | SecAlerts | CVE-Alert |
|---|---|---|---|---|---|---|
| Fortinet | FortiOS | 7.4.8 | 10: 7 / 3 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Fortinet | FortiOS | 7.6.8 | 10: 1 / 9 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Fortinet | FortiManager | 7.4.11 | 46: 35 / 11 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| SonicWall | SonicOS | 7.1.3-7015 | 7: 7 / 0 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| SonicWall | SonicOS | 7.3.4-7020 | 7: 0 / 0 / 7 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| SonicWall | SMA1000 | 12.5.0-03100 | 4: 0 / 0 / 4 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Cisco | Secure Firewall Threat Defense (FTD) | 7.2.5 | 13: 13 / 0 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Cisco | Secure Firewall Threat Defense (FTD) | 7.7.11 | not in pilot table | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Cisco | Meraki MX Firmware | 17.6 | not in pilot table | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Cisco | NX-OS | 9.3(7a) | 13: 13 / 0 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Ubiquiti | UniFi Access Application | 4.3.20 | 7: 7 / 0 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Ubiquiti | airMAX M | 6.3.26 | 4: 0 / 4 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| WatchGuard | Fireware OS | 12.11.2 | 17: 16 / 1 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| WatchGuard | Fireware OS | 2026.4 | 17: 0 / 17 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| QNAP | Hybrid Backup Sync | 26.4.0.500 | 2: 2 / 0 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| QNAP | File Station 5 | 5.5.6.5243 | 3: 0 / 3 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Netgate | pfSense CE | 2.8.1 | 17: 17 / 0 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |
| Netgate | pfSense Plus | 26.07.1 | 17: 0 / 17 / 0 | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) | Not run (waived 2026-12-07) |

All tool cells: not run. U0.12b closed on a modelled comparison (`docs/research/2026-12-07-u0-12b-comparison.md`); nothing in them was observed.
