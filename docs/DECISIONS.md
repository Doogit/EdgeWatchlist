# Decisions

One entry per decision, newest design round first within each group. Status values:

- **Decided (the owner)**: stated by the owner in the design conversation of 24 Nov 2026.
- **Accepted default**: proposed by Claude, offered as a default, not objected to. Cheap to revisit.
- **Proposed**: drafted by Claude, not yet reviewed. Needs a yes or no before code depends on it.
- **Evidence**: follows from a measurement or the pilot proof; see `docs/RESEARCH.md`.

Change a decision by editing its entry and adding a dated line, not by deleting it.

## Purpose and scope

| ID | Decision | Why | Status |
|---|---|---|---|
| D-01 | Build a hosted web app that tells small organisations which new vulnerabilities apply to the versions they run. | Small organisations cannot afford commercial intel feeds and have no good free alternative. | Decided (the owner) |
| D-02 | Non-commercial. It does not need to make money; it needs to be useful to small companies and the open-source community. | Removes the weakest part of the evidence (willingness to pay) from the critical path. | Decided (the owner) |
| D-03 | Match at version level, not product level. | Product-level alerts are too noisy to act on. In the proof a patched device dropped from 17 alerts to 0. | Decided (the owner), confirmed by Evidence |
| D-04 | First lane is edge and network gear: firewalls, VPN appliances, switches, access points, NAS. | Agents cannot inventory it, free scanners dropped it, NVD stopped enriching it (4.3% of these CVEs had NVD CPE), and it is where small-business ransomware starts. | Accepted default, Evidence |
| D-05 | Pilot vendors: Fortinet, SonicWall, Cisco, Ubiquiti, WatchGuard, QNAP, pfSense. | Top three are the most-targeted VPN vendors in 2025 insurer claims; the rest are common small-organisation gear. Zyxel was dropped (6 CVEs in the window, all ISP gateways). | Accepted default |
| D-06 | General-purpose Linux distributions are out of the pilot. | "Ubuntu 22.04" is not a matchable key; distros backport fixes, the data lives in distro trackers and OSV, and free agent tools already cover it. | Accepted default, Evidence |
| D-07 | Open-source packages are a later lane built on OSV data, not on our own enrichment. | The data is already clean and openly licensed; the gap is elsewhere. | Accepted default |
| D-08 | The open assets are the product catalog (CC0) and the matcher with its vendor profiles (Apache-2.0). | Other projects (OpenCVE, Wazuh, Dependency-Track users) can reuse them; this is the contribution to the community. | Accepted default |
| D-09 | Primary user is the MSP technician looking after several clients' edge gear; the sole IT person at a small organisation comes second. Design choices that trade one against the other favour the MSP. | Added 2026-11-24 in the design review. MSPs feel the alert noise across many clients and can carry the feed into their ticketing. Consequences for PRD personas, multi-client views and inventory input are being worked through in the grill-me pass. | Decided (the owner) |

## Data

| ID | Decision | Why | Status |
|---|---|---|---|
| D-10 | The CVE record's CNA `affected` block is the primary source of applicability. NVD CPE is not used for matching. | Every one of 1,206 appliance-vendor CVEs carried a CNA vendor and product; three quarters had clean version data before any vendor-specific work. | Evidence |
| D-11 | Ingest from the CVE List (cvelistV5) every 30 to 60 minutes. CISA KEV on the same schedule. EPSS daily. | The owner asked for a 30 to 60 minute cadence. EPSS only publishes daily. | Decided (the owner) for cadence. 2026-11-24 (the owner, review B8): poll `deltaLog.json` every 15 minutes. Target: a record appearing in cvelistV5 is in our published rules data within 60 minutes at p95. The user's own CLI schedule is outside the target; docs recommend hourly. Ingest lag and publish lag are measured separately |
| D-12 | Do not build on VulnCheck community data. | Its attribution page permits commercial use, but its general terms restrict non-commercial use and competing products. Not worth the ambiguity. | Evidence |
| D-13 | Persist full CVE records only for vendors in the catalog. | About 30,000 CVEs were published in eight weeks; storing all of them would outgrow a free database tier within a year. | Decided (the owner), 2026-11-24; was Proposed. 2026-11-24 (the owner, review B3/B4): vendors are matched loosely at ingest (profile pattern or known assigner) and near-misses are logged, not dropped. A catalog-vendor entry whose product string is not mapped makes every device of that vendor `unverified` ("product name not yet mapped: X") until resolved; the maintainer is alerted after 24 hours; adding an alias re-publishes the CVE's rules. Coverage window: all catalog-vendor CVEs published since 2024-01-01 plus every older KEV CVE for those vendors; every output states the window |
| D-14 | Do not scrape vendor advisory pages. | Three of seven pilot vendors serve advisories through JavaScript; they returned no text. Machine-readable vendor feeds are a later cross-check where they exist. | Evidence |

## Matching

| ID | Decision | Why | Status |
|---|---|---|---|
| D-20 | Matching is deterministic code. No model is involved in deciding a verdict. | A verdict must be explainable and repeatable. Models are limited to suggesting product aliases for human review. | Accepted default. 2026-11-24: Decided (the owner, review B6), to match CLAUDE.md rule 1 |
| D-21 | Four verdicts: `affected`, `not_affected`, `not_listed`, `unverified`. | SonicWall and Cisco declare no default status, so "outside every stated range" is not the same as "vendor says unaffected". | Evidence. 2026-11-24 (the owner, review B1): `not_listed` is not shown as an item by default but is never counted as noise. Each device shows "N CVEs the vendor did not mention for this version" with a drill-down; CLI output carries its own count; "noise removed" counts only `not_affected`; the safe-version table treats `not_listed` as "not mentioned", not safe |
| D-22 | Anything we cannot parse or compare becomes `unverified` and is shown. Nothing is silently dropped. | A silent miss is the worst failure this tool can have. | Accepted default. 2026-11-24: Decided (the owner, review B6), to match CLAUDE.md rule 2. 2026-11-24 (the owner, review B5): each catalog product carries a version pattern; a version that fails it, or is less precise than the rule bounds, is `unverified` ("version format not recognised"). Input is still accepted. Needs a matcher version bump |
| D-23 | Vendor-specific knowledge lives in small profiles with fixtures from real records. | Three of seven vendors needed specific code, each under 20 lines. | Evidence |
| D-24 | SonicWall "X and older versions" statements are scoped to their own release train. | Confirmed against advisories SNWLID-2026-0014 (Gen7, Gen8) and SNWLID-2026-0017 (12.4, 12.5). Without it a patched Gen7 device matches the Gen8 statement. | Evidence. 2026-11-24 (the owner, review B2): asymmetric. A version inside another stated train stays unmatched; a version below the lowest stated train or between trains (for example Gen6 6.5.4) is `unverified` ("vendor did not mention this train"). Needs Gen6 and between-train fixtures |
| D-25 | A watchlist item may carry an optional model or platform. | WatchGuard publishes different fixed versions for T15/T35 and for other models. | Evidence |
| D-26 | When a record is filed by someone other than the vendor and lists only exact versions, other versions are `unverified`, not `not_listed`. | CVE-2026-92182 (filed by ZDI) listed only pfSense 2.8.1 while Netgate's advisory covers CE up to 2.9.0 and Plus up to 26.07. | Decided (the owner), 2026-11-24; was Proposed. Evidence. Not built yet. |
| D-27 | The matcher is TypeScript with no runtime dependencies. | It runs unchanged in Supabase Edge Functions (Deno) and Netlify Functions (Node). | Accepted default |

## Product

| ID | Decision | Why | Status |
|---|---|---|---|
| D-30 | Guests can save a watchlist and get a feed without an account. | The owner asked for guest profiles. No competitor offers it, and a watchlist not tied to an identity is safer to hold. | Decided (the owner). 2026-11-24: superseded by D-38; there are no server-side watchlists in v1 |
| D-31 | v1 has guest watchlists only. No sign-in (Clerk) until a feature needs it, such as email delivery. | Less to build and less personal data to hold. | Accepted default. 2026-11-24: still no sign-in, now because D-38 holds no user data at all |
| D-32 | Each watchlist has two secrets: a read-only feed token and a manage token. | The feed URL gets pasted into readers and scripts; it must not be able to edit or delete the list. | Proposed. 2026-11-24: moot under D-38 (no tokens in v1) |
| D-33 | v1 delivery is a JSON feed and an RSS feed. Email, Slack, Teams and webhooks come later. | Pull-only needs no contact details and no outbound sending. | Accepted default |
| D-34 | Prioritisation is a fixed rule table over KEV, EPSS, CVSS and two user tags (internet-facing, criticality). | The owner asked for help prioritising; a rule table is explainable. Thresholds in `docs/ARCHITECTURE.md` are a first guess. | Decided (the owner), 2026-11-24; was Proposed. Computed in the CLI from public signals (D-48); thresholds stay a first guess (Q-02), tuned after the Phase 4 pilot sessions |
| D-35 | Every match keeps a dated history (first seen, verdict changes, acknowledged). | It doubles as evidence for PCI DSS 6.3.1 and CIS 7.1 style "identify and rank" requirements. | Decided (the owner), 2026-11-24; was Proposed. 2026-11-24: under D-38 the history lives in the user's local state file, not our database |
| D-36 | Watchlists expire after 180 days without a feed fetch or edit. | A watchlist is a map of someone's attack surface; do not keep it longer than it is used. | Proposed. 2026-11-24: moot under D-38 (we hold no watchlists) |
| D-37 | User-side scripts (PowerShell and bash) pull the feed, apply a local policy file and act. They never accept inbound connections. | The owner asked for automation in the user's environment. | Decided (the owner) for the goal; design Proposed. 2026-11-24: the design is replaced by D-38's local CLI, which does the matching itself |
| D-38 | Local-first matching. The server publishes only public data: normalised rules per product as static JSON, plus a change index. Matching runs on the user's side: a single-binary CLI (no install) for MSPs that reads an inventory export and writes per-client results for ticketing, and an in-browser version for small shops that keeps the list in a file the user saves. No inventory, tokens or watchlists are stored server-side in v1. | Decided in the design review grill. An MSP will not hand a third party every client's unpatched inventory, and 30 guest manage links is unworkable. Removes the most sensitive table, token handling, expiry and write rate limits. Costs: no hosted push feed, no server-side usage numbers. Consequences for PRD, ARCHITECTURE, ROADMAP and the schema to be applied after the grill pass. | Decided (the owner) |
| D-39 | Inventory input, all on the user's side. (1) A public "lowest version with no known affected rule" table per product and release train, needing no input. Where a train has a CVE with no fixed version, an enumerated-only list, or unparsed data, the table says so and never implies the train is safe. (2) CLI connectors that read vendor cloud consoles with the MSP's own read-only API key, starting with 1 or 2 vendors (Meraki first; others once their APIs are checked). (3) A canonical CSV as the fallback. Any device the CLI cannot resolve to a catalog product and version is reported `unverified`. | Decided in the design review grill. MSPs will not type in hundreds of devices, and their consoles already know every client's firmware. | Decided (the owner); connector vendor list Proposed until the APIs are verified. 2026-11-24: `docs/research/console-apis.md` found documented firmware-per-device APIs with no fee for Meraki and WatchGuard (WatchGuard has a true read-only, MSP-scoped credential); UniFi Site Manager yes with gaps; FortiGate Cloud and SonicWall NSM partial (SonicWall needs a paid NSM licence); QNAP none; Netgate Nexus needs a paid entitlement. 2026-11-24 (the owner): the first connector is whichever console the Phase 4 pilot MSPs run; WatchGuard if there is no signal, Meraki second |

## Stack

| ID | Decision | Why | Status |
|---|---|---|---|
| D-40 | React 18, Vite 5, React Router 6 on Netlify; Netlify Functions for the public API; Supabase Postgres; Supabase Edge Functions driven by pg_cron for ingestion and matching jobs. | The owner's standard stack and existing job-queue pattern. | Decided (the owner) |
| D-41 | No Cloudflare. | The owner does not use it. | Decided (the owner) |
| D-42 | All database access goes through server functions with the service role. Row-level security is enabled with no policies, so the public keys can read nothing. | Guests have no JWT to hang policies on; deny-by-default is the simplest safe state. | Proposed |
| D-43 | Licences: Apache-2.0 for code, CC0-1.0 for `catalog/`. | Maximum reuse; matches Anchore's choice for comparable data. | Accepted default |
| D-44 | Supabase Free through the pilot. A daily GitHub Actions job makes a real database request (keepalive) and alerts when ingestion is more than 2 hours behind. Recovery is a re-run of the backfill, tested once in Phase 7. Move to Pro only if pausing or limits actually bite. | Under D-38 the database holds only public data rebuildable from cvelistV5, so losing it costs time, not user data. Answers Q-03. | Decided (the owner), 2026-11-24 review B7 |
| D-45 | Accuracy is the false-negative rate per vendor (advisory says affected; we said neither `affected` nor `unverified`), reported with an interval and a minimum checked count. Vendors under the minimum are "unvalidated" on the coverage page. 95% agreement is reported, not a launch gate. A 30 to 40 record labelled set starts in Phase 2 and runs in CI. Property check: no `not_affected` or `not_listed` may come from an entry with unparsed data. | 29 of 33 gives a 72% to 97% interval; a 95% gate cannot be shown with a set one maintainer can label. Answers Q-05. | Decided (the owner), 2026-11-24 review B11 |
| D-46 | Roadmap order under D-38: 0 repository; 1 ingestion (since 2024 plus older KEV); 2 catalog, identity and version patterns; 3 publish public rules and the safe-version table; 4 CLI with CSV, used on the owner's gear and by 2 or 3 MSPs; 5 first console connector; 6 in-browser page and coverage page; 7 hardening, accuracy, launch. | Real verdicts on real gear at Phase 4, before connectors and UI, so the riskiest assumptions are tested early. | Decided (the owner), 2026-11-24 review B15. `docs/ROADMAP.md` to be rewritten to match |
| D-47 | Public data contract. Every published file (rules JSON, safe-version table, change index) and the CLI's output carry `schema_version`. Within 1.x only fields are added; consumers must ignore unknown fields and unknown enum values. REJECTED or withdrawn CVEs are published as `withdrawn`, never just deleted. Only CNA `affected` data decides a verdict; ADP data is shown as a note. The Phase 0 migration holds only catalog, vulnerability and operations tables. | Replaces the hosted feed contract (CLAUDE.md rule 6) under D-38. Settles review B6 and B13. | Decided (the owner), 2026-11-24 |
| D-48 | v1 trims: the CLI writes JSON/CSV and an exit code, with no webhook action; aliases are edited by hand in `catalog/*.json`, with no database-to-repo write-back; "product not in catalog" is a link to a GitHub issue template, not an endpoint; npm/JSR publishing of the matcher waits until after the pilot; the priority table (D-34) is computed in the CLI from public signals. | Smallest v1 that still gives MSPs per-device verdicts and priority. Review B16. | Decided (the owner), 2026-11-24 |
| D-49 | Known gaps are stated, not coded around yet: Fortinet "all versions" ranges freeze at the newest release when filed, and flaws in bundled components (OpenSSH, OpenSSL, FreeBSD) are filed against upstream. Both go in the coverage page and launch notes; a Fortinet frozen-range rule is added only if the pilot shows real cases. Pilot success is measured by 3 to 5 MSP sessions at Phase 4 plus aggregate download counts of the CLI and data (no IP addresses kept), not by active watchlists. Recruit through MSP communities. | Review B12 and B17. There are no server-side watchlists to count under D-38. | Decided (the owner), 2026-11-24 |

## Open questions

These block nothing in Phase 0 but should be settled before the phase noted.

| ID | Question | Needed by |
|---|---|---|
| Q-01 | Project name and domain. "Edge Watchlist" is a placeholder. | Phase 5 (web UI) |
| Q-02 | Are the priority thresholds right (EPSS 0.10, CVSS 9.0 and 7.0)? | Phase 4 |
| Q-03 | Supabase Free pauses a project after 7 days without activity and has no backups. Is Free acceptable for the pilot, or Pro from the start? | Phase 0 (2026-11-24: was Phase 1; Phase 0 creates the project, from design review A15). 2026-11-24: answered by D-44 |
| Q-04 | Would a QSA accept the match history as evidence for PCI DSS 6.3.1? The owner can answer this himself. | Phase 4 |
| Q-05 | Publish accuracy numbers against a hand-labelled set, and how large should the set be? | Phase 7. 2026-11-24: answered by D-45 |
| Q-06 | Which vendors come after the pilot seven? Candidates by small-organisation relevance: Sophos, Synology, Palo Alto, Zyxel firewalls, DrayTek, TP-Link Omada, MikroTik, HPE Aruba Instant On. | After Phase 7 |
| Q-07 | The CVE Terms of Use require a notice. Copy the exact text into `NOTICE`. | Phase 0 |
