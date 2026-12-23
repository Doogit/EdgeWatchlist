# Product requirements

Working name: Edge Watchlist (placeholder, see Q-01 in `docs/DECISIONS.md`). Rewritten 24 Nov 2026 for local-first matching (D-38). Where this file and `docs/DECISIONS.md` disagree, DECISIONS wins.

## Problem

A small organisation runs a firewall, a VPN appliance, some switches and access points, and a NAS. Nobody there reads advisories every day, and commercial vulnerability intelligence costs more than the whole IT budget. The MSP that looks after its edge gear has the same problem across dozens of clients. The free options alert by vendor or product, so they get every FortiOS CVE whether or not the firewall is already patched, and learn to ignore them.

Three things changed in 2025 and 2026 that make this worse:

- Since 15 April 2026 NIST enriches only a priority subset of CVEs (KEV, federal and critical software). In our measurement only 4.3% of recent edge-vendor CVEs carry NVD CPE data.
- Free scanners stopped covering this gear. Nessus Essentials is limited to 5 IPs and non-commercial use; Greenbone's community feed has limited coverage of enterprise appliances compared with its paid feed (greenbone.net/en/feedvergleich).
- Attackers moved to it. In the At-Bay 2026 InsurSec Report (2025 claims; **verify** until the PDF is read), 73% of ransomware attacks began at a VPN, and SonicWall alone was linked to 27% of ransomware claims.

## Who it is for

Design choices that trade one user against another favour the MSP (D-09).

| Person | Situation | What they need |
|---|---|---|
| A technician at a small MSP (primary) | Looks after the edge gear of a dozen or more clients. Will not type in or upload every client's inventory, and will not hand it to a third party | Per client, per device: which CVEs apply to the exact version, which to do first, in a form a ticketing system can take. Inventory read from the consoles they already use, or a CSV |
| The only IT person at a 10 to 200 person organisation (second) | Owns the firewall and NAS along with everything else | The same for a handful of devices, without installing anything |
| A homelab or open-source user | Runs pfSense, UniFi, a QNAP | The same, with no account |
| A maintainer of another security tool | Needs product and version data for edge gear | An openly licensed catalog, matcher and published rules to reuse |

## Goals

1. Tell a user, per device, whether each CVE applies to the exact version they run.
2. Rank what applies so that the first thing to do is obvious.
3. Never learn what a user runs: matching happens on their machine or in their browser, and the server holds only public data (D-38).
4. Require no account, no agent and no inbound access to the user's network.
5. Never fail silently: what cannot be determined is shown as `unverified`, with the reason.
6. Publish the catalog, matcher and rules so other projects can use them.

## Non-goals

- Making money (D-02).
- Holding any user's inventory, even encrypted (D-38).
- Scanning, discovery or proof of exploitability.
- Workstations and servers that an agent can already inventory.
- Replacing vendor advisories; every result links to them.
- Coverage of every vendor. Depth on a short list comes first.

## v1 scope

Each story has acceptance criteria the build must meet. The phase is the roadmap phase that delivers it (D-46).

### S1. Look up the lowest version with no listed CVE, with no input (Phase 3)
- For each catalog product and release train, a public table gives the "lowest version with no listed CVE": the lowest version with no known affected rule (D-39 (1), D-68). The fields keep their names `lowest_clear` and `lowest_clear_kind` (D-47).
- Each row has an end-of-life column from the catalog's lifecycle rows (D-67): supported, end of life, or unknown when no row covers the train; a row checked more than 12 months ago shows as stale. It never changes the version given or the row's status.
- Where a train has a CVE with no fixed version, only enumerated versions, unparsed data or unmapped product strings, the row says so and gives no version. The word "safe" is not used.
- CVEs that did not mention a train are counted as "not mentioned", not as clear (D-21).
- Each row states its data date and the coverage window.

### S2. Check all clients from a CSV (Phase 4)
- An MSP downloads one CLI binary that needs nothing installed, and runs it against a CSV of devices with a client column (D-38, D-39 (3)).
- The CLI fetches only public files, whole, and sends nothing about the inventory anywhere.
- Vendor and product strings resolve through the catalog's aliases. A row that does not resolve, or whose version does not fit the product's pattern, is reported `unverified` with the reason; it is never dropped (D-22).
- Output: per client, a JSON file and a CSV file, plus an exit code a scheduler can act on (D-48).

### S3. See what applies, per device (Phase 4)
- For each device: the CVEs that are `affected` or `unverified`, each with the reason in plain terms ("7.4.0 through 7.4.12"), a fix hint when one exists, the priority and why (D-34).
- Per device, the count of CVEs the vendor did not mention for this version (`not_listed`), with a drill-down. It is never called noise (D-21).
- Per device, the count the vendor says do not apply (`not_affected`). Only this is "noise removed".
- `unverified` items say what could not be determined.
- Per device, the end-of-life state of its release train (supported, end of life or unknown, with the date checked). A device on an end-of-life train with any `not_listed` count gets a banner: the vendor may no longer assess this release, so no listing is not evidence of safety. It never changes a verdict, a count or the exit code. Hardware end of life is not tracked (D-67).
- Each item shows a neutral condition line from the CVSS vector (source named, "(sources differ)" when the CNA and CISA-ADP disagree; it never says whether a feature is enabled) and the vendor's upgrade-tool link where the catalog has one (D-69). Both are display only.
- Every output states the coverage window: catalog-vendor CVEs since 1 January 2024 plus older KEV CVEs (D-13).

### S4. Track changes and acknowledge (Phase 4)
- The CLI keeps a local history per client: first seen, verdict and priority changes, withdrawn CVEs, and acknowledgements, each dated (D-35).
- A run marks each item as new, changed or unchanged since the last run.
- A match can be acknowledged; the acknowledgement is dated and kept.
- A CVE record that changes upstream reaches the published data within 60 minutes at the 95th percentile (D-11). How often the user runs the CLI is up to them; the docs recommend hourly.

### S5. Read inventory from a vendor console (Phase 5, deferred to after v1)

2026-12-07 (D-39): v1 is CSV only; console exports go through CSV. The rest of this section describes the later connector.
- The CLI reads devices, models and firmware versions from the MSP's own console with their read-only key, for one vendor first: with no pilot (2026-12-07), WatchGuard first, Meraki second (D-39 (2)).
- The key never appears in logs, output, state or error messages.
- A device whose firmware label cannot be mapped to a catalog version is `unverified`.

### S6. Check a few devices in the browser (Phase 6)
- A small shop opens a web page, picks products from the catalog, types versions, and sees the same results as S3.
- The device list stays in the browser and is kept in a file the user saves and reopens. Nothing is uploaded (D-38).
- A public coverage page lists vendors, the coverage window, accuracy per vendor (D-45) and the known gaps (D-49).

### S7. Report a missing product (Phase 4)
- When a product is not in the catalog, the CLI output and the web page link to a GitHub issue template (D-48). No endpoint collects it.

### S8. Read one CVE (Phase 6)
- A technician opens a CVE from a checker result, or by its address, and sees in this order: what the record is and its status; which products and versions it affects by our rules, with the end-of-life state of those trains; the fixed-in version; KEV, EPSS and SSVC; one line on the conditions from the CVSS vector; the CNA's own text, labelled vendor text (after the texts file); links.
- The page is built from the files the site already downloaded, so the CVE ID is not sent anywhere. It shows no priority (that needs the user's tags).

## Success measures

There is no revenue target. These are the measures instead.

| Measure | Target for v1 | How it is measured |
|---|---|---|
| Records for supported vendors that normalise fully | 98% or more over a rolling 30 days | `affected_entries.has_unparsed` |
| Missed-CVE rate per vendor (D-45) | Reported with an interval and the checked count; vendors below the minimum count are "unvalidated". 95% agreement is reported, not a launch gate | Labelled set of 30 to 40 records in CI from Phase 2, grown by Phase 7 |
| Time from CVE List publication to published data | Under 60 minutes at the 95th percentile (D-11) | `publish_log`: the deltaLog time of each change against the time it reached a published file; ingest lag and publish lag measured separately |
| Pilot use (D-49) | None. The external pilot is skipped (owner, 2026-12-07); replaced by one labelled-set run with the first release binary against the live published files (2026-12-22), plus U4.20: each labelled pair run through the CLI, and a catalog-generated inventory checked by invariants only (D-49, 2026-12-16) | Launch notes (U7.5) state there was no external pilot and no check against a real device |
| Downloads (D-49) | Reported, no target | GitHub release download counts for the CLI; no data-file counts, no IP addresses on our side |
| `not_listed` per device | Reported, no target | CLI output counts (D-21) |
| Noise removed | Reported, no target | Share of product-level CVEs that are `not_affected` for the device |
| Reuse | One outside project or person using the catalog, matcher or rules | Issues, forks, citations |

The pilot proof measured 100% normalisation on the design set and 29 of 33 checkable records agreeing with advisories (88%; a 72% to 97% interval). D-26 addresses one of the disagreements.

## Risks

| Risk | Consequence | Mitigation |
|---|---|---|
| A record is wrong or too narrow | False negative: the user is told nothing | D-26; the `unverified` verdict; published missed-CVE rate; links to the vendor advisory; known gaps stated (D-49) |
| A vendor changes its version format | Parse failures | Fixtures, the `ingest_issues` queue, version patterns (D-22) |
| An MSP's inventory is wrong or stale | Wrong verdicts | Console connectors read the live version (S5); CSV rows that do not fit the pattern are `unverified` |
| A user's local files leak | Exposure of who runs what, unpatched | They never leave the user's machine through this tool; written with user-only permissions; the docs say they are sensitive |
| The public data host is tampered with | Wrong verdicts for every user | Service role key kept scarce: Edge Function secrets plus the `supabase-prod` GitHub environment (`main` only; D-58, 2026-11-27); the ops check needs no database credential and no custom Postgres login role exists (D-42/D-58, 2026-11-26); Actions pinned (D-58). The CLI refuses a rolled-back index and flags vanished CVEs (D-59); checksums catch corruption; signing revisited at Phase 7 |
| An MSP's console key leaks from the CLI's machine | Write access to every client's firewalls | Connectors refuse keys that can write unless overridden, and talk only to pinned vendor hosts (D-57); keys never logged; per-user storage (D-56) |
| A console API changes or is gated | Connector breaks | CSV fallback; one connector at a time; contract test per connector |
| OpenCVE or another free tool ships version matching | Less distinct | The catalog, matcher and rules are open; being reused is a success, not a loss |
| One maintainer | Stalls | Small scope, real tests, documented decisions, a database that can be rebuilt from public sources (D-44) |
| The CVE Program or its data format changes | Ingestion breaks | Raw records kept; ingestion isolated behind one function |
