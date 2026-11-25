# Product requirements

Working name: Edge Watchlist (placeholder, see Q-01 in `docs/DECISIONS.md`).

## Problem

A small organisation runs a firewall, a VPN appliance, some switches and access points, and a NAS. Nobody there reads advisories every day, and commercial vulnerability intelligence costs more than the whole IT budget. The free options alert by vendor or product, so the admin gets every FortiOS CVE whether or not the firewall is already patched, and learns to ignore them.

Three things changed in 2025 and 2026 that make this worse:

- Since 15 April 2026 NIST enriches only a priority subset of CVEs (KEV, federal and critical software). In our measurement only 4.3% of recent edge-vendor CVEs carry NVD CPE data.
- Free scanners stopped covering this gear. Nessus Essentials is limited to 5 IPs and non-commercial use; Greenbone's community feed has limited coverage of enterprise appliances compared with its paid feed (greenbone.net/en/feedvergleich).
- Attackers moved to it. In the At-Bay 2026 InsurSec Report (2025 claims; **verify** until the PDF is read), 73% of ransomware attacks began at a VPN, and SonicWall alone was linked to 27% of ransomware claims.

## Who it is for

| Person | Situation | What they need |
|---|---|---|
| The only IT person at a 10 to 200 person organisation | Owns the firewall and NAS along with everything else | To be told only about vulnerabilities that apply to the version they run, and which to do first |
| A technician at a small MSP | Looks after the edge gear of a dozen clients | The same, per client, in a form a script or ticketing system can consume |
| A homelab or open-source user | Runs pfSense, UniFi, a QNAP | A private feed without creating an account |
| A maintainer of another security tool | Needs product and version data for edge gear | An openly licensed catalog and matcher to reuse |

## Goals

1. Tell a user, per device, whether each new CVE applies to the exact version they run.
2. Rank what applies so that the first thing to do is obvious.
3. Require no account, no agent and no inbound access to the user's network.
4. Never fail silently: what cannot be determined is shown as such.
5. Publish the catalog and matcher so other projects can use them.

## Non-goals

- Making money (D-02).
- Scanning, discovery or proof of exploitability.
- Workstations and servers that an agent can already inventory.
- Replacing vendor advisories; the feed links to them.
- Coverage of every vendor. Depth on a short list comes first.

## v1 scope

Each story has acceptance criteria the build must meet.

### S1. Create a watchlist as a guest
- Creating a list needs no account and no personal data.
- The user is shown a feed URL and a manage link once, with a clear warning to save them.
- The feed token cannot edit; the manage token can.

### S2. Add a device
- The user picks a vendor and product from the catalog by typing a few letters.
- The form shows where to find the version on that product and an example of what it looks like.
- The user enters the version, and optionally a model, a label, "internet-facing" and a criticality.
- A version that does not look like the product's format is accepted with a warning, not rejected.
- If the product is not in the catalog, the user can say so in one step.

### S3. See what applies
- For each device: the CVEs that are `affected` or `unverified`, each with the reason in plain terms ("7.4.0 through 7.4.12"), a fix hint when one exists, the priority and why.
- A count of CVEs for the product that do not apply to this version, so the user can see the noise that was removed.
- `unverified` items say what could not be determined.

### S4. Read the feed
- JSON and RSS feeds per watchlist, as specified in `docs/ARCHITECTURE.md` section 8.
- A new CVE that names a watched product appears in the feed within 60 minutes of reaching the CVE List.
- The `since` parameter returns only what changed.

### S5. Keep the list current
- Changing a device's version re-evaluates it within a few minutes.
- The app asks the user to confirm a version that has not been confirmed for 90 days.
- A match can be acknowledged; the acknowledgement is dated.

### S6. Leave
- The user can delete a watchlist immediately with the manage token.
- A watchlist that is not fetched or edited for 180 days is deleted.

### S7. Automate (after the feeds)
- A PowerShell script and a bash script pull the feed on a schedule, apply a local policy file and exit non-zero when something needs action.

## Success measures

There is no revenue target. These are the measures instead.

| Measure | Target for the pilot | How it is measured |
|---|---|---|
| Records for supported vendors that normalise fully | 98% or more over a rolling 30 days | `affected_entries.has_unparsed` |
| Agreement with vendor advisories on a hand-checked sample | 95% or more; published | Phase 7 accuracy harness |
| Time from CVE List publication to feed | Under 60 minutes at the 95th percentile | `published_at` against `first_shown_at` |
| Active watchlists | 25 fetched in the last 30 days | `watchlists.last_seen_at` |
| Noise removed | Reported, no target | Share of product-level matches that are `not_affected` or `not_listed` |
| Reuse | One outside project or person using the catalog or matcher | Issues, forks, citations |

The pilot proof measured 100% normalisation on the design set and 29 of 33 checkable records agreeing with advisories (88%): 3 disagreements and 1 partly checkable record out of 33. The 95% target is therefore not yet met; D-26 addresses one of the three disagreements.

## Risks

| Risk | Consequence | Mitigation |
|---|---|---|
| A record is wrong or too narrow | False negative: the user is told nothing | D-26; `unverified` bucket; published accuracy; links to the vendor advisory |
| A vendor changes its version format | Parse failures | Fixtures, `parse_issues` queue, held-out checks |
| Users enter a wrong or stale version | Wrong verdicts | Version hints, format warnings, confirmation prompts |
| The watchlist table leaks | Exposure of who runs what, unpatched | No identities stored, hashed tokens, expiry, deny-by-default access |
| OpenCVE or another free tool ships version matching | Less distinct | The catalog and matcher are open; being reused is a success, not a loss |
| One maintainer | Stalls | Small scope, real tests, documented decisions |
| The CVE Program or its data format changes | Ingestion breaks | Raw records kept; ingestion isolated behind one function |
