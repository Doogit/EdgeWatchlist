# Launch notes

Edge Watchlist tells you which published CVEs apply to the exact versions of the firewalls, VPN appliances, switches, access points and NAS devices you run. It is free, non-commercial and run by one maintainer.

**WatchGuard Firebox users:** Fireware OS has no version pattern. Every version returns `unverified`, so this tool cannot tell you whether your firewall is affected. Check WatchGuard’s advisories directly.

## What it does

- Compares your product and version with the affected versions in the CVE record. When the vendor files the record, those are the vendor's own words.
- Gives one of four answers for each device and CVE: `affected`, `not_affected`, `not_listed` or `unverified`.
- Runs on your side. The command line tool reads a CSV inventory on your machine, and the [web page](https://edgewatchlist.com/#/check) matches in your browser. Both download whole public files, so a download does not show what you run. Neither sends your inventory anywhere, and neither has telemetry.
- Covers seven vendors: Cisco, Fortinet, Netgate (pfSense), QNAP, SonicWall, Ubiquiti and WatchGuard.

Sources: [README](../README.md), [CSV spec](csv-spec.md) section 1, `catalog/vendors/`, D-38 in [DECISIONS](DECISIONS.md).

## How to read the answers

- **`not_listed` does not mean safe.** The record does not mention your version, and the vendor gave no default.
- **`unverified` means check by hand.** The tool could not read or compare the data. It says so and does not guess.
- **No result does not mean safe either.** See the coverage window and the known gaps below.
- **The priority level is a first guess.** It is a fixed table over known exploitation, EPSS, CVSS and your own tags. Its thresholds will be revisited after feedback.

Sources: [README](../README.md) "How it works", D-22, D-34 and Q-02 in [DECISIONS](DECISIONS.md).

## What it covers

CVE records for these vendors that were published on or after 1 January 2024, plus older ones in CISA's Known Exploited Vulnerabilities catalog. Older records are not checked. The [coverage page](https://edgewatchlist.com/coverage) shows the window, the date of the data when the site was last deployed, and the per-vendor accuracy figures from the labelled set.

Sources: `coverage` in the published `index.json`, [ARCHITECTURE](ARCHITECTURE.md) section 3.4.

## Products that only give `unverified` today

The tool needs a version pattern for a product before it can compare versions. Without one, every version is `unverified`. On 30 December 2026 at 03:07 UTC, 40 of the 173 products in the published catalog had no pattern (133 had one, including all 6 SonicWall products and Cisco Meraki MX). These are the common ones without a pattern:

| Vendor | Common products with no pattern |
|---|---|
| Cisco | IOS, IOS XE, IOS XR, Meraki MR, FXOS, Wireless LAN Controller (AireOS), Catalyst SD-WAN Manager, Secure Email, Small Business RV routers, Small Business Smart and Managed Switches |
| Fortinet | FortiOS-6K7K, FortiSandbox Cloud, FortiSandbox PaaS |
| Netgate | pfSense, when the inventory does not say CE or Plus |
| QNAP | Hyper Data Protector, License Center, Notification Center, Photo Station |
| Ubiquiti | UniFi Access Application, UniFi Protect Application, LTU PTP |
| WatchGuard | Fireware OS |

The counts come from the [published index](https://edgewatchlist.com/data/v1/index.json) at sequence 818 and its [catalog](https://edgewatchlist.com/data/v1/catalog.905f85fa27988231.json).

A product with a pattern can still give `unverified` when a CVE record is written in a form the tool cannot read, or when an override marks a record `unverified`.

Sources: `npm run check-catalog -w scripts`, D-22 in [DECISIONS](DECISIONS.md).

## Known gaps

- **Fortinet "all versions".** These records stop at the newest release when the record was filed. A later release may still be affected, but the tool can show it as `not_affected` or `not_listed`.
- **Bundled components.** Flaws in OpenSSH, OpenSSL, FreeBSD and similar are often filed against the upstream project and not the appliance, so they may not show up for your device.
- **End of life.** The tool tracks software release trains only where the catalog has a sourced row, and shows "unknown" elsewhere. It does not track hardware end of life.
- **Out of scope.** Workstations, servers and Linux distributions are not covered.

Sources: D-49 and D-67 in [DECISIONS](DECISIONS.md), the [coverage page](https://edgewatchlist.com/coverage), [CONTRIBUTING](../CONTRIBUTING.md).

## How accuracy was measured

We labelled 222 CVE and version pairs from 93 CVEs, each from the vendor's own advisory with a link and a quote. The labels were made without running the matcher. The tool then ran on the same pairs.

- The **miss rate** is the share of versions the advisory calls affected that the tool called `not_affected` or `not_listed`. An `unverified` answer is not counted as a miss, so the two must be read together.
- A definite answer can be wrong. For 2 of the 26 pfSense labels, the tool said `affected` for a version the advisory calls fixed.
- The set is small and leans toward advisories with simple version ranges. It is not weighted by what people run.
- 28 candidates were left out, most because their advisory gave no usable version range.
- The figures below come from `docs/labels/accuracy.json` (generated 2026-12-28, normaliser version 12). The [coverage page](https://edgewatchlist.com/coverage) shows the missed, `unverified` and left-out figures, but not the definite-answer or version-pattern columns. The labelled-set run does not apply catalog `unverified_overrides` rows, so an overridden CVE can count as definite here and appear as `unverified` in published data (for example CVE-2024-12805 on SonicOS 7.0.1-5165).

| Vendor | `affected` labels | Missed (95% interval) | `affected` labels that came out `unverified` | All labels with a definite answer | Products with a version pattern | Left out |
|---|---|---|---|---|---|---|
| Cisco | 22 | 0 of 22 (0% to 15.4%) | 15 of 22 (68.2%) | 11 of 35 (31.4%) | 20 of 48 (41.7%) | 12 |
| Fortinet | 23 | 0 of 23 (0% to 14.8%) | 0 of 23 (0%) | 35 of 35 (100%) | 31 of 34 (91.2%) | 0 |
| Netgate (pfSense) | 22 | 0 of 22 (0% to 15.4%) | 0 of 22 (0%) | 26 of 26 (100%) | 3 of 4 (75%) | 7 |
| QNAP | 21 | 0 of 21 (0% to 16.1%) | 10 of 21 (47.6%) | 19 of 35 (54.3%) | 34 of 38 (89.5%) | 8 |
| SonicWall | 20 | 0 of 20 (0% to 16.8%) | 0 of 20 (0%) | 29 of 30 (96.7%) | 6 of 6 (100%) | 1 |
| Ubiquiti | 20 | 0 of 20 (0% to 16.8%) | 5 of 20 (25%) | 20 of 29 (69%) | 35 of 38 (92.1%) | 0 |
| WatchGuard | 20 | 0 of 20 (0% to 16.8%) | 19 of 20 (95%) | 2 of 32 (6.3%) | 4 of 5 (80%) | 0 |

Sources: [labelled set README](labels/README.md), [accuracy figures](labels/accuracy.json), [skips](labels/SKIPS.md), D-45 in [DECISIONS](DECISIONS.md).

## What was not checked

- **No external pilot.** Nobody outside the project tried the tool on their own inventory before launch.
- **No real device.** No result was checked against a real device. The check on verdicts is the labelled set.
- **Exports from other tools.** The conversion recipes for FortiManager, Meraki, SonicWall NSM, UniFi, Panorama, Auvik and N-central were built from product documentation and copies of API specs, with some headers and sample values invented. They were not checked against live exports, so your export may use other headers. Panorama manages Palo Alto firewalls, which the catalog does not cover.
- **Release binary.** Only the Windows binary was run on the labelled set. The `v0.1.0` binary (`b019957e`, SHA-256 verified and attested), run while the release was still a draft, ran all 222 labelled pairs against live published data (`index.json` `seq` `739`, 2026-12-27): 222 checked, 0 skipped, 0 misses (0 `affected` labels came out `not_listed` or `not_affected`), 2 reported pfSense false positives (the same two as CI). See [2026-12-27-release-binary-run.md](pilot/2026-12-27-release-binary-run.md).

Sources: D-49 in [DECISIONS](DECISIONS.md), `packages/cli/test/fixtures/csv/exports/*/recipe.md`.

## Unsigned files

- **The program is not code signed.** Windows SmartScreen and macOS Gatekeeper warn on first run, and Smart App Control on Windows 11 blocks it. Each release comes with checksums and a GitHub attestation that shows where it was built. Check both before you run it: [download and first run](cli-first-run.md).
- **The published data is not signed.** The tool checks each data file against the hash in the index, and the command line tool refuses an index older than the one it already has. This does not protect you if the host itself is compromised. Signing is planned after launch. A tool released before then cannot check signatures, so you will need to upgrade.

Sources: [first-run guide](cli-first-run.md), D-51 and D-59 in [DECISIONS](DECISIONS.md), [CLI README](../packages/cli/README.md).

## Tips for your inventory file

- Put only the full version number in `version`. For FortiOS, `7.4.3` works; `FortiOS 7.4.3`, `7.4.3 build 2573` and `7.4` come out `unverified`.
- Some tools split the version over several fields. Join them before you save the CSV.
- Do not use a ROM or boot version. It is a different number from the firmware version.
- Spell client and device names the same way each time. History follows a device by those two names.

Sources: [CSV spec](csv-spec.md) section 2, the FortiOS `version_pattern` in `catalog/vendors/fortinet.json`, the `fortimanager` and `c-id` recipes in `packages/cli/test/fixtures/csv/exports/`.

## Tell us about a wrong result

Open a [GitHub issue](https://github.com/Doogit/EdgeWatchlist/issues) with the vendor, the product, the CVE ID, the answer you got and a link to the vendor's advisory. Say which version the advisory lists.

Issues are public. Do not post an inventory, client or device names, serial numbers, or a list of what you run. For a security problem in the tool itself, follow [SECURITY.md](../SECURITY.md).
