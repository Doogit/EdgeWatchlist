# Own-gear run: write-up template

**2026-12-22: the own-gear session is cut (D-49).** For the release-binary run that replaces it, copy only "Run" (without the device count), "Set A against the real published files" and "What these checks do not show" to `docs/pilot/YYYY-MM-DD-release-binary-run.md`, and drop the sentence about Cisco not being published and the words about agreement counts. The rest of this file applies only if a run on real devices is held later.

Copy this file to `docs/pilot/YYYY-MM-DD-own-gear.md` and fill it in after running the first tagged CLI on the maintainer's own devices (DECISIONS, "Local-first design": the 2026-12-04 own-gear line and its 2026-12-16 addition, which lists the fields below). The run is a dogfood check, not a pilot (D-49).

**This file is public.** It holds counts and defects only. It never holds a version, train, model, hostname, client or device name, IP or MAC address, or serial number. The raw inventory CSV, the CLI's output files and the per-device check list stay on the maintainer's machine, in the CLI's own folders, outside the repo (D-38).

The maintainer checks each result against the vendor's advisory, never against the CLI's reason text.

## Run

| Field | Value |
|---|---|
| Date (UTC) | |
| CLI tag | |
| CLI commit | |
| Data `index.json` SHA-256 | |
| Devices in the inventory | |

## Status counts per catalog product slug

One row per product slug. `unverified` reason codes are the CLI's fixed codes (for example `version_pattern_missing`), with a count for each.

| Product slug | Devices | `affected` items | `not_affected` items | `not_listed` items | `unverified` items | `unverified` reason codes (count) |
|---|---|---|---|---|---|---|
| | | | | | | |

## Agreement with the advisories

| | Count |
|---|---|
| Results checked against an advisory | |
| Agree | |
| Disagree | |

## Disagreements

One row per disagreement. Each becomes a new public label through the label top-up process, with no link to this run.

Classes: `missed` (the advisory says affected, the CLI says `not_listed` or `not_affected`; a must-fix under the 2026-12-04 own-gear line), `false_positive` (the advisory says not affected, the CLI says `affected`), `unverified_avoidable` (the CLI says `unverified` where the advisory gives a clear answer), `other` (say what in one line, with no device detail).

| CVE | Product slug | Advisory URL | Class |
|---|---|---|---|
| | | | |

## Set A against the real published files

The labelled set (set A, `packages/cli/test/inventory/set-a.test.ts`) run once with this tag's binary against the published files named by the index hash above, not the frozen records CI uses. Cisco rows read `unverified` until Cisco is published.

| Vendor | Rows checked | `affected` labels | D-45 minimum (20) | Fails (label `affected`, CLI `not_listed` or `not_affected`) | False positives (reported) |
|---|---|---|---|---|---|
| | | | | | |

## What these checks do not show

- The catalog-generated inventory (set G) and the metamorphic relations (set M) have no verdict oracle. They show that nothing is dropped and that the expected `unverified` reasons appear; they do not show that a verdict is right.
- The sample-watchlist count check is a regression check against the matcher's own earlier output, not verification.
- Only set A rows and this run's agreement counts may be called "checked".

## Before commit

This search is done by hand: `audit-scan.ts` reads the CLI tests' permission audit log and cannot scan a markdown file.

- [ ] Search this file for every version, model, hostname, client, device, address and serial in the raw inventory: no match.
- [ ] Every disagreement row has a CVE id, a product slug, an advisory URL and a class, and nothing else.
- [ ] The raw CSV, output files and per-device list are not under the repo checkout.
