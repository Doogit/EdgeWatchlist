# Edge Watchlist

A web-based and CLI tool that tells MSPs and small organisations which vulnerabilities apply to the exact versions of the firewalls, VPN appliances, switches, access points and NAS devices they run.

**Status (December 28, 2026):** the data is published and refreshed on a schedule, the [web page](https://edgewatchlist.com/#/check) is live, and the CLI's commands (`sync`, `check`, `ack`, `safe-versions`) work. CLI binaries appear on the [releases page](https://github.com/Doogit/EdgeWatchlist/releases) as each release is published; see [download and first run](docs/cli-first-run.md). Many products, including WatchGuard Fireware OS and Cisco IOS XE, still give only `unverified`. Read the [launch notes](docs/launch-notes.md) for what is covered, the known gaps and how accuracy was measured.

## Why

- NIST stopped enriching most CVEs with product and version data in April 2026. In [our measurement](docs/research/data-coverage-measurements.md), only 4.3% of 1,206 CVEs for edge and network vendors, published October to November 2026, carry that data. Tools that match on it miss most new vulnerabilities.
- Free alert services match by product, so a patched device still gets every alert.
- The information needed is already in the CVE record, written by the vendor, in formats that differ per vendor. This project reads those formats.

## How it works

The server ingests CVE records and publishes normalised rules as static public files. The database behind it is not publicly readable. Matching runs on your side: a single-binary CLI for MSPs (CSV input) and an in-browser page for small shops. Your inventory never leaves your machine. The CLI and the page fetch whole published files, never per-product queries, and send no telemetry.

Each device and CVE pair gets one of four verdicts:

| Verdict | Meaning |
|---|---|
| `affected` | The installed version is inside a range the vendor lists as affected, or the vendor's default status says affected and no entry clears it |
| `not_affected` | The vendor says this version is not affected, or lists a default status of unaffected that nothing overrides |
| `not_listed` | The version is outside every range the vendor lists and the vendor declared no default status. Not mentioned is not the same as safe |
| `unverified` | The matcher could not parse or compare the data. Check by hand |

Anything the matcher cannot parse or compare is reported as `unverified`, never silently dropped or treated as "not affected".

## What is here

| Path | What |
|---|---|
| `packages/matcher/` | Turns a CVE record's `affected` data into rules and decides whether a given version is affected. TypeScript, no runtime dependencies, runs offline |
| `packages/display/` | Display helpers: end-of-life state, condition line, priority level. No verdicts |
| `packages/cli/` | The CLI MSPs run. See [packages/cli/README.md](packages/cli/README.md) |
| `apps/web/` | The website and in-browser check page |
| `schemas/` | JSON schemas for the published files and the CLI's output |
| `catalog/` | Vendors and products with the names filers actually use. CC0. See [catalog/README.md](catalog/README.md) |
| `supabase/` | Database schema and the Edge Functions that ingest CVE, KEV and EPSS data and publish the files |
| `scripts/` | Backfill, ops check (every 4 hours) and repo policy checks, run in GitHub Actions |
| `docs/` | Decisions, architecture, requirements, roadmap, data sources, costs, research |

## Try the matcher

Needs Node 22 or later.

```bash
npm ci
cd packages/matcher
npm test
npx tsx scripts/proof.ts watch fixtures/pilot-cves.json scripts/sample-watchlist.json oct nov
```

The test run reports one known regression record as a `todo` under "failing tests"; the summary still shows `fail 0`.

The last command evaluates a sample watchlist against two months of real CVE records and prints, per device, how many CVEs name the product and how many of them fall under each verdict (affected, not affected, not listed, unverified) for the installed version.

In code (from a file inside `packages/matcher/`):

```ts
import { normalizeEntry } from "./src/normalize.ts";
import { evaluate } from "./src/evaluate.ts";

const entry = normalizeEntry({
  vendor: "SonicWall",
  product: "SonicOS",
  versions: [
    { version: "7.3.3-7015 and older versions", status: "affected" },
    { version: "8.2.2-8015 and older versions", status: "affected" },
  ],
});
// Each catalog product has its own pattern (this one is simplified). Without one, every version is `unverified`.
const versionPattern = "^\\d\\.\\d\\.\\d-\\d{4}$";
evaluate([entry], { version: "7.1.3-7015", versionPattern }); // { status: "affected", reason: "<= 7.3.3-7015", ... }
evaluate([entry], { version: "7.3.4-7013", versionPattern }); // { status: "not_listed", ... }
```

The second version is `not_listed`, not `affected`, even though 7.3.4 is lower than 8.2.2. SonicWall lists one range per release train, so "8.2.2-8015 and older" covers only the 8.x train.

## Pilot vendors

Fortinet, SonicWall, Cisco, Ubiquiti, WatchGuard, QNAP, Netgate (pfSense).

## Where to start reading

1. [docs/DECISIONS.md](docs/DECISIONS.md)
2. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
3. [docs/ROADMAP.md](docs/ROADMAP.md)
4. [docs/research/pilot-proof-results.md](docs/research/pilot-proof-results.md)

These docs cite files under `docs/plans/` and `docs/reviews/`. Those are working notes kept out of the repository, so those links don't resolve here. `DECISIONS.md` and `ARCHITECTURE.md` at the repository root are copies of the files in `docs/`.

## Issues

A product missing from the catalog, or a verdict you think is wrong: open an issue with the vendor, product, version and CVE ID. To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Reporting a security issue

Please don't open a public issue. See [SECURITY.md](SECURITY.md).

## Licences

Code is Apache-2.0 (`LICENSE`). The contents of `catalog/` are CC0-1.0 (`catalog/LICENSE`). Test fixtures are derived from CVE records; see `NOTICE`.
