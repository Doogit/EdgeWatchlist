# Edge Watchlist

Working name. Tells small organisations which new vulnerabilities apply to the exact versions of the firewalls, VPN appliances, switches, access points and NAS devices they run.

**Status (24 Nov 2026):** design complete, matcher built and tested, nothing deployed.

## Why

- NIST stopped enriching most CVEs with product and version data in April 2026. Tools that match on that data now miss most new vulnerabilities for this gear.
- Free alert services match by product, so a patched device still gets every alert.
- The information needed is already in the CVE record, written by the vendor, in formats that differ per vendor. This project reads those formats.

## What is here

| Path | What |
|---|---|
| `packages/matcher/` | Turns a CVE record's `affected` data into rules and decides whether a given version is affected. TypeScript, no dependencies, 13 tests over 402 real records |
| `catalog/` | Vendors and products with the names filers actually use. CC0 |
| `supabase/migrations/` | Database schema (draft) |
| `docs/` | Decisions, architecture, requirements, roadmap, data sources, costs, research |
| `prompts/` | Kickoff prompts for each build phase (pending) |
| `CLAUDE.md` | Working rules for Claude Code |

## Try the matcher

Needs Node 22 or later.

```bash
cd packages/matcher
npx tsx --test test/*.test.ts
npx tsx scripts/proof.ts watch fixtures/pilot-cves.json scripts/sample-watchlist.json oct nov
```

The second command evaluates a sample watchlist against two months of real CVE records and prints, per device, how many CVEs name the product and how many actually apply to the installed version.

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
evaluate([entry], { version: "7.1.3-7015" }); // { status: "affected", reason: "<= 7.3.3-7015" }
evaluate([entry], { version: "7.3.4-7013" }); // { status: "not_listed", ... }
```

## Pilot vendors

Fortinet, SonicWall, Cisco, Ubiquiti, WatchGuard, QNAP, pfSense.

## Where to start reading

1. `docs/DECISIONS.md`
2. `docs/ARCHITECTURE.md`
3. `docs/research/pilot-proof-results.md`

## Licences

Code is Apache-2.0 (`LICENSE`). The contents of `catalog/` are CC0-1.0 (`catalog/LICENSE`). Test fixtures are derived from CVE records; see `NOTICE`.
