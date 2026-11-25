# Architecture

Status: draft for review (24 Nov 2026). The matcher exists and is tested; everything else here is a design. Items marked **verify** were not checked against a primary source.

## 1. Shape

```
  CVE List (cvelistV5)      CISA KEV        FIRST EPSS
        | 30-60 min            | 30-60 min      | daily
        v                      v                v
  +---------------------------------------------------+
  | Supabase Edge Functions, started by pg_cron        |
  |   ingest-cves   ingest-kev   ingest-epss   worker  |
  +---------------------------------------------------+
        |  keep records for catalog vendors only
        v
  +---------------------------------------------------+
  | Postgres                                           |
  |   catalog:   vendors, products, product_aliases    |
  |   vulns:     cve_records, cve_signals,             |
  |              affected_entries (rules as JSON)      |
  |   tenants:   watchlists, watch_items, matches,     |
  |              match_events                          |
  |   ops:       jobs, ingest_runs, parse_issues,      |
  |              product_requests                      |
  +---------------------------------------------------+
        ^                                   ^
        | service role only                 |
  +----------------------+     +---------------------------+
  | Netlify Functions    |     | packages/matcher (TS)     |
  |   /api/*  /f/*       |     | used by worker and by API |
  +----------------------+     +---------------------------+
        ^            ^
        |            |
   React web app   feed readers, kit/ scripts (pull only)
```

Three ideas carry the design:

1. **Enrich once, match per tenant.** Normalising a CVE into rules happens once. Matching a watchlist item against those rules is a cheap in-memory comparison.
2. **The verdict path is deterministic.** `packages/matcher` decides. No model, no network call.
3. **Deny by default.** Browsers and scripts only talk to Netlify Functions. Functions use the Supabase service role. Row-level security is on with no policies.

## 2. Components

| Component | Runs on | Does |
|---|---|---|
| `ingest-cves` | Supabase Edge Function, pg_cron every 30 min | Reads the CVE List delta, keeps records naming a catalog vendor, normalises `affected` entries into rules, queues `evaluate_cve` jobs |
| `ingest-kev` | Edge Function, every 30 min | Updates KEV fields in `cve_signals`, queues `recompute_priority` |
| `ingest-epss` | Edge Function, daily | Updates EPSS for CVEs we hold, queues `recompute_priority` |
| `worker` | Edge Function, every minute | Drains `jobs` in batches; runs the matcher; writes `matches` and `match_events` |
| Public API | Netlify Functions | Catalog search, watchlist create and edit, feeds |
| Web app | Netlify (static) | Create a watchlist, add devices, read matches |
| `packages/matcher` | Library | Normalise CNA data to rules; evaluate a version against rules |
| `catalog/` | Files in the repo (CC0) | Vendors, products, aliases. Seeded into Postgres; the repo is the source of truth |
| `kit/` | The user's machine | Pull the feed on a schedule, apply a local policy, act |

Edge Functions limits. Free plan: 150 s wall clock, **2 s CPU time per request**, 256 MB memory. Pro: 400 s wall clock, same CPU and memory. Source: supabase.com/docs/guides/functions/limits, checked 24 Nov 2026. Every function therefore works in small batches and resumes from a stored cursor. Batches are sized by CPU, not wall clock.

## 3. Data model

The SQL is in `supabase/migrations/0001_init.sql`. Summary:

### Catalog (shared, public data)

| Table | Key columns | Notes |
|---|---|---|
| `vendors` | `slug`, `name`, `profile`, `own_filers[]`, `status` | `profile` names the matcher profile. `own_filers` lists the CVE filers that are the vendor itself |
| `products` | `vendor_id`, `slug`, `name`, `kind`, `version_hint`, `platforms[]`, `reviewed` | `version_hint` tells a user where to find the version and what it looks like |
| `product_aliases` | `product_id`, `source`, `vendor_string`, `product_string`, `reviewed` | Maps the strings filers actually use to one product. This is identity resolution |

### Vulnerabilities (shared, public data)

| Table | Key columns | Notes |
|---|---|---|
| `cve_records` | `cve_id`, `filed_by`, `published_at`, `record_updated_at`, CVSS fields, `raw`, `raw_sha256` | One row per CVE that names a catalog vendor |
| `cve_signals` | `cve_id`, KEV fields, EPSS fields, SSVC fields | Changes independently of the record |
| `affected_entries` | `cve_id`, `vendor_raw`, `product_raw`, `product_id`, `default_status`, `platforms[]`, `rules` (JSON), `has_unparsed`, `exact_only`, `filed_by`, `matcher_version` | One row per entry in the CNA `affected` array. `rules` is the matcher's `Rule[]`. Replaced wholesale when the record changes |

`rules` is JSON, not rows, because matching runs in TypeScript and one Cisco entry can hold hundreds of enumerated versions.

### Tenants (private data)

| Table | Key columns | Notes |
|---|---|---|
| `watchlists` | `id`, `feed_token_hash`, `manage_token_hash`, `label`, `last_seen_at`, `expires_at`, `item_limit` | No name, email or IP address |
| `watch_items` | `watchlist_id`, `product_id`, `version`, `platform`, `qualifier`, `label`, `internet_facing`, `criticality`, `version_confirmed_at` | One row per device or software instance |
| `matches` | `watch_item_id`, `cve_id`, `verdict`, `reason`, `note`, `fix_kind`, `fix_version`, `priority`, `priority_reasons[]`, `first_matched_at`, `first_shown_at`, `changed_at`, `acknowledged_at` | One row per item and CVE, for every verdict, so the history is complete |
| `match_events` | `match_id`, `at`, `event`, `detail` | Append-only history |

### Operations

| Table | Purpose |
|---|---|
| `jobs` | Work queue: `evaluate_cve`, `evaluate_watch_item`, `recompute_priority` |
| `ingest_runs` | One row per ingest run, with cursor, counts and errors |
| `parse_issues` | Version strings the matcher could not parse; the maintainer's to-do list |
| `product_requests` | Products users searched for that the catalog lacks; drives which vendor comes next |

### When matches are recomputed

| Trigger | Job | Scope |
|---|---|---|
| A CVE record is new or its `affected` data changed | `evaluate_cve` | Every watch item on the products that CVE names |
| A watch item is created, or its version, platform or product changes | `evaluate_watch_item` | Every affected entry for that product |
| KEV or EPSS changed for a CVE; or a watch item's tags changed | `recompute_priority` | Priority only; verdicts are untouched |
| The matcher or a vendor profile changed | `evaluate_cve` for the vendor's CVEs | Detected by comparing `matcher_version` |

## 4. Matching

Implemented in `packages/matcher`. Read `src/types.ts` first.

1. `normalizeEntry(cnaAffectedEntry)` returns rules. Each rule is one of `range`, `exact`, `all`, `unspecified`, `unparsed`.
2. `evaluate(entries, { version, platform?, qualifier? })` returns a verdict:

| Verdict | Meaning | In the feed |
|---|---|---|
| `affected` | A rule with status affected contains the version, or the vendor default is affected and no fixed version matched | Yes |
| `unverified` | A rule could not be parsed, the version could not be compared, or the platform is ambiguous | Yes |
| `not_listed` | Outside every stated rule and the vendor declared no default | No (counted) |
| `not_affected` | The vendor says so | No (counted) |

Rules still to add (see `docs/DECISIONS.md`): D-26 (exact-only records from a non-vendor filer). The `exact_only` and `filed_by` columns exist for it. Also to add: fix hints (Phase 4) and an exported `MATCHER_VERSION` constant in `packages/matcher/src/`. Neither exists yet.

**Fix hint.** When the matching rule has an upper bound: an exclusive bound (`< 4.3.24`) gives `fix_kind = first_fixed`, `fix_version = 4.3.24`. An inclusive bound (`<= 7.4.12`) gives `fix_kind = later_than`, `fix_version = 7.4.12`. Enumerated versions give no hint.

## 5. Priority

A fixed table, evaluated top to bottom, first match wins. Applies to `affected`; for `unverified` the same table runs but the result is always `check`, with the would-be level in `priority_reasons`.

| # | Condition | Priority |
|---|---|---|
| 1 | In CISA KEV | `act` |
| 2 | Item is internet-facing and (EPSS >= 0.10 or CVSS >= 9.0) | `act` |
| 3 | Item criticality is 3 (high) and CVSS >= 9.0 | `act` |
| 4 | CVSS >= 7.0 or EPSS >= 0.10 | `schedule` |
| 5 | Anything else | `track` |

`priority_reasons` records which inputs fired, for example `["kev", "internet_facing"]`. The thresholds are a first guess (open question Q-02). CVSS comes from the CNA when present, then from the CISA ADP container.

## 6. Guest access and security

- **Creating a watchlist** returns two secrets once: a feed token and a manage token. Each is 32 random bytes, base64url encoded. Only SHA-256 hashes are stored.
- **Feed token**: read-only. It appears in feed URLs, which end up in readers, scripts and logs. It can be rotated with the manage token.
- **Manage token**: edit and delete. Shown once, kept by the user. Losing it means losing the ability to edit; the list then expires on its own.
- **No recovery.** There is no email on file, by design.
- **Data held per watchlist**: product, version, optional model, optional label, two tags. No names, emails or IP addresses. Function logs must not record tokens or full URLs containing them.
- **Expiry**: 180 days after the last feed fetch or edit. A daily job deletes expired lists.
- **Limits**: 200 items per list; creation and edits rate-limited per IP at the edge; feed fetches per token.
- **Why this matters**: a watchlist is a list of what someone runs and which of it is unpatched. Treat a leak of this table as serious.
- **Untrusted input**: CVE records and advisory text are third-party data. Nothing in them is ever executed or passed to a model as instructions.

## 7. Public API (v1)

All under Netlify Functions. Scripts should send tokens in an `Authorization: Bearer` header; the path form exists for feed readers.

| Method and path | Auth | Purpose |
|---|---|---|
| `GET /api/catalog/vendors` | none | List vendors |
| `GET /api/catalog/products?q=&vendor=` | none | Typeahead search; returns `version_hint` and known platforms |
| `POST /api/catalog/requests` | none | "I could not find my product" |
| `POST /api/watchlists` | none (rate-limited) | Create; returns both tokens and URLs once |
| `GET /api/watchlist` | manage token | Read list and items |
| `POST /api/watchlist/items` | manage token | Add items (single or batch) |
| `PATCH /api/watchlist/items/{id}` | manage token | Change version, tags, label |
| `DELETE /api/watchlist/items/{id}` | manage token | Remove an item |
| `POST /api/watchlist/matches/{id}/ack` | manage token | Acknowledge a match |
| `POST /api/watchlist/rotate-feed-token` | manage token | New feed token |
| `DELETE /api/watchlist` | manage token | Delete everything now |
| `GET /f/{feed_token}.json` | feed token in path or header | JSON feed |
| `GET /f/{feed_token}.rss` | feed token in path | RSS 2.0 feed |

## 8. Feed contract (v1)

`GET /f/{feed_token}.json`

| Query parameter | Default | Meaning |
|---|---|---|
| `since` | none | ISO 8601 time or a previous `next_since`. Returns items whose `changed_at` is later |
| `verdict` | `affected,unverified` | Comma-separated verdicts to include |
| `min_priority` | `track` | `track`, `schedule`, `act` (`check` is always included) |
| `limit` | 200 | Maximum items, newest change first |

Responses carry `ETag`; send `If-None-Match` to get `304`. `Cache-Control: private, max-age=300`. Poll no more than once every 15 minutes; hourly is plenty.

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-11-24T22:10:00Z",
  "next_since": "2026-11-24T22:10:00Z",
  "watchlist": { "label": "Head office", "items": 6 },
  "counts": { "affected": 3, "unverified": 1, "not_listed": 22, "not_affected": 41 },
  "attribution": [
    "CVE data: CVE Program (cve.org)",
    "KEV: CISA",
    "EPSS: FIRST.org"
  ],
  "items": [
    {
      "id": "m_48213",
      "cve": "CVE-2026-126259",
      "title": "Missing authentication in FortiOS",
      "published": "2026-11-11T17:02:00Z",
      "record_updated": "2026-11-12T09:14:00Z",
      "first_matched": "2026-11-11T17:31:00Z",
      "changed_at": "2026-11-12T09:31:00Z",
      "change": "priority_changed",
      "device": {
        "item_id": "5b0e7c1e-3f1a-4a52-9f0c-2d0b7c1e9a11",
        "label": "HQ firewall",
        "vendor": "Fortinet",
        "product": "FortiOS",
        "version": "7.4.8",
        "platform": null,
        "internet_facing": true,
        "criticality": 3
      },
      "verdict": "affected",
      "reason": ">= 7.4.0 and <= 7.4.12",
      "note": null,
      "fix": { "kind": "later_than", "version": "7.4.12" },
      "priority": "act",
      "priority_reasons": ["internet_facing", "cvss>=9.0"],
      "signals": {
        "kev": null,
        "epss": { "score": 0.04211, "percentile": 0.88412, "date": "2026-11-24" },
        "cvss": { "version": "3.1", "score": 9.8, "severity": "CRITICAL", "source": "cna" },
        "ssvc": { "exploitation": "none", "automatable": "yes", "technical_impact": "total" }
      },
      "source": { "filed_by": "psirt@fortinet.com", "filed_by_vendor": true },
      "acknowledged_at": null,
      "references": ["https://fortiguard.fortinet.com/psirt/FG-IR-26-273"],
      "links": { "cve": "https://www.cve.org/CVERecord?id=CVE-2026-126259" }
    }
  ]
}
```

The values above are illustrative. Field rules:

- `id` is stable for one device and one CVE. Use it to de-duplicate.
- `change` is one of `new`, `verdict_changed`, `priority_changed`, `record_updated`, `acknowledged`.
- `fix` is `null` when the matching rule has no upper bound.
- `kev` is `null` or `{ "added": "YYYY-MM-DD", "due": "YYYY-MM-DD", "ransomware": true|false }`.
- Within `1.x`, fields are only ever added. A consumer must ignore fields it does not know.
- Errors use HTTP status codes with `{ "error": { "code": "...", "message": "..." } }`. An unknown or expired token returns `404`, never `401`, so tokens cannot be probed.

**RSS** (`/f/{feed_token}.rss`) carries the same items. `guid` is `id` plus `changed_at`, so a change re-surfaces the item. Title format: `[ACT] CVE-2026-126259 FortiOS 7.4.8 (HQ firewall)`. The description holds reason, fix hint, priority reasons and the first reference link.

## 9. User-side kit (planned, Phase 6)

`kit/pull.ps1` and `kit/pull.sh`, each a single file with no dependencies beyond the platform's own HTTP client.

1. Read the feed token from an environment variable or a file readable only by the service account.
2. Fetch `since` the stored cursor; store `next_since` only after the actions succeed.
3. Apply `policy.yaml`: for each priority, zero or more actions.
4. Exit non-zero when any `act` item is new, so a scheduler can alert on failure.

```yaml
# policy.yaml (sketch)
act:      [ { append: "act.jsonl" }, { webhook: "https://chat.example/hooks/..." } ]
schedule: [ { append: "schedule.jsonl" } ]
check:    [ { append: "check.jsonl" } ]
track:    []
```

There is no inventory collector in the first lane: a script cannot read a firewall's firmware version the way it can read a PC's installed software. The web app instead asks "still on 7.4.8?" when `version_confirmed_at` is old. A collector belongs to the later package lane.

## 10. Not in v1

Sign-in and email delivery. Webhooks, Slack, Teams. SBOM or package matching. General-purpose Linux. An inventory collector. Scraping vendor advisories. Any model in the verdict path. Multi-user organisations.
