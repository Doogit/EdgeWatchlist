# Roadmap

Eight phases. Each ends with exit criteria that can be checked, and each gets its own Claude Code prompt in `prompts/` (written after the architecture review). Phases 1 to 4 are the backend; nothing user-facing is needed to verify them.

| Phase | Goal | Depends on |
|---|---|---|
| 0 | Repository ready to build in | Architecture review |
| 1 | CVE data flows into the database | 0 |
| 2 | Filer strings resolve to catalog products | 1 |
| 3 | Guest watchlists and the matching worker | 2 |
| 4 | Priority and feeds | 3 |
| 5 | Web app | 4 |
| 6 | User-side kit | 4 |
| 7 | Hardening, accuracy harness, launch | 5 |

## Phase 0: Repository

- Monorepo layout as in `README.md`; workspace tooling; lint, format, typecheck, test in CI.
- `packages/matcher` moved in unchanged; its 13 tests pass in CI.
- Supabase project linked; `0001_init.sql` applied; a script seeds the database from `catalog/`.
- `NOTICE` carries the exact CVE Terms of Use text (Q-07).

**Exit:** a fresh clone runs install, typecheck and test with one command each; the seeded database holds 7 vendors and their products.

## Phase 1: Ingestion

- `ingest-cves`: read the CVE List delta, keep records naming a catalog vendor, upsert `cve_records`, replace `affected_entries` with normalised rules, record `parse_issues`, log an `ingest_runs` row.
- A backfill mode for a date range.
- `ingest-kev` and `ingest-epss` fill `cve_signals`. SSVC is read from the CISA ADP container in the CVE record.
- pg_cron schedules; each function is idempotent and resumes from its cursor.
- Implement D-26 inputs: `filed_by`, `exact_only`.

**Exit:** a backfill of 1 October to 24 November 2026 produces the same per-vendor record counts as `docs/research/pilot-proof-results.md` (330 in total) with no unparsed rules; a second run changes nothing; a scheduled run picks up a newly published record within 60 minutes.

## Phase 2: Catalog and identity

- Resolve `affected_entries.product_id` through `product_aliases`.
- A maintainer view of unresolved vendor and product strings, most frequent first.
- A script that proposes aliases for unresolved strings (string similarity first; a model may suggest, a person approves). Approved aliases are written back to `catalog/`.
- Review the seeded catalog: merge duplicates, set `kind`, write `version_hint` for the products a small organisation is likely to run.

**Exit:** every in-scope affected entry from the Phase 1 backfill resolves to a product, and entries for out-of-scope products are marked excluded; the 20 most likely pilot products have a reviewed `version_hint`; `catalog/` and the database agree.

## Phase 3: Watchlists and matching

- API: create a watchlist, add, change and remove items, delete, rotate the feed token (section 7 of the architecture).
- `worker`: drains `jobs`; `evaluate_cve` and `evaluate_watch_item` write `matches` and `match_events`.
- Implement D-26 in the matcher, with fixtures.
- Catalog search endpoint with `version_hint`.
- `GET /api/catalog/vendors` and `POST /api/catalog/requests`.

**Exit:** the sample watchlist in `packages/matcher/scripts/sample-watchlist.json`, created through the API, yields the verdict counts in the pilot results, except where D-26 is expected to change them (the changed counts are listed in the PR); changing an item's version re-evaluates it within 5 minutes; tokens are stored only as hashes and never appear in logs.

## Phase 4: Priority and feeds

- Priority table (architecture section 5) with `priority_reasons`; `recompute_priority` jobs on KEV, EPSS and tag changes.
- JSON feed with `since`, filters, `ETag`; RSS feed.
- Fix hints.
- Acknowledge endpoint.

**Exit:** the JSON feed validates against a published JSON Schema for `schema_version` 1.0; adding a CVE to KEV moves its matches to `act` and re-surfaces them in the feed; a `since` request returns only changed items; RSS validates in a feed validator.

## Phase 5: Web app

- Create a watchlist; save-your-links screen.
- Add a device with typeahead, version hint and format warning.
- Per-device view of what applies, why, the fix hint, the priority, and the count of what was filtered out.
- Manage view: edit, confirm version, acknowledge, delete.
- A public page listing supported vendors and current coverage numbers.

**Exit:** a person who has never seen the app creates a list with three devices and reads their matches without help; the coverage page is static HTML and readable without JavaScript; accessibility checks pass at WCAG AA for the main flows.

## Phase 6: User-side kit

- `kit/pull.ps1` and `kit/pull.sh`; `policy.yaml`; examples for Task Scheduler, cron and systemd timers.
- Actions: append to a file, post to a webhook URL.
- A short guide for wiring the output into a ticketing system.

**Exit:** both scripts run unattended on a schedule against a real feed, store the cursor only after success, and exit non-zero on a new `act` item; neither needs anything installed beyond the platform defaults.

## Phase 7: Hardening and launch

- Rate limits; expiry job; abuse limits on watchlist creation.
- Monitoring: ingest lag, job backlog, parse issues, feed errors; an alert when ingestion is more than 2 hours behind.
- Accuracy harness: a hand-labelled set (target 100 CVEs across the pilot vendors) and a published result.
- Security review of the token handling and of everything that logs.
- Load check of feed polling against the hosting limits in `docs/COSTS.md`.
- Launch notes: what it does, what it does not, how accuracy was measured.

**Exit:** accuracy on the labelled set is published and at or above the PRD target, or the gap is explained; a restore from backup has been tested; the launch checklist is complete.

## After the pilot

In rough order: more vendors chosen from `product_requests` and Q-06; email and webhook delivery (needs sign-in); the open-source package lane on OSV; an MSP view across several watchlists.
